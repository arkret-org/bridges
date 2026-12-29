# Arkret Bridges

[English](README.md)

本仓库提供 14 个 Rust 消息桥，通过 [Arkret Rust SDK](../arkret-rust-sdk) 连接外部平台。

## 结构

Cargo workspace,所有 crate 位于 `crates/`(文件夹名去掉 `arkret-bridge-` 前缀,
包名仍为 `arkret-bridge-*`)。例:`crates/discord/` ⇒ 包 `arkret-bridge-discord`。

共享层拆为三个 crate(均在 `crates/` 下,目录名与包名不同):

- `crates/scheduling/` 提供独立的频道顺序队列、限流等待和重试策略。
- `crates/runtime/` ⇒ 包 **`arkret-bridge-runtime`**:与聊天无关的**通用桥运行时**——arkret 接入
  (`ArkretEdge`/`BridgeAppletHandler`)、DB 连接池、salvo web、队列/缓存、配置/日志,契约是
  泛型 trait `BridgeApp`(收发裸 `arkret::Event`)。非聊天集成(IoT/工单/CI)可直接实现它。
- `crates/messaging/` ⇒ 包 **`arkret-bridge-messaging`**:在 runtime 之上的**消息层**——频道/
  用户/消息映射表、`ak.message.create` 转换、actor/realm 反查解析、webhook 助手,契约是
  `MessageBridge`/`MessageContext`(14 个聊天桥都实现它,经 `run_message_bridge` 装配)。

| crate(包名) | 对端 app | 应用侧技术 | 端口 |
|---|---|---|---|
| `arkret-bridge-runtime`(`crates/runtime`) | — | 通用桥运行时(arkret 接入/DB/web/队列) | — |
| `arkret-bridge-messaging`(`crates/messaging`) | — | 消息层(映射/`ak.message.create`/webhook 助手) | — |
| `arkret-bridge-discord` | Discord | serenity gateway | 9101 |
| `arkret-bridge-telegram` | Telegram | teloxide | 9102 |
| `arkret-bridge-slack` | Slack | tungstenite socket mode | 9103 |
| `arkret-bridge-feishu` | 飞书 | reqwest | 9104 |
| `arkret-bridge-wechat` | 微信 | reqwest | 9105 |
| `arkret-bridge-dingtalk` | 钉钉 | Stream | 9106 |
| `arkret-bridge-zulip` | Zulip | reqwest event queue long-polling | 9107 |
| `arkret-bridge-whatsapp` | WhatsApp | reqwest (Cloud API) | 9108 |
| `arkret-bridge-line` | LINE | reqwest | 9109 |
| `arkret-bridge-qq` | QQ | QQ 官方机器人 / OneBot v11 | 9110 |
| `arkret-bridge-googlechat` | Google Chat | reqwest | 9111 |
| `arkret-bridge-imessage` | iMessage | BlueBubbles 本机回调与原件回查 | 9112 |
| `arkret-bridge-messenger` | Messenger | reqwest (Graph API) | 9113 |
| `arkret-bridge-teams` | MS Teams | reqwest (Bot Framework) | 9114 |

## 出站附件与回执

每个桥进程为在途媒体合计预留 128 MiB，单条消息最多 32 MiB。下载前按策略上限预留，出站解密前按消息内所有附件的总大小一次预留。配额随暂存文件和读取句柄保留到发送完成或取消。配额耗尽时新请求等待。这里按逻辑附件字节计费，进程内存还包括加密、HTTP 和平台 SDK 的额外缓冲。

已验证正文按内容块顺序展示。媒体保留序号和文件名，重复引用按出现顺序分别处理。仅 Discord 和 Telegram 使用附件明文，需要当前设备有读取权限，并且机器人在目标会话可发送文件。超出单次上限的附件以及仅发文本的平台会在原位置注明文件未发送。仅发文本的平台只使用现有消息发送权限，不执行文件上传，无需授予文件上传权限。

| 平台 | 出站文件 | 成功回执 |
|---|---|---|
| Discord | 同一消息最多 10 个文件 | 消息 id |
| Telegram | 单文件或最多 10 个文档组成的媒体组 | 按顺序保存每个 message_id |
| Slack | 仅文本 | ts |
| 飞书 | 仅文本 | message_id |
| 微信 | 仅文本 | 企业微信 msgid，公众号可无回执 ID |
| 钉钉 | 仅文本 | processQueryKey |
| Zulip | 仅文本 | id |
| WhatsApp | 仅文本 | messages[0].id |
| LINE | 仅文本 | sentMessages[0].id |
| QQ | 仅文本 | 官方机器人 id 或 OneBot data.message_id |
| Google Chat | 仅文本 | 消息资源 name |
| iMessage | 仅文本 | 网关 data.guid |
| Messenger | 仅文本 | message_id |
| MS Teams | 仅文本 | Activity id |

发送回执只证明供应商接收请求。无消息标识时不创建回复或变更映射。Telegram 媒体的每个成员都能作为回复目标，编辑和表态定位首条，撤回使用所有成员。离线对账确认媒体已发送后，使用 `reconcile CHANNEL EVENT ATTEMPT --media-receipts 11,12,13` 提交完整有序回执，单文件也使用该参数。文本消息使用 `--receipt`。

## 架构

每个桥都是一个 arkret **Applet**:

- **管理接入**：HTTPS `arkret.applet_base_url` 用于发现、主体 authoring 与签名 completion。安装只接纳 Service，Bot 通过 `ak.realm.actor.create` 建立 Realm Actor 身份。Ghost 通过 `ak.realm.ghost.create` 建档，没有独立签名密钥。
- **入站(arkret → app)**：群内容由具体 Realm Actor 的 accepted Device 从原生数据面获取。`BridgeAppletHandler` 拒绝群 transaction 推送；启用 `device.mls` 后，Device reader 验证 Welcome、原签 stream 与 MLS 群状态，并耐久交付解密消息。支持媒体的消费者单独取得经过当前权限核验和解密的附件。
- **外部用户代发和撤回（app → arkret）** 外部用户的 Ghost 是消息作者。每个 Realm 在
  `arkret.managed_actor_authoring.gateway_actors` 中指定一个已受管的网关，列表每项填写
  `realm_id` 和从创建事件派生的 `bot_id`。网关端点负责签名和 MLS，
  `executed_by` 记录该网关。Service 的业务父授权与网关子授权必须同时覆盖相同的
  `protocol`、`instance_id`、`location_id` 和 `strand_id`。撤回前还要读取原始消息，核对作者与频道。
  纯 HTTP 桥通过各自的
  `MessageBridge::webhook_router` 挂到 web 服务,平台来源验签在 handler 解析 JSON 前完成。
  QQ 官方机器人校验 Ed25519 签名。钉钉企业机器人通过 Stream 接收消息。iMessage 只接受本机 BlueBubbles 通知并回查原件。各平台的凭据和部署限制见对应的 `README_CN.md`。
- **外部实例和身份** 每个消息桥必须配置稳定的 `bridge.tenant_id`，与上游实例、团队或工作区一致，换桥时保持不变。Ghost 唯一键由 Realm、协议、实例与外部用户组成。默认每次代发前用当前 Service 向治理站查询该精确元组，需授予该实例的 `ghost_lookup_namespaces`。只有明确未命中才发起创建。无披露授权但有独立建档权限的 Realm 可预先列入 `bridge.ghost_creation_only_realms`，此时使用既有本地映射或独立申请创建，冲突时停止。拒绝查询或暂停身份不会触发降级创建。网关后续仍须通过当前授权核验。
- **Portal** 同一 Realm 可对应多个外部频道。新消息按原签 Strand 精确选定频道，编辑、撤回与表态按原消息在当前实例和 Realm 中的唯一映射投递。别名与 Realm 反查有歧义时无结果。外部位置反查要求映射中明确设置 `alias`，并匹配安装的 `applet_namespaces.realms`。未指定 `instance_id` 时仅使用本桥配置的单一实例。
- **映射 / 解析**:频道↔realm、消息↔event、用户↔actor 持久化于 diesel(sqlite/postgres);
  反查驱动 applet `resolve_actor`/`resolve_realm`(ghost/portal 读侧解析)。用户↔actor 映射
  同时参与 app→arkret 写侧署名。创建身份不授予消息权限，实际业务必须由有效的 Service parent／terminal child 和 Station 持续准入证明。
- **提交与定序**:出站 Event 由桥自己 author + 签名,再提交给当前治理 Station;
  Station 返回 authority-signed `StreamCommit`,它才是该 Event 的唯一位置事实。
  Realm 与每个 Sidecar 各有独立 commit stream,桥不合并、也不比较跨 stream 的位置。
  桥侧持久层只保存冻结的签名字节与 accepted 后的 exact `CommittedEventRef`。
- **消息内容**:使用 SDK `MessageCreatePayload` 与 `ContentBlock`；附件使用 SDK `EncryptedAttachment`，存储站只接收密文和最小加密分类。
- **媒体**:`MessageContext::forward_external_media` 经 Realm Actor Device 加密上传；`Attachment` 中的本地明文由 native runtime 验证后提供；
  discord/telegram 收发双向,whatsapp/line/slack/messenger/zulip 入站已接,余者文本
  (通用能力就绪)。
- **防回声**:`on_native_content` 跳过本桥 `external_ref.source` 自发事件、由本桥
  service actor 署名的事件,以及已在消息映射表记录的 event,避免出站回环。

详见 [bridge-contract.md](docs/bridge-contract.md)(适配器编写契约)。

聊天桥接默认不消费 Bot 指令。需要集成命令目录及持久激活记录的宿主可显式启用 `arkret-bridge-runtime/bot-commands`，该特性仅提供匹配和去重工具。

## 构建

```bash
cargo check --workspace
cargo run -p arkret-bridge-discord -- --config config.yaml
```

每个 crate 默认启用 `sqlite` feature。PostgreSQL 构建必须关闭默认 features，
例如 `cargo check --workspace --all-targets --locked --no-default-features --features postgres`。
仅追加 `--features postgres` 会同时保留 SQLite，编译时会拒绝这一组合。

CI 的两组有效集合覆盖所有 provider binary、messaging 和 runtime：

| 集合 | Clippy | 测试 |
|---|---|---|
| 默认 SQLite | `cargo clippy --workspace --all-targets --locked -- -D warnings` | `cargo test --workspace --locked` |
| PostgreSQL-only | `cargo clippy --workspace --all-targets --locked --no-default-features --features postgres -- -D warnings` | `cargo test --workspace --locked --no-default-features --features postgres` |

Ubuntu 需要 `pkg-config`与 `libpq-dev`（PostgreSQL）；
SQLite 由 runtime 的 `libsqlite3-sys/bundled` 编译。PostgreSQL 测试还需独立 UTF-8 数据库，
通过 `BRIDGES_TEST_DATABASE_URL` 提供；CI 使用独立 PostgreSQL 18 service。
MSRV 检查保留默认 SQLite 集合：`cargo check --workspace --all-targets --locked`。
跨仓 SDK 兼容性检查也分别验证两种后端。
配置文件使用 YAML。
HTTP 宿主还必须配置 `arkret.service_resolution`：填写身份生成器导出的完整 SDK
`AuthenticatedServiceResolution` 对象（YAML 中可直接嵌入 JSON），其中 `service_kind`
为 `applet_service`，DID、当前 assertion method 和公钥必须与本宿主配置一致。
这是公开的原生 DID 日志、见证与文档，不含私钥；不能用一个 DID 字符串或自填摘要替代。
缺少材料、历史被篡改、角色错误或签名密钥不匹配时，HTTP 宿主拒绝启动。
`edge` 出站嵌入可由独立身份宿主发布材料，但启用共享 HTTP 路由时同样需要完整材料。
反向代理需要公开 `/_arkret/describe`、`/_arkret/open/services/{service_id}/resolution`
以及 Service DID 对应的 `did.json`、`did.jsonl` 和见证路径；这些路径由共享运行时发布。
Service 轮换时保留历史验证材料，独立加密保管每个 Bot 的端点私钥。
端点私钥不得写入 Service 的公开文档。
所有桥都必须显式建立外部频道到 Realm 的映射。未映射的消息不会转发到默认 Realm。Google Chat 和 Teams 对未映射的回调返回成功并跳过业务回查。
推荐在配置文件的 `mappings` 段声明静态映射；各桥 `config.sample.yaml` 均包含注释样例,启动时会自动 upsert。

### 监听与访问控制

启用的监听端口必须各不相同，且在 1 到 65535 之间。默认端口计算超出范围时，请显式设置管理和运维端口。启用限流时，请求数和窗口秒数都必须大于零。启动前请替换样例凭据和租户标识，签名种子和本地加密密钥均不能全为零。

- 平台回调使用 `bridge.webhook_bind` 和 `bridge.port`。长连接适配器不启用回调监听。iMessage 只允许回环地址。
- Station 协议及 Service 身份材料使用 `bridge.admin_bind` 和 `bridge.admin_port`，默认地址为 `127.0.0.1`，默认端口为 `port + 1000`。公开的 describe 无需站点签名。受保护请求仍须校验签名和来源。
- 运维接口始终绑定 `127.0.0.1`，使用 `bridge.ops_port`，默认端口为 `port + 2000`。请把健康检查及指标采集迁移到此端口的 `/health` 和 `/metrics`。容器中应从同一网络命名空间访问。
- 需要在线撤销绑定时，在启动前通过机密管理系统设置 `BRIDGES_ADMIN_TOKEN`，使用至少 32 个可打印、无空格的随机 ASCII 字符。未设置时不挂载撤销路由。不要将运维端口暴露给平台或站点。

签名校验使用 `arkret.applet_base_url` 中的公开 HTTPS 协议、主机、端口和路径前缀。
例如该值为 `https://shared.example/services/bridge/` 时，反向代理须保留公开 Host，
仅去除 `/services/bridge` 前缀一次，再把 `/_arkret/edge/applets/…` 交给 Bridge。
路径转义、查询参数次序、重复键和空值须原样保留。转发头不能改变签名目标。

`arkret.trusted_station_domains` 按 Station Service ID 绑定信任域。启动站点与本域预置验签密钥所属站点
默认使用 `arkret.trust_domain`。跨域站点及其他新治理站点须显式登记，签名校验仍要求已接受的密钥或有效治理证据。
同域调用省略域头，跨域调用同时签署来源域与目标域。登记前应通过受信服务描述核对域值。

```yaml
arkret:
  trusted_station_domains:
    "ak:did_core:webvh:zstation": "ak:trust_domain:station.example"
```

**DID binding 失效(operator 命令面)**:spec `identity/did-usage-and-verification.md`
§5.6 要求 rotation / deactivation / witness fork / explicit revocation **必须**使受影响的
DID binding 失效。bridge 不持有 resolver、也收不到上游 rotation 通知,因此**该义务的运行时
触发责任在 operator**:得知受信 server DID 发生上述事件后,operator 必须在运维面调用失效
端点(随后按新 key 更新 `arkret.trusted_verification_methods` 并重启;失效后、重新播种前的
入站推送会 fail-closed 被拒——这正是 revocation 期望的行为):

```bash
# 将 BRIDGES_OPS_PORT 设置为实际运维端口。
curl -sS -X POST "http://127.0.0.1:$BRIDGES_OPS_PORT/admin/did-bindings/invalidate" \
  -H "Authorization: Bearer $BRIDGES_ADMIN_TOKEN" \
  -H 'content-type: application/json' \
  -d '{"did": "did:webvh:...:server.example"}'
# => {"ok":true,"did":"...","trust_domain":"...","invalidated_bindings":1}
```

body 可选 `trust_domain` 字段作误操作护栏:填写时必须等于该 bridge 配置的 trust domain,
否则 409 拒绝且不清扫。清扫是 §5.6 认可的 `for_did` 粗粒度安全下界,幂等,
`invalidated_bindings: 0` 也是成功。若未开启在线撤销，请立即停服，更新受信配置后再启动，避免继续接受旧密钥。

多副本处理同一来源的回调时必须共享数据库。停机切换前请排空在途投递，按当前初始化 SQL 核对表结构。已有的 `webhook_replay_guard` 表必须包含允许为空的 `lease_owner TEXT` 列，启动时会验证该列。修改初始化脚本不会更新已建表。

经过验签并使用投递去重的回调按事件申请 90 秒租约，每 30 秒续期。其他副本遇到占用时返回 HTTP 503，请平台重投。处理失败会释放租约，进程中断后可在租约到期时接管。已完成的事件在保留期内可直接确认。若外部操作成功后进程在写入完成记录之前中断，仍需依赖稳定的业务标识去重或核对平台回执。

平台回调默认每源 IP 每分钟允许 600 次。使用反向代理时，在 `bridge.webhook_rate_limit.trusted_proxies` 中仅列出实际代理的 IP 网段，例如 `["10.0.0.8/32"]`。边界代理必须覆盖外来转发头或追加真实对端。运行时只从可信对端开始，从右向左读取 `X-Forwarded-For`，到第一个不受信地址即停止。该设置不改变签名目标。

**重放守卫与 vendor token 缓存均持久化于桥数据库**(`webhook_replay_guard` / `token_cache`
表):重启后 TTL 内的捕获报文无法重放,且同一桥的多副本共享同一守卫与同一 vendor access token
(WeChat 类"取新令旧失效"平台在多副本下因此可用)。水平扩展多副本时,各副本必须指向同一
`database.url`(共享 postgres;sqlite 仅适合单副本)。

## HTTP 出站与审计

平台 HTTP 默认只允许公网 HTTPS，禁用自动重定向及环境代理。OneBot 和 BlueBubbles 可以配置本机回环网关，访问范围限定为所配置的协议、主机和端口。远程网关须使用公网 HTTPS。

数据库沿用两个后端的初始 SQL。已初始化的部署需在停机备份后核对 `outbound_intents`、`unresolved_outbound_intents` 和 `deployment_audit` 的结构，初始脚本不会自动升级旧表。审计授权缺失时只写本地 `deployment_audit`，保留失败引用、错误码、重试属性和时间，不记录消息正文。管理员应同时检查该表和平台回执。

## 外发结果核对

发送前按协议、实例、频道、事件 ID 和尝试序号持久化意图。明确未送达的暂时错误允许下一次尝试。永久拒绝和结果不确定时先按授权范围持久记录审计，再推进消费。确认成功却没有消息 ID 的平台只记录成功，不创建虚假映射。

使用有权操作本桥数据库的本地账号执行以下查询。仍在发送的 `sending` 不可人工改写。若原进程中断，重启消费者后由它在尝试超时并经过缓冲期后将遗留记录隔离为 `unknown`，审计错误码为 `external_delivery_unknown`。核销前停止该库所有发送进程并核实平台侧证据。仅凭超时或记录年龄不能判定未送达。

```sql
SELECT protocol, instance_id, app_channel_id, event_id, attempt, disposition, receipt
FROM unresolved_outbound_intents;
```

在对应桥程序使用原配置。以下两条命令按核对结果选一条。`--rejected` 确认平台拒绝并终止该次投递，不会重发。`--receipt` 使用真实消息 ID 恢复原发送者、Realm 与事件的映射，也可用于补齐 `unmapped` 或修复已有 `accepted` 回执的缺失映射。重复补写必须使用相同回执。核对尚无结论时保留记录。

```sh
arkret-bridge-slack -c config.yaml reconcile CHANNEL EVENT ATTEMPT --receipt MESSAGE_ID
arkret-bridge-slack -c config.yaml reconcile CHANNEL EVENT ATTEMPT --rejected
```

## 容器发布

仓库提供一个统一的多阶段 `Dockerfile`,通过 `BRIDGE_BIN` 选择要打包的桥二进制。由于 workspace
依赖 sibling `arkret-rust-sdk`,Docker build context 必须是同时包含 `bridges/` 与
`arkret-rust-sdk/` 的父目录:

```bash
docker build -f bridges/Dockerfile \
  --build-arg BRIDGE_BIN=arkret-bridge-slack \
  -t arkret-bridge-slack:local .
```

tag 推送会触发 `.github/workflows/release.yml`,矩阵构建 14 个桥镜像并推送到 GHCR,同时生成
CycloneDX SBOM;tag 发布的镜像会通过 keyless cosign 签名。


### Publication storage

The edge derives each Event's one content-bound identity, signs it, and freezes
it under the upstream delivery identity before transport. The frozen bytes, the
settled Station answer and the exact `CommittedEventRef` of an accepted
publication are stored in separate rows written in one atomic batch. A terminal
Station rejection settles the publication without claiming the Event can never
be accepted; replaying that logical delivery preserves its exact signed bytes,
and an accepted publication keeps its committed reference forever.

Edge-only deployments use `FileAuthoringStore`, backed by redb with immediate,
two-phase durable transactions. All instances of the same canonical path in one
process share its database owner. A second process cannot open that file. Use the
PostgreSQL or SQLite authoring backend for deployments with multiple processes.
Any storage error poisons the shared file owner: reads and sends stop until every
owner closes and reopening completes a successful durability barrier. Never copy
an open database file or treat a failed commit as proof that its changes rolled
back.

The indexed path does not load or rewrite prior completed publications. The
ignored `indexed_journal_growth_1000_10000_100000` test records real file growth
and elapsed time at those sizes; ordinary unit tests do not imply that this
benchmark has been run. Bootstrap authorization evidence is a separate
requirement from the publication journal.

## 正式治理同步（0160）

`AppletConfigurationService` 在已安装 Service 身份下运行 Station preview → HTTPS base_url author，并在持久 authoring store 中保留 creation body；`submit_managed_creation` 使用原 signed request digest 重试提交，不隐式追加业务 grant。

已安装的 Applet Service 用服务密钥签署 Bot 创建事件。每个 Bot 端点独立生成签名密钥与 HPKE 密钥，并提交绑定创建正文的持钥证明。以创建事件派生的 Bot 标识和 Realm 标识共同定位受管主体。

`ManagedActorManagerService` 在本地加密保存端点材料，通过 `managed_actor_authoring.key_encryption_key_hex` 配置独立的 32 字节十六进制密钥。重试和重启必须复用原始密钥与已签创建事件。Service 继续使用自身的 DID 服务身份。

配置 `managed_actor_authoring.device` 可启动受管端点。`actions` 指定操作范围，`lifetime_seconds` 指定本地有效期。服务端仍须检查当前安装、成员资格、业务授权和端点状态。端点被移除或暂停后，工作进程停止消费。MLS 内容根加密保存在本地，发送消息和附件无需账户备份权限。

`device.mls = true` 启用耐久原生MLS KeyPackage库存与每个Device独立的Welcome worker，
`key_package_inventory_target` 默认为 8（1..=1000），每周期最多补 20 个。
私有 identity、完整私有 KeyPackage bundles 和原签 batch 在同一次原有加密 custody CAS 中提交，
先于 HTTP；重启／丢响应／outcome 落盘失败均重投原 batch，不重新生成已在途材料。
只有已持久确认的 upload outcome 才计入 SDK 本地 inventory；该 inventory 不是服务端可 claim 状态的证明。
发布仍依赖实际 membership／独立 E2EE consent、原授权 scope、current 安装与 Station 业务门；
它不自动加入群。读取还要求原签scope项含ak.event.read、当前Service读取上界及实际membership／E2EE同意。

worker绑定完整Realm Actor／Device／authorization／scope、有限授权窗口与当前host实例。队列页先耐久保存；Welcome须验证实际accepted Commit、原历史producer、本人claim receipt、完整signed roster和Genesis材料，才由SDK用本地私有包加入。群状态、scope私有identity与原签consume同一加密CAS落盘后才发送consume／累计ACK；丢响应重投相同签名请求，重启恢复原游标。补包同步刷新同一群provider，防止冷恢复丢失新私有包。host退出立即退休reader，各Device网络周期最多八路并发。扩scope或续期仍须合法replacement authorize，不自动改写原授权。

worker 消费已有正式 scope 的 Welcome 和内容 stream，附件按消费者需要解密；已有群的重新加入、完整 MLS 发起端与 Principal rotation 继续独立验收。群内容不发往管理 base_url。

## Container images

Before the first stable release or to follow `main`, run `docker pull ghcr.io/arkret-org/arkret-bridge-discord:edge` (or use `:main`).
Only the highest stable release marked Latest on GitHub can update `:latest`.
Pin deployments to `ghcr.io/arkret-org/arkret-bridge-discord@sha256:<digest>` from the release notes.
[Tag matrix, registries and token rotation](docs/container-images.md)
