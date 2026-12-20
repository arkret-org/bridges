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
  `realm_id` 和 `principal_id`（完整的 `ak:did_core:webvh:…` 标识）。网关 Device 负责签名和 MLS，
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

## 构建

```bash
cargo check --workspace
cargo run -p arkret-bridge-discord -- --config config.yaml
```

每个 crate 默认启用 `sqlite` feature。PostgreSQL 构建必须关闭默认 features，
例如 `cargo check --workspace --all-targets --locked --no-default-features --features postgres`。
仅追加 `--features postgres` 会同时保留 SQLite，不能验证 PostgreSQL 后端。

CI 的两组有效集合覆盖所有 provider binary、messaging 和 runtime：

| 集合 | Clippy | 测试 |
|---|---|---|
| 默认 SQLite | `cargo clippy --workspace --all-targets --locked -- -D warnings` | `cargo test --workspace --locked` |
| PostgreSQL-only | `cargo clippy --workspace --all-targets --locked --no-default-features --features postgres -- -D warnings` | `cargo test --workspace --locked --no-default-features --features postgres` |

Ubuntu 需要 `pkg-config`与 `libpq-dev`（PostgreSQL）；
SQLite 由 runtime 的 `libsqlite3-sys/bundled` 编译。PostgreSQL 测试还需独立 UTF-8 数据库，
通过 `BRIDGES_TEST_DATABASE_URL` 提供；CI 使用独立 PostgreSQL 18 service。
MSRV 检查保留默认 SQLite 集合：`cargo check --workspace --all-targets --locked`。
跨仓依赖证据继续使用 SDK 现有 compatibility manifest/runner；其 all-features 检查
会保留 SQLite，不能替代这里的 PostgreSQL-only 集合。
配置文件使用 YAML。
HTTP 宿主还必须配置 `arkret.service_resolution`：填写身份生成器导出的完整 SDK
`AuthenticatedServiceResolution` 对象（YAML 中可直接嵌入 JSON），其中 `service_kind`
为 `applet_service`，DID、当前 assertion method 和公钥必须与本宿主配置一致。
这是公开的原生 DID 日志、见证与文档，不含私钥；不能用一个 DID 字符串或自填摘要替代。
缺少材料、历史被篡改、角色错误或签名密钥不匹配时，HTTP 宿主拒绝启动。
`edge` 出站嵌入可由独立身份宿主发布材料，但启用共享 HTTP 路由时同样需要完整材料。
反向代理需要公开 `/_arkret/describe`、`/_arkret/open/services/{service_id}/resolution`
以及 Service DID 对应的 `did.json`、`did.jsonl` 和见证路径；这些路径由共享运行时发布。
Service 轮换时原子替换完整公开历史与当前签名密钥后重启，不改写旧日志；Bot 的
独立控制私钥仍由各主体的加密存储保管，不写入上述公开对象。
所有桥都必须显式建立 app channel 到 Realm 的映射；没有 channel-realm mapping 的入站消息会直接失败,
不再回退到默认 Realm。
推荐在配置文件的 `mappings` 段声明静态映射；各桥 `config.sample.yaml` 均包含注释样例,启动时会自动 upsert。

三个信任面绑在**两个独立监听**上,默认即隔离,不再仅靠反代 path 规则:

- **公网 webhook 面**(`/webhooks/*`,Teams 另含 Bot Framework 的 `/api/messages`):
  绑 `webhook_bind:port`,默认 `webhook_bind=0.0.0.0`,必须可被对应平台回调可达。
- **内网 admin/edge 面**(受信协议面 `/_arkret/edge/applets/*`、运维面 `/health`、
  `/metrics` 与 operator 命令面 `/admin/*`):绑 `admin_bind:admin_port`,默认
  `admin_bind=127.0.0.1`(仅回环),`admin_port` 省略时回落到 `port + 1000`。即使不配
  反向代理,协议面与运维面也默认不对公网开放。

公开的 describe 不要求站点签名。受保护的请求配置 `trusted_server_did` 与 `trusted_verification_methods` 后会
校验 HTTP Message Signature、source/destination DID 与 event proof;生产仍建议在反代/网络层
进一步限制为仅可信 Arkret server 访问,并对 `/metrics` 做内网或认证访问控制。若需把 admin/edge
面也对外(如 arkret server 在另一网段),显式设置 `admin_bind` 即可,但应自行收敛网络层暴露面。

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
触发责任在 operator**:得知受信 server DID 发生上述事件后,operator 必须在 admin 面调用失效
端点(随后按新 key 更新 `arkret.trusted_verification_methods` 并重启;失效后、重新播种前的
入站推送会 fail-closed 被拒——这正是 revocation 期望的行为):

```bash
curl -sS -X POST http://127.0.0.1:<admin_port>/admin/did-bindings/invalidate \
  -H 'content-type: application/json' \
  -d '{"did": "did:webvh:...:server.example"}'
# => {"ok":true,"did":"...","trust_domain":"...","invalidated_bindings":1}
```

body 可选 `trust_domain` 字段作误操作护栏:填写时必须等于该 bridge 配置的 trust domain,
否则 409 拒绝且不清扫。清扫是 §5.6 认可的 `for_did` 粗粒度安全下界,幂等,
`invalidated_bindings: 0` 也是成功。该端点与 `/health`、`/metrics` 同等暴露方式——仅靠
admin 面默认回环绑定隔离,无请求级鉴权;若显式放宽 `admin_bind`,必须在网络层/反代收敛
整个 admin 面的可达性。

公网 webhook 面**默认启用每源 IP 速率限制**(`bridge.webhook_rate_limit`,默认
`enabled: true`、`max_request_count: 600`、`window_secs: 60`,即每 IP 持续 10 rps),用于无反代
裸跑时的基本抗泛洪;阈值刻意宽松,正常单租户回调远达不到。注意:部分平台的**重投风暴**
(如 Meta 对 5xx 的批量重投)可能从少量回调 IP 集中打来,若观察到被限,应按平台回调 IP 段
放宽 `max_request_count` 或置 `enabled: false` 改由反代限流。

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

Service 管理请求使用 SDK RFC9421 来源／目标签名，不申请 Applet session。`ManagedDeviceRuntime` 使用完整 Realm ActorId、accepted authorization Event、精确 scope 与独立 Device key。普通 AccountId 与 PCR 不用于 Applet Bot／Ghost 身份。

已经接通独立身份创建、首 Device、成员加入、Service parent 与 terminal child、原生 Welcome／群状态／consume／ACK、stream 解密、加密消息与附件收发、精确重试及本地存储冷恢复。附件上传不授予消息发布或读取权；读取仍核验 accepted 消息来源及当前设备／安装／内容权限。纯文本消费者不会取得附件明文。

桥接主体在 Realm 中加入时，仍须提供现有安装、原签 Device 的范围和已接受的加入授权。

创建 scope 内的本人 Realm join 使用原 accepted create 的 `creation_authorization_ref` 作为安装来源，不按业务 grant 排序猜测。公开的跨 scope 加入 API 要求调用者先以 `remember_installation_outcome(&scope, &outcome)` 登记该 scope 真实安装 HTTP 响应的 SDK `AppletInstallResponseBody`；没有此输入就保持未就绪。该记录只是本地候选来源，每次使用仍读取正式 authority/material、验证当前 scope／Service／Applet／epoch，最终由 Station 检查 exact installation；不能自行构造一个成功 outcome、复用另一 scope 的 grant 或把 `current_binding=active` 当作授权。现有 portal、消息与附件产品调用均使用 `device_for_actor` 的 creation scope，跨 scope API 不隐式启动额外产品工作流。

此 runtime 的 Realm 消息与加密 portal 由主体 Device 原签。协议允许的 Service 自身写入仍须引用覆盖实际 action/resource 的有效安装授权，Service 签名本身不授予权限。完整 MLS 发起端 worker、主体控制轮换／恢复、持续授权与全部消费者仍需独立验收，不声明全部已登记 operation 的 runtime 已交付。

设备撤销使用 `ManagedDeviceRuntime::revoke_device`，以稳定本地操作标识保存 controller 原签申请；重复标识不能改变目标或原因代码。申请的 Commit 只表示登记，必须由私有材料中的 `device_revoke` 结果确认 pending／accepted／rejected。`reconcile_device_revocations` 与 host worker 会冷续跑原申请及结果查询，pending 不删除密钥。若治理站已接受但本地未保存回执，先由管理 Service 读取已签结果及精确原件，核验后恢复，无须重发控制签名申请。永久 accepted 后，已收取的队列工作完成才通过 `erase_revoked_device` 删除设备私钥、MLS 私态和附件私有检查点；保留公开授权原件、最终材料和退役标记，原设备创建操作不能自动换钥重建。拒绝与未知结果不视为永久撤销。此前真实 HTTPS 与 PostgreSQL 联合测试已覆盖丢回执冷恢复、pending 保留密钥、生产终态任务、清理和防重建；其它生命周期与完整 operation 验收仍在进行。

Managed Principal custody and the canonical Bot/Ghost author operation live in
`arkret-bridge-runtime` behind `managed-authoring`.
`ManagedActorManagerService` owns candidate authoring and archive management;
the messaging layer only
adapts first-seen external users to that same authority. The private identity and
exact authoring ledger use its existing atomic `AuthoringStore` host port. The root,
next-root and operational controller seeds remain separate and encrypted with the
explicit deployment key. Principal custody alone does not provide the MLS runner.

原生归档使用独立的 `ManagerArchiveVault`。部署须设置
`ARKRET_MANAGER_ARCHIVE_DATABASE`（独立 redb 文件）与
`ARKRET_MANAGER_ARCHIVE_KEY_FILE`（独立部署 keystore 中的原始 32-byte wrapping key 文件）。
该 key 不进入共享 Config，不能与日常 authoring KEK 或 Service signing seed 相同。
vault 绑定完整 Applet／Service，旧新管理者不得共用同一库。嵌入式 host 在打开新库前应先调用
`ManagedActorManagerService::validate_archive_wrapping_key(&edge, &key)`，避免错误部署密钥先创建不可用的库；
此纯预检不授予管理权限，`new` 仍验证真实已持有的 vault 与 owner。嵌入式 host 可用
`ManagedActorManagerService::new(edge, Arc<ManagerArchiveVault>)` 显式注入，
再传给 `managed_applet_router_with_manager`／`ManagedAppletHttpHost::with_manager`。
日常 `ManagedDeviceRuntime`、RootStore 与配置接受重放器不持 vault。
共享管理路由已启动并持有维护 guard；宿主需要显式退役时，可保留同一个
`start_maintenance()` guard 并调用其幂等 `stop()`，无需等待所有 in-flight router 引用释放。
这只停止本地维护任务，不撤销远端已经接纳的原件或事务。

首次创建先耐久归档私钥，再将公钥写入原生 inception 的 keyAgreement 并签候选。
管理者通过正式 Service maintenance 选择已知 scope 的 series；Device 不选 pointer。
加密发布重新取得当前 prepare/head，实际 PUT 或当前 head 的 exact unlock 后才引用备份。
旧 ACK 修复只恢复历史记录，不能替代当前发布资格；未知旧包与原 bytes 会保留。
可用 `ManagedDeviceRuntime::repair_content_root_publication` 在原 Device 凭证仍有效时
重投原私有日志中的 exact PUT，冷恢复固定回执；返回历史结果不授予业务发布资格。
管理者替换使用 `ManagedActorManagerService::prepare_management_transfer_to`／
`complete_management_transfer`；独立 vault 实际 HPKE 开包、完整来源／原私钥导入与耐久确认
先于新 Service 的公开 acceptance。管理者变更后仍 paused，不能把新归档密钥或 fresh series
当成已经完成 MLS 旧 leaf／epoch 的安全收尾。

`ManagedActorManagerService::restore_history_for_event` 先以目标 Device 实际读取历史 Event，
验证原件、披露权限及完整归档来源，再将解出的根仅写入该 Device 的历史 RootStore。
恢复后不安装 MLS 私态、leaf 或 ratchet；调用结果为恢复数量，不返回原始根密钥。

The authoring router also publishes the retained Principal's native
`/webvh/<local_id>/did.json` and `did.jsonl` resources. The publication URL index is
written atomically with private custody and only returns its verified public
inception history. Configure the Principal endpoint's HTTPS origin to reach this
host. Unknown identities return no material; rotation remains a separate native
history installation obligation.

受管 Bot 的首 Device 可通过 `managed_actor_authoring.device` 显式启用：
`actions` 为非空 capability 列表，`lifetime_seconds` 为正数有限时长。默认关闭。
共享 runtime 在验证原创建 completion 后，先于请求保存加密 Device／HPKE 私钥与
Principal 原签授权；后台重试与重启沿用同一原件、exact 创建 scope 和期限。
Device接纳不授予业务权，也不自动加入 Realm。显式device.mls启用独立Welcome worker；消息stream、附件与回复由同一原生设备 runtime 分别核验和处理。

启用 MLS 消息／portal 发布的 host 还须在 Controller 原签的相同 exact scope 中显式配置
`ak.self.keys.backups.resource.replace.v1`、`ak.self.keys.backups.read.list.v1`、
`ak.self.keys.backup.unlock_challenge.command.issue.v1`、`ak.self.keys.backups.command.unlock.v1`。
runtime 不自动扩 scope，也不为这四个 subject-only non-Event 动作铸造业务 Grant。
这只是高层 publisher 所用操作的配置要求；服务端每次动作仍只检查其自身原签动作上界。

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
