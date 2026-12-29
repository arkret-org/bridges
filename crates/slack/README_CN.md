# arkret-bridge-slack

以 `bridge.tenant_id` 标识工作区。填写 `app.bot_token` 和 `app.app_token`，使用 Socket Mode，无需 HTTP 消息回调。

入站 `thread_ts` 关联同频道线程根。出站嵌套回复沿用根消息，映射与待核销回执均记录根编号。入站只读取 rich text 的用户节点；出站转义正文、关闭自动链接并仅附加已授权的用户引用。 仅在显式启用 `bridge.forward_ghost_mentions`、具备查询授权且目标仍为有效 Ghost 时转换新消息和入站编辑中的提及。出站还要求当前网关和现有父子授权都覆盖同一频道及 Strand，编辑不重新提醒。

Rust 实现的 **arkret ⇄ Slack** 桥接。基于共享核心 [`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),
应用侧使用 Slack **Socket Mode**(WebSocket,[`tokio-tungstenite`](https://crates.io/crates/tokio-tungstenite))
接收事件,使用 **Web API**(`ctx.http` / reqwest)发送消息。

## 架构

- **入站（Slack → Arkret）** 使用 Socket Mode 订阅消息、[添加表态](https://docs.slack.dev/reference/events/reaction_added/)与[移除表态](https://docs.slack.dev/reference/events/reaction_removed/)，表态需要 `reactions:read`。仅转发[原作者的文本编辑](https://docs.slack.dev/reference/events/message/message_changed/)与可映射为 Unicode 的表情，按 `event_id` 识别重投。
- 网关及其上级授权需覆盖对应频道和 `ak.message.revise`、`ak.reaction.add`、`ak.reaction.remove`。撤回表态时按原作者、目标与表情定位唯一有效添加记录，沿用原路由键与事件 ID，可跨小时和 MLS 周期撤回。
- **出站（Arkret → Slack）** 配置在 `arkret.managed_actor_authoring.gateway_actors` 中的唯一网关读取已验证的消息流。机器人通过 `chat.postMessage` 发消息，通过 [chat.update](https://docs.slack.dev/reference/methods/chat.update/) 修改文本，通过 [chat.delete](https://docs.slack.dev/reference/methods/chat.delete/) 撤回消息，需要 `chat:write`。可用 `disable_deletion_forwarding` 关闭撤回同步。
- 出站表态使用 [reactions.add](https://docs.slack.dev/reference/methods/reactions.add/) 和 [reactions.remove](https://docs.slack.dev/reference/methods/reactions.remove/)，需要 `reactions:write`。同一表情由机器人合并显示，最后一名作者撤回后才移除。无法映射到标准短码的表情不发送。
- **映射**:channel↔realm、消息(ts)↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.bot_token / app.app_token
cargo run -p arkret-bridge-slack -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.bot_token`:Slack Bot User OAuth Token(`xoxb-...`),供 Web API 鉴权。
- `app.app_token`:Slack App-Level Token(`xapp-...`),供 Socket Mode 建连。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 说明

- 需在 Slack 应用后台开启 Socket Mode,并订阅 `message.channels` 等事件。
- 连接时通过 [auth.test](https://docs.slack.dev/reference/methods/auth.test/) 确认机器人用户 ID，过滤自身表态回声。Slack 的 [message_deleted](https://docs.slack.dev/reference/events/message/message_deleted/) 无法证明删除操作者及原因，桥不会冒用原作者身份提交撤回。

### 信任边界(Socket Mode 不逐 envelope 验签)

与 webhook 桥(Feishu/WeChat/LINE 等逐请求做 HMAC/签名校验)不同,Slack Socket Mode
**不对每条 envelope 单独签名**,这是平台设计:每个入站 envelope 的真实性来自这条持久
WebSocket 连接本身——

- 连接由 `app_token`(`xapp-`,机密)经 `apps.connections.open` 换取一次性 wss URL 建立;
  握手即对端点鉴权,只有持有有效 `app_token` 才能拿到连接。
- 链路由 **TLS**(`wss://`)保护,提供机密性与完整性,第三方无法注入或篡改 envelope。

因此该桥的入站信任根是 **`app_token` + TLS 通道**,而非逐 envelope 的应用层签名。
请将 `app_token`/`bot_token` 当作机密妥善保管(勿入库、勿落日志);出站错误信息已经过
URL 脱敏。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
