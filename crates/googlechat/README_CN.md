# arkret-bridge-googlechat

平台回调路径为 `/webhooks/googlechat`。`bridge.tenant_id` 标识桥接实例。先检查空间或话题映射，再回查消息。HTTP 地址模式的 `audience` 填写实际对外回调 URL，须包含路由路径。

开启 `bridge.forward_ghost_mentions` 并具备查询权限后，可转换同实例、同 Realm 的有效 Ghost 提及。从 Google Chat API 回读的消息中提取 `USER_MENTION`，仅采用 `MENTION` 类型的人类用户编号。出站转义原文尖括号后附加已授权的 `<users/编号>`。出站提醒须有网关与上级授权覆盖原频道和 Strand。编辑不重新提醒。

Rust 实现的 **arkret ⇄ Google Chat** 桥接。基于共享核心
[`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),应用侧仅用
[`reqwest`](https://crates.io/crates/reqwest),不引入专有 SDK。对接 **Google Chat REST API**。

## 消息变更

独立话题的 `app_channel` 使用完整 `spaces/{space}/threads/{thread}`，优先于空间映射。根据回查的真实 `thread.name` 选择 Portal，未绑定的话题回复不会降级到空间。出站回复核对父消息的所属线程，以 `REPLY_MESSAGE_OR_FAIL` 发送，不自动另开话题。

出站支持编辑和删除本应用的消息。使用 [Chat 表态查询](https://developers.google.com/workspace/chat/api/reference/rest/v1/spaces.messages.reactions/list)按 `users/app` 和 Unicode 表情精确定位本应用的表态。应用需要 `chat.bot` 授权并有权访问目标消息。当前挂载的[互动事件](https://developers.google.com/workspace/chat/api/reference/rest/v1/Event)入口没有订阅 Workspace Events 的消息变更通知。

## 架构

- **入站(Google Chat → arkret)**:Google Chat 的 HTTP webhook 事件由
  `MessageBridge::webhook_router` 暴露的路由接收,先校验 `Authorization: Bearer <JWT>`
  (Google JWKS + issuer/audience),再经 `webhook::submit` →
  `MessageContext::submit_app_message` 构造并签名 `ak.message.create` 事件 →
  `events_submit` 提交到 arkret;`run` 为保活循环。
- **出站(arkret → Google Chat)**:受管网关设备读取并验证原生事件，新消息调用 `send_to_app`
  用 `ctx.http` POST `https://chat.googleapis.com/v1/{space}/messages` 发到 space。
- **映射**:space↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 鉴权

Google Chat API 需 OAuth2 Bearer 令牌(scope `https://www.googleapis.com/auth/chat.bot`)。

- 在 `app.service_account_json` 填 service-account JSON 对象,由其 JWT
  断言向 `https://oauth2.googleapis.com/token` 换取 access_token 并缓存到过期前。

[入站鉴权](https://developers.google.com/workspace/chat/verify-requests-from-chat)支持普通 Chat 应用。项目编号模式使用示例中的 Chat 服务账号专属公钥集。HTTP 地址模式使用 `https://accounts.google.com`、精确回调 URL 和 `https://www.googleapis.com/oauth2/v3/certs`，并核对已验证的 `chat@system.gserviceaccount.com` 邮箱。接收消息前用 [spaces.messages.get](https://developers.google.com/workspace/chat/api/reference/rest/v1/spaces.messages/get) 回查原件，应用必须有权读取该消息。无法确认空间、发送者和正文时不会代发。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.service_account_json
cargo run -p arkret-bridge-googlechat -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.service_account_json`:Google Chat 鉴权；bridge 自动刷新 access token。
- `app.inbound_jwt`:Google Chat webhook Bearer JWT 验签配置(`issuer`/`audience`/`jwks_url`)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 安全注意(平台固有限制)

- **Bearer JWT 不绑定请求体**:Google Chat 的入站验证模型是 per-request Bearer JWT,
  签名只覆盖 token 自身、不覆盖 POST body。与 HMAC-over-body 桥(Meta/LINE 类)相比,
  一枚被捕获的有效 JWT 可在其有效期(约 1 小时)内伪造任意入站事件体。桥侧缓解:
  以消息资源名 `message.name` 建持久重放/去重窗(契约 G-4 扩展面,TTL 覆盖 token
  生命期,重启/多副本下依然生效)。
- **日志卫生是硬前提**:上述模型依赖 `Authorization` 头永不落日志、永不被中间层
  (TLS 终止代理、访问日志、APM)记录。反代与日志管道必须显式剥离/遮蔽该头。

## 待办

- Pub/Sub 订阅模式可作后续可选增强。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
