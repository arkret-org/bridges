# arkret-bridge-teams

平台回调路径为 `/api/messages`。`bridge.tenant_id` 标识桥接实例。须同时配置 `app.graph.tenant_id` 和 `app.graph.conversations`。仅回查已映射会话，按受信配置访问 Connector 和 Graph。

Rust 实现的 **arkret ⇄ Microsoft Teams** 桥接。基于共享核心
[`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),应用侧使用 **Bot Framework** REST API
(`ctx.http` / reqwest)发送消息。

## 消息变更

独立频道话题使用配置在 Graph `conversations` 的原生会话 ID 及 `root_message_id`。入站从 Graph 消息读取 `replyToId`，出站使用同会话的根活动地址；跨话题父指针拒绝投递。

入站使用 [Connector 签名和频道背书](https://learn.microsoft.com/azure/bot-service/rest-api/bot-framework-rest-connector-authentication)，并核对服务地址、组织和会话。每个实例只服务 `app.graph.tenant_id` 指定的组织。在 `app.graph.conversations` 为每个 Bot 会话配置经管理员核对的 Graph 会话或团队频道，主题回复另需 `root_message_id`。不要把多个独立会话指向同一资源。

机器人需要读取会话成员，并获得 [Graph 消息读取权限](https://learn.microsoft.com/en-us/graph/api/chatmessage-get?view=graph-rest-1.0)，优先使用资源级 `ChannelMessage.Read.Group` 或 `ChatMessage.Read.Chat`。成员查询将 Bot 身份与 Entra 对象关联。新消息和编辑采用 Graph 返回的正文，HTML 按原文传递。表态新增以当前表态为准，移除还须匹配[变更历史](https://learn.microsoft.com/en-us/graph/api/resources/chatmessagehistoryitem?view=graph-rest-1.0)。删除回调和墓碑无法独立证明操作者，入站不代签撤回。出站使用 Connector 编辑、删除和表态接口。

## 架构

- **出站(arkret → Teams)**:受管网关设备读取并验证原生事件，新消息调用 `send_to_app`:
  1. 用 client_credentials 向 AAD(`login.microsoftonline.com/botframework.com`)取
     access token;
  2. `ctx.http` POST `{serviceUrl}/v3/conversations/{conversationId}/activities`
     发送 `message` Activity。
- **入站(Teams → arkret)**:Bot Framework 通过 HTTPS webhook 把 Activity POST 到
  bot 的 `/api/messages`,由 `MessageBridge::webhook_router` 暴露的路由接收,先校验
  `Authorization: Bearer <JWT>`(Bot Framework JWKS + issuer/audience),再解析入站 Activity
  并经 `webhook::submit` 入站;`run` 为保活循环。
- **映射**:conversation↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.app_id / app.app_password
cargo run -p arkret-bridge-teams -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.app_id` / `app.app_password`:Azure Bot 注册的应用 ID 与密钥。
- `app.service_url`:Bot Framework serviceUrl 基地址(必填,按区域不同)。
- `app.inbound_jwt`:Teams webhook Bearer JWT 验签配置(`issuer`/`audience`/`jwks_url`)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 安全注意(平台固有限制)

- **Bearer JWT 不绑定请求体**:Bot Framework 的入站验证模型是 per-request Bearer JWT,
  签名只覆盖 token 自身、不覆盖 POST body。与 HMAC-over-body 桥(Meta/LINE 类)相比,
  一枚被捕获的有效 JWT 可在其有效期(约 1 小时)内伪造任意入站 Activity。桥侧缓解:
  1. token 的 `serviceUrl` claim **必须存在**且必须与 Activity 的 `serviceUrl` 一致,
     缺失即拒(fail closed);
  2. 以 Activity `id` 建持久重放/去重窗(契约 G-4 扩展面,TTL 覆盖 token 生命期,
     重启/多副本下依然生效)。
- **日志卫生是硬前提**:上述模型依赖 `Authorization` 头永不落日志、永不被中间层
  (TLS 终止代理、访问日志、APM)记录。反代与日志管道必须显式剥离/遮蔽该头。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
