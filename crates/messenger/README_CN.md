# arkret-bridge-messenger

`bridge.tenant_id` 必须是主页 ID。验签后按主页与接收方核对来源，原消息号下保留正文、父消息引用和多个可下载附件。

Rust 实现的 **arkret ⇄ Messenger** 桥接(通用 / Facebook Messenger)。基于共享核心
[`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),应用侧仅用
[`reqwest`](https://crates.io/crates/reqwest),不引入专有 SDK。对接 **Facebook Graph API**。

## 架构

- 入站验签后逐项核对事件发生时间，允许 7 天内的延迟重投及最多 60 秒未来时差。持久化去重记录覆盖整个接收区间。超时或缺失时间的事件不转发。

- **消息变更** 接收带版本的消息编辑、明确的用户删除和表态变更，过滤主页回声。出站按平台支持的表情发送或清除表态。
- **入站(Messenger → arkret)**:Facebook 经 webhook 推送的 `messages` 事件由
  `MessageBridge::webhook_router` 暴露的路由处理(含 GET `verify_token` 验证握手与
  POST `X-Hub-Signature-256` 校验),
  经 `webhook::submit` → `MessageContext::submit_app_message` 构造并签名
  `ak.message.create` 事件 → `events_submit` 提交到 arkret;`run` 为保活循环。
- **出站(arkret → Messenger)**:受管网关设备读取并验证原生事件，新消息调用 `send_to_app`，
  用 `ctx.http` POST `https://graph.facebook.com/v20.0/me/messages`
  (Bearer `page_access_token`,`recipient` + `message`)。
- **映射**:PSID↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.page_access_token / verify_token / app_secret
cargo run -p arkret-bridge-messenger -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.page_access_token`:Facebook Page 访问令牌(发送鉴权)。
- `app.verify_token`:webhook 验证令牌(GET 握手比对)。
- `app.app_secret`:Meta App Secret,必填;POST 投递用 `X-Hub-Signature-256` 校验。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 待办

- Messenger webhook(验证握手 + `messages` 事件解析)已接入(`webhook_router`)。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
