# arkret-bridge-line

开启 `bridge.forward_ghost_mentions` 并具备查询权限后，可转换同实例、同 Realm 的有效 Ghost 提及。入站采用 `mention.mentionees` 中的用户编号，忽略机器人自身和全员提及。出站群聊与多人聊天使用 `textV2` 替换项，超过 20 人时仅发送正文。LINE 要求被提及者属于当前聊天。出站提醒须有网关与上级授权覆盖原频道和 Strand。编辑不重新提醒。

Rust 实现的 **arkret ⇄ LINE** 桥接。基于共享核心
[`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),应用侧仅使用
[`reqwest`](https://crates.io/crates/reqwest) 直连
[LINE Messaging API](https://developers.line.biz/en/reference/messaging-api/)。

## 消息变更

[撤回事件](https://developers.line.biz/en/docs/messaging-api/receiving-messages/#webhook-unsend-event)使用 `webhookEventId` 去重，使用 `unsend.messageId` 定位目标。缺失用户身份时不以群组身份代发。当前 Messaging API 适配器不支持编辑、表态或出站撤回。

## 架构

- Push API 使用稳定的 `X-Line-Retry-Key`。24 小时内同键重复受理响应须有 `X-Line-Accepted-Request-Id` 和原 `sentMessages.id` 才可恢复映射。

- 入站验签后逐项核对事件发生时间，允许 7 天内的延迟重投及最多 60 秒未来时差。持久化去重记录覆盖整个接收区间。超时或缺失时间的事件不转发。

- **入站(LINE → arkret)**:Messaging API 通过 webhook(POST,`X-Line-Signature`
  HMAC-SHA256 签名)推送事件,由 `MessageBridge::webhook_router` 暴露的路由接收
  (用 `channel_secret` 校验签名、解析 `events[]`),经 `webhook::submit` →
  `MessageContext::submit_app_message` 构造并签名 `ak.message.create` 事件提交到 arkret;
  `run` 为保活循环。
- **出站(arkret → LINE)**:受管设备验证原生事件后调用 `send_to_app`，
  用 `ctx.http`(reqwest)以 Bearer `channel_access_token` POST
  `https://api.line.me/v2/bot/message/push`。
- **映射**:频道↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与
# app.channel_access_token / channel_secret
cargo run -p arkret-bridge-line -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.channel_access_token`:LINE 推送消息令牌(Bearer)。
- `app.channel_secret`:webhook 签名校验密钥(入站接入时使用)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 待完善(TODO)

- 出站 `to` 字段当前取 `app_channel`,应为推送目标 ID(userId / groupId / roomId);
  实际映射规则待定。
- push 接口成功响应 body 不含消息 id,目前以 `x-line-request-id` 头作追踪标识。
- 入站 webhook 接收(POST + X-Line-Signature 校验)已接入(`webhook_router`)。
- 入站媒体(image/video/audio/file)已接:从 `api-data.line.me/.../content` Bearer 下载 →
  `upload_blob` → `submit_media_message`。出站二进制(LINE push 需 `originalContentUrl` 托管 URL)
  暂未实现。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
