# arkret-bridge-zulip

订阅原始 Markdown，按出现顺序将同源 `user_uploads` 的链接与图片合到原消息。公开频道映射使用 `<stream_id>/<完整话题>`，私聊使用 `pm/<user_id>`。群组私聊没有独立门户时不投递，避免误投到个人频道。

Rust 实现的 **arkret ⇄ Zulip** 桥接。基于共享核心 [`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),
应用侧使用 [`reqwest`](https://crates.io/crates/reqwest) 走 Zulip **event queue 长轮询**
REST 接口。

## 架构

- **消息变更** 订阅 `update_message` 和 `reaction`，按当前频道和话题核对目标。支持出站编辑、删除与标准表态。`delete_message` 也可能由失去访问权触发，不能据此代签撤回。
- **入站(Zulip → arkret)**:`run` 先 `POST /api/v1/register` 建 event queue,再循环
  `GET /api/v1/events`(长轮询)拉取 `message` 事件 → `MessageContext::submit_app_message`
  → 核心构造并签名 `ak.message.create` 事件 → `events_submit` 提交到 arkret。
- **出站(arkret → Zulip)**:受管网关设备读取并验证原生事件，新消息调用 `send_to_app`，
  用 `ctx.http` `POST {site}/api/v1/messages`(HTTP basic auth:bot_email + api_key)发送。
- **映射**:频道↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.site / bot_email / api_key
cargo run -p arkret-bridge-zulip -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.site`:Zulip 站点基址,如 `https://your-org.zulipchat.com`(无尾斜杠)。
- `app.bot_email` / `app.api_key`:Zulip bot 凭据(用于 register/events/messages 的 basic auth)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 待完善(TODO)

- event queue 失效(`BAD_EVENT_QUEUE_ID`)时会跳出当前轮询并重新 register。
- `app_channel` 的频道键格式(stream_id vs `pm/<id>`)需与 messaging 的频道↔realm 映射约定对齐。
- stream 出站消息的 `topic` 当前用占位值 `arkret`。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
