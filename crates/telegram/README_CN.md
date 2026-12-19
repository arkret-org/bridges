# arkret-bridge-telegram

Rust 实现的 **arkret ⇄ Telegram** 桥接。基于共享核心 [`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),
应用侧使用 [`teloxide`](https://crates.io/crates/teloxide) 长轮询。

## 架构

- **入站（Telegram → Arkret）** 使用 `getUpdates` 订阅 `message`、`edited_message` 与 `message_reaction`。机器人需要管理员权限才能收到[用户表态变化](https://core.telegram.org/bots/api#messagereactionupdated)。仅同步可识别用户的文本编辑与标准表情，按新旧表情差集先移除再添加。
- 网关及其上级授权需覆盖对应频道和 `ak.message.revise`、`ak.reaction.add`、`ak.reaction.remove`。按键移除仅作用于当前小时及 MLS 周期。
- **出站(arkret → Telegram)**:arkret server 经 applet 端点
  `POST /_arkret/edge/applet/transactions` 推送事件 → 核心入站队列 → `send_to_app`
  用 `Bot::send_message`(媒体则 `send_document`)发到对应 chat。
- **媒体(双向)**:入站 photo/document 经 `get_file` 下载 → `upload_blob` → `submit_media_message`;
  出站 `MediaContent` 经 `download_blob` → `InputFile::memory` 以 `send_document` 发回。
- **映射**:chat↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret.access_token / signing_key_seed_hex 与 app.bot_token
cargo run -p arkret-bridge-telegram -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、access_token、签名种子)。
- `app.bot_token`:Telegram bot token(从 @BotFather 获取)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 说明

- 入站转发文本与 photo/document 媒体;贴纸等其他类型暂未处理。
- `app_channel` 为 Telegram chat id(整数,可为负的群组 id)。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
