# arkret-bridge-telegram

以 `bridge.tenant_id` 标识机器人实例，填写 `app.bot_token`。使用 `getUpdates` 长轮询，无需 HTTP 消息回调。

开启 `bridge.forward_ghost_mentions` 并具备查询权限后，可转换同实例、同 Realm 的有效 Ghost 提及。接收文本、文件说明和文本编辑中的 `text_mention` 用户实体。仅凭用户名无法定位 Ghost。出站使用受控的用户链接。出站提醒须有网关与上级授权覆盖原频道和 Strand。编辑不重新提醒。

同一聊天内的文本和文件回复通过 `reply_to_message` 与 `reply_parameters` 关联原始父消息。跨聊天引用不推测外部目标。

Rust 实现的 **arkret ⇄ Telegram** 桥接。基于共享核心 [`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),
应用侧使用 [`teloxide`](https://crates.io/crates/teloxide) 长轮询。

## 架构

- **入站（Telegram → Arkret）** 使用 `getUpdates` 订阅 `message`、`edited_message` 与 `message_reaction`。机器人需要管理员权限才能收到[用户表态变化](https://core.telegram.org/bots/api#messagereactionupdated)。仅同步可识别用户的文本编辑与标准表情，按新旧表情差集先移除再添加。
- 网关及其上级授权需覆盖对应频道和 `ak.message.revise`、`ak.reaction.add`、`ak.reaction.remove`。撤回表态时按原作者、目标与表情定位唯一有效添加记录，沿用原路由键与事件 ID，可跨小时和 MLS 周期撤回。
- **出站（Arkret → Telegram）** 配置在 `arkret.managed_actor_authoring.gateway_actors` 中的唯一网关读取已验证的消息流。机器人用 `sendMessage` 发文本，用 [editMessageText](https://core.telegram.org/bots/api#editmessagetext) 同步文本编辑，用 [deleteMessages](https://core.telegram.org/bots/api#deletemessages) 撤回全部已映射成员。单个文件通过 sendDocument 发送，2 至 10 个文件通过 [sendMediaGroup](https://core.telegram.org/bots/api#sendmediagroup) 按原顺序组成文档组，正文放在首条说明中，编辑用 editMessageCaption。每条回执均可定位原事件，表态使用首条回执。撤回受平台权限和时限约束，可用 `disable_deletion_forwarding` 关闭。
- [setMessageReaction](https://core.telegram.org/bots/api#setmessagereaction) 只显示机器人一票。多人表态时保留首个仍有效的表情，最后一位使用该表情的作者撤回后才切换至下一项或清空。
- 普通聊天的 [Update](https://core.telegram.org/bots/api#update) 没有消息删除通知。桥不会根据消息缺失推断用户撤回，也不把匿名频道身份映射到个人。
- **媒体(双向)**:入站 photo/document 经 `get_file` 下载 → `upload_blob` → `submit_media_message`;
  出站 `MediaContent` 经 `download_blob` → `InputFile::memory` 以 `send_document` 发回。
- **映射**:chat↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.bot_token
cargo run -p arkret-bridge-telegram -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.bot_token`:Telegram bot token(从 @BotFather 获取)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 说明

- 入站转发文本与 photo/document 媒体;贴纸等其他类型暂未处理。
- `app_channel` 为 Telegram chat id(整数,可为负的群组 id)。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
