# arkret-bridge-feishu

开启 `bridge.forward_ghost_mentions` 并具备查询权限后，可转换同实例、同 Realm 的有效 Ghost 提及。仅接收与签名回调租户一致的 `mentions[].id.open_id`。出站转义正文与署名中的尖括号，再为已授权的 Open ID 生成 `<at>`。出站提醒须有网关与上级授权覆盖原频道和 Strand。编辑不重新提醒。

Rust 实现的 **arkret ⇄ 飞书(Feishu / Lark)** 桥接。基于共享核心
[`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),应用侧**仅使用**
[`reqwest`](https://crates.io/crates/reqwest)(不引入飞书 SDK)。

## 消息变更

出站可编辑文本、撤回消息及增删本应用自己的[表情回复](https://open.larksuite.com/document/server-docs/im-v1/message-reaction/overview-of-message-reaction-resources)。请订阅 `im.message.reaction.created_v1` 和 `im.message.reaction.deleted_v1`。只有用户发起、消息能映射到唯一会话的表态才会入站。当前仅转换 `THUMBSUP`、`OK`、`SMILE`、`LAUGH`。飞书撤回事件缺少操作人，不能据此让原作者代签。

## 架构

- 出站以固定 `uuid` 去重，飞书去重时限为一小时。只有返回有效 `message_id` 才能建立映射。

- **入站(飞书 → arkret)**:飞书通过「事件订阅」HTTP 回调推送
  `im.message.receive_v1` 等事件,由 `MessageBridge::webhook_router` 暴露的路由接收
  (含 challenge 与 Verification Token 校验),再经 `webhook::submit` 入站;`run` 为保活循环。
  配置 Encrypt Key 后会强制验签、时间戳新鲜度、重放去重并解密 `{"encrypt":...}`;缺少 Encrypt Key 时 webhook 路由不挂载并 fail closed。
- **出站(arkret → 飞书)**:受管设备验证原生事件后调用 `send_to_app`，
  用 `ctx.http` 先换 `tenant_access_token`,再
  `POST https://open.feishu.cn/open-apis/im/v1/messages` 发送文本消息。
- **映射**:频道↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.app_id / app_secret
cargo run -p arkret-bridge-feishu -- --config config.yaml
```

## 配置要点

- 使用 v2 事件。`bridge.tenant_id` 设为已授权的 `tenant_key`，发言人使用当前应用的 `open_id`，不会混用其他标识。

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、service_resolution、签名种子及受管设备授权)。
- `app.app_id` / `app.app_secret`:飞书开放平台应用凭证(用于换取 tenant_access_token)。
- `app.verification_token`:事件订阅 Verification Token,必填;challenge 与事件投递均会常量时间校验。
- `app.encrypt_key`:**必填(生产强制)**。启用加密回调模式后,首次 `url_verification` 可不带签名头，仅解密并核对 Verification Token 后返回挑战，不进入业务处理。业务投递须附带
  `X-Lark-Signature`(`sha256(timestamp+nonce+encrypt_key+body)`)。本桥对每条业务投递强制:
  (1) 验签;(2) 时间戳新鲜度(±300s);(3) 解密 `{"encrypt":...}` 信封并核对 Token;(4) 重放窗口去重。
  明文回调无逐次来源签名,违反 bridge 合约,故 `encrypt_key` 留空时 webhook 路由**不挂载**(fail closed)。
- `database.url`:`sqlite://...` / `postgres://...`(对应 feature)。

## 待完善(TODO)

- 入站事件订阅 webhook 已接入(`webhook_router`,含每条投递强制 `X-Lark-Signature` 验签、
  时间戳新鲜度、重放窗口、challenge 校验与事件分发)。
- `tenant_access_token` 经 `TokenCache` 缓存,按 `expire` 提前 60s 刷新(不再每次现取)。
- 出站 `receive_id_type` 默认 `chat_id`,实际可能为 `open_id`/`user_id`,需按频道键格式确定。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
