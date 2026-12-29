# arkret-bridge-wechat

平台回调路径为 `/webhooks/wechat`。`bridge.tenant_id` 标识公众号或企业实例。公众号握手仅接受有界的字母、数字、短横线和下划线，每个有效签名只允许一次回显。

Rust 实现的 **arkret ⇄ 微信(企业微信 / 公众号)** 桥接。基于共享核心
[`arkret-bridge-runtime`](../runtime) + [`arkret-bridge-messaging`](../messaging),应用侧**仅使用**
[`reqwest`](https://crates.io/crates/reqwest)(不引入微信 SDK,也不另起端口)。

## 架构

- **消息变更** 企业微信可凭应用消息的 `msgid` 撤回。公众号客服消息没有对应撤回路径。
- **入站** 公众号与企业微信都必须配置 43 字符的 `app.encoding_aes_key`。桥接服务先验证回调的 `msg_signature`，再解密消息并核对接收方。企业微信还需设置 `agent_id`。
- **出站** 受管设备读取消息后调用 `send_to_app`，
  用 `ctx.http` 先用 corp_id/corp_secret(或 app_id/app_secret)换 `access_token`,
  再 POST 企业微信应用消息 / 公众号客服消息接口。
- **映射**:频道↔realm、消息↔event、用户↔actor 存于 diesel 数据库(默认 sqlite)。

## 快速开始

先按[部署说明](../../README.zh.md)配置 Service、Station、归档密钥和网关。

```bash
cp config/config.sample.yaml config.yaml
# 填入 arkret 的身份解析材料、签名种子、受管设备授权及网关映射 与 app.credential_id / credential_secret / agent_id
cargo run -p arkret-bridge-wechat -- --config config.yaml
```

## 配置要点

- `arkret.*`:arkret 接入(server_url、service_did、applet_id、签名种子)。
- `app.credential_id` / `app.credential_secret` / `app.agent_id`:企业微信应用凭证;
  公众号场景使用同一组 canonical 配置字段，并省略 `agent_id`。
- `app.webhook_token` 和 `app.encoding_aes_key` 必填。公众号 URL 校验使用 `signature`，企业微信使用 `msg_signature` 校验并解密 `echostr`。两种账号的消息回调均需加密并验证 `msg_signature`。
- `database.url` 可配置 SQLite 或 PostgreSQL，与编译时启用的数据库类型一致。

契约与共享层约束见 [bridge-contract.md](../../docs/bridge-contract.md)。
