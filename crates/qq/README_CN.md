# arkret-bridge-qq

开启 `bridge.forward_ghost_mentions` 并具备查询权限后，可转换同实例、同 Realm 的有效 Ghost 提及。OneBot 群聊使用消息段数组收发 `at` 节点，只接收明确的数字用户编号。字符串中的 CQ 指令不参与身份解析。QQ 官方模式不转换定向提及。出站提醒须有网关与上级授权覆盖原频道和 Strand。编辑不重新提醒。

每次部署选择一种 QQ 协议，分别注册独立的外部身份与频道映射。两种部署均将回调地址设为 `/webhooks/qq`，回调只接受所选模式的签名。通用配置见 [配置示例](config/config.sample.yaml)。

## 腾讯官方机器人

设置 `bridge.bridge_id` 为 `qq-official`，`bridge.tenant_id` 为数字 AppID 字符串。用以下配置替换整个 `app` 块。

```yaml
app:
  mode: official
  app_id: "123456"
  app_secret: "CHANGE_ME"
```

开启群聊被提及和单聊事件权限。验签覆盖平台时间戳与原始正文，允许 300 秒时差。地址验证使用已验签的 `op=13` 请求。群渠道为 `groups/<group_openid>`，私聊为 `users/<user_openid>`。群发言人使用 `groups/<member_openid>`，与私聊身份分开。机器人主动发送文本需要对应场景的发送权限和额度，不能伪造回复引用。撤回使用 API 返回的消息 ID。

## OneBot v11

示例选择 `mode: one_bot`，`bridge.bridge_id` 为 `qq`，`bridge.tenant_id` 绑定该 OneBot 实例。配置 HTTP API 地址、POST 验签密钥及可选访问令牌。仅允许同机回环地址或公开 HTTPS 网关。群渠道使用数字群号，私聊为 `private/<user_id>`。验签后按正文 `time` 接受最多 7 天延迟重投及 60 秒未来偏差。只接收好友撤回与群内本人撤回。
