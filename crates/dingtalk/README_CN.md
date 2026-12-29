# arkret-bridge-dingtalk

按示例填写 `app.app_key`、`app.app_secret` 和 `app.robot_code`。Stream 的单帧和单条消息上限均为 1 MiB。

开启 `bridge.forward_ghost_mentions` 并具备查询权限后，可转换同实例、同 Realm 的有效 Ghost 提及。入站仅使用本企业机器人群消息中 `atUsers[].staffId` 的员工编号。缺少该编号时不把 `dingtalkId` 当作员工编号。

使用钉钉企业内部应用的 Stream 模式接收本企业群机器人消息。按照[配置示例](config/config.sample.yaml)填写应用凭据、机器人编码和 `bridge.tenant_id`，后者须等于机器人所在企业的 CorpId。用 `conversationId` 配置频道，`senderStaffId` 作为企业内发言人身份。

在开发者后台启用 Stream 模式和机器人消息权限。桥主动从官方接口获取短期连接票据，只连接钉钉域名下的加密 WebSocket，不开放公网消息回调。订阅 `/v1.0/im/bot/messages/get`，检查机器人、企业和群会话后按 `msgId` 去重，处理完再应答。单聊与跨企业身份不在当前群机器人授权内。

出站通过企业群消息接口发送文本。撤回须持有原会话与返回的 `processQueryKey`。禁止将连接票据、请求头或应用密钥记录到日志。
