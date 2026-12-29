# arkret-bridge-imessage

`bridge.tenant_id` 标识本机消息实例。填写 `app.gateway_url`、`app.password` 和 `app.callback_key`。网关密码仅用于回环 REST 请求。

桥与 BlueBubbles 在同一台 Mac 上运行。按[配置示例](config/config.sample.yaml)设置本机网关地址和服务密码，用独立的随机回调密钥（至少 32 个 URL 安全字符）配置 `app.callback_key`。频道使用 BlueBubbles 原始聊天 GUID，发言人使用回查到的 `handle.address`。

在 BlueBubbles 中允许本机回调，为 `new-message` 和 `updated-message` 设置 `http://127.0.0.1:9212/webhooks/imessage`。使用 `Authorization: Bearer <callback_key>` 请求头，URL 查询参数不再接收密钥。若网关不支持自定义请求头，请用受控的本地转发器注入凭据。升级时删除 `app.callback_port`，把原端口值移到 `bridge.port`，并将 `bridge.webhook_bind` 设为 `127.0.0.1`。如果此前没有显式配置 `bridge.admin_port`，请核对 Station 监听端口。禁止将此端口反代到公网，日志应排除查询串。通知只提供消息 GUID，桥使用单独的服务密码回查本机 REST 原件，确认唯一聊天与消息作者，过滤本机发送回声。

支持文本、单段编辑、带明确撤回时间的通知与六种 Tapback。出站编辑、撤回和表态需要启用对应的 BlueBubbles Private API。网关不提供确定撤回时间时不会将空文本视作撤回。
