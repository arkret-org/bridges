# bridges 镜像发布与部署

镜像名包括 `arkret-bridge-dingtalk`, `arkret-bridge-discord`, `arkret-bridge-feishu`, `arkret-bridge-googlechat`, `arkret-bridge-imessage`, `arkret-bridge-line`, `arkret-bridge-messenger`, `arkret-bridge-qq`, `arkret-bridge-slack`, `arkret-bridge-teams`, `arkret-bridge-telegram`, `arkret-bridge-wechat`, `arkret-bridge-whatsapp`, `arkret-bridge-zulip`。所有发布清单均包含 `linux/amd64` 和 `linux/arm64`。
快照仅推送到 `ghcr.io/arkret-org`。发布 GitHub Release 时同时推送到该地址和
`docker.io/<DOCKERHUB_USERNAME>`，两边都必须允许匿名拉取。PR 只在运行器本地构建和冒烟测试。

| 场景 | 标签（每次推送另含 `sha-<7位提交哈希>`） |
| --- | --- |
| main 快照 | `edge`、`main` |
| 其他分支快照 | 清理后的分支名 |
| v0.2.0 稳定版 | `0.2.0`、`0.2`、`latest` |
| v1.2.3 稳定版 | `1.2.3`、`1.2`、`1`、`latest` |
| v1.2.0 后补发 v1.1.1 | `1.1.1`、`1.1` |
| v1.2.0-rc.1 或 GitHub 预发布 | 仅完整版本号，去掉 v |
| 非 SemVer | 原标签（保留名和非法字符会转义） |

只在同一主次版本或同一主版本内没有更高稳定版时更新对应浮动标签，永不生成 `0`。
只有全仓最高稳定版且 GitHub 将其标为 Latest 时才能更新 `:latest`。
SemVer 构建元数据中的 `+` 转为 `_`。首次稳定发布前或跟踪 main 请使用 `:edge` 或 `:main`。
若摘要提示遗留 latest，请核实后清理旧标签或发布首个稳定版接管。

从对应仓库的 Release 说明或 Actions 摘要复制多架构清单 Digest，替换下方占位符。
回滚时将部署配置重新指向此前验证过的 Digest。

```sh
docker pull ghcr.io/arkret-org/arkret-bridge-discord:edge
docker pull ghcr.io/arkret-org/arkret-bridge-discord@sha256:<digest>
```

在 Docker Hub 创建有读写权限的个人访问令牌，更新 Actions Secrets 中的
`DOCKERHUB_USERNAME` 和 `DOCKERHUB_TOKEN`。轮换时先创建新令牌并替换 Secret，
在 main 手动运行 Docker Images，填写已发布的 `release_tag`，确认双仓库匿名拉取、
冒烟测试和发布说明更新成功后撤销旧令牌。留空只发布所选分支的 GHCR 快照。
单独推送 Git 标签不会直接构建镜像。
