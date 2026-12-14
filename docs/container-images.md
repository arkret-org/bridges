# bridges image releases and deployment

Image names: `arkret-bridge-dingtalk`, `arkret-bridge-discord`, `arkret-bridge-feishu`, `arkret-bridge-googlechat`, `arkret-bridge-imessage`, `arkret-bridge-line`, `arkret-bridge-messenger`, `arkret-bridge-qq`, `arkret-bridge-slack`, `arkret-bridge-teams`, `arkret-bridge-telegram`, `arkret-bridge-wechat`, `arkret-bridge-whatsapp`, `arkret-bridge-zulip`. Each manifest covers `linux/amd64` and `linux/arm64`.
Snapshots go to `ghcr.io/arkret-org` only. Published GitHub Releases also go to
`docker.io/<DOCKERHUB_USERNAME>`. Both registries must allow anonymous pulls.
Pull requests build and smoke-test locally on each runner.

| Event | Tags in addition to `sha-<7 hex digits>` |
| --- | --- |
| main snapshot | `edge`, `main` |
| Other branch snapshot | Sanitized branch name |
| Stable v0.2.0 | `0.2.0`, `0.2`, `latest` |
| Stable v1.2.3 | `1.2.3`, `1.2`, `1`, `latest` |
| v1.1.1 after v1.2.0 | `1.1.1`, `1.1` |
| v1.2.0-rc.1 or GitHub prerelease | Full version without v only |
| Non-SemVer | Original tag with invalid characters and reserved names escaped |

Minor and major aliases advance only at the highest stable version in their respective series.
There is no `0` alias. Only the highest stable version marked Latest by GitHub may update
`:latest`. Build metadata uses `_` in place of `+`. Use `:edge` or `:main` before the first
stable release or to follow main. If the summary warns about a legacy latest, remove it
after review or publish the first stable release to take ownership.

Replace the placeholder with the registry-specific manifest digest from the release notes
or Actions summary. Roll back by restoring the previous verified digest in deployment configuration.

```sh
docker pull ghcr.io/arkret-org/arkret-bridge-discord:edge
docker pull ghcr.io/arkret-org/arkret-bridge-discord@sha256:<digest>
```

Create a Docker Hub personal access token with read and write access. Set the Actions
secrets `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN`. To rotate, create a replacement,
update the token secret and run Docker Images on main with an existing published
`release_tag`. Verify anonymous pulls, smoke tests and release notes for both registries
before revoking the old token. An empty input publishes a GHCR snapshot of the selected
branch. A Git tag push alone does not directly trigger the image build.
