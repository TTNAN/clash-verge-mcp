<h1 align="center">
  <img src="./src-tauri/icons/icon.png" alt="Clash" width="128" />
  <br>
  Clash Verge Rev — MCP Fork
  <br>
</h1>

<h3 align="center">
让 AI 客户端直接管理你的 Clash：内置 MCP 服务器的 <a href="https://github.com/clash-verge-rev/clash-verge-rev">Clash Verge Rev</a> 分支。
</h3>

## Preview

| Dark                             | Light                             |
| -------------------------------- | --------------------------------- |
| ![预览](./docs/preview_dark.png) | ![预览](./docs/preview_light.png) |

## 这个 Fork 是什么

本仓库是 [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev) 的分支，在完整保留上游功能的基础上，内置了一个 **MCP（Model Context Protocol）服务器**。启动应用后，Cursor、Claude、ChatGPT 等 AI 客户端可以通过 MCP 协议直接查看和控制你的 Clash 核心：切换节点、查看延迟、管理订阅、调整系统代理，全部用自然语言完成。

## 相比上游新增

- **50 个 MCP 工具**：节点与策略组管理、延迟测试、连接与流量查看、规则/规则集查询、运行模式切换（与 GUI 状态同步）、内核日志级别在线修改、自定义规则增删（写入全局 Merge 配置并自动校验应用）、系统代理与 TUN 开关、端口设置、订阅的查看/新增/导入/更新/切换/删除、配置场景（scenes）的保存与一键切换等；附带独立命令行工具 clash-verge-cli，无需 AI 客户端也能调用全部能力。
- **MCP 设置页**：应用内"设置 → MCP 服务器"一键启停、修改端口、查看/重新生成令牌、开关 OAuth / 写确认 / 只读模式、查看最近调用审计记录。
- **MCP Resources 与 Prompts**：客户端可直接订阅 `clash-verge://state`、`clash-verge://rules`、`clash-verge://scenes` 三个只读资源；内置"网络诊断""延迟选点"两个英文模板及"订阅体检""规则编写助手"两个中文模板，一键发起完整排障/选点/订阅检查/规则编写流程。
- **只读模式**：`mcp.json` 设 `"read_only": true`（或设置页开关）后仅查询类工具可用，所有写入一律拒绝（延迟测试也会拒绝，因为它会让内核请求任意 URL），适合暴露给不完全信任的客户端。
- **工具分组开关**：`mcp.json` 设 `"disabled_tool_groups": ["query", "write", "destructive", "network"]` 中任意几项，可整组禁用对应工具（依据每个工具的 MCP annotations 自动归类），被拒调用同样写入审计日志。
- **域名诊断与智能选点**：`diagnose_domain` 回答"某个网站为什么走/不走代理"——命中哪条规则、落到哪个策略和节点、是否有活跃连接；`smart_select` 实测策略组全节点延迟并自动切到最快可用节点（可按名称关键词先过滤）；`undo_last_change` 一键撤销最近一次可逆改动（切模式/选点/换订阅/日志级别/系统代理/TUN/混合端口）。
- **中文提示词模板**：内置"订阅体检"（subscription-health-check）与"规则编写助手"（custom-rule-writer）两个中文 prompts，客户端一键发起完整的订阅检查或自定义规则编写流程。
- **订阅用量一目了然**：`list_profiles` 自动为每个订阅换算已用/剩余流量、用量百分比、到期日与"流量不足/已过期"告警，AI 客户端无需自己算。
- **客户端内直接确认破坏性操作**：客户端支持 MCP elicitation 时（如新版 ChatGPT），删除订阅、重启内核等破坏性操作会在客户端里直接弹确认框，同意即执行、拒绝即终止；客户端不支持 elicitation 时改由应用内原生确认窗口（置顶弹出、超时或关窗即拒绝、多个请求排队逐个确认）接管；仅在设置中显式开启“允许 AI 自我确认”后才回退到一次性确认令牌流程；`mcp.json` 设 `"require_human_confirmation": true` 可强制只接受人工确认（elicitation 或原生窗口）。所有路径都写审计，并记录走的是哪条路径。
- **DNS 反绑加固**：服务器校验每个请求的 Host 头，仅接受回环地址与 `mcp.json` `"allowed_hosts"` 里配置的隧道域名（如 `"allowed_hosts": ["abc.trycloudflare.com"]`），其余一律 403，从根上挡住浏览器 DNS 重绑定页面。
- **服务自检与 OAuth 管理**：`get_server_status` 报告内核连通性、运行时长与近 15 分钟活跃 MCP 会话数；`list_oauth_clients` / `revoke_oauth_client`（需二次确认）可查看并吊销动态注册的 OAuth 客户端及其全部令牌。
- **OAuth 2.1 授权服务器**（默认关闭，`mcp.json` 中 `oauth_enabled: true` 开启）：动态客户端注册（RFC 7591）、授权码 + PKCE S256、刷新令牌轮换（RFC 6749/7636），让 ChatGPT 工作区等只支持 OAuth 的云端客户端也能接入。
- **安全层**：
  - 只监听 `127.0.0.1`，且代码强制校验，无法绑定到公网地址；
  - 所有请求必须携带 Bearer 令牌（或 OAuth 访问令牌）；
  - `/mcp` 校验 Origin（回环或与 Host 同源才放行），符合 MCP 规范的 DNS rebinding 防护；
  - 50 个工具全部携带 MCP annotations（readOnlyHint / destructiveHint / idempotentHint / openWorldHint），支持的客户端可据此对写操作自动弹审批；
  - 破坏性操作（删除订阅、切换场景等）需要一次性确认令牌二次确认；确认令牌绑定签发它的 MCP 会话，别的会话拿到也用不了；
  - OAuth 授权页三重防护：批准前必须输入本地静态令牌（常量时间比较）、表单携带一次性 CSRF 令牌、Origin 必须与本服务器同源（回环直连或隧道域名 + X-Forwarded-Proto 均可）；注册端点仅接受 https 或本机回环的 redirect_uri，网页无法跨站伪造授权；
  - 配置写入先验证补丁真正生效，失败只回滚改动过的键；模式切换经应用统一入口，与 GUI、托盘、配置文件实时一致；
  - 全部调用写入 JSONL 审计日志（记录调用方：静态令牌或 OAuth client_id，以及 MCP 会话），按大小轮转保留 3 个备份，设置页可直接查看。

## 下载安装

本 Fork 以滚动预发布（autobuild）形式发布，未签名（首次运行 Windows 会提示"未知发布者"，属正常现象）。全部安装包与命令行工具均在 [AutoBuild Release](https://github.com/TTNAN/clash-verge-rev/releases/tag/autobuild) 页面滚动更新，文件名中的日期与 commit 随构建变化：

| 文件 | 说明 |
| :--- | :--- |
| `Clash.Verge_*_x64-setup.exe` | Windows x64 标准版，系统已装 WebView2 运行时 |
| `Clash.Verge_*_x64_fixed_webview2-setup.exe` | Windows x64 内置 WebView2 版，免装运行时，体积较大 |
| `Clash.Verge_*_arm64-setup.exe` / `*_arm64_fixed_webview2-setup.exe` | Windows ARM64，同样分标准/内置 WebView2 两版 |
| `Clash.Verge_*.dmg` | macOS（Apple Silicon aarch64 / Intel x64） |
| `Clash.Verge_*.deb` / `Clash.Verge-*.rpm` | Linux（amd64 / arm64 / armhf） |
| `clash-verge-cli-<目标平台>[.exe]` | 独立命令行工具 clash-verge-cli |

Windows 安装包已内置 clash-verge-cli，装好后位于安装目录的 `resources\clash-verge-cli.exe`（未加入 PATH，可直接在该目录运行，或自行把该目录加入 PATH）。macOS 用户及 Linux x64 用户可从 Release 页单独下载 CLI（Linux ARM64 暂无 CLI 构建，仅提供应用本体）。CLI 不带参数运行时会自动读取应用数据目录下的 `mcp.json`（Windows `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\`、macOS `~/Library/Application Support/`、Linux `~/.local/share/` 同名目录），无需手动传令牌；也可用 `CLASH_VERGE_MCP_TOKEN` 环境变量。不建议使用 `--token` 参数，令牌会留在 shell 历史里。

## 启用与配置

1. 打开应用，进入 **设置 → MCP 服务器**。
2. 打开"启用 MCP 服务器"开关，记下端口（默认 `39127`）和自动生成的 Bearer 令牌。
3. 端点地址为 `http://127.0.0.1:39127/mcp`。

配置文件位于应用数据目录下的 `mcp.json`（Windows `%APPDATA%\io.github.clash-verge-rev.clash-verge-rev\`，macOS / Linux 见上文 CLI 说明），字段说明（一般无需手改，前三项设置页都有开关）：

| 字段 | 说明 |
| :--- | :--- |
| `enabled` / `port` | 启用开关与监听端口（对应设置页） |
| `token` | Bearer 令牌（设置页可重新生成） |
| `require_confirmation` | 破坏性操作是否需要用户确认（默认开） |
| `oauth_enabled` | 是否提供 OAuth 2.1 端点（默认关，仅当接入 ChatGPT 等云端客户端时开启） |
| `read_only` | 只读模式（默认关），开启后所有写入类工具一律拒绝 |

## 客户端接入

### 本地客户端（直连 `http://127.0.0.1:39127/mcp`）

| 客户端 | 接入方式 |
| :--- | :--- |
| Cursor | `~/.cursor/mcp.json` 添加 `url` + `Authorization: Bearer` 头 |
| Claude Desktop | 经 `mcp-remote` 桥接，配置 `url` + Bearer 头 |
| Cherry Studio | 设置 → MCP 服务器，类型选 Streamable HTTP，填地址与令牌头 |
| Cline | MCP 设置选 streamable-http，填地址与令牌头 |
| Gemini CLI | 设置 JSON 中 `httpUrl` + `headers` |
| Antigravity | `agy mcp add --type http -H "Authorization: Bearer <令牌>" verge http://127.0.0.1:39127/mcp` |
| OpenAI Codex | `config.toml` 中 `[mcp_servers.verge]` 的 `url` + `http_headers` |
| Muse Code | `mcpServers` 配置，transport 选 streamable-http + 请求头 |
| DeepSeek Harness | `dsh-mcp-client` YAML，streamable-http + 请求头 |

### 云端客户端（需要隧道，见 [远程接入文档](./docs/mcp-remote-access.md)）

| 客户端 | 接入方式 |
| :--- | :--- |
| Claude.ai（网页/桌面/手机） | cloudflared 隧道 + 自定义 Connector，认证选 API Key 请求头（Bearer 令牌），Free 及以上套餐均可 |
| ChatGPT（Business/Enterprise/Edu） | 先在 mcp.json 设 `"oauth_enabled": true`，再 cloudflared 隧道 + 自定义 MCP Connector，认证选 OAuth，授权页粘贴本地令牌一次即可 |

## 安全说明

- 服务器**只监听本机回环地址**，令牌为高强度随机串，请像对待密码一样对待它。
- 如需从云端客户端访问，请**只通过文档中的 cloudflared 命名隧道方案**暴露，并建议叠加 Cloudflare WAF 的 IP 白名单；切勿修改代码把服务直接绑到公网。
- 重新生成令牌会使所有已配置的客户端失效，并**同时吊销全部 OAuth 令牌**（设置页操作前会弹确认框）；OAuth 访问令牌 1 小时过期、刷新令牌 30 天且每次使用即轮换。
- OAuth 授权页连续输错本地令牌 5 次会锁定 60 秒；动态客户端注册上限 32 个，超限时淘汰最早注册且无存活令牌的客户端并同时吊销其令牌，全部客户端都持有存活令牌时拒绝新注册。
- `get_runtime_yaml` / `get_profile_content` 默认对密码、UUID、订阅令牌打码，调试时可传 `include_secrets: true` 取回原文。打码只是尽力遮盖，不保证覆盖所有订阅链接格式，**不构成访问控制边界**（任何持令牌客户端都可传 `include_secrets`，只读模式除外）；只读模式下该参数一律拒绝。`list_profiles` 中的订阅 URL 只保留到主机名，路径与查询整体去除。
- `import_profile` 的 SSRF 防护在提交与确认执行时各做一次 DNS 校验，但内核抓取订阅时会再次自行解析域名，校验与抓取之间仍存在固有的 TOCTOU 窗口；只读模式在 DNS 校验之前就拒绝该工具。
- 自定义规则增删写入的是全局 Merge 配置（YAML）。应用重写该文件时**注释会丢失**（YAML 库不保留注释），需要长期保存说明文字请写在规则本身或外部笔记里。

## 上游与致谢

本项目基于 [Clash Verge Rev](https://github.com/clash-verge-rev/clash-verge-rev)（其本身是 [Clash Verge](https://github.com/zzzgydi/clash-verge) 的延续），GUI 与内核能力全部来自上游社区。本 Fork 仅在其上增加了 MCP 服务器及相关设置界面。上游文档见 [clash-verge-rev.github.io](https://clash-verge-rev.github.io/)。

## License

GPL-3.0 License（与上游一致）. See [License here](./LICENSE) for details.
