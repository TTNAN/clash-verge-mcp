# MCP 远程访问（云端客户端接入指南)

本文档说明如何安全地把本机的 Clash Verge MCP 服务器暴露给云端 MCP 客户端（如 Claude.ai）。

## 架构与安全模型

- MCP 服务器**只监听 127.0.0.1**（代码强制，无法改成公网监听）。
- 公网暴露通过本机运行的隧道完成：`cloudflared` 在本机把公网 HTTPS 流量转发到 `http://127.0.0.1:39127`，TLS 在隧道处终止。
- 所有请求仍然必须携带 `Authorization: Bearer <令牌>`；泄露时可随时在"设置 → MCP 服务器"里一键重新生成令牌（旧令牌立即失效）。
- 每次调用都记录在审计日志（`mcp-audit.jsonl`），设置页可查看最近调用。

**风险提示（务必阅读）**
- 公网暴露后，任何拿到令牌的人都能操作你的代理配置。令牌等同于本机代理的完全控制权。
- 请只在确有需要时开启隧道，不用时关掉（`Ctrl+C` 停止 cloudflared 即可）。
- 建议使用"命名隧道 + Cloudflare WAF IP 白名单"（见下文进阶加固），把来源限制在客户端厂商的出口 IP。

## 快速测试（cloudflared 快速隧道，无需账号）

1. 下载 cloudflared：<https://github.com/cloudflare/cloudflared/releases>（Windows 选 `cloudflared-windows-amd64.msi`）。
2. 运行：

   ```powershell
   cloudflared tunnel --url http://127.0.0.1:39127
   ```

3. 输出里会出现一个 `https://<随机子域>.trycloudflare.com` 地址。你的 MCP 端点就是 `https://<随机子域>.trycloudflare.com/mcp`。
4. 验证（任选其一）：

   ```powershell
   curl https://<随机子域>.trycloudflare.com/healthz -H "Authorization: Bearer <令牌>"
   ```

   返回 `ok` 即通。

注意：快速隧道的域名每次启动都会变，仅适合临时测试。

## 正式使用（命名隧道，固定域名）

1. `cloudflared tunnel login` 登录 Cloudflare 账号。
2. `cloudflared tunnel create clash-verge-mcp` 创建隧道，记下 Tunnel ID。
3. 创建配置文件 `%USERPROFILE%\.cloudflared\config.yml`：

   ```yaml
   tunnel: <Tunnel ID>
   credentials-file: %USERPROFILE%\.cloudflared\<Tunnel ID>.json
   ingress:
     - hostname: mcp.<你的域名>
       service: http://127.0.0.1:39127
     - service: http_status:404
   ```

4. `cloudflared tunnel route dns clash-verge-mcp mcp.<你的域名>` 绑定域名。
5. `cloudflared tunnel run clash-verge-mcp` 启动（可注册为 Windows 服务：`cloudflared service install`）。
6. MCP 端点为 `https://mcp.<你的域名>/mcp`。

### 进阶加固：Cloudflare WAF IP 白名单

在 Cloudflare 控制台 → 你的域名 → Security → WAF → Custom rules，添加规则：

- 表达式：`http.host eq "mcp.<你的域名>" and not ip.src in {<客户端厂商公布的 IP 段>}`
- 动作：Block

例如 Claude 连接器从 Anthropic 基础设施发起请求，其出口 IP 段公布在 Anthropic 的 IP 地址文档页（<https://platform.claude.com/docs/en/api/ip-addresses>）。这样即使隧道域名和令牌都泄露，非白名单来源也无法触达服务器。

## 各云端客户端接入

### Claude.ai（网页 / 桌面 / 手机）✅ 支持

套餐要求：Free / Pro / Max / Team / Enterprise 均可（自定义 connector 支持静态令牌请求头）。

1. Settings → Connectors → Add custom connector。
2. URL 填 `https://<隧道域名>/mcp`。
3. 登录方式选 **API key / 请求头**：header 名 `Authorization`，值 `Bearer <令牌>`（在应用的"设置 → MCP 服务器"里复制）。
4. 保存后点 Connect 即可使用 50 个工具。

### ChatGPT ✅ 支持（OAuth 2.1）

套餐要求：自定义 MCP 连接器仅对 Business / Enterprise / Edu 工作区开放（个人版无此功能）。

本服务器内置 OAuth 2.1（动态客户端注册 + 授权码 + PKCE + 刷新令牌轮换），无需额外组件。OAuth 端点默认关闭，先在 `mcp.json` 中加入 `"oauth_enabled": true` 并重启 MCP 服务器：

1. 按上文启动 cloudflared 命名隧道，把 `https://<隧道域名>` 指到 `http://127.0.0.1:39127`。
2. ChatGPT 网页版：头像 → Settings → Apps（或 Connectors）→ Advanced / Developer → **Add custom MCP server**。
3. URL 填 `https://<隧道域名>/mcp`，认证方式选 **OAuth**。
4. ChatGPT 会自动发现 `/.well-known/oauth-authorization-server`，动态注册客户端，然后弹出本服务器的授权页 —— 粘贴应用里"设置 → MCP 服务器"中的本地令牌，点 Approve。
5. 授权完成后连接器即挂载全部 50 个工具。令牌可随时在应用设置里重新生成，重新生成后 ChatGPT 侧重新走一次授权即可。

安全要点：OAuth 访问令牌 1 小时过期、刷新令牌 30 天且每次使用即轮换；授权码一次性、10 分钟有效；授权页必须粘贴本地静态令牌才能批准，表单带一次性 CSRF 令牌并校验回环 Origin，网页无法跨站伪造授权。重新生成本地令牌会同时吊销所有 OAuth 令牌。强烈建议叠加 Cloudflare WAF IP 白名单（见上节）。

### Meta Muse（消费版 App）❌ 不支持

消费版 Muse 没有 MCP 入口，自定义 Connector 仅支持 REST API/CLI 方式，且运行在 Meta 云端。无法接入。

## 本地客户端（无需隧道）

Cursor、Cherry Studio、Cline、Claude Desktop（经 mcp-remote）、Gemini CLI、Antigravity、OpenAI Codex、Muse Code、DeepSeek Harness 等本地客户端直接连接 `http://127.0.0.1:39127/mcp`，配置示例见发布说明或向你的 AI 助手索取。

## 命令行工具（clash-verge-cli）

不想配 AI 客户端时，可以用随发布附带的独立命令行工具直接调用 MCP 服务（应用需在运行且已启用 MCP）：

```bash
# 列出全部工具
clash-verge-cli --config <应用配置目录>/mcp.json tools

# 查询模式 / 切换模式
clash-verge-cli --config <应用配置目录>/mcp.json get_mode
clash-verge-cli --config <应用配置目录>/mcp.json switch_mode '{"mode": "global"}'

# 修改内核日志级别（立即生效并持久化）
clash-verge-cli --config <应用配置目录>/mcp.json set_log_level '{"level": "debug"}'

# 自定义规则（写入全局 Merge 配置，自动校验并应用）
clash-verge-cli --config <应用配置目录>/mcp.json list_custom_rules
clash-verge-cli --config <应用配置目录>/mcp.json add_custom_rule '{"rule": "DOMAIN-SUFFIX,example.com,DIRECT", "position": "first"}'

# 系统代理 / TUN / 端口（用户在客户端或应用弹窗中确认；开启“允许 AI 自我确认”时则返回确认令牌，再执行 confirm_action）
clash-verge-cli --config <应用配置目录>/mcp.json set_system_proxy '{"enabled": true}'
clash-verge-cli --config <应用配置目录>/mcp.json confirm_action '{"token": "<上一步返回的 token>"}'
```

## 工具一览

读：get_version、get_proxies、get_mode、get_base_config、get_connections、get_rules、get_rule_providers、get_proxy_providers、test_group_delay、sample_traffic、list_profiles、get_verge_config、get_runtime_yaml、get_runtime_logs、get_profile_content、list_scenes、list_custom_rules、diagnose_domain、get_server_status、list_oauth_clients。

写（直接生效）：select_node、switch_mode、set_log_level、save_scene、update_proxy_provider、healthcheck_proxy_provider、update_rule_provider、update_geo、smart_select、undo_last_change。

破坏性操作的确认方式：客户端声明支持 MCP elicitation 时直接在客户端内弹确认；不支持 elicitation 时由应用内原生确认窗口弹出（超时或关窗即拒绝，多个请求排队逐个确认，默认 120 秒，`elicitation_timeout_secs` 可调，排队等待也计入超时）；仅在设置中显式开启“允许 AI 自我确认”（`allow_self_confirm`）后才回退到一次性确认令牌，用 confirm_action 二次确认，且此时 confirm_action / cancel_action 才会出现在 tools/list 清单里。`mcp.json` 设 `"require_human_confirmation": true` 时只接受人工确认路径，不提供令牌。

工具分组禁用：`mcp.json` 里 `"disabled_tool_groups": ["destructive"]`（可选 query / write / destructive / network）可整组关闭工具；分组依据各工具的 MCP annotations 自动判定。被禁分组（以及只读模式下的写工具）同时会从 tools/list 清单中隐藏，避免模型反复尝试。

Host 白名单（DNS 反绑）：服务器只接受 Host 头为回环地址（127.0.0.1 / localhost / [::1]）或 `"allowed_hosts"` 里列出的域名的请求，其余一律 403。走反向隧道（如 Cloudflare Tunnel）时把隧道域名加进 `"allowed_hosts": ["abc.trycloudflare.com"]`（按域名匹配，不限端口）。

写（需用户确认）：close_all_connections、close_connection、flush_fakeip_cache、flush_dns_cache、restart_core、switch_profile、refresh_profile、apply_scene、set_system_proxy、set_tun_mode、set_mixed_port、import_profile、create_profile、delete_profile、delete_scene、add_custom_rule、delete_custom_rule、revoke_oauth_client。这些工具的 destructiveHint 均为 true——禁用 destructive 分组即可整体关闭。
