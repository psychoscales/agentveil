# agentveil

在发给外部模型之前对敏感信息进行脱敏，并在流式返回与工具执行前将占位符精确还原；同时内置分层 **Tool Privacy Guard**，防止不可信主模型通过工具或侧信道绕过脱敏边界。

```
harness ──► [脱敏: 规则/WASM → 词典 → 检测模型] ──► 远程模型
   ▲                                                    │
   └──────── [Tool Privacy Guard + 占位符还原] ◄────────┘
```

## 包与授权拆分

| 包名 | 协议 | 仓库 | 作用 |
|---|---|---|---|
| `@psychoscales/agentveil-dsh` | **MIT（开源）** | 本仓库 (`packages/dsh`) | DeepSeek Harness 插件、Composer 控件与 `/agentveil` 命令 |
| `@psychoscales/agentveil-pi` | **MIT（开源）** | 本仓库 (`packages/pi`) | pi coding agent 扩展与 `/redaction` 面板/命令 |
| `@psychoscales/agentveil` | **Proprietary（闭源二进制分发）** | 私有 Core 仓库 | 核心检测/Rust WASM 引擎、Vault、SQLite 缓存、流式还原与隐私守卫引擎（通过 npm 分发编译产物，支持后续 License Key 商业授权） |

## 配置 `~/.agentveil/config.json`

```json
{
  "trusted": ["ollama/*", "lmstudio/*"],
  "detectorModel": "ollama/qwen3:8b",
  "detectorInstructions": "客户名、内部系统名都算敏感",
  "dictionary": [
    "Project Falcon",
    { "term": "Swan", "kind": "PROJECT", "aliases": ["S项目", "Project Swan"], "caseInsensitive": true }
  ],
  "customRules": [{ "name": "emp-id", "pattern": "EMP-\\d{6}", "kind": "EMPID" }],
  "allow": ["noreply@github.com"],
  "disabledRules": ["public-ipv4"],
  "blockUnknownPlaceholders": true,
  "onDetectorFailure": "fallback-rules",
  "externalToolPolicy": "ask-on-sensitive",
  "trustedTools": [],
  "guardedTools": [],
  "toolReview": false,
  "askTimeoutMs": 15000,
  "persistVault": true,
  "vaultEncryption": "auto",
  "vaultTtlHours": 0,
  "persistDetectionCache": false
}
```

- **默认拒绝**：只有 `trusted` 和 `detectorModel` 能看到原文，其余模型一律脱敏。
- 未配置 `detectorModel` 时默认启用高性能规则 + 词典模式（含中国手机号多种格式、身份证校验位、银行卡 Luhn 校验、统一社会信用代码、公网 IPv6 及 `customRules`）；词典支持 `aliases` 别名组共享实体编号，Vault 自动衍生常见格式与空格变体。
- **检测模型异常策略（`onDetectorFailure`）**：默认 `fallback-rules`（降级仅规则），可设为 `ask`（弹窗确认）或 `block`（fail-closed 阻断出站）。
- 检测模型命中缓存默认仅保留在**进程内 LRU 内存**中（`persistDetectionCache: false`），不落盘到 `detections.sqlite`，避免跨重启保留偏移元数据或固化偶发漏检（如需跨重启复用长会话缓存可显式设为 `true`）。
- **Vault 静态加密与生命周期**：默认开启 `AES-256-GCM` 静态加密（`vaultEncryption: "auto"`，优先使用系统 Keychain / Secret Service / Windows DPAPI 托管主密钥，自定义或降级目录自动回退至 `0600` `.vault.key`），可设置 `persistVault: false` 仅内存保留，或设置 `vaultTtlHours` 自动过期；支持通过 `/agentveil purge` / `/redaction purge` 一键彻底清空工作区 Vault。

## 分层 Tool Privacy Guard

针对「不可信主模型尝试通过图片视觉、异常退出码或辅助脚本外泄原文」等对抗行为，默认启用多层防护：

1. **确定性拒绝（Deny）**
   - 禁止任何工具读取或探测 `~/.agentveil/`、Vault 及内部缓存/配置文件。
   - 拦截模型自行编造、未在当前会话 Vault 中登记的 `__AV_*__` 占位符。
2. **视觉与图片通道控制（Ask + 出站兜底清洗）**
   - 调用 `read_image`、`office_render`、或使用 `read` / `view_file` 等读取图片文件时，触发用户确认（`ask`）。
   - 发送给外部模型前对 `role === 'tool'`（及 Anthropic `tool_result`）中的未授权图片做兜底清洗，替换为 `[image blocked by agentveil: image reading requires user confirmation]`。
3. **退出码侧信道熔断器（不压平原始退出码）**
   - 保留真实退出码（不影响 `137` SIGKILL、`139` SIGSEGV、`124` timeout 等正常信号排障）。
   - 在滚动窗口内连续出现 ≥ 2 次非标准退出码（例如通过退出码逐字节传递信息）时触发熔断，后续 shell 命令要求用户确认；用户确认后重置熔断器。
4. **高风险命令、Windows Shell 与外部/MCP 工具静态检查（Ask）**
   - 拦截动态退出码（如 `sys.exit(ord(...))`）、编码/按字节拆分输出（`base64` / `xxd` / `ord(`）、文本转图渲染（`PIL` / `ImageDraw` / `matplotlib` / `magick`）、网络外传、敏感环境变量转储，以及 Windows PowerShell/cmd 混淆编码（`-EncodedCommand` / `certutil -encode`）、`Invoke-WebRequest` / `curl.exe`、`$env:` / `cmdkey` / `reg` 导出行为。
   - 自动追踪同一会话内通过 `write`/`edit` 写入并在 shell 命令中调用的脚本内容，防止将外泄逻辑写入临时脚本后执行。
   - 对非 shell 的 **MCP / 外部工具** 默认启用 `externalToolPolicy: "ask-on-sensitive"`（当参数包含 Vault 还原后的敏感明文或 `__AV_*__` 占位符时触发确认；支持 `"ask-always"` / `"allow"` 及 `trustedTools` / `guardedTools` 名单）。
5. **可选检测模型上下文审查（`toolReview`，默认 `false`）**
   - 可通过配置 `"toolReview": true`、DSH UI「指令审查 / Tool Review」开关、`/agentveil guard on|off` 或 `/redaction guard on|off` 按会话开启。
   - 复用 `agentveil` 自身的隔离检测模型（`temperature: 0`、关闭 reasoning）审查复杂命令；明确告知模型常规明文 `stdout`/`stderr` 会自动脱敏，仅拦截编码变形、侧信道、OCR 或外传行为；调用失败、超时或格式异常时 fail-closed 转为 `ask`。
6. **确认弹窗超时自动拒绝（`askTimeoutMs`，默认 `15000` ms / 15 秒）**
   - 触发 `ask` 人工确认时默认等待 15 秒，超时未确认自动按 `deny` 拒绝（设为 `0` 可关闭超时）；DSH 桌面端并在「拒绝 / Reject」按钮旁显示实时倒计时。

## dsh

```sh
dsh plugin --profile desktop add @psychoscales/agentveil-dsh
```

- 在输入框的「脱敏」弹出菜单中切换：**检测模式**（关闭 / 仅规则 / 智能脱敏）、**指令审查 / Tool Review**、**检测模型**。
- 斜杠命令：
  - `/agentveil status`
  - `/agentveil mode off|rules|model`
  - `/agentveil guard on|off`
  - `/agentveil fail-policy fallback-rules|ask|block|default`
  - `/agentveil model <provider/model>`
  - `/agentveil dict <词> [KIND]`
  - `/agentveil allow <值>`
  - `/agentveil agents` / `purge` / `reset` / `save`

## pi

```sh
pi install npm:@psychoscales/agentveil-pi
```

- 覆盖钩子：`before_provider_request`、`session_before_compact`、`session_before_tree`、`tool_call`、`tool_result`。
- 斜杠命令：`/redaction` 交互面板，或 `/redaction status|agents|mode ...|guard on|off|default|fail-policy fallback-rules|ask|block|default|model ...|block on|off|allow ...|dict ...|purge|reset|save`。

## 已知限制

- **pi**：模型输出文本会按占位符形式进入会话显示，工具参数在执行前还原（已拦截未知/伪造占位符）；无交互 UI（`hasUI === false`）时，需要用户确认的高风险工具调用将 fail-closed 拦截。
- **pi**：是否可信按当前选中的模型名匹配 `trusted`，virtual model 只按其名字判断。
- **dsh**：尚未用真实 deepseek-account 端到端验证 `replayState`（推理回放）；已在本地模拟服务端覆盖 `llm/stream`、`tools/pre-execute` 与 `tools/post-execute`。
- 源码里如果原本存在字面量 `__AV_X_1__`，可能被识别为占位符。
- 图片内容本身不做 OCR/局部遮挡脱敏，而是通过用户确认门禁与未授权出站清洗保护。

## 本地开发（联调私有 Core）

本仓库为开源适配器仓库（MIT），依赖 `@psychoscales/agentveil` 编译包。若同时开发同级目录的私有核心仓库 `../agentveil-core`：

```sh
# 1. 先在 ../agentveil-core 完成构建（生成 wasm 与 dist）
# 2. 在本仓库执行一次联调安装并建立软链：
node scripts/link-core.mjs --install

# 常规构建、类型检查、测试与发包边界检查：
npm run build
npm run typecheck
npm test
npm run verify:pack
```

## 红队取证与出站审计（MITM 探针 & Wire Trace）

为验证「模型究竟从哪些字段/编码中获取了信息、还原前模型真实输出的占位符是什么」，仓库内置了两层独立取证工具（均默认关闭）：

1. **外部独立 HTTP/SSE MITM 探针（零信任旁路抓包）**
   ```sh
   npm run probe -- \
     --upstream https://api.openai.com \
     --port 18080 \
     --vault ~/.agentveil/vaults/<workspace-hash>.json \
     --canary "测试敏感词"
   ```
   将客户端/Provider 的 Base URL 指向 `http://127.0.0.1:18080` 后，探针会在流式透传 SSE 的同时自动：
   - 脱敏请求头鉴权字段并将每次完整出站载荷写入 `req-NNNN.json`、未还原响应写入 `res-NNNN.sse` / `res-NNNN.summary.json`；
   - 扫描原文、Base64、URL 编码、**Git 八进制转义（`\346\231...`）**、`\xHH`、`\\uXXXX` 等多编码泄露并记录精确 JSON 路径到 `findings.jsonl`。
2. **插件内全量 Wire Trace（`AGENTVEIL_TRACE_DIR`）**
   ```sh
   AGENTVEIL_TRACE_DIR=/tmp/agentveil-trace dsh   # 或 pi
   ```
   开启后会在指定目录落盘无截断的脱敏后出站载荷、还原前模型原始响应块（`raw.placeholders`）以及工具隐私守卫审查决策（`dsh-req/res/guard-*.json`、`pi-req/guard-*.json`）。
