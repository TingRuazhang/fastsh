# fastsh

简体中文 | [English](README.en.md)

**让 AI 编程助手在 Windows 上跑出 Linux 般的速度 —— 仅需一个独立的 `.exe`。**

---

## 为什么 AI 编程助手在 Windows 上很慢

在 Windows 10/11 上运行 AI 编程助手通常明显慢于 Linux，主要源于两个直接的技术原因：

1. **每条命令都要重新启动一个 Shell 进程。** 每次工具调用都会从零拉起一个新的 `PowerShell` 或 `Git Bash` 进程。操作系统创建进程、杀毒扫描和 Shell 初始化会为每条命令额外增加约 `150 ms+` 延迟，并随调用次数不断叠加。
2. **命令跑完了，AI 却还在干等。** 即使命令本身在几毫秒内执行完毕，只要它拉起的后台子进程没有关闭 `stdout` 或 `stderr` 输出管道，AI 就收不到 `EOF` 结束信号，只能一直卡到超时（`25–60 s`）。

## `fastsh` 如何解决这些问题

AI 助手不再为每次调用重开 Windows 终端外壳，而是直接向一个常驻运行的单一程序 **`fastsh`** 发送命令。由于 `fastsh` 从一开始就保持在线，每条命令的冷启动耗时被彻底消除，命令一结束就立刻回传结果，根治 `25–60 s` 的管道假死与成秒级的重复启动延迟。

- **内置 50+ 高频开发命令：** 常用工具（`rg`、`fd`、`awk`、`jq`、`sed`、`diff`、`outline`、`slice`、`fetch` 等）直接在 `fastsh` 进程内执行，配备带实时失效机制的内存缓存（默认 `64 MB`，可通过 `FASTSH_CACHE_MB` 扩展至最高 `2048 MB`），零子进程创建开销。
- **瞬时返回与防管道卡死：** 命令退出后立即回传结果；若外部程序留下未关闭的后台子进程管道，`fastsh` 会在 `150 ms` 后主动释放句柄，告别动辄半分钟以上的假死。
- **并发批量执行：** 支持在单次 `run_batch` 调用中并行执行 `10–15` 条互不依赖的命令（也支持通过 `jobs` + `after` 编排依赖 DAG），一次性合并返回结果，大幅减少大模型多轮交互等待。
- **用 `smart_digest` 压低单任务上下文成本：** 假设 AI 只需要一篇长论文的第 6 章，传统抓网页会把整页吐进上下文，超过内联上限（如 Antigravity 的 `10 KB` 截断线）并落盘成临时文件，迫使 AI 多轮反复读取。`fastsh` 会先返回 `< 8.8 KB` 的带行号结构导图，让 AI 直接精准定位所需章节。

![Antigravity 与 Claude Code 接入 fastsh 后的同屏对比](docs/showcase.gif)

*同台 Windows 11 机器运行相同 22 项检查基准的录屏对比（加速至约 10 秒播放）：Antigravity 总耗时从 61.5 秒降至 28.7 秒（工具耗时 38.0 秒 -> 2.0 秒），Claude Code 从 32.7 秒降至 19.6 秒（工具耗时 12.5 秒 -> 0.72 秒）。*

---

## 性能基准测试

### 1. 微命令与并发速度（最高约 1,500× 提速）

| 测试负载 | 原生 Windows | `fastsh` | 提速效果 |
| --- | ---: | ---: | --- |
| 轻量命令（`echo ok`，中位数） | `145.1 – 151.5 ms` *(PowerShell 5.1)* | `0.09 – 0.11 ms` | 约 `1,400× – 1,700×` |
| 6 万行日志分析（`awk`，24 个文件） | Python 子进程 | `38.5 ms` | 零解释器启动开销 |
| 多模式源码搜索（`7,105` 个文件） | 6 次独立遍历 | `119 ms` | 单次遍历（热缓存约快 `3×`） |
| 后台子进程悬空管道假死 | `25 s – 60 s` 管道超时卡死 | `198 ms` | 零卡死（`150 ms` 回收句柄） |

### 2. 真实 AI 编程助手提速与 API 费用节省

在 Windows 11 上运行完全相同的 22 项任务（`django/django` 清单与符号统计、6 万行日志分析、悬空子进程管道测试、8 次实时 Rust 文档抓取）：

| 客户端 | 总耗时 | 工具执行耗时 | 调用 / 轮次 | 收益 |
| --- | ---: | ---: | ---: | --- |
| Antigravity IDE | `61.5 s -> 20.9 s` (`2.9×`) | `38.0 s -> 1.0 s` (`38×`) | `12 次 -> 1 批` | `4.1 KB` 内联返回（零落盘） |
| Claude Code CLI | `39.1 s -> 21.3 s` (`1.8×`) | `25.2 s -> 0.75 s` (`34×`) | `11 次 -> 2 次` | `$0.43 -> $0.22`（节省 `48%` API 费用） |
| Claude Desktop | `31.6 s -> 18.9 s` (`1.7×`) | `12.6 s -> 0.72 s` (`18×`) | `5 轮 -> 3 轮` | 总耗时减少 `40%` |

完整可复现命令、录屏和说明请参阅 [`BENCHMARKS.md`](BENCHMARKS.md)。

---

## 降低上下文膨胀与 Token 消耗的内置能力

- **智能网页与长输出精简（`< 8.8 KB` 内联）：** 不把 `150 KB` 的 HTML 页面或巨型编译日志直接灌进上下文，`fastsh` 会把内容提炼成带行号（`L...`）的紧凑结构导图，并在本地缓存网页 1 小时，后续通过 `--query`、`--section`、`--find` 或 `--lines A-B` 在 `< 10 ms` 内精准钻取。

| 目标内容 | 原始大小 | 精简后内联大小 | 压缩比 | 热查询与召回表现 |
| --- | ---: | ---: | ---: | --- |
| 4 站点并发批量抓取 | `402.8 KB` | `6,840 B` 内联 | `58.9×` | `23.3 ms` 热钻取，4 站点全部内联 |
| Rust `std::String` 文档 | `146.8 KB` | `2,488 B` | `59.0×` | `3.5 ms` 热导图（`L5–L6058`） |
| arXiv HTML 论文 | `132.5 KB` | `8,389 B` | `15.8×` | 深埋关键事实 `4/4` 召回（盲切头尾为 `0/4`） |

- **严格只暴露 3 个 MCP 工具（`run`、`run_batch`、`session`）：** 零 `anyOf` / `oneOf` Schema 冗余，完整兼容 Antigravity/Gemini、Claude、Codex、Cursor、Windsurf 等客户端。把多条查询合并为 1 次 `run_batch`，直接砍掉多轮上下文重放开销。
- **100% 本地统计与多语言看板（`fastsh ui` / `fastsh stats`）：** 运行 `fastsh ui`（原生支持中文 / 英文 / 日文及自定义语言包）或 `fastsh stats`，在 `127.0.0.1` 纯本地查看节省的耗时、预估 API 费用、上下文压缩比和调用诊断，零遥测上报，不存储原始敏感命令：

![fastsh 本地统计看板示例](docs/dashboard.png)

*本地看板示例视图（展示多周、多项目真实使用统计）。*

---

## 本 Fork 版本增强特性

在完整同步上游 `v1.3.0`（含多语言 Web 看板、错误块优先日志压缩、`CaseMode` 统一和 `Pi` 客户端支持）的基础上，本仓库新增了以下实用改进：

- **`fetch` / `websearch` 纯用户态 TLS、完整动态代理（HTTP/SOCKS5）与 `--root` 溢流文件只读回查：**
  - TLS 底层采用纯用户态 `rustls`（`ring` + 内嵌 Mozilla `webpki-roots` 根证书，支持通过 `FASTSH_CA_BUNDLE` / `SSL_CERT_FILE` 追加企业自定义 PEM CA），彻底脱离 Windows `SChannel` 与系统证书库权限依赖，在受限令牌/沙箱（如 DSH）下走 HTTP `CONNECT` 或原生 `SOCKS5`/`SOCKS5H` 代理访问 `HTTPS` 目标均可稳定握手，并完整输出嵌套底层错误原因链；
  - 按确定优先级实时解析代理：`--no-proxy` > `--proxy <URL>` > `FASTSH_PROXY` > 行内/进程 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` > Windows 注册表实时系统代理（自动补全无协议头地址、默认跳过 `localhost`/`127.0.0.1`/`::1`，并在代理模式下保留字面量私网 IP/主机名 SSRF 防护与凭据脱敏报错）；
  - `--root` 沙箱模式下，本进程生成的超限溢流文件（`%TEMP%\fastsh-out-*.txt`）自动登记到进程内只读白名单，支持 `slice`/`rg`/`cat`/`head`/`tail` 安全回查完整内容，同时继续严格拦截写入、删除与 `%TEMP%` 内其他任意文件。
- **多文件搜索冷/热态引擎大提速：** 目录遍历与多核文件搜索解耦为流水线并行（解决平铺 2000 文件单目录退化为单线程的瓶颈），引入 SIMD 整块快速预过滤、8 KB 二进制早退、线程局部复用读缓冲与大文件同句柄零二次打开，并修复 `\.` 缓存键错位导致的二次热搜未命中问题；单次 CLI `fastsh run` 自动跳过无用的 `DirWatcher` 与缓存复制（实测 2000 小文件冷态提速至 `30–45 ms`，二次热搜压至 `2–3 ms`，较旧版热态快 `15–20×`）。
- **`rg` / `fd` / `grep` / `ls` / `date` 自描述与生态补全：**
  - 新增零外部依赖内置 `date` 命令（支持 `-u`/`--utc`、`+FORMAT`、`-I`/`--iso-8601`、`-R`、`-d @EPOCH`、`--help`）；
  - `rg`、`fd`、`grep`、`ls` 原生支持 `--help` 与 `--version`，`rg` 补齐 `--iglob`、`-T`/`--type-not`、`-L`/`--follow`、`--files-without-match`、`-j`/`--threads`、`--max-filesize` 等高频参数；
  - 遇到内置未覆盖的复杂 ripgrep / `fd` 语法时（未开启 `--root` 沙箱）自动透明回退到 `PATH` 上的外部 `rg.exe` / `fd.exe`，否则给出清晰指引。
- **`fd` 标准语法与显式 `--search-path` 消歧：** 严格保留 `fd <pattern> [paths...]` 标准语义（`.` 永远作为正则通配 pattern，彻底修复 `fd -t f . <dir>` 误扫当前工作目录的越界问题），新增标准 `--search-path` / `--path` 标志支持无歧义多目录搜索，同时兼容 `--` 分隔符与显式目录参数。
- **DSH Desktop 自动发现、客户端识别与 Windows 路径/权限加固：**
  - `fastsh install` 与 `uninstall` 自动发现 `~/.dsh/profiles/desktop/cordis.patch.yml` 及其他自定义 profile（不再写死仅 `web`/`tui`/`headless`，跳过 `node_modules` 与 `*-diag`）；
  - 增强 MCP 客户端识别，全面覆盖 `DSH Desktop`、`dsh-mcp-client`、`DeepSeek Harness`、`cordis` 及 `PATH` 特征回退，确保 `fastsh stats` 准确归入 `DSH`；
  - 内嵌 Windows Application Manifest（`longPathAware` + `UTF-8` activeCodePage），修复双引号末尾反斜杠中文路径（如 `"C:\中文\"`）与相对反斜杠路径（`.\中文\子目录`）预处理，并为 `install` 遇 `os error 5` 提供只读属性处理与受控文件夹访问排查提示。
- **Windows 非 UTF-8 控制台输出自动无损解码：** 自动识别本机 Windows OEM/ANSI 代码页（如中文系统 CP936 -> GB18030，可用 `FASTSH_CONSOLE_ENCODING` 覆写），对 `cmd`/`ver`/`ipconfig` 等原生控制台子进程输出与 `session` 按行容错转码为 UTF-8，彻底根治 `U+FFFD` 乱码；合法 UTF-8 与二进制流保持零拷贝。
- **确定性 `fail_fast`、CLI `batch --stdin` DAG 与 `--root` 管道退出码保护：** 无 DAG 批处理开启 `fail_fast` 且未指定并发度时按序执行并立即截断后续命令；CLI `batch --stdin` 原生支持 `id`/`after`/`after_any` DAG 与 `--fail-fast`，并严格拒绝未知字段；管道中任一环节触发 `--root` 越界拒绝时强制保留非零退出码。
- **简单命令快路径提速：** 针对常见简单内置命令跳过冗余的 Shell 管道与目录遍历，进一步压低单条与并发执行延迟。
- **`run_batch` 成功任务输出控制：** `jobs` 对象新增 `output` 模式（`"full"` / `"summary"` / `"on_error"`），允许对中间步骤或成功任务仅返回摘要或静默输出（失败、超时与跳过任务仍保留完整诊断），下游任务仍可通过 `$FILE_<id>` 读取完整标准输出，大幅节省批处理字节预算。
- **Antigravity 自适应 `8.8 KB` 输出上限：** MCP 握手识别出客户端为 `antigravity` 时，`run` 与 `session` 默认输出预算自动收紧为 `8,800` 字节，彻底避免超过 Antigravity `10 KB` 内联阈值触发宿主落盘；显式传入 `max_output_bytes` 或环境变量 `FASTSH_MAX_OUTPUT_BYTES` 始终优先。
- **中文项目名完整保留与终端对齐：** `fastsh stats` 保留 Unicode / 中文项目目录名（不再把中文清洗成下划线），并按东亚宽字符显示宽度自动补齐表格列宽。
- **`outline` 扩展多语言与文档大纲：** 在原有 `Rust` / `Python` / `TS/JS` / `Go` / `Lua` 基础上，新增支持：
  - `Markdown`（`.md` / `.mdx` / `.markdown`，自动跳过 ```` ``` ```` 和 `~~~` 代码块内的 `#` 注释）与 `TOML`（`.toml` 节标题）；
  - `C#`（`.cs` 命名空间、类、接口、委托与成员方法）、`PowerShell`（`.ps1` / `.psm1` / `.psd1` 函数与类）与 `YAML` 顶层键；
  - 增强嵌入式 `C/C++`（`typedef struct/enum/union`、多行函数签名、有展开体的 `#define` 常量与函数宏，跳过头文件保护宏）。
- **更精细可控的 `install` 选项：**
  - `--agent <id>`（可重复）：仅配置指定客户端（如 `--agent antigravity`、`--agent codex`、`--agent pi`），不触碰电脑上其他 AI 工具；
  - `--soft-rules`：写入“只读优先 + 防 10 KB 落盘 + 写操作保留原生沙箱终端”的温和规则，并自动跳过 `PreToolUse` 强制拦截钩子；
  - `--in-place`：就地注册当前二进制路径，不复制到 `%LOCALAPPDATA%\fastsh\` 也不创建开始菜单快捷方式；
  - 新增 `Codex CLI`（`~/.codex/AGENTS.md`）标记块规则管理，无损保留原有规则内容且支持 `uninstall` 一键还原。
- **增强 `compact` 构建日志折叠：** 扩展折叠 `Cargo` 文档/打包、`CMake`/`Ninja`/`Make` 进度、`GCC`/`arm-none-eabi-gcc`/`Clang` 编译命令行与 `Vite`/`npm`/`pnpm` 刷屏行，同时完整保留报错与源码定位指针。
- **可配置内存缓存容量：** 支持通过 `FASTSH_CACHE_MB`（`4–2048 MB`，默认 `64 MB`）和 `FASTSH_CACHE_MAX_ENTRIES`（`1,000–1,000,000`，默认 `50,000`）按机器内存调优缓存上限，并在 `fastsh doctor` 中直接展示当前生效容量。

---

## 5 秒快速安装（可预览、可一键还原）

### 方式一：从源码构建（推荐本 Fork 用户）

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\fastsh.exe doctor
```

### 方式二：一键接入本机 AI 客户端

```powershell
# 1. 先预览会修改哪些客户端（不改任何文件）
.\fastsh.exe install --soft-rules --in-place --dry-run

# 2. 推荐：温和只读优先规则，就地注册到本机全部已检测客户端（自动保留 .fastsh.bak 备份）
.\fastsh.exe install --soft-rules --in-place

# 3. 或者只安装到指定客户端（例如仅 Antigravity 与 Codex）
.\fastsh.exe install --agent antigravity --agent codex --soft-rules --in-place

# 4. 如需启用完整规则 + PreToolUse 强制拦截钩子，可使用上游默认方式
.\fastsh.exe install --with-rules
```

安装完成后重启对应 AI 客户端（或重载 MCP 服务），运行 `fastsh doctor` 即可在 1 秒内测出本机加速效果。

- **已支持的客户端：** Antigravity、Claude Code、Claude Desktop、Cursor、Windsurf、Codex CLI、ZCode、DSH、Grok、Hermes、OpenCode、Muse 与 Pi（修改前自动保留 `.fastsh.bak` 备份，绝不破坏已有其他 MCP 服务）。
- **可随时干净卸载：** 运行 `fastsh uninstall --dry-run` 预览后执行 `fastsh uninstall`，即可只移除 `fastsh` 写入的 MCP 条目、规则标记块、钩子与快捷方式。

---

## 深入阅读

- [`docs/AGENT_SETUP.md`](docs/AGENT_SETUP.md) — 各客户端手动 MCP 配置、规则模板、`--root` 目录围栏及全部环境变量说明
- [`BENCHMARKS.md`](BENCHMARKS.md) — 完整基准测试方法、原始数据与说明
- [`SECURITY.md`](SECURITY.md) — 威胁模型、`--root` 安全边界、SSRF 防护与缓存清理
- [`AGENTS.md`](AGENTS.md) / [`CONTRIBUTING.md`](CONTRIBUTING.md) — 架构总览、50+ 内置命令清单与贡献者自检规范
- [`llms.txt`](llms.txt) — 面向大模型的紧凑仓库索引
