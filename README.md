# fastsh

English | [简体中文](README.zh-CN.md)

**Run AI coding agents on Windows at Linux speed — in one standalone `.exe`.**

---

## Why AI Agents Are Slow on Windows

AI coding agents are significantly slower on Windows than on Linux for two direct technical reasons:

1. **Every command starts a new shell process.** Each tool call launches a new PowerShell or Git Bash process from scratch. OS process creation, Windows Defender scanning, and shell startup add **~150 ms+** of delay before any command executes, repeated for every single command.
2. **Agents keep waiting after a command finishes.** Even when a command completes in milliseconds, if a spawned background process leaves stdout or stderr open, the agent does not receive an EOF signal. It waits until the shell hits its maximum timeout and closes (`25–60 s`).

## How `fastsh` Fixes These Problems

Instead of spawning a new Windows shell for every tool call, your AI agent sends its commands to a single already-running program: **`fastsh`**. Because `fastsh` stays open from the start, per-command shell startup is eliminated completely, and the agent is notified the instant each command finishes with its output ready — eliminating `25–60 s` pipe-hang stalls and seconds of repeated startup delay per task.

- **50+ built-in commands provided:** Common developer tools (`rg`, `fd`, `awk`, `jq`, `sed`, `diff`, `outline`, `slice`, `fetch`, …) execute directly inside `fastsh` with a live-invalidated **64 MB RAM cache** — zero child processes spawned.
- **Instant command/tool completion:** As soon as a command exits, `fastsh` returns its output to the agent immediately. If an external command leaves background child pipes open, `fastsh` closes those handles after **150 ms** instead of waiting out a `25–60 s` timeout.
- **Parallel batch execution:** Agents can send **10–15 independent commands in a single `run_batch` call**, returning all results together instead of spawning a shell per command and avoiding extra LLM round-trips.
- **Lower cost per task with `smart_digest`:** Suppose an agent only needs Chapter 6 of a research paper. Stock web fetches pull the entire page, exceed the inline cutoff (`10 KB` in Antigravity), write to a temp output file, and force the agent to read through it across multiple follow-up calls. `fastsh` returns a compact structural map under `8.8 KB` inline so the agent reads the exact section it needs directly.

![Antigravity and Claude Code side-by-side comparison with fastsh](docs/showcase.gif)

*Recorded side-by-side runs of the same 22-check Windows 11 benchmark, sped up to ~10 s: Antigravity drops from 61.5 s to 28.7 s wall time (38.0 s → 2.0 s tools), and the Claude Code app drops from 32.7 s to 19.6 s wall time (12.5 s → 0.72 s tools).*

---

## It's.. Really Really Fast. Take a look at the benchmarks.

### 1. Command & Microprocess Speed (~1,500× faster)

| Workload | Stock Windows | `fastsh` | Speedup |
| --- | ---: | ---: | --- |
| Tiny command (`echo ok`, median) | `145.1 – 151.5 ms` *(PowerShell 5.1)* | **`0.09 – 0.11 ms`** | **`~1,400× – 1,700× faster`** |
| 60k-line log analytics (`awk`, 24 files) | Python subprocess | **`38.5 ms`** | Zero interpreter startup |
| Multi-pattern search (`7,105` files) | 6 separate passes | **`119 ms`** | Single walk (`~3×` faster warm in RAM cache) |
| Orphaned background-child pipe stall | `25 s – 60 s` pipe-EOF stall | **`198 ms`** | **Zero hangs** (150 ms pipe close) |

### 2. Real AI Agent Speedups & Lower API Cost

Identical 22-check Windows 11 workload (`django/django` inventory + symbol counts, 60k log analytics, orphaned background-child pipe stall, and 8 live Rust doc fetches):

| Agent | Wall Time | Tool Exec Time | Calls / Turns | Savings |
| --- | ---: | ---: | ---: | --- |
| **Antigravity IDE** | `61.5 s →` **`20.9 s`** (**2.9×**) | `38.0 s →` **`1.0 s`** (**38×**) | `12 calls →` **`1 batch`** | `4.1 KB` inline payload (zero spill) |
| **Claude Code CLI** | `39.1 s →` **`21.3 s`** (**1.8×**) | `25.2 s →` **`0.75 s`** (**34×**) | `11 calls →` **`2 calls`** | **`$0.43 → $0.22` (`-48%` API spend)** |
| **Claude Desktop** | `31.6 s →` **`18.9 s`** (**1.7×**) | `12.6 s →` **`0.72 s`** (**18×**) | `5 turns →` **`3 turns`** | `-40%` wall time |

See [`BENCHMARKS.md`](BENCHMARKS.md) for reproducible commands, recorded video runs, and footnotes.

---

## Built-In Utilities That Reduce Context & API Cost

- **Smart web & output distillation (`< 8.8 KB` inline):** Instead of dumping `150 KB` HTML pages or build logs into context — or spilling past Antigravity's `10 KB` inline cutoff — `fastsh` distills output into a compact line-numbered structural map (`L...`) and caches web pages locally for 1 hour so agents retrieve exact answers via `--query`, `--section`, `--find`, or `--lines A-B` in `< 10 ms`.

| Target | Raw Size | Distilled Output | Compression | Warm Lookup & Recall |
| --- | ---: | ---: | ---: | --- |
| 4-site parallel batch | `402.8 KB` | **`6,840 B`** inline | **58.9×** | `23.3 ms` warm drill-down; all 4 fit inline |
| Rust `std::String` docs | `146.8 KB` | **`2,488 B`** | **59.0×** | `3.5 ms` warm map (`L5–L6058`) |
| arXiv HTML paper | `132.5 KB` | **`8,389 B`** | **15.8×** | **4/4** buried facts vs `0/4` blind head+tail |

- **Strictly 3 MCP tools (`run`, `run_batch`, `session`):** Zero `anyOf` / `oneOf` schema bloat across Antigravity/Gemini, Claude, Codex, Cursor, and Windsurf. Batching commands into `run_batch` eliminates repeated multi-turn prompt replay overhead — where most of the **~48%** API cost reduction comes from.
- **100% local savings dashboard (`fastsh ui` / `fastsh stats`):** Press `Win` and search `fastsh`, double-click `fastsh.exe`, or run `fastsh ui` to inspect time saved, estimated money saved (`Gemini` / `Claude` / `ChatGPT` + `K tok / turn`), context trimmed, and categorized command traces strictly on `127.0.0.1` — zero outbound telemetry, zero raw commands stored:

![fastsh local dashboard — sample multi-week usage view](docs/dashboard.png)

*Sample dashboard view illustrating ~3 weeks of multi-project local usage.*

---

## 5-Second Install (Previewable & Reversible)

Download `fastsh-windows-x86_64.exe` from [GitHub Releases](../../releases), verify `SHA256SUMS.txt`, and run:

```powershell
Get-FileHash .\fastsh-windows-x86_64.exe -Algorithm SHA256
.\fastsh-windows-x86_64.exe install --dry-run
.\fastsh-windows-x86_64.exe install --with-rules
```

Restart your agent (or reload MCP servers), then run `fastsh doctor` to benchmark your own PC in 1 second.

- **Works with:** Antigravity, Claude Code, Claude Desktop, Cursor, Windsurf, Codex CLI, ZCode, DSH, and Pi (saves `.fastsh.bak` backups, leaves existing MCP servers untouched, and adds a Windows Start Menu shortcut so `fastsh` shows up in Windows Search).
- **Enforced by default (`--with-rules`):** Writes `always_on` usage rules plus lightweight `PreToolUse` enforcement hooks/guards for Antigravity, Claude Code, ZCode, DSH, and Pi so agents do not silently fall back to PowerShell/Bash (`--no-hooks` installs rules only; add `# allow-shell` or set `FASTSH_DISABLE_HOOK=1` to bypass).
- **Reversible & zero-trust:** `fastsh uninstall` cleanly removes MCP entries, rules, `fastsh` hooks, and the Start Menu shortcut. Prebuilt binaries compile on GitHub Actions (not yet Authenticode-signed, so SmartScreen may prompt once) — verify `SHA256SUMS.txt` or build locally in 3 lines:

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\fastsh.exe doctor
```

---

## Go Deeper

- [`docs/AGENT_SETUP.md`](docs/AGENT_SETUP.md) — Manual MCP configs, drop-in rules, `--root` fences, and all environment variables
- [`BENCHMARKS.md`](BENCHMARKS.md) — Full benchmark methodology, raw numbers, and caveats
- [`SECURITY.md`](SECURITY.md) — Threat model, `--root` workspace guardrail, SSRF protection, and cache cleanup
- [`AGENTS.md`](AGENTS.md) / [`CONTRIBUTING.md`](CONTRIBUTING.md) — Architecture map, full 50+ built-in list, and contributor checks
- [`llms.txt`](llms.txt) — Compact machine-readable repo index
