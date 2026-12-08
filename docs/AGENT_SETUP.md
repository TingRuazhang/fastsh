# AI Agent Setup Guide

`fastsh install --with-rules` sets up the binary, MCP server configs, `always_on` usage rules, `PreToolUse` enforcement hooks, and a Windows Start Menu shortcut in one step.

---

## 1. Auto-Install & Uninstall

```powershell
# Preview detected agents, config paths, and Start Menu shortcut without editing disk
.\fastsh-windows-x86_64.exe install --dry-run

# Install to %LOCALAPPDATA%\fastsh\fastsh.exe, add Start Menu shortcut, patch MCP configs (.fastsh.bak backups), and enable rules + hooks
.\fastsh-windows-x86_64.exe install --with-rules

# Optional variants: rules without PreToolUse hooks, or built-ins fenced to one repo
.\fastsh-windows-x86_64.exe install --with-rules --no-hooks
.\fastsh-windows-x86_64.exe install --root C:\my\repo --with-rules
```

Restart your client (or reload MCP servers), then run `fastsh doctor`.

- **Enforced by `--with-rules`:** Writes `always_on` rules for Antigravity, Claude Code, ZCode, DSH, and Pi plus `PreToolUse` hooks/guards (`hooks.json`, `settings.json`, `.zcode/cli/config.json`, `fastsh-guard.mjs` + `cordis.patch.yml` for DSH, or `extensions/fastsh-guard.ts` for Pi) calling `fastsh hook <antigravity|claude-code|zcode>` (or in-process guards for DSH/Pi) to prevent silent PowerShell/Bash fallbacks. Hooks fail open (`ask` / `{}`) on missing binary, daemons, `FASTSH_DISABLE_HOOK=1`, or commands containing `# allow-shell`.
- **Clean uninstall:** Removes `fastsh` MCP entries, installed rules, `fastsh` hook entries, and the Start Menu shortcut (`%APPDATA%\Microsoft\Windows\Start Menu\Programs\fastsh.lnk`):
  ```powershell
  fastsh uninstall
  Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "$env:LOCALAPPDATA\fastsh"
  ```

---

## 2. Universal Drop-In Agent Rule

Paste into rules/instructions for Cursor, Windsurf, Codex CLI, or Claude Desktop so the model uses `run_batch` and zero-spawn built-ins immediately:

```markdown
# Prefer `fastsh` MCP for Local Commands, Parallel Batches & Web Docs

- Default to `fastsh` MCP (`run`, `run_batch`, `session`) over PowerShell/Bash for searches, file counts, log/JSON inspection, multi-step checks, and web docs.
- Batch independent commands in `run_batch` with top-level `cwd` + `cmds: [...]` (or `jobs: [{id, cmd, after: ["prev"]}]` via `$OUT_prev` / `$FILE_prev`). Keep the default `8,800 B` cap unless you need more.
- In detailed batch jobs, set `output: "on_error"` for intermediate data or `output: "summary"` for stream sizes and last-line previews. Successful jobs suppress or summarize both stdout and stderr. Use the default `full` to inspect successful warnings. Failed, timed-out and skipped jobs keep their usual diagnostics within the batch budget. Downstream jobs can still read `$FILE_<id>` for complete stdout; `$OUT_<id>` keeps its usual 16 KiB limit.
- Use zero-spawn built-ins instead of `python -c`: `rg` (`--counts`, `-N -I`), `fd -H --no-ignore -t f`, `fd ... | xargs wc -l | grep -v ' total$' | sort -rn`, `outline`, `slice file:A-B`, `awk`, `jq`, `sed`, `diff`, `stat`, `du`, `compact`.
- Read web pages in 2 steps: `fetch <url>` for the `L...` map (1-hour cache), then `--query`, `--section`, `--find`, or `--lines A-B` (< 10 ms; `--fresh` bypasses cache).
- Run servers/watchers via `session(action="start", cmd="...", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
```

---

## 3. Manual Config Locations

Print `<FASTSH_EXE>` first (`$env:LOCALAPPDATA\fastsh\fastsh.exe` — clients do not expand `%LOCALAPPDATA%` inside JSON/TOML):

| Client | MCP Config | Rule Placement |
| --- | --- | --- |
| **Antigravity** | `%USERPROFILE%\.gemini\config\mcp_config.json` / `.gemini\antigravity\mcp_config.json` | `%USERPROFILE%\.gemini\config\rules\fastsh.md` |
| **Claude Code** | `%USERPROFILE%\.claude.json` (`claude mcp add fastsh -- "<FASTSH_EXE>" mcp`) | `%USERPROFILE%\.claude\rules\fastsh.md` or `CLAUDE.md` |
| **Claude Desktop** | `%APPDATA%\Claude\claude_desktop_config.json` | Project / Custom Instructions |
| **Cursor** | `%USERPROFILE%\.cursor\mcp.json` or `.cursor/mcp.json` | `.cursor/rules/fastsh.mdc` or `AGENTS.md` |
| **Windsurf** | `%USERPROFILE%\.codeium\windsurf\mcp_config.json` | `.windsurfrules` or `AGENTS.md` |
| **Codex CLI** | `%USERPROFILE%\.codex\config.toml` *(TOML below)* | `%USERPROFILE%\.codex\AGENTS.md` or `AGENTS.md` |
| **ZCode** | `%USERPROFILE%\.zcode\cli\config.json` *(ZCode JSON below)* | `%USERPROFILE%\.zcode\AGENTS.md` |
| **DSH** | `%USERPROFILE%\.dsh\profiles\web\cordis.patch.yml` *(Cordis YAML below)* | `%USERPROFILE%\.dsh\AGENTS.md` |
| **Pi** | `%USERPROFILE%\.pi\agent\mcp.json` *(or `$PI_CODING_AGENT_DIR\mcp.json`; standard JSON shape below)* | `%USERPROFILE%\.pi\agent\AGENTS.md` |

JSON clients (add `"--root", "C:\\my\\repo"` to `args` to fence built-ins):

```json
{
  "mcpServers": {
    "fastsh": { "command": "<FASTSH_EXE>", "args": ["mcp"] }
  }
}
```

Codex CLI (`config.toml`):

```toml
[mcp_servers.fastsh]
command = '<FASTSH_EXE>'
args = ['mcp']
```

ZCode (`~/.zcode/cli/config.json`):

```json
{
  "mcp": {
    "servers": {
      "fastsh": { "type": "stdio", "command": "<FASTSH_EXE>", "args": ["mcp"], "enabled": true }
    }
  }
}
```

DSH (`~/.dsh/profiles/web/cordis.patch.yml`):

```yaml
- insert:
    - id: mcp-fastsh
      name: '@deepseek-ai/dsh-mcp-client'
      config:
        serverName: fastsh
        transport: stdio
        command: '<FASTSH_EXE>'
        args:
          - 'mcp'
```

---

## 4. Environment Overrides

| Env Var | Purpose | Example |
| --- | --- | --- |
| `FASTSH_ROOT` | Workspace root fence (same as `--root`) | `C:\my\repo` |
| `FASTSH_MAX_OUTPUT_BYTES` | Override caps (`16384` `run` / `8800` `run_batch`, `0` disables) | `12000` |
| `FASTSH_NO_CACHE` | Disable the 64 MB RAM workspace cache | `1` |
| `FASTSH_NO_METRICS` | Disable `%LOCALAPPDATA%\fastsh\metrics.jsonl` recording | `1` |
| `FASTSH_METRICS_PATH` | Override local telemetry ledger path | `C:\path\to\metrics.jsonl` |
| `FASTSH_NO_DOUBLE_CLICK_UI` | Disable 0-arg Explorer double-click `fastsh ui` launch | `1` |
| `FASTSH_DISABLE_HOOK` | Bypass `fastsh hook` enforcement (or use `# allow-shell`) | `1` |
| `BRAVE_API_KEY` / `TAVILY_API_KEY` / `EXA_API_KEY` / `SEARXNG_URL` | Enable `websearch` (first configured wins) | `your-api-key` |
