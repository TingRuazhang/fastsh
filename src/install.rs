use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use serde_json::{json, Map, Value};

static INSTALL_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// 为 Windows `拒绝访问 (os error 5)` 构造可操作的排查提示。
///
/// 在开启受控文件夹访问（Controlled Folder Access）或安装终端安全软件的主机上，
/// 未数字签名的 `fastsh.exe` 复制 `.exe` 或修改用户目录配置时可能被拦截。
fn permission_denied_hint(err: &io::Error, copying_exe: bool) -> &'static str {
    if err.kind() != io::ErrorKind::PermissionDenied {
        return "";
    }
    if copying_exe {
        " (hint: unsigned binary copy may be blocked by Windows Controlled Folder Access or antivirus; retry with `--in-place` or allow fastsh.exe)"
    } else {
        " (hint: write may be blocked by Windows Controlled Folder Access, antivirus, or a file lock; allow fastsh.exe or inspect paths with `--dry-run`)"
    }
}

/// 若目标文件带有只读属性，在 Windows 上清除只读标志以允许原子替换。
#[allow(clippy::permissions_set_readonly_false)]
fn clear_readonly_if_needed(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        if perms.readonly() {
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).map_err(|e| {
            format!("mkdir failed: {e}{}", permission_denied_hint(&e, false))
        })?;
    }
    Ok(())
}

fn atomic_write_text(path: &Path, content: &str) -> Result<(), String> {
    ensure_parent_dir(path)?;
    let seq = INSTALL_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{seq}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("config"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let write_res = File::create(&tmp_path).and_then(|mut f| {
        f.write_all(content.as_bytes())?;
        f.flush()
    });
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!(
            "write error: {e}{}",
            permission_denied_hint(&e, false)
        ));
    }
    if fs::rename(&tmp_path, path).is_err() {
        clear_readonly_if_needed(path);
        let _ = fs::remove_file(path);
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!(
                "write error: {e}{}",
                permission_denied_hint(&e, false)
            ));
        }
    }
    Ok(())
}

fn strip_bom(s: &str) -> &str {
    s.strip_prefix('\u{FEFF}').unwrap_or(s)
}

#[derive(Debug, Clone)]
pub struct HomePaths {
    pub user_profile: PathBuf,
    pub appdata: PathBuf,
    pub local_appdata: PathBuf,
    pub xdg_config: PathBuf,
    pub hermes_home: PathBuf,
    /// Pi agent directory: `PI_CODING_AGENT_DIR` (with `~` expansion), else `%USERPROFILE%\.pi\agent`.
    pub pi_agent_home: PathBuf,
}

fn expand_tilde_env(raw: &str, user_profile: &Path) -> Option<PathBuf> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t == "~" {
        return Some(user_profile.to_path_buf());
    }
    if let Some(rest) = t.strip_prefix("~/").or_else(|| t.strip_prefix("~\\")) {
        return Some(if rest.is_empty() {
            user_profile.to_path_buf()
        } else {
            user_profile.join(rest)
        });
    }
    Some(PathBuf::from(t))
}

impl HomePaths {
    pub fn from_env() -> Result<Self, String> {
        let user_profile = std::env::var_os("USERPROFILE")
            .or_else(|| std::env::var_os("HOME"))
            .map(PathBuf::from)
            .ok_or_else(|| "cannot determine USERPROFILE".to_string())?;
        let appdata = std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Roaming"));
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| user_profile.join("AppData").join("Local"));
        let xdg_config = std::env::var("XDG_CONFIG_HOME")
            .ok()
            .and_then(|v| expand_tilde_env(&v, &user_profile))
            .unwrap_or_else(|| user_profile.join(".config"));
        let hermes_home = std::env::var("HERMES_HOME")
            .ok()
            .and_then(|v| expand_tilde_env(&v, &user_profile))
            .unwrap_or_else(|| {
                #[cfg(windows)]
                {
                    local_appdata.join("hermes")
                }
                #[cfg(not(windows))]
                {
                    user_profile.join(".hermes")
                }
            });
        let pi_agent_home = std::env::var("PI_CODING_AGENT_DIR")
            .ok()
            .and_then(|v| expand_tilde_env(&v, &user_profile))
            .unwrap_or_else(|| user_profile.join(".pi").join("agent"));
        Ok(Self {
            user_profile,
            appdata,
            local_appdata,
            xdg_config,
            hermes_home,
            pi_agent_home,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonServerShape {
    /// `{ "command": "<exe>", "args": [...] }` (Antigravity, Claude, Cursor, Windsurf).
    Standard,
    /// `{ "type": "stdio", "command": "<exe>", "args": [...], "enabled": true }` (ZCode, Muse).
    TypedStdio,
    /// `{ "type": "local", "command": ["<exe>", ...args] }` (OpenCode `Mcp.LocalConfigEncoded`).
    LocalArgv,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigKind {
    JsonServers {
        path: &'static [&'static str],
        shape: JsonServerShape,
        ensure_schema_version: Option<u64>,
    },
    TomlServers,
    DshCordisYaml,
    YamlMapServers {
        section: &'static str,
    },
}

#[derive(Debug, Clone)]
struct AgentTarget {
    id: &'static str,
    canonical_name: &'static str,
    name: Cow<'static, str>,
    config_path: PathBuf,
    detected: bool,
    kind: ConfigKind,
}

/// 发现 DSH 所有待管理的 profile 及其 `cordis.patch.yml` 路径。
///
/// 除内置的 `web`、`desktop`、`tui`、`headless` 外，还会自动扫描
/// `%USERPROFILE%\.dsh\profiles\*` 下其他包含 `cordis.patch.yml` 的目录
/// （跳过 `node_modules`、隐藏目录以及 `*-diag` 诊断目录），确保桌面端及自定义
/// profile 在安装、规则、钩子与卸载流程中保持一致。
fn discover_dsh_profiles(homes: &HomePaths) -> Vec<(Cow<'static, str>, PathBuf, bool)> {
    let dsh_dir = homes.user_profile.join(".dsh");
    let dsh_profiles = dsh_dir.join("profiles");
    const KNOWN_DSH_PROFILES: [(&str, &str); 4] = [
        ("DSH", "web"),
        ("DSH Desktop", "desktop"),
        ("DSH TUI", "tui"),
        ("DSH Headless", "headless"),
    ];

    let mut discovered: Vec<(Cow<'static, str>, PathBuf, bool)> = Vec::new();
    let mut seen_lower: Vec<String> = Vec::new();
    let mut any_cfg = false;

    for (label, profile) in KNOWN_DSH_PROFILES {
        let cfg = dsh_profiles.join(profile).join("cordis.patch.yml");
        if cfg.is_file() {
            any_cfg = true;
            seen_lower.push(profile.to_ascii_lowercase());
            discovered.push((Cow::Borrowed(label), cfg, true));
        }
    }

    if let Ok(entries) = fs::read_dir(&dsh_profiles) {
        let mut extras: Vec<(String, PathBuf)> = Vec::new();
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_dir() {
                continue;
            }
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if name.starts_with('.')
                || lower == "node_modules"
                || lower.ends_with("-diag")
                || seen_lower.iter().any(|s| s == &lower)
            {
                continue;
            }
            let cfg = path.join("cordis.patch.yml");
            if cfg.is_file() {
                any_cfg = true;
                seen_lower.push(lower);
                extras.push((name, cfg));
            }
        }
        extras.sort_by_key(|a| a.0.to_ascii_lowercase());
        for (name, cfg) in extras {
            discovered.push((Cow::Owned(format!("DSH ({name})")), cfg, true));
        }
    }

    // 即使尚无任何现成 `cordis.patch.yml`，仍保留默认 `web` 条目以展示未检测状态或首次创建
    if !discovered
        .iter()
        .any(|(_, p, _)| p == &dsh_profiles.join("web").join("cordis.patch.yml"))
    {
        let web_cfg = dsh_profiles.join("web").join("cordis.patch.yml");
        let detected = dsh_dir.is_dir() && !any_cfg;
        discovered.insert(0, (Cow::Borrowed("DSH"), web_cfg, detected));
    }

    discovered
}

fn detect_targets(homes: &HomePaths) -> Vec<AgentTarget> {
    let mut targets = Vec::new();
    const MCP_SERVERS_PATH: &[&str] = &["mcpServers"];
    const MCP_NESTED_SERVERS_PATH: &[&str] = &["mcp", "servers"];

    // 1. Antigravity (supports both App ~/.gemini/config/mcp_config.json and IDE ~/.gemini/antigravity/mcp_config.json)
    let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
    let agy_cfg_file = agy_cfg_dir.join("mcp_config.json");
    let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
    let agy_ide_file = agy_ide_dir.join("mcp_config.json");
    let agy_kind = ConfigKind::JsonServers {
        path: MCP_SERVERS_PATH,
        shape: JsonServerShape::Standard,
        ensure_schema_version: None,
    };

    if agy_cfg_file.is_file() || (agy_cfg_dir.is_dir() && !agy_ide_dir.is_dir()) {
        targets.push(AgentTarget {
            id: "antigravity",
            canonical_name: "Antigravity",
            name: Cow::Borrowed("Antigravity"),
            config_path: agy_cfg_file,
            detected: true,
            kind: agy_kind,
        });
        if agy_ide_file.is_file() {
            targets.push(AgentTarget {
                id: "antigravity",
                canonical_name: "Antigravity",
                name: Cow::Borrowed("Antigravity IDE"),
                config_path: agy_ide_file,
                detected: true,
                kind: agy_kind,
            });
        }
    } else {
        targets.push(AgentTarget {
            id: "antigravity",
            canonical_name: "Antigravity",
            name: Cow::Borrowed("Antigravity"),
            config_path: agy_ide_file.clone(),
            detected: agy_ide_file.is_file() || agy_ide_dir.is_dir(),
            kind: agy_kind,
        });
    }

    // 2. Claude Code (%USERPROFILE%\.claude.json — file-only detection)
    let claude_code = homes.user_profile.join(".claude.json");
    targets.push(AgentTarget {
        id: "claude-code",
        canonical_name: "Claude Code",
        name: Cow::Borrowed("Claude Code"),
        detected: claude_code.is_file(),
        config_path: claude_code,
        kind: agy_kind,
    });

    // 3. Claude Desktop (%APPDATA%\Claude\claude_desktop_config.json)
    let claude_desktop_dir = homes.appdata.join("Claude");
    let claude_desktop = claude_desktop_dir.join("claude_desktop_config.json");
    targets.push(AgentTarget {
        id: "claude-desktop",
        canonical_name: "Claude Desktop",
        name: Cow::Borrowed("Claude Desktop"),
        detected: claude_desktop.is_file() || claude_desktop_dir.is_dir(),
        config_path: claude_desktop,
        kind: agy_kind,
    });

    // 4. Cursor (%USERPROFILE%\.cursor\mcp.json)
    let cursor_dir = homes.user_profile.join(".cursor");
    let cursor_cfg = cursor_dir.join("mcp.json");
    targets.push(AgentTarget {
        id: "cursor",
        canonical_name: "Cursor",
        name: Cow::Borrowed("Cursor"),
        detected: cursor_cfg.is_file() || cursor_dir.is_dir(),
        config_path: cursor_cfg,
        kind: agy_kind,
    });

    // 5. Windsurf (%USERPROFILE%\.codeium\windsurf\mcp_config.json)
    let windsurf_dir = homes.user_profile.join(".codeium").join("windsurf");
    let windsurf_cfg = windsurf_dir.join("mcp_config.json");
    targets.push(AgentTarget {
        id: "windsurf",
        canonical_name: "Windsurf",
        name: Cow::Borrowed("Windsurf"),
        detected: windsurf_cfg.is_file() || windsurf_dir.is_dir(),
        config_path: windsurf_cfg,
        kind: agy_kind,
    });

    // 6. Codex CLI (%USERPROFILE%\.codex\config.toml)
    let codex_dir = homes.user_profile.join(".codex");
    let codex_cfg = codex_dir.join("config.toml");
    targets.push(AgentTarget {
        id: "codex",
        canonical_name: "Codex CLI",
        name: Cow::Borrowed("Codex CLI"),
        detected: codex_cfg.is_file() || codex_dir.is_dir(),
        config_path: codex_cfg,
        kind: ConfigKind::TomlServers,
    });

    // 7. ZCode (%USERPROFILE%\.zcode\cli\config.json)
    let zcode_dir = homes.user_profile.join(".zcode");
    let zcode_cfg = zcode_dir.join("cli").join("config.json");
    targets.push(AgentTarget {
        id: "zcode",
        canonical_name: "ZCode",
        name: Cow::Borrowed("ZCode"),
        detected: zcode_cfg.is_file() || zcode_dir.is_dir(),
        config_path: zcode_cfg,
        kind: ConfigKind::JsonServers {
            path: MCP_NESTED_SERVERS_PATH,
            shape: JsonServerShape::TypedStdio,
            ensure_schema_version: None,
        },
    });

    // 8. DSH (%USERPROFILE%\.dsh\profiles\{web,desktop,tui,headless,*}\cordis.patch.yml)
    for (name, cfg, detected) in discover_dsh_profiles(homes) {
        targets.push(AgentTarget {
            id: "dsh",
            canonical_name: "DSH",
            name,
            detected,
            config_path: cfg,
            kind: ConfigKind::DshCordisYaml,
        });
    }

    // 9. Grok (xAI: %USERPROFILE%\.grok\config.toml, same [mcp_servers.fastsh] TOML layout)
    let grok_dir = homes.user_profile.join(".grok");
    let grok_cfg = grok_dir.join("config.toml");
    targets.push(AgentTarget {
        id: "grok",
        canonical_name: "Grok",
        name: Cow::Borrowed("Grok"),
        detected: grok_cfg.is_file() || grok_dir.is_dir(),
        config_path: grok_cfg,
        kind: ConfigKind::TomlServers,
    });

    // 10. Hermes (Nous Research: <HERMES_HOME>\config.yaml with `mcp_servers:` mapping)
    let hermes_dir = homes.hermes_home.clone();
    let hermes_cfg = hermes_dir.join("config.yaml");
    targets.push(AgentTarget {
        id: "hermes",
        canonical_name: "Hermes",
        name: Cow::Borrowed("Hermes"),
        detected: hermes_cfg.is_file() || hermes_dir.is_dir(),
        config_path: hermes_cfg,
        kind: ConfigKind::YamlMapServers {
            section: "mcp_servers",
        },
    });

    // 11. OpenCode ($XDG_CONFIG_HOME/opencode/opencode.json[c] with `mcp.servers` + `local` command array)
    let opencode_dir = homes.xdg_config.join("opencode");
    let opencode_jsonc = opencode_dir.join("opencode.jsonc");
    let opencode_json = opencode_dir.join("opencode.json");
    let opencode_cfg = if opencode_jsonc.is_file() {
        opencode_jsonc
    } else {
        opencode_json
    };
    targets.push(AgentTarget {
        id: "opencode",
        canonical_name: "OpenCode",
        name: Cow::Borrowed("OpenCode"),
        detected: opencode_cfg.is_file() || opencode_dir.is_dir(),
        config_path: opencode_cfg,
        kind: ConfigKind::JsonServers {
            path: MCP_NESTED_SERVERS_PATH,
            shape: JsonServerShape::LocalArgv,
            ensure_schema_version: None,
        },
    });

    // 12. Muse ($XDG_CONFIG_HOME/muse/settings.json with `schema_version: 1` + `mcpServers` stdio)
    let muse_dir = homes.xdg_config.join("muse");
    let muse_cfg = muse_dir.join("settings.json");
    targets.push(AgentTarget {
        id: "muse",
        canonical_name: "Muse",
        name: Cow::Borrowed("Muse"),
        detected: muse_cfg.is_file() || muse_dir.is_dir(),
        config_path: muse_cfg,
        kind: ConfigKind::JsonServers {
            path: MCP_SERVERS_PATH,
            shape: JsonServerShape::TypedStdio,
            ensure_schema_version: Some(1),
        },
    });

    // 13. Pi (<agent-dir>\mcp.json, standard `mcpServers`; `<agent-dir>` = PI_CODING_AGENT_DIR or ~/.pi/agent)
    let pi_dir = &homes.pi_agent_home;
    let pi_cfg = pi_dir.join("mcp.json");
    targets.push(AgentTarget {
        id: "pi",
        canonical_name: "Pi",
        name: Cow::Borrowed("Pi"),
        detected: pi_cfg.is_file() || pi_dir.is_dir(),
        config_path: pi_cfg,
        kind: agy_kind,
    });

    targets
}

const AGENT_RULE_CONTENT: &str = r#"# fastsh Usage (Windows)
- ALWAYS route local shell commands, searches, git commands, builds, tests, and web fetches through `fastsh` MCP (`run`, `run_batch`, `session`) instead of PowerShell or Bash.
- Batch independent lookups in 1 call with `fastsh/run_batch` (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{id, cmd, after: ["prev"]}]` (`$OUT_prev` / `$FILE_prev`).
- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.
- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.
- Background servers/REPLs: `session(action="start", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- Include `# allow-shell` only when an interactive TTY or host-only shell environment variable is strictly required.
"#;

const AGY_ALWAYS_ON_RULE_CONTENT: &str = r#"---
trigger: always_on
description: "Always route local shell commands, searches, git, builds, and web fetches through fastsh MCP."
---

# fastsh Usage (Windows)
- ALWAYS route local shell commands, searches, git commands, builds, tests, and web fetches through `fastsh` MCP (`run`, `run_batch`, `session`) instead of PowerShell or Bash.
- Batch independent lookups in 1 call with `fastsh/run_batch` (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{id, cmd, after: ["prev"]}]` (`$OUT_prev` / `$FILE_prev`).
- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.
- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.
- Background servers/REPLs: `session(action="start", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- Include `# allow-shell` only when an interactive TTY or host-only shell environment variable is strictly required.
"#;

/// 温和只读优先规则（不强制接管高危写操作，适合注重宿主沙箱边界的团队与个人）。
const SOFT_AGENT_RULE_CONTENT: &str = r#"# fastsh Usage (Windows — Read-Only First)
- Prefer `fastsh` MCP (`run_batch`, `run`, `session`) for fast read-only exploration, code/doc search (`rg`, `fd`, `outline`, `slice`), log inspection, `git status`/`diff`/`log`, and web doc distillation (`fetch`).
- Batch independent read-only lookups into 1 `fastsh/run_batch` call (`cwd` + `cmds: [...]`), or chain dependent queries with `jobs` + `after`.
- Keep inline output compact (< 8.8 KB): pass `compact: true` for noisy build/test logs, and use `fetch --find`/`--section`/`--lines` to avoid host file spills.
- Keep mutating or high-risk host actions (installing packages, modifying system state, deleting files, or running untrusted scripts) on the host agent's native sandboxed shell unless explicitly requested.
"#;

/// Antigravity 专用温和只读优先规则（包含 `always_on` 前置头，不依赖强制拦截钩子）。
const AGY_SOFT_RULE_CONTENT: &str = r#"---
trigger: always_on
description: "Prefer fastsh MCP for fast read-only exploration, batch searches, and web/log distillation while keeping mutating commands on the native sandboxed shell."
---

# fastsh Usage (Windows — Read-Only First)
- Prefer `fastsh` MCP (`run_batch`, `run`, `session`) for read-only codebase exploration, searches (`rg`, `fd`), outlines (`outline` supports code, Markdown, and TOML), targeted line slices (`slice file:a-b`), `git` inspection, and web distillation (`fetch`).
- Batch multiple independent lookups into a single `fastsh/run_batch` call (`cwd` + `cmds: [...]`) to avoid repeated PowerShell spawns and extra model turns.
- Keep outputs under Antigravity's 10 KB inline cutoff: prefer `run_batch` (8.8 KB cap), pass `compact: true` for repetitive build/test logs, and drill cached web pages with `fetch --query`/`--find`/`--section`/`--lines`.
- Keep mutating, destructive, or system-level actions (installing dependencies, modifying system settings, deleting files, or running untrusted commands) on Antigravity's native sandboxed terminal unless the user asks otherwise.
"#;

/// 支持通过 `--agent` 精确筛选安装的客户端规范 ID 列表。
const SUPPORTED_AGENT_IDS: &[&str] = &[
    "antigravity",
    "claude-code",
    "claude-desktop",
    "cursor",
    "windsurf",
    "codex",
    "zcode",
    "dsh",
    "grok",
    "hermes",
    "opencode",
    "muse",
    "pi",
];

/// 将用户传入的 `--agent` 名称（含常见简写）规范化为内部客户端 ID。
///
/// 若包含未知 ID，立即返回包含全部支持 ID 的清晰错误，避免静默忽略导致误操作。
fn normalize_agent_filters(agents: &[String]) -> Result<Vec<&'static str>, String> {
    let mut normalized: Vec<&'static str> = Vec::new();
    for raw in agents {
        let key = raw.trim().to_ascii_lowercase();
        let canonical = match key.as_str() {
            "antigravity" | "agy" => Some("antigravity"),
            "claude-code" | "claude_code" | "claudecode" => Some("claude-code"),
            "claude-desktop" | "claude_desktop" => Some("claude-desktop"),
            "cursor" => Some("cursor"),
            "windsurf" => Some("windsurf"),
            "codex" | "codex-cli" => Some("codex"),
            "zcode" => Some("zcode"),
            "dsh" => Some("dsh"),
            "grok" => Some("grok"),
            "hermes" => Some("hermes"),
            "opencode" => Some("opencode"),
            "muse" => Some("muse"),
            "pi" => Some("pi"),
            _ => None,
        };
        let Some(id) = canonical else {
            return Err(format!(
                "unsupported --agent '{raw}' (expected one of: {})",
                SUPPORTED_AGENT_IDS.join(", ")
            ));
        };
        if !normalized.contains(&id) {
            normalized.push(id);
        }
    }
    Ok(normalized)
}

/// 判断给定客户端 ID 是否在本次 `--agent` 筛选集合内（空筛选表示匹配全部客户端）。
fn agent_selected(selected: &[&'static str], id: &str) -> bool {
    selected.is_empty() || selected.contains(&id)
}

const RULE_BLOCK_START: &str = "<!-- fastsh:start -->";
const RULE_BLOCK_END: &str = "<!-- fastsh:end -->";
const DSH_MCP_START: &str = "# fastsh:start";
const DSH_MCP_END: &str = "# fastsh:end";
const DSH_HOOK_START: &str = "# fastsh-hook:start";
const DSH_HOOK_END: &str = "# fastsh-hook:end";

const MANAGED_JS_MARKER: &str = "// Managed by fastsh";

const MCP_PREFIXED_RULE_CONTENT: &str = r#"# fastsh Usage (Windows)
- ALWAYS route local shell commands, searches, git commands, builds, tests, and web fetches through `fastsh` MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, `mcp__fastsh__session`) instead of built-in `bash`/`powershell`/`pwsh`.
- Batch independent lookups in 1 call with `mcp__fastsh__run_batch` (`cwd` + `cmds: [...]`), or chain dependent steps via `jobs: [{id, cmd, after: ["prev"]}]` (`$OUT_prev` / `$FILE_prev`).
- Built-ins (0ms spawn, 64 MB cached): `rg --counts -F -e pat1 -e pat2`, `fd -e py . | xargs wc -l | grep -v ' total$' | sort -rn | head -n 5`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`.
- Web docs: `fetch <url>` then drill from 1h cache via `--query`, `--find`, `--section`, or `--lines A-B`.
- Background servers/REPLs: `mcp__fastsh__session(action="start", wait_for="READY"|"port:3000")`, then `read`, `write`, `kill`.
- Include `# allow-shell` only when an interactive TTY or host-only shell environment variable is strictly required.
"#;

const DSH_GUARD_JS: &str = r#"// Managed by fastsh (`fastsh install --with-rules`). Remove with `fastsh uninstall`.
export const name = 'fastsh-guard';
export const inject = ['tools'];

export function apply(ctx) {
  ctx.tools.guard((exec) => {
    const disabled = (process.env.FASTSH_DISABLE_HOOK ?? '').trim();
    if (disabled && disabled !== '0') return undefined;
    const toolName = exec?.name;
    if (toolName !== 'bash' && toolName !== 'pwsh') return undefined;
    if (!ctx.tools.get('mcp__fastsh__run', exec?.agent)) return undefined;
    const args = exec?.arguments && typeof exec.arguments === 'object' ? exec.arguments : {};
    if (args.run_in_background) return undefined;
    const cmd = String(args.command ?? args.cmd ?? '').trim();
    if (!cmd) return undefined;
    const low = cmd.toLowerCase();
    if (
      low.includes('# allow-shell') ||
      low.includes('fastsh_allow_shell') ||
      low.includes('fastsh.exe') ||
      low.includes('fastsh-windows') ||
      low.includes('fastsh install') ||
      low.includes('fastsh uninstall')
    ) {
      return undefined;
    }
    return 'Blocked by fastsh guard: use fastsh MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, or `mcp__fastsh__session`) instead of built-in `bash`/`pwsh`. Include `# allow-shell` only if an interactive TTY or host-only shell env is strictly required.';
  });
}
"#;

const PI_GUARD_TS: &str = r##"// Managed by fastsh (`fastsh install --with-rules`). Remove with `fastsh uninstall`.
type PiApi = {
  on(event: "tool_call", handler: (event: { toolName?: string; input?: Record<string, unknown> }) => unknown): void;
  getActiveTools?: () => string[];
  getAllTools?: () => Array<{ name: string }>;
};

const SHELL_TOOLS = ["bash", "powershell", "pwsh"];
const ALLOW_TOKENS = [
  "# allow-shell",
  "fastsh_allow_shell",
  "fastsh.exe",
  "fastsh-windows",
  "fastsh install",
  "fastsh uninstall",
];

function fastshActive(pi: PiApi): boolean {
  try {
    if (typeof pi.getActiveTools === "function") {
      return pi.getActiveTools().includes("mcp__fastsh__run");
    }
    return typeof pi.getAllTools === "function"
      && pi.getAllTools().some((tool) => tool.name === "mcp__fastsh__run");
  } catch {
    return false;
  }
}

export default function fastshGuard(pi: PiApi) {
  pi.on("tool_call", (event) => {
    if (!event.toolName || !SHELL_TOOLS.includes(event.toolName)) return;
    const disabled = (process.env.FASTSH_DISABLE_HOOK ?? "").trim();
    if (disabled && disabled !== "0") return;
    if (!fastshActive(pi)) return;
    const input = event.input ?? {};
    if (input.run_in_background || input.runInBackground) return;
    const cmd = String(input.command ?? input.cmd ?? "").trim();
    if (!cmd) return;
    const low = cmd.toLowerCase();
    if (ALLOW_TOKENS.some((token) => low.includes(token))) return;
    return {
      block: true,
      reason:
        "Blocked by fastsh guard: use fastsh MCP (`mcp__fastsh__run`, `mcp__fastsh__run_batch`, or `mcp__fastsh__session`) instead of built-in `bash`/`powershell`/`pwsh`. Include `# allow-shell` only if an interactive TTY or host-only shell env is strictly required.",
    };
  });
}
"##;

const NATIVE_SHELL_ALLOW_TOKENS: &[&str] = &[
    "# allow-shell",
    "fastsh_allow_shell",
    "antigravity_",
    "fastsh.exe",
    "fastsh-windows",
    "fastsh install",
    "fastsh uninstall",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookHost {
    Antigravity,
    ClaudeCode,
    Zcode,
}

impl HookHost {
    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" | "agy" => Ok(Self::Antigravity),
            "claude-code" | "claude" => Ok(Self::ClaudeCode),
            "zcode" | "zcode-cli" => Ok(Self::Zcode),
            other => Err(format!(
                "unsupported hook host '{other}' (expected antigravity, claude-code, or zcode)"
            )),
        }
    }
}

fn allow_json(host: HookHost) -> String {
    match host {
        HookHost::Antigravity => r#"{"decision":"ask"}"#.to_string(),
        HookHost::ClaudeCode | HookHost::Zcode => "{}".to_string(),
    }
}

fn deny_json(host: HookHost) -> String {
    match host {
        HookHost::Antigravity => serde_json::to_string(&json!({
            "decision": "deny",
            "reason": "Blocked by fastsh hook: use fastsh MCP (run, run_batch, or session) instead of built-in run_command. Include `# allow-shell` only if an interactive TTY or host-only shell env is strictly required."
        }))
        .unwrap_or_else(|_| r#"{"decision":"deny","reason":"Use fastsh MCP instead of run_command."}"#.to_string()),
        HookHost::ClaudeCode | HookHost::Zcode => serde_json::to_string(&json!({
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "permissionDecision": "deny",
                "permissionDecisionReason": "Blocked by fastsh hook: use fastsh MCP (run, run_batch, or session) instead of built-in Bash. Include `# allow-shell` only if an interactive TTY is strictly required."
            }
        }))
        .unwrap_or_else(|_| "{}".to_string()),
    }
}

fn is_hook_disabled_str(v: &str) -> bool {
    let t = v.trim();
    !t.is_empty() && t != "0"
}

fn is_hook_disabled() -> bool {
    std::env::var("FASTSH_DISABLE_HOOK")
        .ok()
        .is_some_and(|v| is_hook_disabled_str(&v))
}

fn should_allow_native_shell(cmd: &str, is_daemon: bool) -> bool {
    let trimmed = cmd.trim();
    if trimmed.is_empty() || is_daemon {
        return true;
    }
    let low = trimmed.to_ascii_lowercase();
    NATIVE_SHELL_ALLOW_TOKENS.iter().any(|tok| low.contains(tok))
}

pub fn evaluate_pre_tool_use_hook(host: HookHost, stdin_json: &str) -> String {
    if is_hook_disabled() {
        return allow_json(host);
    }
    let trimmed = stdin_json.trim();
    if trimmed.is_empty() {
        return allow_json(host);
    }
    let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
        return allow_json(host);
    };

    let (tool_name, cmd, is_daemon) = match host {
        HookHost::Antigravity => {
            let name = val
                .get("toolCall")
                .and_then(|t| t.get("name"))
                .and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "run_command" {
                    return allow_json(host);
                }
            }
            let args = val.get("toolCall").and_then(|t| t.get("args"));
            let cmd = args
                .and_then(|a| a.get("CommandLine").or_else(|| a.get("command")))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| a.get("IsDaemon"))
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
        HookHost::ClaudeCode | HookHost::Zcode => {
            let name = val
                .get("tool_name")
                .or_else(|| val.get("toolName"))
                .and_then(|v| v.as_str());
            if let Some(n) = name {
                if n != "Bash" {
                    return allow_json(host);
                }
            }
            let args = val.get("tool_input").or_else(|| val.get("toolInput"));
            let cmd = args
                .and_then(|a| a.get("command"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            let daemon = args
                .and_then(|a| {
                    a.get("run_in_background")
                        .or_else(|| a.get("runInBackground"))
                })
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            (name, cmd, daemon)
        }
    };

    if tool_name.is_none() && cmd.is_empty() {
        return allow_json(host);
    }
    if should_allow_native_shell(cmd, is_daemon) {
        return allow_json(host);
    }
    deny_json(host)
}

pub fn run_hook(host_raw: &str) -> Result<String, String> {
    let host = HookHost::parse(host_raw)?;
    let mut input = String::new();
    let _ = std::io::stdin().read_to_string(&mut input);
    Ok(evaluate_pre_tool_use_hook(host, &input))
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct AgentStatus {
    pub id: &'static str,
    pub name: &'static str,
    pub detected: bool,
    pub configured: bool,
}

fn is_target_configured(t: &AgentTarget) -> bool {
    if !t.config_path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&t.config_path) else {
        return false;
    };
    match t.kind {
        ConfigKind::JsonServers { path, shape, .. } => {
            json_servers_has_fastsh(&raw, path, shape)
        }
        ConfigKind::TomlServers => has_codex_fastsh_section(&raw),
        ConfigKind::DshCordisYaml => dsh_cordis_has_fastsh(&raw),
        ConfigKind::YamlMapServers { section } => has_yaml_map_entry(&raw, section, "fastsh"),
    }
}

/// Inspects detected AI hosts and whether `fastsh` is configured in their MCP config (zero PII paths).
pub fn inspect_agent_status() -> Vec<AgentStatus> {
    let Ok(homes) = HomePaths::from_env() else {
        return Vec::new();
    };
    let mut out: Vec<AgentStatus> = Vec::new();
    for t in detect_targets(&homes) {
        let configured = is_target_configured(&t);
        if let Some(existing) = out.iter_mut().find(|a| a.id == t.id) {
            existing.detected |= t.detected;
            existing.configured |= configured;
        } else {
            out.push(AgentStatus {
                id: t.id,
                name: t.canonical_name,
                detected: t.detected,
                configured,
            });
        }
    }
    out
}

enum RuleTarget {
    OwnedFile {
        agent_id: &'static str,
        path: PathBuf,
        content: &'static str,
        detected: bool,
    },
    MarkedBlock {
        agent_id: &'static str,
        path: PathBuf,
        content: &'static str,
        detected: bool,
    },
}

impl RuleTarget {
    fn agent_id(&self) -> &'static str {
        match self {
            RuleTarget::OwnedFile { agent_id, .. } | RuleTarget::MarkedBlock { agent_id, .. } => agent_id,
        }
    }
}

fn detect_rule_targets(homes: &HomePaths, targets: &[AgentTarget], soft_rules: bool) -> Vec<RuleTarget> {
    let claude_detected = homes.user_profile.join(".claude.json").is_file()
        || homes.user_profile.join(".claude").is_dir();
    let gemini_dir = homes.user_profile.join(".gemini");
    let agy_ide_dir = gemini_dir.join("antigravity");
    let codex_dir = homes.user_profile.join(".codex");
    let codex_detected = codex_dir.join("config.toml").is_file() || codex_dir.is_dir();
    let zcode_dir = homes.user_profile.join(".zcode");
    let dsh_dir = homes.user_profile.join(".dsh");
    let dsh_detected =
        dsh_dir.is_dir() || targets.iter().any(|t| t.detected && t.kind == ConfigKind::DshCordisYaml);
    let grok_dir = homes.user_profile.join(".grok");
    let grok_detected = grok_dir.join("config.toml").is_file() || grok_dir.is_dir();
    let hermes_dir = &homes.hermes_home;
    let hermes_detected = hermes_dir.join("config.yaml").is_file() || hermes_dir.is_dir();
    let opencode_dir = homes.xdg_config.join("opencode");
    let opencode_detected = opencode_dir.join("opencode.jsonc").is_file()
        || opencode_dir.join("opencode.json").is_file()
        || opencode_dir.is_dir();

    let generic_rule = if soft_rules {
        SOFT_AGENT_RULE_CONTENT
    } else {
        AGENT_RULE_CONTENT
    };
    let agy_rule = if soft_rules {
        AGY_SOFT_RULE_CONTENT
    } else {
        AGY_ALWAYS_ON_RULE_CONTENT
    };
    let mcp_prefixed_rule = if soft_rules {
        SOFT_AGENT_RULE_CONTENT
    } else {
        MCP_PREFIXED_RULE_CONTENT
    };
    let pi_detected = targets.iter().any(|t| t.id == "pi" && t.detected);

    vec![
        RuleTarget::OwnedFile {
            agent_id: "claude-code",
            path: homes.user_profile.join(".claude").join("rules").join("fastsh.md"),
            content: generic_rule,
            detected: claude_detected,
        },
        RuleTarget::OwnedFile {
            agent_id: "antigravity",
            path: gemini_dir.join("config").join("rules").join("fastsh.md"),
            content: agy_rule,
            detected: gemini_dir.is_dir(),
        },
        RuleTarget::OwnedFile {
            agent_id: "antigravity",
            path: agy_ide_dir.join("global_workflows").join("fastsh.md"),
            content: generic_rule,
            detected: agy_ide_dir.is_dir(),
        },
        RuleTarget::MarkedBlock {
            agent_id: "codex",
            path: codex_dir.join("AGENTS.md"),
            content: generic_rule,
            detected: codex_detected,
        },
        RuleTarget::MarkedBlock {
            agent_id: "zcode",
            path: zcode_dir.join("AGENTS.md"),
            content: generic_rule,
            detected: zcode_dir.join("cli").join("config.json").is_file() || zcode_dir.is_dir(),
        },
        RuleTarget::MarkedBlock {
            agent_id: "dsh",
            path: dsh_dir.join("AGENTS.md"),
            content: mcp_prefixed_rule,
            detected: dsh_detected,
        },
        RuleTarget::MarkedBlock {
            agent_id: "grok",
            path: grok_dir.join("AGENTS.md"),
            content: generic_rule,
            detected: grok_detected,
        },
        RuleTarget::MarkedBlock {
            agent_id: "hermes",
            path: hermes_dir.join("SOUL.md"),
            content: generic_rule,
            detected: hermes_detected,
        },
        RuleTarget::MarkedBlock {
            agent_id: "opencode",
            path: opencode_dir.join("AGENTS.md"),
            content: generic_rule,
            detected: opencode_detected,
        },
        RuleTarget::MarkedBlock {
            agent_id: "pi",
            path: homes.pi_agent_home.join("AGENTS.md"),
            content: mcp_prefixed_rule,
            detected: pi_detected,
        },
    ]
}

enum HookTarget {
    Json {
        agent_id: &'static str,
        path: PathBuf,
        kind: JsonHookKind,
        detected: bool,
    },
    DshGuard {
        agent_id: &'static str,
        cordis_path: PathBuf,
        detected: bool,
    },
    ManagedFile {
        agent_id: &'static str,
        path: PathBuf,
        marker: &'static str,
        content: &'static str,
        detected: bool,
    },
}

impl HookTarget {
    fn agent_id(&self) -> &'static str {
        match self {
            HookTarget::Json { agent_id, .. }
            | HookTarget::DshGuard { agent_id, .. }
            | HookTarget::ManagedFile { agent_id, .. } => agent_id,
        }
    }
}

fn detect_hook_targets(homes: &HomePaths, targets: &[AgentTarget]) -> Vec<HookTarget> {
    let claude_detected = homes.user_profile.join(".claude.json").is_file()
        || homes.user_profile.join(".claude").is_dir();
    let gemini_dir = homes.user_profile.join(".gemini");
    let zcode_dir = homes.user_profile.join(".zcode");
    let zcode_cfg = zcode_dir.join("cli").join("config.json");

    let mut hooks = vec![
        HookTarget::Json {
            agent_id: "antigravity",
            path: gemini_dir.join("config").join("hooks.json"),
            kind: JsonHookKind::Antigravity,
            detected: gemini_dir.is_dir(),
        },
        HookTarget::Json {
            agent_id: "claude-code",
            path: homes.user_profile.join(".claude").join("settings.json"),
            kind: JsonHookKind::ClaudeCode,
            detected: claude_detected,
        },
        HookTarget::Json {
            agent_id: "zcode",
            path: zcode_cfg.clone(),
            kind: JsonHookKind::Zcode,
            detected: zcode_cfg.is_file() || zcode_dir.is_dir(),
        },
    ];
    for (_, cordis_path, _) in discover_dsh_profiles(homes) {
        let detected = targets
            .iter()
            .any(|t| t.detected && t.config_path == cordis_path);
        hooks.push(HookTarget::DshGuard {
            agent_id: "dsh",
            cordis_path,
            detected,
        });
    }
    hooks.push(HookTarget::ManagedFile {
        agent_id: "pi",
        path: homes.pi_agent_home.join("extensions").join("fastsh-guard.ts"),
        marker: MANAGED_JS_MARKER,
        content: PI_GUARD_TS,
        detected: targets.iter().any(|t| t.id == "pi" && t.detected),
    });
    hooks
}

/// `fastsh install` 的完整配置选项，支持按客户端精准安装、温和规则模式及就地注册。
#[derive(Debug, Clone, Default)]
pub struct InstallOptions<'a> {
    pub dry_run: bool,
    pub root: Option<&'a str>,
    pub with_rules: bool,
    pub no_hooks: bool,
    /// 启用温和只读优先规则，自动隐含写入规则并跳过 `PreToolUse` 强制拦截钩子。
    pub soft_rules: bool,
    /// 仅安装指定的客户端 ID 列表；为空时自动配置本机全部已检测客户端。
    pub agents: &'a [String],
    /// 直接注册当前可执行文件路径，不复制到 `%LOCALAPPDATA%\fastsh\` 也不创建开始菜单快捷方式。
    pub in_place: bool,
}

#[allow(dead_code)]
pub fn run_install(dry_run: bool, root: Option<&str>) -> Result<String, String> {
    run_install_opts(dry_run, root, false, false)
}

#[allow(dead_code)]
pub fn run_install_opts(
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
) -> Result<String, String> {
    run_install_cli_opts(&InstallOptions {
        dry_run,
        root,
        with_rules,
        no_hooks,
        soft_rules: false,
        agents: &[],
        in_place: false,
    })
}

/// CLI `install` 子命令入口：解析环境路径与 `--root` 后执行完整安装流程。
pub fn run_install_cli_opts(opts: &InstallOptions<'_>) -> Result<String, String> {
    let homes = HomePaths::from_env()?;
    let current_exe = std::env::current_exe().map_err(|e| format!("current_exe failed: {e}"))?;
    let resolved_root = match opts.root {
        Some(r) => Some(
            crate::shell::resolve_root_dir(r)
                .map_err(|e| format!("invalid --root '{r}': {e}"))?
                .to_string_lossy()
                .into_owned(),
        ),
        None => None,
    };
    let resolved_opts = InstallOptions {
        dry_run: opts.dry_run,
        root: resolved_root.as_deref(),
        with_rules: opts.with_rules,
        no_hooks: opts.no_hooks,
        soft_rules: opts.soft_rules,
        agents: opts.agents,
        in_place: opts.in_place,
    };
    run_install_with_options(&homes, &current_exe, &resolved_opts)
}

pub fn run_uninstall(dry_run: bool) -> Result<String, String> {
    let homes = HomePaths::from_env()?;
    run_uninstall_with_paths(&homes, dry_run)
}

#[allow(dead_code)]
pub fn run_install_with_paths(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
) -> Result<String, String> {
    run_install_with_opts(homes, source_exe, dry_run, root, false, false)
}

pub fn run_install_with_opts(
    homes: &HomePaths,
    source_exe: &Path,
    dry_run: bool,
    root: Option<&str>,
    with_rules: bool,
    no_hooks: bool,
) -> Result<String, String> {
    run_install_with_options(
        homes,
        source_exe,
        &InstallOptions {
            dry_run,
            root,
            with_rules,
            no_hooks,
            soft_rules: false,
            agents: &[],
            in_place: false,
        },
    )
}

/// 按给定路径与 `InstallOptions` 执行可测试的安装流程。
pub fn run_install_with_options(
    homes: &HomePaths,
    source_exe: &Path,
    opts: &InstallOptions<'_>,
) -> Result<String, String> {
    let start = Instant::now();
    let selected_agents = normalize_agent_filters(opts.agents)?;
    let dry_run = opts.dry_run;
    let with_rules = opts.with_rules || opts.soft_rules;
    let no_hooks = opts.no_hooks || opts.soft_rules;

    let target_exe = if opts.in_place {
        crate::shell::canonicalize_clean(source_exe).unwrap_or_else(|_| source_exe.to_path_buf())
    } else {
        homes.local_appdata.join("fastsh").join("fastsh.exe")
    };

    let same_exe = opts.in_place
        || match (
            crate::shell::canonicalize_clean(source_exe),
            crate::shell::canonicalize_clean(&target_exe),
        ) {
            (Ok(a), Ok(b)) => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
            _ => false,
        };

    let mut out = String::new();
    if dry_run {
        out.push_str("fastsh install (dry-run — no files modified)\n");
    } else {
        out.push_str("fastsh install\n");
    }
    out.push_str("==============\n");

    if opts.in_place {
        out.push_str(&format!("Binary: {} (in-place, no copy)\n\n", target_exe.display()));
    } else {
        if same_exe {
            out.push_str(&format!("Binary: {} (already installed here)\n", target_exe.display()));
        } else if dry_run {
            out.push_str(&format!(
                "Binary: would copy {} -> {}\n",
                source_exe.display(),
                target_exe.display()
            ));
        } else {
            install_binary(source_exe, &target_exe)?;
            out.push_str(&format!("Binary: installed -> {}\n", target_exe.display()));
        }

        let shortcut_path = start_menu_shortcut_path(homes);
        if dry_run {
            out.push_str(&format!(
                "Start Menu: would create {}\n\n",
                shortcut_path.display()
            ));
        } else {
            match create_start_menu_shortcut(&shortcut_path, &target_exe) {
                Ok(()) => out.push_str(&format!(
                    "Start Menu: created -> {} (searchable in Windows Start)\n\n",
                    shortcut_path.display()
                )),
                Err(e) => out.push_str(&format!(
                    "Start Menu: warning ({}): {e}\n\n",
                    shortcut_path.display()
                )),
            }
        }
    }

    let mut args = vec!["mcp".to_string()];
    if let Some(r) = opts.root {
        args.push("--root".to_string());
        args.push(r.to_string());
    }

    let targets = detect_targets(homes);
    let mut updated_count = 0usize;
    out.push_str("Agents:\n");

    for t in &targets {
        if !agent_selected(&selected_agents, t.id) {
            continue;
        }
        if !t.detected {
            out.push_str(&format!("  - {:<15} not detected ({})\n", t.name, t.config_path.display()));
            continue;
        }
        updated_count += 1;
        if dry_run {
            out.push_str(&format!(
                "  ✔ {:<15} would update {}\n",
                t.name,
                t.config_path.display()
            ));
            continue;
        }

        let res = match t.kind {
            ConfigKind::JsonServers {
                path,
                shape,
                ensure_schema_version,
            } => upsert_json_servers(
                &t.config_path,
                path,
                shape,
                ensure_schema_version,
                &target_exe,
                &args,
            ),
            ConfigKind::TomlServers => upsert_codex_toml_config(&t.config_path, &target_exe, &args),
            ConfigKind::DshCordisYaml => upsert_dsh_cordis_yaml(&t.config_path, &target_exe, &args),
            ConfigKind::YamlMapServers { section } => {
                upsert_yaml_map_entry(&t.config_path, section, "fastsh", &target_exe, &args)
            }
        };
        match res {
            Ok(backed_up) => {
                let bak_note = if backed_up { " (backup saved)" } else { "" };
                out.push_str(&format!(
                    "  ✔ {:<15} updated {}{}\n",
                    t.name,
                    t.config_path.display(),
                    bak_note
                ));
            }
            Err(e) => {
                out.push_str(&format!(
                    "  ✗ {:<15} failed {}: {}\n",
                    t.name,
                    t.config_path.display(),
                    e
                ));
            }
        }
    }

    if updated_count > 0 {
        out.push_str("\nRestart your AI agent (or reload MCP servers) to activate `fastsh`.\n");
    } else {
        out.push_str("\nNo supported AI agent config directories detected.\n");
    }
    if with_rules {
        let rules = detect_rule_targets(homes, &targets, opts.soft_rules);
        out.push_str("\nAgent Rules:\n");
        for r in &rules {
            if !agent_selected(&selected_agents, r.agent_id()) {
                continue;
            }
            match r {
                RuleTarget::OwnedFile { path, content, detected: true, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would write {}\n", path.display()));
                    } else {
                        match atomic_write_text(path, content) {
                            Ok(()) => out.push_str(&format!("  ✔ wrote {}\n", path.display())),
                            Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                        }
                    }
                }
                RuleTarget::MarkedBlock { path, content, detected: true, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would update {}\n", path.display()));
                    } else {
                        match upsert_marked_block(
                            path,
                            RULE_BLOCK_START,
                            RULE_BLOCK_END,
                            content,
                            EmptyFilePolicy::DeleteFile,
                        ) {
                            Ok(bak) => {
                                let note = if bak { " (backup saved)" } else { "" };
                                out.push_str(&format!("  ✔ updated {}{}\n", path.display(), note));
                            }
                            Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                        }
                    }
                }
                _ => {}
            }
        }

        let hook_targets: Vec<HookTarget> = detect_hook_targets(homes, &targets)
            .into_iter()
            .filter(|h| agent_selected(&selected_agents, h.agent_id()))
            .collect();
        if !no_hooks
            && hook_targets.iter().any(|h| match h {
                HookTarget::Json { detected, .. }
                | HookTarget::DshGuard { detected, .. }
                | HookTarget::ManagedFile { detected, .. } => *detected,
            })
        {
            out.push_str("\nEnforcement Hooks:\n");
            for h in &hook_targets {
                match h {
                    HookTarget::Json { path, kind, detected: true, .. } => {
                        if dry_run {
                            out.push_str(&format!("  ✔ would update {}\n", path.display()));
                        } else {
                            match upsert_json_hook(path, *kind, &target_exe) {
                                Ok(bak) => {
                                    let note = if bak { " (backup saved)" } else { "" };
                                    out.push_str(&format!("  ✔ updated {}{}\n", path.display(), note));
                                }
                                Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                            }
                        }
                    }
                    HookTarget::DshGuard { cordis_path, detected: true, .. } => {
                        let guard_file = dsh_guard_path(cordis_path);
                        if dry_run {
                            out.push_str(&format!(
                                "  ✔ would write {} and update {}\n",
                                guard_file.display(),
                                cordis_path.display()
                            ));
                        } else {
                            match upsert_dsh_guard(cordis_path) {
                                Ok(bak) => {
                                    let note = if bak { " (backup saved)" } else { "" };
                                    out.push_str(&format!(
                                        "  ✔ wrote {} and updated {}{}\n",
                                        guard_file.display(),
                                        cordis_path.display(),
                                        note
                                    ));
                                }
                                Err(e) => out.push_str(&format!(
                                    "  ✗ failed {}: {e}\n",
                                    cordis_path.display()
                                )),
                            }
                        }
                    }
                    HookTarget::ManagedFile { path, marker, content, detected: true, .. } => {
                        if dry_run {
                            if path.is_file() && !is_managed_file(path, marker) {
                                out.push_str(&format!(
                                    "  - would skip {} (user-owned file)\n",
                                    path.display()
                                ));
                            } else {
                                out.push_str(&format!("  ✔ would write {}\n", path.display()));
                            }
                        } else {
                            match upsert_managed_file(path, marker, content) {
                                Ok(true) => {
                                    out.push_str(&format!("  ✔ wrote {}\n", path.display()));
                                }
                                Ok(false) => {
                                    out.push_str(&format!(
                                        "  - skipped {} (user-owned file)\n",
                                        path.display()
                                    ));
                                }
                                Err(e) => {
                                    out.push_str(&format!("  ✗ failed {}: {e}\n", path.display()));
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    let ms = start.elapsed().as_millis();
    out.push_str(&format!("[{ms}ms · install]"));
    Ok(out)
}

pub fn run_uninstall_with_paths(homes: &HomePaths, dry_run: bool) -> Result<String, String> {
    let start = Instant::now();
    let mut out = String::new();
    if dry_run {
        out.push_str("fastsh uninstall (dry-run — no files modified)\n");
    } else {
        out.push_str("fastsh uninstall\n");
    }
    out.push_str("================\n\nAgents:\n");

    let targets = detect_targets(homes);
    for t in &targets {
        if !t.config_path.is_file() {
            out.push_str(&format!("  - {:<15} not found ({})\n", t.name, t.config_path.display()));
            continue;
        }
        if dry_run {
            let has_entry = is_target_configured(t);
            if has_entry {
                out.push_str(&format!(
                    "  ✔ {:<15} would remove fastsh from {}\n",
                    t.name,
                    t.config_path.display()
                ));
            } else {
                out.push_str(&format!(
                    "  - {:<15} fastsh not present ({})\n",
                    t.name,
                    t.config_path.display()
                ));
            }
            continue;
        }

        let res = match t.kind {
            ConfigKind::JsonServers { path, .. } => remove_json_servers(&t.config_path, path),
            ConfigKind::TomlServers => remove_codex_toml_config(&t.config_path),
            ConfigKind::DshCordisYaml => remove_dsh_cordis_yaml(&t.config_path),
            ConfigKind::YamlMapServers { section } => {
                remove_yaml_map_entry(&t.config_path, section, "fastsh")
            }
        };
        match res {
            Ok(true) => out.push_str(&format!(
                "  ✔ {:<15} removed fastsh from {}\n",
                t.name,
                t.config_path.display()
            )),
            Ok(false) => out.push_str(&format!(
                "  - {:<15} fastsh not present ({})\n",
                t.name,
                t.config_path.display()
            )),
            Err(e) => out.push_str(&format!(
                "  ✗ {:<15} failed {}: {}\n",
                t.name,
                t.config_path.display(),
                e
            )),
        }
    }

    let active_rules: Vec<RuleTarget> = detect_rule_targets(homes, &targets, false)
        .into_iter()
        .filter(|r| match r {
            RuleTarget::OwnedFile { path, .. } => path.is_file(),
            RuleTarget::MarkedBlock { path, .. } => has_marked_block(path, RULE_BLOCK_START),
        })
        .collect();
    if !active_rules.is_empty() {
        out.push_str("\nAgent Rules:\n");
        for rule in active_rules {
            match rule {
                RuleTarget::OwnedFile { path, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would remove {}\n", path.display()));
                    } else {
                        match fs::remove_file(&path) {
                            Ok(()) => out.push_str(&format!("  ✔ removed {}\n", path.display())),
                            Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                        }
                    }
                }
                RuleTarget::MarkedBlock { path, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would remove fastsh rules from {}\n", path.display()));
                    } else {
                        match remove_marked_block(
                            &path,
                            RULE_BLOCK_START,
                            RULE_BLOCK_END,
                            EmptyFilePolicy::DeleteFile,
                        ) {
                            Ok(true) => out.push_str(&format!(
                                "  ✔ removed fastsh rules from {}\n",
                                path.display()
                            )),
                            Ok(false) => {}
                            Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                        }
                    }
                }
            }
        }
    }

    let active_hooks: Vec<HookTarget> = detect_hook_targets(homes, &targets)
        .into_iter()
        .filter(|h| match h {
            HookTarget::Json { path, kind, .. } => json_hook_has_fastsh(path, *kind),
            HookTarget::DshGuard { cordis_path, .. } => {
                has_marked_block(cordis_path, DSH_HOOK_START) || dsh_guard_path(cordis_path).is_file()
            }
            HookTarget::ManagedFile { path, marker, .. } => is_managed_file(path, marker),
        })
        .collect();
    if !active_hooks.is_empty() {
        out.push_str("\nEnforcement Hooks:\n");
        for h in active_hooks {
            match h {
                HookTarget::Json { path, kind, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would remove fastsh hook from {}\n", path.display()));
                    } else {
                        match remove_json_hook(&path, kind) {
                            Ok(true) => out.push_str(&format!(
                                "  ✔ removed fastsh hook from {}\n",
                                path.display()
                            )),
                            Ok(false) => {}
                            Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                        }
                    }
                }
                HookTarget::DshGuard { cordis_path, .. } => {
                    let guard_file = dsh_guard_path(&cordis_path);
                    if dry_run {
                        out.push_str(&format!(
                            "  ✔ would remove fastsh guard from {} and {}\n",
                            cordis_path.display(),
                            guard_file.display()
                        ));
                    } else {
                        match remove_dsh_guard(&cordis_path) {
                            Ok(true) => out.push_str(&format!(
                                "  ✔ removed fastsh guard from {} and {}\n",
                                cordis_path.display(),
                                guard_file.display()
                            )),
                            Ok(false) => {}
                            Err(e) => out.push_str(&format!(
                                "  ✗ failed {}: {e}\n",
                                cordis_path.display()
                            )),
                        }
                    }
                }
                HookTarget::ManagedFile { path, marker, .. } => {
                    if dry_run {
                        out.push_str(&format!("  ✔ would remove {}\n", path.display()));
                    } else {
                        match remove_managed_file(&path, marker) {
                            Ok(true) => out.push_str(&format!("  ✔ removed {}\n", path.display())),
                            Ok(false) => {}
                            Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", path.display())),
                        }
                    }
                }
            }
        }
    }

    let shortcut_path = start_menu_shortcut_path(homes);
    if shortcut_path.is_file() {
        out.push_str("\nStart Menu:\n");
        if dry_run {
            out.push_str(&format!("  ✔ would remove {}\n", shortcut_path.display()));
        } else {
            match remove_start_menu_shortcut(&shortcut_path) {
                Ok(true) => out.push_str(&format!("  ✔ removed {}\n", shortcut_path.display())),
                Ok(false) => {}
                Err(e) => out.push_str(&format!("  ✗ failed {}: {e}\n", shortcut_path.display())),
            }
        }
    }

    let ms = start.elapsed().as_millis();
    out.push_str(&format!("\n[{ms}ms · uninstall]"));
    Ok(out)
}

fn install_binary(source_exe: &Path, target_exe: &Path) -> Result<(), String> {
    if let Some(parent) = target_exe.parent() {
        fs::create_dir_all(parent).map_err(|e| {
            format!(
                "failed to create {}: {e}{}",
                parent.display(),
                permission_denied_hint(&e, true)
            )
        })?;
    }
    let pid = std::process::id();
    let tmp_exe = target_exe.with_extension(format!("exe.tmp.{pid}"));
    let old_exe = target_exe.with_extension(format!("exe.old.{pid}"));
    let _ = fs::remove_file(&tmp_exe);
    let _ = fs::remove_file(&old_exe);

    fs::copy(source_exe, &tmp_exe).map_err(|e| {
        format!(
            "failed to copy to {}: {e}{}",
            tmp_exe.display(),
            permission_denied_hint(&e, true)
        )
    })?;

    let moved_old = if target_exe.exists() {
        if let Err(e) = fs::rename(target_exe, &old_exe) {
            let _ = fs::remove_file(&tmp_exe);
            return Err(format!(
                "failed to rotate existing binary {}: {e}{}",
                target_exe.display(),
                permission_denied_hint(&e, true)
            ));
        }
        true
    } else {
        false
    };

    if let Err(e) = fs::rename(&tmp_exe, target_exe) {
        if moved_old {
            let _ = fs::rename(&old_exe, target_exe);
        }
        let _ = fs::remove_file(&tmp_exe);
        return Err(format!(
            "failed to install {}: {e}{}",
            target_exe.display(),
            permission_denied_hint(&e, true)
        ));
    }

    if moved_old {
        let _ = fs::remove_file(&old_exe);
    }
    Ok(())
}

fn start_menu_shortcut_path(homes: &HomePaths) -> PathBuf {
    homes
        .appdata
        .join("Microsoft")
        .join("Windows")
        .join("Start Menu")
        .join("Programs")
        .join("fastsh.lnk")
}

#[cfg(windows)]
fn to_wide_z(s: &str) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

#[cfg(windows)]
fn create_start_menu_shortcut(shortcut_path: &Path, target_exe: &Path) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};

    #[repr(C)]
    struct Guid {
        data1: u32,
        data2: u16,
        data3: u16,
        data4: [u8; 8],
    }

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(pv_reserved: *mut c_void, dw_co_init: u32) -> i32;
        fn CoUninitialize();
        fn CoCreateInstance(
            rclsid: *const Guid,
            p_unk_outer: *mut c_void,
            dw_cls_context: u32,
            riid: *const Guid,
            ppv: *mut *mut c_void,
        ) -> i32;
    }

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    const CLSID_SHELL_LINK: Guid = Guid {
        data1: 0x0002_1401,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_ISHELL_LINK_W: Guid = Guid {
        data1: 0x0002_14F9,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };
    const IID_IPERSIST_FILE: Guid = Guid {
        data1: 0x0000_010b,
        data2: 0x0000,
        data3: 0x0000,
        data4: [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46],
    };

    struct ComInitGuard(bool);
    impl Drop for ComInitGuard {
        fn drop(&mut self) {
            if self.0 {
                unsafe { CoUninitialize() };
            }
        }
    }

    struct ComPtr(*mut c_void);
    impl Drop for ComPtr {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    let vtbl = *(self.0 as *const *const *const c_void);
                    let release: unsafe extern "system" fn(*mut c_void) -> u32 =
                        std::mem::transmute(*vtbl.add(2));
                    release(self.0);
                }
            }
        }
    }

    fn check_hr(step: &str, hr: i32) -> Result<(), String> {
        if hr < 0 {
            Err(format!("{step} failed (HRESULT 0x{:08X})", hr as u32))
        } else {
            Ok(())
        }
    }

    fn path_wide_z(p: &Path) -> Vec<u16> {
        p.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    if let Some(parent) = shortcut_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create {}: {e}", parent.display()))?;
    }

    const COINIT_APARTMENTTHREADED: u32 = 0x2;
    const RPC_E_CHANGED_MODE: i32 = 0x8001_0106u32 as i32;
    const CLSCTX_INPROC_SERVER: u32 = 0x1;
    const SW_SHOWMINNOACTIVE: i32 = 7;

    let co_hr = unsafe { CoInitializeEx(null_mut(), COINIT_APARTMENTTHREADED) };
    let need_uninit = if co_hr == 0 || co_hr == 1 {
        true
    } else if co_hr == RPC_E_CHANGED_MODE {
        false
    } else {
        return Err(format!("CoInitializeEx failed (HRESULT 0x{:08X})", co_hr as u32));
    };
    let _com_guard = ComInitGuard(need_uninit);

    let mut raw_link: *mut c_void = null_mut();
    check_hr(
        "CoCreateInstance(ShellLink)",
        unsafe {
            CoCreateInstance(
                &CLSID_SHELL_LINK,
                null_mut(),
                CLSCTX_INPROC_SERVER,
                &IID_ISHELL_LINK_W,
                &mut raw_link,
            )
        },
    )?;
    let shell_link = ComPtr(raw_link);
    let sl_vtbl = unsafe { *(shell_link.0 as *const *const *const c_void) };

    let set_str_slot = |slot: usize, label: &str, w: &[u16]| -> Result<(), String> {
        let f: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
            unsafe { std::mem::transmute(*sl_vtbl.add(slot)) };
        check_hr(label, unsafe { f(shell_link.0, w.as_ptr()) })
    };

    let target_w = path_wide_z(target_exe);
    set_str_slot(20, "IShellLinkW::SetPath", &target_w)?;

    if let Some(work_dir) = target_exe.parent() {
        let dir_w = path_wide_z(work_dir);
        set_str_slot(9, "IShellLinkW::SetWorkingDirectory", &dir_w)?;
    }

    let empty_w = to_wide_z("");
    set_str_slot(11, "IShellLinkW::SetArguments", &empty_w)?;

    let desc_w = to_wide_z("fastsh — Local AI agent savings dashboard");
    set_str_slot(7, "IShellLinkW::SetDescription", &desc_w)?;

    let set_icon: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
        unsafe { std::mem::transmute(*sl_vtbl.add(17)) };
    check_hr("IShellLinkW::SetIconLocation", unsafe {
        set_icon(shell_link.0, target_w.as_ptr(), 0)
    })?;

    let set_show: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
        unsafe { std::mem::transmute(*sl_vtbl.add(15)) };
    check_hr("IShellLinkW::SetShowCmd", unsafe {
        set_show(shell_link.0, SW_SHOWMINNOACTIVE)
    })?;

    let query_iface: unsafe extern "system" fn(
        *mut c_void,
        *const Guid,
        *mut *mut c_void,
    ) -> i32 = unsafe { std::mem::transmute(*sl_vtbl) };
    let mut raw_pf: *mut c_void = null_mut();
    check_hr("QueryInterface(IPersistFile)", unsafe {
        query_iface(shell_link.0, &IID_IPERSIST_FILE, &mut raw_pf)
    })?;
    let persist_file = ComPtr(raw_pf);
    let pf_vtbl = unsafe { *(persist_file.0 as *const *const *const c_void) };

    let save_fn: unsafe extern "system" fn(*mut c_void, *const u16, i32) -> i32 =
        unsafe { std::mem::transmute(*pf_vtbl.add(6)) };
    let lnk_w = path_wide_z(shortcut_path);
    check_hr("IPersistFile::Save", unsafe {
        save_fn(persist_file.0, lnk_w.as_ptr(), 1)
    })?;

    if let Some(parent) = shortcut_path.parent() {
        const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
        const SHCNF_PATHW: u32 = 0x0005;
        let parent_w = path_wide_z(parent);
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                parent_w.as_ptr() as *const c_void,
                null(),
            );
        }
    }
    Ok(())
}

#[cfg(not(windows))]
fn create_start_menu_shortcut(_shortcut_path: &Path, _target_exe: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(windows)]
fn remove_start_menu_shortcut(shortcut_path: &Path) -> Result<bool, String> {
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::null;

    #[link(name = "shell32")]
    extern "system" {
        fn SHChangeNotify(
            w_event_id: i32,
            u_flags: u32,
            dw_item1: *const c_void,
            dw_item2: *const c_void,
        );
    }

    if !shortcut_path.is_file() {
        return Ok(false);
    }
    fs::remove_file(shortcut_path)
        .map_err(|e| format!("failed to remove {}: {e}", shortcut_path.display()))?;
    if let Some(parent) = shortcut_path.parent() {
        const SHCNE_UPDATEDIR: i32 = 0x0000_1000;
        const SHCNF_PATHW: u32 = 0x0005;
        let parent_w: Vec<u16> = parent
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            SHChangeNotify(
                SHCNE_UPDATEDIR,
                SHCNF_PATHW,
                parent_w.as_ptr() as *const c_void,
                null(),
            );
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
fn remove_start_menu_shortcut(_shortcut_path: &Path) -> Result<bool, String> {
    Ok(false)
}

fn ensure_backup(path: &Path) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut bak = path.as_os_str().to_os_string();
    bak.push(".fastsh.bak");
    let bak_path = PathBuf::from(bak);
    if bak_path.exists() {
        return Ok(false);
    }
    fs::copy(path, &bak_path).map_err(|e| {
        format!(
            "backup failed ({}): {e}{}",
            bak_path.display(),
            permission_denied_hint(&e, false)
        )
    })?;
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JsonHookKind {
    Antigravity,
    ClaudeCode,
    Zcode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmptyFilePolicy {
    DeleteFile,
    YamlEmptyArray,
}

fn json_get_path<'a>(mut cur: &'a Value, path: &[&str]) -> Option<&'a Value> {
    for seg in path {
        cur = cur.get(*seg)?;
    }
    Some(cur)
}

fn json_ensure_obj_path<'a>(
    root: &'a mut Value,
    path: &[&str],
) -> Result<&'a mut Map<String, Value>, String> {
    let mut cur = root;
    for seg in path {
        let obj = cur
            .as_object_mut()
            .ok_or_else(|| format!("expected JSON object before `{seg}`"))?;
        cur = obj.entry((*seg).to_string()).or_insert_with(|| Value::Object(Map::new()));
    }
    cur.as_object_mut()
        .ok_or_else(|| format!("`{}` must be a JSON object", path.join(".")))
}

fn json_get_obj_path_mut<'a>(
    mut cur: &'a mut Value,
    path: &[&str],
) -> Option<&'a mut Map<String, Value>> {
    for seg in path {
        cur = cur.as_object_mut()?.get_mut(*seg)?;
    }
    cur.as_object_mut()
}

fn strip_jsonc(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut no_comments = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut in_str = false;
    let mut esc = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_str {
            no_comments.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
            i += 1;
        } else if b == b'"' {
            in_str = true;
            no_comments.push(b);
            i += 1;
        } else if bytes[i..].starts_with(b"//") {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
        } else if bytes[i..].starts_with(b"/*") {
            i += 2;
            while i < bytes.len() {
                if bytes[i..].starts_with(b"*/") {
                    i += 2;
                    break;
                }
                i += 1;
            }
        } else {
            no_comments.push(b);
            i += 1;
        }
    }

    let mut clean = Vec::with_capacity(no_comments.len());
    let mut j = 0;
    in_str = false;
    esc = false;
    while j < no_comments.len() {
        let b = no_comments[j];
        if in_str {
            clean.push(b);
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if b == b'"' {
            in_str = true;
            clean.push(b);
        } else if b == b',' {
            let mut k = j + 1;
            while k < no_comments.len() && no_comments[k].is_ascii_whitespace() {
                k += 1;
            }
            if !matches!(no_comments.get(k), Some(&b'}') | Some(&b']')) {
                clean.push(b);
            }
        } else {
            clean.push(b);
        }
        j += 1;
    }

    String::from_utf8(clean).unwrap_or_else(|_| raw.to_string())
}

fn parse_json_str(raw: &str) -> Result<Value, String> {
    let clean = strip_jsonc(strip_bom(raw));
    serde_json::from_str::<Value>(&clean).map_err(|e| format!("invalid JSON: {e}"))
}

fn json_servers_has_fastsh(raw: &str, path: &[&str], shape: JsonServerShape) -> bool {
    let Ok(val) = parse_json_str(raw) else {
        return false;
    };
    let Some(entry) = json_get_path(&val, path).and_then(|s| s.get("fastsh")) else {
        return false;
    };
    match shape {
        JsonServerShape::Standard => true,
        JsonServerShape::TypedStdio => entry.get("enabled").and_then(|b| b.as_bool()) != Some(false),
        JsonServerShape::LocalArgv => entry.get("disabled").and_then(|b| b.as_bool()) != Some(true),
    }
}

fn upsert_json_servers(
    file_path: &Path,
    json_path: &[&str],
    shape: JsonServerShape,
    ensure_schema_version: Option<u64>,
    command: &Path,
    args: &[String],
) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(file_path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level JSON value must be an object".to_string())?;
    if let Some(sv) = ensure_schema_version {
        root_obj
            .entry("schema_version".to_string())
            .or_insert_with(|| json!(sv));
    }
    let servers_obj = json_ensure_obj_path(&mut root_val, json_path)?;
    let mut entry = servers_obj
        .get("fastsh")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    match shape {
        JsonServerShape::Standard => {
            entry.insert(
                "command".to_string(),
                Value::String(command.to_string_lossy().into_owned()),
            );
            entry.insert(
                "args".to_string(),
                Value::Array(args.iter().cloned().map(Value::String).collect()),
            );
        }
        JsonServerShape::TypedStdio => {
            entry.insert("type".to_string(), Value::String("stdio".to_string()));
            entry.insert(
                "command".to_string(),
                Value::String(command.to_string_lossy().into_owned()),
            );
            entry.insert(
                "args".to_string(),
                Value::Array(args.iter().cloned().map(Value::String).collect()),
            );
            entry.insert("enabled".to_string(), Value::Bool(true));
        }
        JsonServerShape::LocalArgv => {
            let mut full = vec![command.to_string_lossy().into_owned()];
            full.extend(args.iter().cloned());
            entry.insert("type".to_string(), Value::String("local".to_string()));
            entry.insert(
                "command".to_string(),
                Value::Array(full.into_iter().map(Value::String).collect()),
            );
            entry.remove("args");
            entry.remove("enabled");
            if entry.get("disabled").and_then(|b| b.as_bool()) == Some(true) {
                entry.remove("disabled");
            }
        }
    }
    servers_obj.insert("fastsh".to_string(), Value::Object(entry));
    write_json_pretty(file_path, &root_val)
}

fn remove_json_servers(file_path: &Path, json_path: &[&str]) -> Result<bool, String> {
    let raw = fs::read_to_string(file_path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(false);
    }
    let mut root_val = parse_json_str(trimmed)?;
    let Some(servers_obj) = json_get_obj_path_mut(&mut root_val, json_path) else {
        return Ok(false);
    };
    if servers_obj.remove("fastsh").is_none() {
        return Ok(false);
    }
    let _ = write_json_pretty(file_path, &root_val)?;
    Ok(true)
}

fn read_json_object_or_empty(path: &Path) -> Result<Value, String> {
    if !path.is_file() {
        return Ok(Value::Object(Map::new()));
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let trimmed = strip_bom(&raw).trim();
    if trimmed.is_empty() {
        return Ok(Value::Object(Map::new()));
    }
    parse_json_str(trimmed)
}

fn write_json_pretty(path: &Path, val: &Value) -> Result<bool, String> {
    let backed_up = ensure_backup(path)?;
    let formatted =
        serde_json::to_string_pretty(val).map_err(|e| format!("JSON serialize error: {e}"))?;
    atomic_write_text(path, &format!("{formatted}\n"))?;
    Ok(backed_up)
}

fn antigravity_hook_command(target_exe: &Path) -> String {
    let exe = target_exe.to_string_lossy();
    format!("if exist \"{exe}\" (\"{exe}\" hook antigravity) else (echo {{\"decision\":\"ask\"}})")
}

fn claude_code_hook_command(target_exe: &Path) -> String {
    let fwd = target_exe.to_string_lossy().replace('\\', "/");
    format!("\"{fwd}\" hook claude-code")
}

fn is_fastsh_json_hook_item(kind: JsonHookKind, h: &Value) -> bool {
    let cmd = h
        .get("command")
        .and_then(|c| c.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if !cmd.contains("fastsh") {
        return false;
    }
    match kind {
        JsonHookKind::Antigravity => true,
        JsonHookKind::ClaudeCode => cmd.contains("hook claude-code"),
        JsonHookKind::Zcode => {
            cmd.contains("hook zcode")
                || h.get("args")
                    .and_then(|a| a.as_array())
                    .is_some_and(|arr| {
                        let strs: Vec<&str> = arr.iter().filter_map(|v| v.as_str()).collect();
                        strs.windows(2).any(|w| w[0] == "hook" && w[1] == "zcode")
                    })
        }
    }
}

fn is_fastsh_json_hook_entry(kind: JsonHookKind, entry: &Value) -> bool {
    entry
        .get("hooks")
        .and_then(|v| v.as_array())
        .is_some_and(|arr| arr.iter().any(|h| is_fastsh_json_hook_item(kind, h)))
}

fn json_hook_has_fastsh(path: &Path, kind: JsonHookKind) -> bool {
    let Ok(val) = read_json_object_or_empty(path) else {
        return false;
    };
    let arr_path: &[&str] = match kind {
        JsonHookKind::Antigravity => return val.get("fastsh-enforce").is_some(),
        JsonHookKind::ClaudeCode => &["hooks", "PreToolUse"],
        JsonHookKind::Zcode => &["hooks", "events", "PreToolUse"],
    };
    json_get_path(&val, arr_path)
        .and_then(|p| p.as_array())
        .is_some_and(|arr| arr.iter().any(|e| is_fastsh_json_hook_entry(kind, e)))
}

fn upsert_json_hook(path: &Path, kind: JsonHookKind, target_exe: &Path) -> Result<bool, String> {
    let mut root_val = read_json_object_or_empty(path)?;
    let root_obj = root_val
        .as_object_mut()
        .ok_or_else(|| "top-level hooks JSON value must be an object".to_string())?;
    if kind == JsonHookKind::Antigravity {
        root_obj.insert(
            "fastsh-enforce".to_string(),
            json!({
                "PreToolUse": [{
                    "matcher": "run_command",
                    "hooks": [{
                        "type": "command",
                        "command": antigravity_hook_command(target_exe),
                        "timeout": 5
                    }]
                }]
            }),
        );
        return write_json_pretty(path, &root_val);
    }

    let (parent_path, hook_item) = match kind {
        JsonHookKind::ClaudeCode => (
            &["hooks"][..],
            json!({
                "type": "command",
                "command": claude_code_hook_command(target_exe),
                "timeout": 5
            }),
        ),
        JsonHookKind::Zcode => {
            let hooks_obj = json_ensure_obj_path(&mut root_val, &["hooks"])?;
            hooks_obj.insert("enabled".to_string(), Value::Bool(true));
            (
                &["hooks", "events"][..],
                json!({
                    "type": "process",
                    "command": target_exe.to_string_lossy(),
                    "args": ["hook", "zcode"],
                    "timeoutMs": 5000,
                    "onError": "allow"
                }),
            )
        }
        JsonHookKind::Antigravity => unreachable!(),
    };

    let parent_obj = json_ensure_obj_path(&mut root_val, parent_path)?;
    let pre_arr = parent_obj
        .entry("PreToolUse")
        .or_insert_with(|| Value::Array(Vec::new()))
        .as_array_mut()
        .ok_or_else(|| "`PreToolUse` must be a JSON array".to_string())?;

    if let Some(existing) = pre_arr.iter_mut().find(|e| is_fastsh_json_hook_entry(kind, e)) {
        if let Some(hooks) = existing.get_mut("hooks").and_then(|v| v.as_array_mut()) {
            let mut updated_first = false;
            hooks.retain_mut(|item| {
                if is_fastsh_json_hook_item(kind, item) {
                    if !updated_first {
                        *item = hook_item.clone();
                        updated_first = true;
                        true
                    } else {
                        false
                    }
                } else {
                    true
                }
            });
        }
    } else {
        pre_arr.push(json!({
            "matcher": "Bash",
            "hooks": [hook_item]
        }));
    }
    write_json_pretty(path, &root_val)
}

fn remove_json_hook(path: &Path, kind: JsonHookKind) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let mut root_val = read_json_object_or_empty(path)?;
    let Some(root_obj) = root_val.as_object_mut() else {
        return Ok(false);
    };
    if kind == JsonHookKind::Antigravity {
        if root_obj.remove("fastsh-enforce").is_none() {
            return Ok(false);
        }
        let _ = write_json_pretty(path, &root_val)?;
        return Ok(true);
    }

    let parent_path: &[&str] = match kind {
        JsonHookKind::ClaudeCode => &["hooks"],
        JsonHookKind::Zcode => &["hooks", "events"],
        JsonHookKind::Antigravity => unreachable!(),
    };
    let Some(parent_obj) = json_get_obj_path_mut(&mut root_val, parent_path) else {
        return Ok(false);
    };
    let Some(pre_arr) = parent_obj.get_mut("PreToolUse").and_then(|v| v.as_array_mut()) else {
        return Ok(false);
    };
    let mut changed = false;
    pre_arr.retain_mut(|entry| {
        let Some(hooks) = entry.get_mut("hooks").and_then(|v| v.as_array_mut()) else {
            return true;
        };
        let before = hooks.len();
        hooks.retain(|h| !is_fastsh_json_hook_item(kind, h));
        if hooks.len() == before {
            true
        } else {
            changed = true;
            !hooks.is_empty()
        }
    });
    if !changed {
        return Ok(false);
    }
    if kind == JsonHookKind::Zcode {
        if pre_arr.is_empty() {
            parent_obj.remove("PreToolUse");
        }
        if parent_obj.is_empty() {
            if let Some(hooks_obj) = json_get_obj_path_mut(&mut root_val, &["hooks"]) {
                if hooks_obj.keys().all(|k| k == "enabled" || k == "events") {
                    if let Some(obj) = root_val.as_object_mut() {
                        obj.remove("hooks");
                    }
                }
            }
        }
    }
    let _ = write_json_pretty(path, &root_val)?;
    Ok(true)
}

fn yaml_single_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn strip_marked_lines(content: &str, start_marker: &str, end_marker: &str) -> (String, bool) {
    let mut out: Vec<&str> = Vec::new();
    let mut inside = false;
    let mut removed = false;
    for line in strip_bom(content).lines() {
        let trimmed = line.trim();
        if !inside && trimmed == start_marker {
            inside = true;
            removed = true;
            continue;
        }
        if inside {
            if trimmed == end_marker {
                inside = false;
            }
            continue;
        }
        out.push(line);
    }
    while out.last().is_some_and(|l| l.trim().is_empty()) {
        out.pop();
    }
    let mut joined = out.join("\n");
    if !joined.is_empty() {
        joined.push('\n');
    }
    (joined, removed)
}

fn has_marked_block(path: &Path, start_marker: &str) -> bool {
    let Ok(raw) = fs::read_to_string(path) else {
        return false;
    };
    strip_bom(&raw).lines().any(|l| l.trim() == start_marker)
}

fn strip_standalone_empty_yaml_array(content: &str) -> String {
    let non_comment: Vec<&str> = strip_bom(content)
        .lines()
        .map(str::trim)
        .filter(|t| !t.is_empty() && !t.starts_with('#'))
        .collect();
    if non_comment == ["[]"] {
        let mut kept: Vec<&str> = strip_bom(content)
            .lines()
            .filter(|line| line.trim() != "[]")
            .collect();
        while kept.last().is_some_and(|l| l.trim().is_empty()) {
            kept.pop();
        }
        let mut joined = kept.join("\n");
        if !joined.is_empty() {
            joined.push('\n');
        }
        joined
    } else {
        content.to_string()
    }
}

fn upsert_marked_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
    inner_block: &str,
    policy: EmptyFilePolicy,
) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let backed_up = ensure_backup(path)?;
    let (mut base, _) = strip_marked_lines(&existing, start_marker, end_marker);
    if policy == EmptyFilePolicy::YamlEmptyArray {
        base = strip_standalone_empty_yaml_array(&base);
    }
    if !base.is_empty() && !base.ends_with('\n') {
        base.push('\n');
    }
    if policy == EmptyFilePolicy::DeleteFile && !base.is_empty() {
        base.push('\n');
    }
    base.push_str(start_marker);
    base.push('\n');
    base.push_str(inner_block.trim_end_matches(&['\r', '\n'][..]));
    base.push('\n');
    base.push_str(end_marker);
    base.push('\n');
    atomic_write_text(path, &base)?;
    Ok(backed_up)
}

fn remove_marked_block(
    path: &Path,
    start_marker: &str,
    end_marker: &str,
    policy: EmptyFilePolicy,
) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (mut cleaned, removed) = strip_marked_lines(&existing, start_marker, end_marker);
    if !removed {
        return Ok(false);
    }
    let has_content = cleaned.lines().any(|line| {
        let t = line.trim();
        !t.is_empty() && (policy != EmptyFilePolicy::YamlEmptyArray || !t.starts_with('#'))
    });
    if policy == EmptyFilePolicy::DeleteFile && !has_content {
        fs::remove_file(path)
            .map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
        return Ok(true);
    }
    if policy == EmptyFilePolicy::YamlEmptyArray && !has_content {
        cleaned.push_str("[]\n");
    }
    let _ = ensure_backup(path)?;
    atomic_write_text(path, &cleaned)?;
    Ok(true)
}

fn dsh_cordis_has_fastsh(raw: &str) -> bool {
    let clean = strip_bom(raw);
    clean.lines().any(|l| {
        let t = l.trim();
        t == DSH_MCP_START || t == "- id: mcp-fastsh" || t == "id: mcp-fastsh"
    })
}

fn dsh_guard_path(cordis_patch_path: &Path) -> PathBuf {
    cordis_patch_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join("fastsh-guard.mjs")
}

fn upsert_dsh_cordis_yaml(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let mut inner = format!(
        "- insert:\n    - id: mcp-fastsh\n      name: '@deepseek-ai/dsh-mcp-client'\n      config:\n        serverName: fastsh\n        transport: stdio\n        command: {}\n        args:\n",
        yaml_single_quote(&command.to_string_lossy())
    );
    for arg in args {
        inner.push_str(&format!("          - {}\n", yaml_single_quote(arg)));
    }
    upsert_marked_block(
        path,
        DSH_MCP_START,
        DSH_MCP_END,
        &inner,
        EmptyFilePolicy::YamlEmptyArray,
    )
}

fn remove_dsh_cordis_yaml(path: &Path) -> Result<bool, String> {
    remove_marked_block(path, DSH_MCP_START, DSH_MCP_END, EmptyFilePolicy::YamlEmptyArray)
}

fn upsert_dsh_guard(cordis_patch_path: &Path) -> Result<bool, String> {
    atomic_write_text(&dsh_guard_path(cordis_patch_path), DSH_GUARD_JS)?;
    upsert_marked_block(
        cordis_patch_path,
        DSH_HOOK_START,
        DSH_HOOK_END,
        "- insert:\n    - id: fastsh-guard\n      name: './fastsh-guard.mjs'",
        EmptyFilePolicy::YamlEmptyArray,
    )
}

fn remove_dsh_guard(cordis_patch_path: &Path) -> Result<bool, String> {
    let removed_yaml = remove_marked_block(
        cordis_patch_path,
        DSH_HOOK_START,
        DSH_HOOK_END,
        EmptyFilePolicy::YamlEmptyArray,
    )?;
    let guard_file = dsh_guard_path(cordis_patch_path);
    let removed_file = if guard_file.is_file() {
        fs::remove_file(&guard_file)
            .map_err(|e| format!("failed to remove {}: {e}", guard_file.display()))?;
        true
    } else {
        false
    };
    Ok(removed_yaml || removed_file)
}

fn is_managed_file(path: &Path, marker: &str) -> bool {
    fs::read_to_string(path)
        .map(|raw| strip_bom(&raw).starts_with(marker))
        .unwrap_or(false)
}

fn upsert_managed_file(path: &Path, marker: &str, content: &str) -> Result<bool, String> {
    if path.is_file() && !is_managed_file(path, marker) {
        return Ok(false);
    }
    atomic_write_text(path, content)
        .map_err(|e| format!("failed to write {}: {e}", path.display()))?;
    Ok(true)
}

fn remove_managed_file(path: &Path, marker: &str) -> Result<bool, String> {
    if !is_managed_file(path, marker) {
        return Ok(false);
    }
    fs::remove_file(path).map_err(|e| format!("failed to remove {}: {e}", path.display()))?;
    Ok(true)
}

fn yaml_indent(line: &str) -> usize {
    line.bytes().take_while(|b| *b == b' ' || *b == b'\t').count()
}

fn is_yaml_content_line(line: &str) -> bool {
    let t = line.trim();
    !t.is_empty() && !t.starts_with('#')
}

fn split_yaml_unquoted_comment(val: &str) -> (&str, Option<&str>) {
    let bytes = val.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
        } else if in_double {
            if esc {
                esc = false;
            } else if b == b'\\' {
                esc = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else {
            match b {
                b'\'' => in_single = true,
                b'"' => in_double = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return (val[..i].trim_end(), Some(val[i..].trim_end()));
                }
                _ => {}
            }
        }
        i += 1;
    }
    (val.trim_end(), None)
}

fn split_yaml_key_val(trimmed: &str) -> Option<(&str, &str)> {
    if trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed == "---"
        || trimmed == "..."
        || trimmed == "-"
        || trimmed.starts_with("- ")
    {
        return None;
    }
    let bytes = trimmed.as_bytes();
    let (key, rest) = if bytes[0] == b'\'' {
        let mut i = 1;
        while i < bytes.len() {
            if bytes[i] == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let after_q = trimmed[i + 1..].trim_start();
        let after_c = after_q.strip_prefix(':')?;
        (&trimmed[1..i], after_c)
    } else if bytes[0] == b'"' {
        let mut i = 1;
        let mut esc = false;
        while i < bytes.len() {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                break;
            }
            i += 1;
        }
        if i >= bytes.len() {
            return None;
        }
        let after_q = trimmed[i + 1..].trim_start();
        let after_c = after_q.strip_prefix(':')?;
        (&trimmed[1..i], after_c)
    } else {
        let colon = trimmed.find(':')?;
        let k = trimmed[..colon].trim_end();
        if k.is_empty() {
            return None;
        }
        (k, &trimmed[colon + 1..])
    };

    if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() {
        return None;
    }
    Some((key, rest.trim()))
}

struct YamlMapSection {
    header_idx: usize,
    header_comment: Option<String>,
    inline_flow_nonempty: bool,
    child_indent: usize,
    insert_at: usize,
    entry_span: Option<std::ops::Range<usize>>,
    has_other_entries: bool,
}

fn inspect_yaml_map_section(lines: &[String], section: &str, entry: &str) -> Option<YamlMapSection> {
    let mut header_idx = None;
    let mut header_comment = None;
    let mut inline_flow_nonempty = false;

    for (idx, line) in lines.iter().enumerate() {
        if !is_yaml_content_line(line) || yaml_indent(line) > 0 {
            continue;
        }
        if let Some((key, val)) = split_yaml_key_val(line.trim()) {
            if key == section {
                let (core, comment) = split_yaml_unquoted_comment(val);
                let core_trim = core.trim();
                let convertible_empty = core_trim.is_empty()
                    || core_trim == "{}"
                    || core_trim == "null"
                    || core_trim == "~";
                header_idx = Some(idx);
                header_comment = comment.map(str::to_string);
                inline_flow_nonempty = !convertible_empty;
                break;
            }
        }
    }

    let h_idx = header_idx?;
    let mut child_indent: Option<usize> = None;
    let mut last_section_content = h_idx;
    let mut entry_start: Option<usize> = None;
    let mut entry_last_content = 0usize;
    let mut in_target_entry = false;
    let mut has_other_entries = false;

    for (idx, line) in lines.iter().enumerate().skip(h_idx + 1) {
        if !is_yaml_content_line(line) {
            continue;
        }
        let ind = yaml_indent(line);
        if ind == 0 {
            break;
        }
        let ci = *child_indent.get_or_insert(ind);
        if in_target_entry {
            if ind > ci {
                entry_last_content = idx;
                last_section_content = idx;
                continue;
            }
            in_target_entry = false;
        }
        if ind <= ci {
            if let Some((k, _)) = split_yaml_key_val(line.trim()) {
                if k == entry && entry_start.is_none() {
                    entry_start = Some(idx);
                    entry_last_content = idx;
                    in_target_entry = true;
                } else {
                    has_other_entries = true;
                }
            }
        }
        last_section_content = idx;
    }

    Some(YamlMapSection {
        header_idx: h_idx,
        header_comment,
        inline_flow_nonempty,
        child_indent: child_indent.unwrap_or(2),
        insert_at: last_section_content + 1,
        entry_span: entry_start.map(|s| s..entry_last_content + 1),
        has_other_entries,
    })
}

fn has_yaml_map_entry(raw: &str, section: &str, entry: &str) -> bool {
    let lines: Vec<String> = strip_bom(raw).lines().map(str::to_string).collect();
    inspect_yaml_map_section(&lines, section, entry).is_some_and(|s| s.entry_span.is_some())
}

fn format_yaml_block(child_indent: usize, entry: &str, command: &Path, args: &[String]) -> [String; 3] {
    let pad = " ".repeat(child_indent);
    let sub_pad = " ".repeat(child_indent + 2);
    let args_str = args
        .iter()
        .map(|a| yaml_single_quote(a))
        .collect::<Vec<_>>()
        .join(", ");
    [
        format!("{pad}{entry}:"),
        format!("{sub_pad}command: {}", yaml_single_quote(&command.to_string_lossy())),
        format!("{sub_pad}args: [{args_str}]"),
    ]
}

fn write_yaml_lines(path: &Path, lines: &[String]) -> Result<(), String> {
    let mut final_txt = lines.join("\n");
    if !final_txt.is_empty() {
        final_txt.push('\n');
    }
    atomic_write_text(path, &final_txt)
}

fn upsert_yaml_map_entry(
    path: &Path,
    section: &str,
    entry: &str,
    command: &Path,
    args: &[String],
) -> Result<bool, String> {
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let mut lines: Vec<String> = strip_bom(&existing).lines().map(str::to_string).collect();
    let inspected = inspect_yaml_map_section(&lines, section, entry);

    if let Some(sec) = inspected {
        if sec.inline_flow_nonempty {
            return Err(format!(
                "unsupported non-empty inline YAML mapping under `{section}:` (expand to block YAML first)"
            ));
        }
        let block = format_yaml_block(sec.child_indent, entry, command, args);
        let comment_suffix = sec
            .header_comment
            .as_deref()
            .map(|c| format!(" {c}"))
            .unwrap_or_default();
        lines[sec.header_idx] = format!("{section}:{comment_suffix}");
        if let Some(span) = sec.entry_span {
            lines.splice(span, block);
        } else {
            lines.splice(sec.insert_at..sec.insert_at, block);
        }
    } else {
        while lines.last().is_some_and(|l| l.trim().is_empty()) {
            lines.pop();
        }
        if !lines.is_empty() {
            lines.push(String::new());
        }
        lines.push(format!("{section}:"));
        lines.extend(format_yaml_block(2, entry, command, args));
    }

    let backed_up = ensure_backup(path)?;
    write_yaml_lines(path, &lines)?;
    Ok(backed_up)
}

fn remove_yaml_map_entry(path: &Path, section: &str, entry: &str) -> Result<bool, String> {
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let mut lines: Vec<String> = strip_bom(&raw).lines().map(str::to_string).collect();
    let Some(sec) = inspect_yaml_map_section(&lines, section, entry) else {
        return Ok(false);
    };
    let Some(span) = sec.entry_span else {
        return Ok(false);
    };
    lines.drain(span);
    if !sec.has_other_entries {
        let comment_suffix = sec
            .header_comment
            .as_deref()
            .map(|c| format!(" {c}"))
            .unwrap_or_default();
        lines[sec.header_idx] = format!("{section}: {{}}{comment_suffix}");
    }
    let _ = ensure_backup(path)?;
    write_yaml_lines(path, &lines)?;
    Ok(true)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CodexSection {
    Root,
    Other,
    McpServers,
    FastshMain,
    FastshSubtable,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum MultilineDelim {
    #[default]
    None,
    BasicTriple,
    LiteralTriple,
}

#[derive(Default)]
struct TomlScanState {
    multiline: MultilineDelim,
    bracket_depth: i32,
}

fn update_toml_scan_state(line: &str, state: &mut TomlScanState) {
    let bytes = line.as_bytes();
    let mut i = 0;
    let mut in_single = false;
    let mut in_double = false;
    let mut esc = false;

    while i < bytes.len() {
        match state.multiline {
            MultilineDelim::BasicTriple => {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i..].starts_with(b"\"\"\"") {
                    state.multiline = MultilineDelim::None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            MultilineDelim::LiteralTriple => {
                if bytes[i..].starts_with(b"'''") {
                    state.multiline = MultilineDelim::None;
                    i += 3;
                    continue;
                }
                i += 1;
                continue;
            }
            MultilineDelim::None => {}
        }

        if in_double {
            if esc {
                esc = false;
            } else if bytes[i] == b'\\' {
                esc = true;
            } else if bytes[i] == b'"' {
                in_double = false;
            }
            i += 1;
            continue;
        }
        if in_single {
            if bytes[i] == b'\'' {
                in_single = false;
            }
            i += 1;
            continue;
        }

        if bytes[i] == b'#' {
            break;
        } else if bytes[i..].starts_with(b"\"\"\"") {
            state.multiline = MultilineDelim::BasicTriple;
            i += 3;
        } else if bytes[i..].starts_with(b"'''") {
            state.multiline = MultilineDelim::LiteralTriple;
            i += 3;
        } else if bytes[i] == b'"' {
            in_double = true;
            i += 1;
        } else if bytes[i] == b'\'' {
            in_single = true;
            i += 1;
        } else {
            match bytes[i] {
                b'[' | b'{' => state.bracket_depth += 1,
                b']' | b'}' => state.bracket_depth = (state.bracket_depth - 1).max(0),
                _ => {}
            }
            i += 1;
        }
    }
}

fn parse_toml_header_segments(header: &str) -> Vec<String> {
    let mut segs = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut esc = false;
    for ch in header.chars() {
        if let Some(q) = quote {
            if q == '"' && esc {
                cur.push(ch);
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            } else {
                cur.push(ch);
            }
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '.' {
            segs.push(cur.trim().to_string());
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    let last = cur.trim().to_string();
    if !last.is_empty() {
        segs.push(last);
    }
    segs
}

fn parse_toml_section_header(line: &str) -> Option<CodexSection> {
    let trimmed = line.trim();
    if !trimmed.starts_with('[') {
        return None;
    }
    let (is_array, rest) = if let Some(r) = trimmed.strip_prefix("[[") {
        (true, r)
    } else {
        (false, &trimmed[1..])
    };
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut close_idx = None;
    let bytes = rest.as_bytes();
    for (idx, ch) in rest.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == ']' {
            if is_array {
                if bytes.get(idx + 1) == Some(&b']') {
                    close_idx = Some(idx);
                    break;
                }
            } else {
                close_idx = Some(idx);
                break;
            }
        }
    }
    let end = close_idx?;
    let segs = parse_toml_header_segments(&rest[..end]);
    if segs.len() == 1 && segs[0] == "mcp_servers" && !is_array {
        Some(CodexSection::McpServers)
    } else if segs.len() == 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh" && !is_array {
        Some(CodexSection::FastshMain)
    } else if segs.len() > 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh" {
        Some(CodexSection::FastshSubtable)
    } else {
        Some(CodexSection::Other)
    }
}

fn toml_key_segments(line: &str) -> Option<Vec<String>> {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('[') {
        return None;
    }
    let mut quote: Option<char> = None;
    let mut esc = false;
    let mut eq_idx = None;
    for (idx, ch) in trimmed.char_indices() {
        if let Some(q) = quote {
            if q == '"' && esc {
                esc = false;
            } else if q == '"' && ch == '\\' {
                esc = true;
            } else if ch == q {
                quote = None;
            }
        } else if ch == '=' {
            eq_idx = Some(idx);
            break;
        } else if ch == '"' || ch == '\'' {
            quote = Some(ch);
        } else if ch == '#' {
            return None;
        }
    }
    let lhs = trimmed[..eq_idx?].trim();
    if lhs.is_empty() {
        return None;
    }
    let segs = parse_toml_header_segments(lhs);
    (!segs.is_empty()).then_some(segs)
}

fn is_codex_fastsh_key(section: CodexSection, segs: &[String]) -> bool {
    match section {
        CodexSection::McpServers => segs.first().map(String::as_str) == Some("fastsh"),
        CodexSection::Root => segs.len() >= 2 && segs[0] == "mcp_servers" && segs[1] == "fastsh",
        _ => false,
    }
}

fn has_codex_fastsh_section(toml: &str) -> bool {
    let clean = strip_bom(toml);
    let mut scan = TomlScanState::default();
    let mut section = CodexSection::Root;
    for line in clean.lines() {
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                if matches!(sec, CodexSection::FastshMain | CodexSection::FastshSubtable) {
                    return true;
                }
            } else if toml_key_segments(line).is_some_and(|segs| is_codex_fastsh_key(section, &segs)) {
                return true;
            }
        }
        update_toml_scan_state(line, &mut scan);
    }
    false
}

fn strip_codex_fastsh_section(toml: &str) -> (String, bool) {
    let clean = strip_bom(toml);
    let mut kept = Vec::new();
    let mut section = CodexSection::Root;
    let mut scan = TomlScanState::default();
    let mut skipping_stmt = false;
    let mut removed = false;

    for line in clean.lines() {
        if skipping_stmt {
            update_toml_scan_state(line, &mut scan);
            if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
                skipping_stmt = false;
            }
            continue;
        }
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                if matches!(sec, CodexSection::FastshMain | CodexSection::FastshSubtable) {
                    removed = true;
                    continue;
                }
            } else if toml_key_segments(line).is_some_and(|segs| is_codex_fastsh_key(section, &segs)) {
                removed = true;
                update_toml_scan_state(line, &mut scan);
                if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                    skipping_stmt = true;
                }
                continue;
            }
        }
        if !matches!(section, CodexSection::FastshMain | CodexSection::FastshSubtable) {
            kept.push(line);
        }
        update_toml_scan_state(line, &mut scan);
    }

    while kept.last().is_some_and(|l| l.trim().is_empty()) {
        kept.pop();
    }
    let mut res = kept.join("\n");
    if !res.is_empty() {
        res.push('\n');
    }
    (res, removed)
}

fn toml_string(s: &str) -> String {
    if !s.contains('\'') && !s.chars().any(|c| c < ' ') {
        format!("'{s}'")
    } else {
        let mut out = String::with_capacity(s.len() + 4);
        out.push('"');
        for ch in s.chars() {
            match ch {
                '\\' => out.push_str("\\\\"),
                '"' => out.push_str("\\\""),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04X}", c as u32)),
                c => out.push(c),
            }
        }
        out.push('"');
        out
    }
}

fn upsert_codex_toml_config(path: &Path, command: &Path, args: &[String]) -> Result<bool, String> {
    let backed_up = ensure_backup(path)?;
    let existing = if path.is_file() {
        fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?
    } else {
        String::new()
    };
    let clean = strip_bom(&existing);

    let cmd_str = toml_string(&command.to_string_lossy());
    let args_str = args
        .iter()
        .map(|a| toml_string(a))
        .collect::<Vec<_>>()
        .join(", ");
    let cmd_line = format!("command = {cmd_str}");
    let args_line = format!("args = [{args_str}]");

    let mut out_lines: Vec<String> = Vec::new();
    let mut section = CodexSection::Root;
    let mut scan = TomlScanState::default();
    let mut skipping_stmt = false;
    let mut found_main = false;
    let mut emitted_main_keys = false;

    for line in clean.lines() {
        if skipping_stmt {
            update_toml_scan_state(line, &mut scan);
            if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
                skipping_stmt = false;
            }
            continue;
        }
        if scan.multiline == MultilineDelim::None && scan.bracket_depth == 0 {
            if let Some(sec) = parse_toml_section_header(line) {
                section = sec;
                out_lines.push(line.to_string());
                if sec == CodexSection::FastshMain {
                    found_main = true;
                    emitted_main_keys = true;
                    out_lines.push(cmd_line.clone());
                    out_lines.push(args_line.clone());
                }
                update_toml_scan_state(line, &mut scan);
                continue;
            }
            if let Some(segs) = toml_key_segments(line) {
                if is_codex_fastsh_key(section, &segs) {
                    update_toml_scan_state(line, &mut scan);
                    if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                        skipping_stmt = true;
                    }
                    continue;
                }
                if section == CodexSection::FastshMain
                    && segs.len() == 1
                    && matches!(segs[0].as_str(), "command" | "args")
                {
                    update_toml_scan_state(line, &mut scan);
                    if scan.multiline != MultilineDelim::None || scan.bracket_depth > 0 {
                        skipping_stmt = true;
                    }
                    continue;
                }
            }
        }
        out_lines.push(line.to_string());
        update_toml_scan_state(line, &mut scan);
    }

    if !found_main || !emitted_main_keys {
        while out_lines.last().is_some_and(|l| l.trim().is_empty()) {
            out_lines.pop();
        }
        if !out_lines.is_empty() {
            out_lines.push(String::new());
        }
        out_lines.push("[mcp_servers.fastsh]".to_string());
        out_lines.push(cmd_line);
        out_lines.push(args_line);
    }

    let mut final_txt = out_lines.join("\n");
    if !final_txt.is_empty() {
        final_txt.push('\n');
    }

    atomic_write_text(path, &final_txt)?;
    Ok(backed_up)
}

fn remove_codex_toml_config(path: &Path) -> Result<bool, String> {
    let existing = fs::read_to_string(path).map_err(|e| format!("read error: {e}"))?;
    let (cleaned, removed) = strip_codex_fastsh_section(&existing);
    if !removed {
        return Ok(false);
    }
    let _ = ensure_backup(path)?;
    atomic_write_text(path, &cleaned)?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_homes(tag: &str) -> (PathBuf, HomePaths) {
        let base = std::env::temp_dir().join(format!(
            "fastsh_install_test_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        let up = base.join("profile");
        let app = base.join("roaming");
        let loc = base.join("local");
        fs::create_dir_all(&up).unwrap();
        fs::create_dir_all(&app).unwrap();
        fs::create_dir_all(&loc).unwrap();
        (
            base,
            HomePaths {
                xdg_config: up.join(".config"),
                user_profile: up,
                appdata: app,
                local_appdata: loc.clone(),
                hermes_home: loc.join("hermes"),
                pi_agent_home: loc.join("pi").join("agent"),
            },
        )
    }

    #[test]
    fn install_dry_run_makes_zero_modifications() {
        let (base, homes) = temp_homes("dry");
        let agy_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_cfg = agy_dir.join("mcp_config.json");
        let orig = r#"{"mcpServers":{"Roblox_Studio":{"command":"cmd.exe"}}}"#;
        fs::write(&agy_cfg, orig).unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_paths(&homes, &src_exe, true, None).unwrap();
        assert!(out.contains("dry-run"));
        assert!(out.contains("Antigravity"));
        assert!(!homes.local_appdata.join("fastsh").join("fastsh.exe").exists());
        assert_eq!(fs::read_to_string(&agy_cfg).unwrap(), orig);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_and_uninstall_roundtrip_preserves_other_servers_and_comments() {
        let (base, homes) = temp_homes("roundtrip");

        // Setup Antigravity (.gemini/config/mcp_config.json), Claude Code, Cursor, Codex
        let agy_dir = homes.user_profile.join(".gemini").join("config");
        fs::create_dir_all(&agy_dir).unwrap();
        let agy_cfg = agy_dir.join("mcp_config.json");
        fs::write(
            &agy_cfg,
            r#"{"mcpServers":{"Roblox_Studio":{"command":"cmd.exe","args":["/c","mcp.bat"]}}}"#,
        )
        .unwrap();

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(&claude_cfg, r#"{"numStartups":5}"#).unwrap();

        let cursor_dir = homes.user_profile.join(".cursor");
        fs::create_dir_all(&cursor_dir).unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "# User comment\nmodel = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = 'other.exe'\n",
        )
        .unwrap();

        let fake_root = base.join("allowed_root");
        fs::create_dir_all(&fake_root).unwrap();
        let root_str = fake_root.to_string_lossy().into_owned();
        let src_exe = std::env::current_exe().unwrap();

        let out = run_install_with_paths(&homes, &src_exe, false, Some(&root_str)).unwrap();
        assert!(out.contains("Antigravity"));
        assert!(out.contains("Claude Code"));
        assert!(out.contains("Cursor"));
        assert!(out.contains("Codex CLI"));
        assert!(homes.local_appdata.join("fastsh").join("fastsh.exe").is_file());

        // Check backup created and Roblox_Studio preserved
        assert!(agy_dir.join("mcp_config.json.fastsh.bak").is_file());
        let agy_json: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_json["mcpServers"]["Roblox_Studio"].is_object());
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][0], "mcp");
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][1], "--root");
        assert_eq!(agy_json["mcpServers"]["fastsh"]["args"][2], root_str);

        // Check Claude Code kept numStartups
        let claude_json: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert_eq!(claude_json["numStartups"], 5);
        assert!(claude_json["mcpServers"]["fastsh"].is_object());

        // Check Codex preserved comment + other server
        let codex_txt = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_txt.contains("# User comment"));
        assert!(codex_txt.contains("[mcp_servers.other]"));
        assert!(codex_txt.contains("[mcp_servers.fastsh]"));

        // Uninstall removes ONLY fastsh
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed fastsh"));

        let agy_after: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        assert!(agy_after["mcpServers"]["Roblox_Studio"].is_object());
        assert!(agy_after["mcpServers"].get("fastsh").is_none());

        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("# User comment"));
        assert!(codex_after.contains("[mcp_servers.other]"));
        assert!(!codex_after.contains("[mcp_servers.fastsh]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn handles_utf8_bom_subkeys_codex_multiline_and_rule_cleanup() {
        let (base, homes) = temp_homes("bom_subkeys");

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(
            &claude_cfg,
            "\u{FEFF}{\"mcpServers\":{\"fastsh\":{\"command\":\"old.exe\",\"args\":[\"mcp\"],\"env\":{\"CUSTOM\":\"1\"}}}}",
        )
        .unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "\u{FEFF}desc = \"\"\"\n[mcp_servers.fastsh]\n\"\"\"\n\n[mcp_servers.fastsh]\ncommand = 'old'\nargs = [\n  'mcp',\n]\ntool_timeout_sec = 90\n\n[mcp_servers.fastsh.env]\nFOO = 'bar'\n",
        )
        .unwrap();

        let agy_dir = homes.user_profile.join(".gemini").join("config");
        let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_dir).unwrap();
        fs::create_dir_all(&agy_ide_dir).unwrap();
        fs::write(agy_dir.join("mcp_config.json"), "{}").unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(out.contains("fastsh.md"));

        // Subkey `env` in JSON fastsh entry must be preserved
        let cj: Value = serde_json::from_str(strip_bom(&fs::read_to_string(&claude_cfg).unwrap())).unwrap();
        assert_eq!(cj["mcpServers"]["fastsh"]["env"]["CUSTOM"], "1");

        // Codex multiline desc kept, tool_timeout_sec kept, and [mcp_servers.fastsh.env] kept
        let codex_txt = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_txt.contains("tool_timeout_sec = 90"));
        assert!(codex_txt.contains("[mcp_servers.fastsh.env]"));
        assert!(codex_txt.contains("FOO = 'bar'"));
        assert!(codex_txt.contains("desc = \"\"\""));

        let claude_rule = homes.user_profile.join(".claude").join("rules").join("fastsh.md");
        let agy_config_rule = agy_dir.join("rules").join("fastsh.md");
        let agy_rule = agy_ide_dir.join("global_workflows").join("fastsh.md");
        assert!(claude_rule.is_file());
        assert!(agy_config_rule.is_file());
        assert!(agy_rule.is_file());

        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("removed"));
        assert!(!claude_rule.exists());
        assert!(!agy_config_rule.exists());
        assert!(!agy_rule.exists());
        let codex_after = fs::read_to_string(&codex_cfg).unwrap();
        assert!(codex_after.contains("desc = \"\"\""));
        assert!(!codex_after.contains("[mcp_servers.fastsh.env]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pre_tool_use_hook_blocks_normal_cmds_and_allows_escape_hatches() {
        let agy_deny = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git status"}}}"#,
        );
        let agy_deny_v: Value = serde_json::from_str(&agy_deny).unwrap();
        assert_eq!(agy_deny_v["decision"], "deny");

        let agy_allow_shell = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"git push # allow-shell"}}}"#,
        );
        assert_eq!(agy_allow_shell, r#"{"decision":"ask"}"#);

        let agy_daemon = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"npm run dev","IsDaemon":true}}}"#,
        );
        assert_eq!(agy_daemon, r#"{"decision":"ask"}"#);

        let agy_env = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":"echo $ANTIGRAVITY_FOO"}}}"#,
        );
        assert_eq!(agy_env, r#"{"decision":"ask"}"#);

        let agy_self = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"run_command","args":{"CommandLine":".\\fastsh.exe install --with-rules"}}}"#,
        );
        assert_eq!(agy_self, r#"{"decision":"ask"}"#);

        let agy_other = evaluate_pre_tool_use_hook(
            HookHost::Antigravity,
            r#"{"toolCall":{"name":"view_file","args":{"AbsolutePath":"C:\\foo"}}}"#,
        );
        assert_eq!(agy_other, r#"{"decision":"ask"}"#);

        assert_eq!(
            evaluate_pre_tool_use_hook(HookHost::Antigravity, "not valid json"),
            r#"{"decision":"ask"}"#
        );

        let cc_deny = evaluate_pre_tool_use_hook(
            HookHost::ClaudeCode,
            r#"{"tool_name":"Bash","tool_input":{"command":"ls -la"}}"#,
        );
        let cc_deny_v: Value = serde_json::from_str(&cc_deny).unwrap();
        assert_eq!(cc_deny_v["hookSpecificOutput"]["permissionDecision"], "deny");

        let cc_allow = evaluate_pre_tool_use_hook(
            HookHost::ClaudeCode,
            r#"{"tool_name":"Bash","tool_input":{"command":"fastsh install --with-rules"}}"#,
        );
        assert_eq!(cc_allow, "{}");
        assert_eq!(evaluate_pre_tool_use_hook(HookHost::ClaudeCode, ""), "{}");
    }

    #[test]
    fn install_with_rules_writes_always_on_rules_and_hooks_and_uninstall_cleans_only_fastsh() {
        let (base, homes) = temp_homes("hooks_roundtrip");
        let agy_cfg_dir = homes.user_profile.join(".gemini").join("config");
        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&agy_cfg_dir).unwrap();
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(agy_cfg_dir.join("mcp_config.json"), "{}").unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();

        let agy_hooks_path = agy_cfg_dir.join("hooks.json");
        fs::write(
            &agy_hooks_path,
            r#"{"user-lint":{"PostToolUse":[{"matcher":"run_command","hooks":[{"type":"command","command":"echo ok"}]}]}}"#,
        )
        .unwrap();

        let cc_settings_path = claude_dir.join("settings.json");
        fs::write(
            &cc_settings_path,
            r#"{"model":"sonnet","hooks":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"command","command":"user-check.sh"}]}]}}"#,
        )
        .unwrap();

        let src_exe = std::env::current_exe().unwrap();

        // --no-hooks skips hook files cleanly
        let no_hooks_out =
            run_install_with_opts(&homes, &src_exe, false, None, true, true).unwrap();
        assert!(!no_hooks_out.contains("Enforcement Hooks:"));
        let agy_hooks_before: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_hooks_before.get("fastsh-enforce").is_none());

        // Full --with-rules writes always_on rules and hooks while preserving existing hooks
        let out = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(out.contains("Enforcement Hooks:"));

        let agy_rule = fs::read_to_string(agy_cfg_dir.join("rules").join("fastsh.md")).unwrap();
        assert!(agy_rule.contains("trigger: always_on"));

        let agy_hooks: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_hooks.get("user-lint").is_some());
        assert_eq!(
            agy_hooks["fastsh-enforce"]["PreToolUse"][0]["matcher"],
            "run_command"
        );
        let agy_cmd = agy_hooks["fastsh-enforce"]["PreToolUse"][0]["hooks"][0]["command"]
            .as_str()
            .unwrap();
        assert!(agy_cmd.contains("hook antigravity"));

        let cc_settings: Value =
            serde_json::from_str(&fs::read_to_string(&cc_settings_path).unwrap()).unwrap();
        assert_eq!(cc_settings["model"], "sonnet");
        let pre_arr = cc_settings["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_arr.len(), 2);

        // Uninstall strips ONLY fastsh rules & hooks
        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("Enforcement Hooks:"));

        let agy_after: Value =
            serde_json::from_str(&fs::read_to_string(&agy_hooks_path).unwrap()).unwrap();
        assert!(agy_after.get("user-lint").is_some());
        assert!(agy_after.get("fastsh-enforce").is_none());

        let cc_after: Value =
            serde_json::from_str(&fs::read_to_string(&cc_settings_path).unwrap()).unwrap();
        assert_eq!(cc_after["model"], "sonnet");
        let cc_pre_after = cc_after["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(cc_pre_after.len(), 1);
        assert_eq!(cc_pre_after[0]["matcher"], "Edit");

        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn install_and_uninstall_manages_start_menu_shortcut() {
        let (base, homes) = temp_homes("shortcut");
        let src_exe = std::env::current_exe().unwrap();
        let lnk = start_menu_shortcut_path(&homes);

        let dry = run_install_with_paths(&homes, &src_exe, true, None).unwrap();
        assert!(dry.contains("Start Menu: would create"));
        assert!(!lnk.exists());

        let inst = run_install_with_paths(&homes, &src_exe, false, None).unwrap();
        assert!(inst.contains("Start Menu: created ->"));
        assert!(lnk.is_file());
        let bytes = fs::read(&lnk).unwrap();
        assert!(bytes.len() > 100);
        assert_eq!(&bytes[0..4], &[0x4C, 0x00, 0x00, 0x00]);

        let un_dry = run_uninstall_with_paths(&homes, true).unwrap();
        assert!(un_dry.contains("Start Menu:"));
        assert!(un_dry.contains("would remove"));
        assert!(lnk.is_file());

        let un = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(un.contains("Start Menu:"));
        assert!(un.contains("removed"));
        assert!(!lnk.exists());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn codex_dotted_keys_claude_shared_matcher_and_no_phantom_agy_config() {
        let (base, homes) = temp_homes("dotted_and_hooks");
        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(
            &codex_cfg,
            "mcp_servers.fastsh.command = 'root-old.exe'\n\n[mcp_servers]\nfastsh.command = 'table-old.exe'\nfastsh.args = ['mcp']\nother = { command = 'keep' }\n",
        )
        .unwrap();

        let claude_dir = homes.user_profile.join(".claude");
        fs::create_dir_all(&claude_dir).unwrap();
        fs::write(homes.user_profile.join(".claude.json"), "{}").unwrap();
        let cc_settings = claude_dir.join("settings.json");
        fs::write(
            &cc_settings,
            r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-custom-guard.sh"},{"type":"command","command":"\"C:/old/fastsh.exe\" hook claude-code"}]}]}}"#,
        )
        .unwrap();

        // Antigravity IDE-only machine (no ~/.gemini/config/mcp_config.json)
        let agy_ide_dir = homes.user_profile.join(".gemini").join("antigravity");
        fs::create_dir_all(&agy_ide_dir).unwrap();
        fs::write(agy_ide_dir.join("mcp_config.json"), "{}").unwrap();

        let src_exe = std::env::current_exe().unwrap();
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        // Second install after --with-rules created ~/.gemini/config/{rules,hooks.json}
        run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();

        assert!(
            !homes.user_profile.join(".gemini").join("config").join("mcp_config.json").exists(),
            "IDE-only install must not create phantom ~/.gemini/config/mcp_config.json"
        );

        let codex_after_inst = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!codex_after_inst.contains("root-old.exe"));
        assert!(!codex_after_inst.contains("table-old.exe"));
        assert!(codex_after_inst.contains("other = { command = 'keep' }"));
        assert_eq!(codex_after_inst.matches("[mcp_servers.fastsh]").count(), 1);

        let cc_val: Value = serde_json::from_str(&fs::read_to_string(&cc_settings).unwrap()).unwrap();
        let hooks_arr = cc_val["hooks"]["PreToolUse"][0]["hooks"].as_array().unwrap();
        assert_eq!(hooks_arr.len(), 2, "custom sibling hook must stay preserved");
        assert!(hooks_arr.iter().any(|h| h["command"] == "my-custom-guard.sh"));
        assert!(hooks_arr.iter().any(|h| h["command"].as_str().unwrap_or("").contains("hook claude-code")));

        run_uninstall_with_paths(&homes, false).unwrap();
        let codex_after_un = fs::read_to_string(&codex_cfg).unwrap();
        assert!(!codex_after_un.contains("fastsh"));
        assert!(codex_after_un.contains("other = { command = 'keep' }"));

        let cc_after_un: Value = serde_json::from_str(&fs::read_to_string(&cc_settings).unwrap()).unwrap();
        let pre_after_un = cc_after_un["hooks"]["PreToolUse"].as_array().unwrap();
        assert_eq!(pre_after_un.len(), 1);
        assert_eq!(pre_after_un[0]["hooks"].as_array().unwrap().len(), 1);
        assert_eq!(pre_after_un[0]["hooks"][0]["command"], "my-custom-guard.sh");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn zcode_and_dsh_install_uninstall_roundtrip() {
        let (base, homes) = temp_homes("zcode_dsh_roundtrip");

        // Setup ZCode with sibling server, custom env, sibling hook, and user rules.
        let zcode_dir = homes.user_profile.join(".zcode");
        let zcode_cli = zcode_dir.join("cli");
        fs::create_dir_all(&zcode_cli).unwrap();
        let zcode_cfg = zcode_cli.join("config.json");
        fs::write(
            &zcode_cfg,
            r#"{"theme":"dark","mcp":{"servers":{"other":{"type":"stdio","command":"node","enabled":true},"fastsh":{"env":{"FOO":"bar"}}}},"hooks":{"PreToolUse":[],"events":{"PreToolUse":[{"matcher":"Edit","hooks":[{"type":"process","command":"user-check"}]}]}}}"#,
        )
        .unwrap();
        let zcode_rules = zcode_dir.join("AGENTS.md");
        fs::write(&zcode_rules, "# User ZCode Rules\nKeep clean.\n").unwrap();

        // Setup DSH with web ([]), tui (comments + !!js), and headless profiles.
        let dsh_dir = homes.user_profile.join(".dsh");
        let dsh_profiles = dsh_dir.join("profiles");
        for p in ["web", "tui", "headless"] {
            fs::create_dir_all(dsh_profiles.join(p)).unwrap();
        }
        let dsh_web = dsh_profiles.join("web").join("cordis.patch.yml");
        fs::write(&dsh_web, "# header comment\n[]\n").unwrap();
        let dsh_tui = dsh_profiles.join("tui").join("cordis.patch.yml");
        fs::write(
            &dsh_tui,
            "# DSH TUI patches\n- set:\n    timeout: !!js/function '() => 5000'\n",
        )
        .unwrap();
        let dsh_headless = dsh_profiles.join("headless").join("cordis.patch.yml");
        fs::write(&dsh_headless, "[]\n").unwrap();

        let src_exe = std::env::current_exe().unwrap();

        // --no-hooks skips ZCode hook & DSH fastsh-guard.mjs.
        let no_hooks = run_install_with_opts(&homes, &src_exe, false, None, true, true).unwrap();
        assert!(!no_hooks.contains("Enforcement Hooks:"));
        assert!(!dsh_guard_path(&dsh_web).exists());

        // Full --with-rules install.
        let inst = run_install_with_opts(&homes, &src_exe, false, None, true, false).unwrap();
        assert!(inst.contains("ZCode"));
        assert!(inst.contains("DSH"));
        assert!(inst.contains("Enforcement Hooks:"));

        // Verify ZCode config, backup, rules, and hook.
        assert!(zcode_cfg.with_file_name("config.json.fastsh.bak").is_file());
        let zc: Value = serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert_eq!(zc["theme"], "dark");
        assert_eq!(zc["mcp"]["servers"]["other"]["command"], "node");
        assert_eq!(zc["mcp"]["servers"]["fastsh"]["type"], "stdio");
        assert_eq!(zc["mcp"]["servers"]["fastsh"]["enabled"], true);
        assert_eq!(zc["mcp"]["servers"]["fastsh"]["env"]["FOO"], "bar");
        assert_eq!(zc["hooks"]["enabled"], true);
        let zc_pre = zc["hooks"]["events"]["PreToolUse"].as_array().unwrap();
        assert_eq!(zc_pre.len(), 2);
        assert_eq!(zc_pre[1]["hooks"][0]["type"], "process");
        assert_eq!(zc_pre[1]["hooks"][0]["onError"], "allow");

        let zr_text = fs::read_to_string(&zcode_rules).unwrap();
        assert!(zr_text.contains("# User ZCode Rules"));
        assert!(zr_text.contains(RULE_BLOCK_START));

        // Verify ZCode hook evaluation supports snake_case and camelCase payloads.
        let zc_deny = evaluate_pre_tool_use_hook(
            HookHost::Zcode,
            r#"{"toolName":"Bash","toolInput":{"command":"dir"}}"#,
        );
        let zc_deny_v: Value = serde_json::from_str(&zc_deny).unwrap();
        assert_eq!(zc_deny_v["hookSpecificOutput"]["permissionDecision"], "deny");
        assert_eq!(
            evaluate_pre_tool_use_hook(
                HookHost::Zcode,
                r#"{"toolName":"Bash","toolInput":{"command":"npm start","runInBackground":true}}"#,
            ),
            "{}"
        );
        assert_eq!(
            evaluate_pre_tool_use_hook(
                HookHost::Zcode,
                r#"{"tool_name":"Bash","tool_input":{"command":"git status # allow-shell"}}"#,
            ),
            "{}"
        );

        // Verify DSH MCP blocks, guards, AGENTS.md, and !!js preservation.
        for p in [&dsh_web, &dsh_tui, &dsh_headless] {
            let txt = fs::read_to_string(p).unwrap();
            assert!(txt.contains(DSH_MCP_START), "{txt}");
            assert!(txt.contains("id: mcp-fastsh"), "{txt}");
            assert!(txt.contains(DSH_HOOK_START), "{txt}");
            assert!(txt.contains("name: './fastsh-guard.mjs'"), "{txt}");
            assert!(dsh_guard_path(p).is_file());
        }
        let tui_txt = fs::read_to_string(&dsh_tui).unwrap();
        assert!(tui_txt.contains("!!js/function '() => 5000'"));
        let web_txt = fs::read_to_string(&dsh_web).unwrap();
        assert!(web_txt.contains("# header comment"));
        assert!(!web_txt.lines().any(|l| l.trim() == "[]"));

        let dsh_rules = dsh_dir.join("AGENTS.md");
        assert!(fs::read_to_string(&dsh_rules).unwrap().contains("mcp__fastsh__run"));

        // Verify uninstall restores clean state.
        let un = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(un.contains("Enforcement Hooks:"));

        let zc_after: Value = serde_json::from_str(&fs::read_to_string(&zcode_cfg).unwrap()).unwrap();
        assert!(zc_after["mcp"]["servers"].get("fastsh").is_none());
        assert_eq!(zc_after["mcp"]["servers"]["other"]["command"], "node");
        assert_eq!(zc_after["hooks"]["events"]["PreToolUse"].as_array().unwrap().len(), 1);
        assert_eq!(fs::read_to_string(&zcode_rules).unwrap(), "# User ZCode Rules\nKeep clean.\n");

        // DSH AGENTS.md had no user text -> deleted cleanly.
        assert!(!dsh_rules.exists());
        for p in [&dsh_web, &dsh_tui, &dsh_headless] {
            assert!(!dsh_guard_path(p).exists());
            let after = fs::read_to_string(p).unwrap();
            assert!(!after.contains("mcp-fastsh"), "{after}");
            assert!(!after.contains("fastsh-guard"), "{after}");
        }
        let web_after = fs::read_to_string(&dsh_web).unwrap();
        assert!(web_after.contains("# header comment"));
        assert!(web_after.contains("[]"));
        let tui_after = fs::read_to_string(&dsh_tui).unwrap();
        assert!(tui_after.contains("!!js/function '() => 5000'"));
        assert!(!tui_after.contains("[]"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn dsh_guard_js_matches_rust_allow_tokens_and_disable_hook_semantics() {
        for tok in NATIVE_SHELL_ALLOW_TOKENS {
            if *tok == "antigravity_" {
                continue;
            }
            assert!(
                DSH_GUARD_JS.contains(tok),
                "DSH_GUARD_JS missing Rust escape token '{tok}'"
            );
            assert!(
                PI_GUARD_TS.contains(tok),
                "PI_GUARD_TS missing Rust escape token '{tok}'"
            );
        }
        assert!(PI_GUARD_TS.contains("getActiveTools"));
        assert!(PI_GUARD_TS.starts_with(MANAGED_JS_MARKER));
        assert!(!is_hook_disabled_str(""));
        assert!(!is_hook_disabled_str("   "));
        assert!(!is_hook_disabled_str("0"));
        assert!(!is_hook_disabled_str(" 0 "));
        assert!(is_hook_disabled_str("1"));
        assert!(is_hook_disabled_str("true"));
    }

    #[test]
    fn grok_and_hermes_install_uninstall_preserves_siblings_and_edge_cases() {
        let (base, homes) = temp_homes("grok_hermes_edge");
        let exe = std::env::current_exe().unwrap();

        // 1. Grok (~/.grok/config.toml + ~/.grok/AGENTS.md)
        let grok_dir = homes.user_profile.join(".grok");
        fs::create_dir_all(&grok_dir).unwrap();
        let grok_cfg = grok_dir.join("config.toml");
        let orig_grok = "# grok user comment\n[mcp_servers.other]\ncommand = \"o.exe\"\n";
        fs::write(&grok_cfg, orig_grok).unwrap();
        let grok_rules = grok_dir.join("AGENTS.md");
        let orig_grok_rules = "# My Grok Global Rules\nKeep concise.\n";
        fs::write(&grok_rules, orig_grok_rules).unwrap();

        // 2. Hermes with siblings before & after `fastsh:`, comment above sibling,
        // nested `env:` + blank line inside `fastsh:`, another `tools:\n  fastsh:` section,
        // and trailing `model:` section below `mcp_servers:`.
        fs::create_dir_all(&homes.hermes_home).unwrap();
        let hermes_cfg = homes.hermes_home.join("config.yaml");
        let initial_hermes = "\
# hermes top comment
mcp_servers: # keep header comment
  github:
    command: npx
  fastsh:
    command: old_fastsh.exe
    args:
      - mcp

    env:
      KEEP_SCOPE_CHECK: '1'
  # local fs server
  filesystem:
    command: npx
    args: ['-y', '@modelcontextprotocol/server-filesystem']

tools:
  fastsh:
    enabled: true

model:
  default: x
";
        fs::write(&hermes_cfg, initial_hermes).unwrap();
        let hermes_soul = homes.hermes_home.join("SOUL.md");
        let orig_soul = "Be direct and technical.\n";
        fs::write(&hermes_soul, orig_soul).unwrap();

        let out1 = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out1.contains("Grok") && out1.contains("Hermes"), "out1: {out1}");
        assert!(out1.contains("AGENTS.md") && out1.contains("SOUL.md"), "out1: {out1}");

        let grok_after_install = fs::read_to_string(&grok_cfg).unwrap();
        assert!(grok_after_install.contains("[mcp_servers.fastsh]"));
        assert!(grok_after_install.contains("[mcp_servers.other]"));
        assert!(grok_after_install.contains("# grok user comment"));
        assert!(fs::read_to_string(&grok_rules).unwrap().contains(RULE_BLOCK_START));
        assert!(fs::read_to_string(&hermes_soul).unwrap().contains(RULE_BLOCK_START));

        let hermes_after_install = fs::read_to_string(&hermes_cfg).unwrap();
        assert!(has_yaml_map_entry(&hermes_after_install, "mcp_servers", "fastsh"));
        assert!(hermes_after_install.contains("mcp_servers: # keep header comment"));
        assert!(hermes_after_install.contains("github:\n    command: npx"));
        assert!(hermes_after_install.contains("# local fs server\n  filesystem:"));
        assert!(hermes_after_install.contains("tools:\n  fastsh:\n    enabled: true"));
        assert!(hermes_after_install.contains("model:\n  default: x"));
        assert!(!hermes_after_install.contains("old_fastsh.exe"));
        assert!(!hermes_after_install.contains("KEEP_SCOPE_CHECK"));

        // Reinstall twice is byte-for-byte idempotent on Hermes YAML
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert_eq!(fs::read_to_string(&hermes_cfg).unwrap(), hermes_after_install);

        // Uninstall removes ONLY `fastsh` + marked rule blocks; siblings, comments, tools.fastsh, and model survive
        run_uninstall_with_paths(&homes, false).unwrap();
        let grok_after_uninstall = fs::read_to_string(&grok_cfg).unwrap();
        assert!(!grok_after_uninstall.contains("[mcp_servers.fastsh]"));
        assert!(grok_after_uninstall.contains("[mcp_servers.other]"));
        assert_eq!(fs::read_to_string(&grok_rules).unwrap(), orig_grok_rules);
        assert_eq!(fs::read_to_string(&hermes_soul).unwrap(), orig_soul);

        let hermes_after_uninstall = fs::read_to_string(&hermes_cfg).unwrap();
        assert!(!has_yaml_map_entry(&hermes_after_uninstall, "mcp_servers", "fastsh"));
        assert!(hermes_after_uninstall.contains("github:\n    command: npx"));
        assert!(hermes_after_uninstall.contains("# local fs server\n  filesystem:"));
        assert!(hermes_after_uninstall.contains("tools:\n  fastsh:\n    enabled: true"));
        assert!(hermes_after_uninstall.contains("model:\n  default: x"));

        // 3. Empty `mcp_servers: {} # keep` + trailing section -> expand -> remove restores `{}`
        let empty_map_cfg = homes.hermes_home.join("empty_map.yaml");
        let empty_src = "mcp_servers: {} # keep\n\nmodel:\n  default: x\n";
        fs::write(&empty_map_cfg, empty_src).unwrap();
        upsert_yaml_map_entry(&empty_map_cfg, "mcp_servers", "fastsh", &exe, &["mcp".into()]).unwrap();
        let empty_installed = fs::read_to_string(&empty_map_cfg).unwrap();
        assert!(empty_installed.contains("mcp_servers: # keep\n  fastsh:\n"));
        assert!(empty_installed.contains("model:\n  default: x"));
        assert!(remove_yaml_map_entry(&empty_map_cfg, "mcp_servers", "fastsh").unwrap());
        assert_eq!(fs::read_to_string(&empty_map_cfg).unwrap(), empty_src);

        // 4. 4-space child indentation matches existing siblings cleanly
        let four_space_cfg = homes.hermes_home.join("four_space.yaml");
        fs::write(&four_space_cfg, "mcp_servers:\n    github:\n        command: npx\n\nmodel:\n    default: x\n").unwrap();
        upsert_yaml_map_entry(&four_space_cfg, "mcp_servers", "fastsh", &exe, &["mcp".into()]).unwrap();
        let four_txt = fs::read_to_string(&four_space_cfg).unwrap();
        assert!(four_txt.contains("    github:\n        command: npx\n    fastsh:\n      command:"), "four_txt:\n{four_txt}");
        assert!(four_txt.contains("model:\n    default: x"));

        // 5. Non-empty inline flow mapping fails loudly without modifying or backing up file
        let flow_cfg = homes.hermes_home.join("flow.yaml");
        let flow_src = "mcp_servers: { github: { command: npx } }\n";
        fs::write(&flow_cfg, flow_src).unwrap();
        let flow_res = upsert_yaml_map_entry(&flow_cfg, "mcp_servers", "fastsh", &exe, &["mcp".into()]);
        assert!(flow_res.is_err());
        assert_eq!(fs::read_to_string(&flow_cfg).unwrap(), flow_src);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn opencode_and_muse_install_uninstall_handle_jsonc_and_schema() {
        // 1. OpenCode with existing opencode.jsonc (comments + URL string + trailing commas) + AGENTS.md
        let (base, homes) = temp_homes("opencode_muse");
        let exe = std::env::current_exe().unwrap();
        let oc_dir = homes.xdg_config.join("opencode");
        fs::create_dir_all(&oc_dir).unwrap();
        let oc_jsonc = oc_dir.join("opencode.jsonc");
        fs::write(
            &oc_jsonc,
            r#"{
  // Global OpenCode config
  "$schema": "https://opencode.ai/config.json",
  /* existing servers */
  "mcp": {
    "servers": {
      "github": {
        "type": "local",
        "command": ["npx", "-y", "@modelcontextprotocol/server-github"],
      },
    },
  },
}
"#,
        )
        .unwrap();
        let oc_rules = oc_dir.join("AGENTS.md");
        let orig_oc_rules = "# OpenCode rules\nStay concise.\n";
        fs::write(&oc_rules, orig_oc_rules).unwrap();

        // 2. Muse fresh `{}` -> adds schema_version: 1 + TypedStdio fastsh
        let muse_dir = homes.xdg_config.join("muse");
        fs::create_dir_all(&muse_dir).unwrap();
        let muse_cfg = muse_dir.join("settings.json");
        fs::write(&muse_cfg, "{}").unwrap();

        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out.contains("OpenCode") && out.contains("Muse"), "out: {out}");
        assert!(out.contains("AGENTS.md"), "out: {out}");
        assert!(!oc_dir.join("opencode.json").exists(), "should update existing opencode.jsonc");
        assert!(oc_dir.join("opencode.jsonc.fastsh.bak").is_file());

        let oc_val: Value = serde_json::from_str(&fs::read_to_string(&oc_jsonc).unwrap()).unwrap();
        assert_eq!(oc_val["$schema"], "https://opencode.ai/config.json");
        assert_eq!(oc_val["mcp"]["servers"]["github"]["type"], "local");
        let oc_fastsh = oc_val["mcp"]["servers"]["fastsh"].as_object().unwrap();
        assert_eq!(oc_fastsh["type"], "local");
        let cmd_arr = oc_fastsh["command"].as_array().unwrap();
        assert_eq!(cmd_arr.last().unwrap(), "mcp");
        assert!(!oc_fastsh.contains_key("args"));
        assert!(!oc_fastsh.contains_key("enabled"));
        assert!(fs::read_to_string(&oc_rules).unwrap().contains(RULE_BLOCK_START));

        // OpenCode `disabled: true` is treated as unconfigured, and reinstall clears it
        let mut disabled_oc = oc_val.clone();
        disabled_oc["mcp"]["servers"]["fastsh"]["disabled"] = json!(true);
        fs::write(&oc_jsonc, serde_json::to_string_pretty(&disabled_oc).unwrap()).unwrap();
        assert!(!json_servers_has_fastsh(
            &fs::read_to_string(&oc_jsonc).unwrap(),
            &["mcp", "servers"],
            JsonServerShape::LocalArgv
        ));
        run_install_with_opts(&homes, &exe, false, None, false, false).unwrap();
        let re_enabled_oc: Value = serde_json::from_str(&fs::read_to_string(&oc_jsonc).unwrap()).unwrap();
        assert!(re_enabled_oc["mcp"]["servers"]["fastsh"].get("disabled").is_none());

        let muse_val: Value = serde_json::from_str(&fs::read_to_string(&muse_cfg).unwrap()).unwrap();
        assert_eq!(muse_val["schema_version"], 1);
        assert_eq!(muse_val["mcpServers"]["fastsh"]["type"], "stdio");
        assert_eq!(muse_val["mcpServers"]["fastsh"]["enabled"], true);

        // Existing Muse schema_version: 2 + sibling server survive install/uninstall
        run_uninstall_with_paths(&homes, false).unwrap();
        let oc_after: Value = serde_json::from_str(&fs::read_to_string(&oc_jsonc).unwrap()).unwrap();
        assert!(oc_after["mcp"]["servers"].get("fastsh").is_none());
        assert_eq!(oc_after["mcp"]["servers"]["github"]["type"], "local");
        assert_eq!(fs::read_to_string(&oc_rules).unwrap(), orig_oc_rules);

        let muse_v2 = r#"{"schema_version":2,"mcpServers":{"other":{"type":"stdio","command":"o.exe","args":[]}}}"#;
        fs::write(&muse_cfg, muse_v2).unwrap();
        run_install_with_opts(&homes, &exe, false, None, false, false).unwrap();
        let muse_v2_installed: Value = serde_json::from_str(&fs::read_to_string(&muse_cfg).unwrap()).unwrap();
        assert_eq!(muse_v2_installed["schema_version"], 2);
        assert!(muse_v2_installed["mcpServers"]["fastsh"].is_object());
        run_uninstall_with_paths(&homes, false).unwrap();
        let muse_v2_after: Value = serde_json::from_str(&fs::read_to_string(&muse_cfg).unwrap()).unwrap();
        assert_eq!(muse_v2_after["schema_version"], 2);
        assert!(muse_v2_after["mcpServers"].get("fastsh").is_none());
        assert!(muse_v2_after["mcpServers"].get("other").is_some());

        // 3. OpenCode with existing `opencode.json` updates in place without creating `.jsonc`
        let (base2, homes2) = temp_homes("opencode_json_only");
        let oc_dir2 = homes2.xdg_config.join("opencode");
        fs::create_dir_all(&oc_dir2).unwrap();
        let oc_json2 = oc_dir2.join("opencode.json");
        fs::write(&oc_json2, "{}").unwrap();
        run_install_with_opts(&homes2, &exe, false, None, false, false).unwrap();
        assert!(!oc_dir2.join("opencode.jsonc").exists());
        let oc2_val: Value = serde_json::from_str(&fs::read_to_string(&oc_json2).unwrap()).unwrap();
        assert_eq!(oc2_val["mcp"]["servers"]["fastsh"]["type"], "local");

        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&base2);
    }

    #[test]
    fn install_agent_filter_soft_rules_and_in_place_mode() {
        let (base, homes) = temp_homes("agent_filter_soft_rules");
        let exe = base.join("custom_dir").join("fastsh.exe");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"MZ-test").unwrap();

        // 同时构造 Antigravity 与 Claude Code 两个已检测客户端环境
        let agy_cfg = homes.user_profile.join(".gemini").join("config").join("mcp_config.json");
        fs::create_dir_all(agy_cfg.parent().unwrap()).unwrap();
        fs::write(&agy_cfg, r#"{"mcpServers":{"existing":{"url":"http://127.0.0.1:8000"}}}"#).unwrap();

        let claude_cfg = homes.user_profile.join(".claude.json");
        fs::write(&claude_cfg, r#"{"mcpServers":{}}"#).unwrap();

        // 仅针对 antigravity 启用 --soft-rules + --in-place
        let agents = vec!["agy".to_string()];
        let out = run_install_with_options(
            &homes,
            &exe,
            &InstallOptions {
                dry_run: false,
                root: None,
                with_rules: false,
                no_hooks: false,
                soft_rules: true,
                agents: &agents,
                in_place: true,
            },
        )
        .unwrap();

        assert!(out.contains("in-place, no copy"), "out: {out}");
        assert!(!homes.local_appdata.join("fastsh").join("fastsh.exe").exists());

        // Antigravity 应写入指向就地 exe 的配置及温和规则，且不生成 hooks.json
        let agy_val: Value = serde_json::from_str(&fs::read_to_string(&agy_cfg).unwrap()).unwrap();
        let cmd_str = agy_val["mcpServers"]["fastsh"]["command"].as_str().unwrap();
        assert!(cmd_str.ends_with(r"custom_dir\fastsh.exe"), "cmd: {cmd_str}");
        let agy_rule = homes.user_profile.join(".gemini").join("config").join("rules").join("fastsh.md");
        let rule_body = fs::read_to_string(&agy_rule).unwrap();
        assert!(rule_body.contains("Read-Only First"), "rule: {rule_body}");
        assert!(rule_body.contains("10 KB"), "rule: {rule_body}");
        assert!(!homes.user_profile.join(".gemini").join("config").join("hooks.json").exists());

        // 未被选中的 Claude Code 配置与规则必须原封不动
        let claude_val: Value = serde_json::from_str(&fs::read_to_string(&claude_cfg).unwrap()).unwrap();
        assert!(claude_val["mcpServers"].get("fastsh").is_none());
        assert!(!homes.user_profile.join(".claude").join("rules").join("fastsh.md").exists());

        // 未知 --agent ID 应显式报错
        let bad = vec!["unknown-agent".to_string()];
        let err = run_install_with_options(
            &homes,
            &exe,
            &InstallOptions {
                agents: &bad,
                ..InstallOptions::default()
            },
        )
        .unwrap_err();
        assert!(err.contains("unsupported --agent"), "err: {err}");

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn install_writes_and_cleans_codex_agents_md_rule_preserving_existing_content() {
        let (base, homes) = temp_homes("codex_agents_md_rule");
        let exe = base.join("bin").join("fastsh.exe");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"MZ-test").unwrap();

        let codex_dir = homes.user_profile.join(".codex");
        fs::create_dir_all(&codex_dir).unwrap();
        let codex_cfg = codex_dir.join("config.toml");
        fs::write(&codex_cfg, "[mcp_servers.other]\ncommand = 'keep.exe'\n").unwrap();

        let codex_agents = codex_dir.join("AGENTS.md");
        let orig_agents = "# My Custom Codex Rules\n- Keep existing instructions intact.\n";
        fs::write(&codex_agents, orig_agents).unwrap();

        let agents = vec!["codex".to_string()];
        let out = run_install_with_options(
            &homes,
            &exe,
            &InstallOptions {
                soft_rules: true,
                agents: &agents,
                in_place: true,
                ..InstallOptions::default()
            },
        )
        .unwrap();
        assert!(out.contains("Codex CLI"), "out: {out}");

        let updated = fs::read_to_string(&codex_agents).unwrap();
        assert!(updated.contains("My Custom Codex Rules"), "updated: {updated}");
        assert!(updated.contains("<!-- fastsh:start -->"), "updated: {updated}");
        assert!(updated.contains("Read-Only First"), "updated: {updated}");

        // 卸载后应仅清理标记块，完整恢复用户原有 AGENTS.md
        run_uninstall_with_paths(&homes, false).unwrap();
        let restored = fs::read_to_string(&codex_agents).unwrap();
        assert_eq!(restored, orig_agents);

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn pi_install_uninstall_tilde_and_user_owned_guard_safety() {
        let up = Path::new("C:\\Users\\demo");
        assert_eq!(expand_tilde_env("~", up), Some(up.to_path_buf()));
        assert_eq!(
            expand_tilde_env("~/.pi/agent", up),
            Some(up.join(".pi/agent"))
        );
        assert_eq!(
            expand_tilde_env("~\\.pi\\agent", up),
            Some(up.join(".pi\\agent"))
        );
        assert_eq!(expand_tilde_env("   ", up), None);
        assert_eq!(
            expand_tilde_env("D:\\custom\\pi", up),
            Some(PathBuf::from("D:\\custom\\pi"))
        );

        // 1. Dry-run makes zero modifications
        let (dry_base, dry_homes) = temp_homes("pi_dry");
        let dry_pi = dry_homes.pi_agent_home.clone();
        fs::create_dir_all(&dry_pi).unwrap();
        let dry_cfg = dry_pi.join("mcp.json");
        let orig_dry = r#"{"mcpServers":{"other":{"command":"o.exe"}}}"#;
        fs::write(&dry_cfg, orig_dry).unwrap();
        let exe = std::env::current_exe().unwrap();
        let dry_out = run_install_with_opts(&dry_homes, &exe, true, None, true, false).unwrap();
        assert!(dry_out.contains("dry-run") && dry_out.contains("Pi "), "{dry_out}");
        assert!(dry_out.contains("fastsh-guard.ts"), "{dry_out}");
        assert_eq!(fs::read_to_string(&dry_cfg).unwrap(), orig_dry);
        assert!(!dry_pi.join("AGENTS.md").exists());
        assert!(!dry_pi.join("extensions").join("fastsh-guard.ts").exists());

        // 2. Live install preserves sibling + writes rules & managed guard; uninstall removes only fastsh artifacts
        let (base, homes) = temp_homes("pi_roundtrip");
        let pi_dir = homes.pi_agent_home.clone();
        fs::create_dir_all(&pi_dir).unwrap();
        let pi_cfg = pi_dir.join("mcp.json");
        fs::write(
            &pi_cfg,
            r#"{"mcpServers":{"magpie-artifacts":{"command":"magpie.exe","args":["mcp","artifacts"]}}}"#,
        )
        .unwrap();

        let out = run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        assert!(out.contains("Pi "), "out: {out}");
        let val: Value = serde_json::from_str(&fs::read_to_string(&pi_cfg).unwrap()).unwrap();
        assert!(val["mcpServers"]["magpie-artifacts"].is_object());
        assert_eq!(val["mcpServers"]["fastsh"]["args"][0], "mcp");
        assert!(pi_dir.join("mcp.json.fastsh.bak").is_file());
        let rules_body = fs::read_to_string(pi_dir.join("AGENTS.md")).unwrap();
        assert!(rules_body.contains(RULE_BLOCK_START) && rules_body.contains("mcp__fastsh__run"));
        let guard = pi_dir.join("extensions").join("fastsh-guard.ts");
        assert!(is_managed_file(&guard, MANAGED_JS_MARKER));

        // Idempotent reinstall
        run_install_with_opts(&homes, &exe, false, None, true, false).unwrap();
        let again: Value = serde_json::from_str(&fs::read_to_string(&pi_cfg).unwrap()).unwrap();
        assert_eq!(again["mcpServers"]["fastsh"], val["mcpServers"]["fastsh"]);

        let uout = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(uout.contains("Pi "), "uout: {uout}");
        let after: Value = serde_json::from_str(&fs::read_to_string(&pi_cfg).unwrap()).unwrap();
        assert!(after["mcpServers"].get("fastsh").is_none());
        assert!(after["mcpServers"]["magpie-artifacts"].is_object());
        assert!(!guard.exists());
        assert!(!has_marked_block(&pi_dir.join("AGENTS.md"), RULE_BLOCK_START));

        // 3. Existing user-owned extension is never overwritten on install and never deleted on uninstall
        let (user_base, user_homes) = temp_homes("pi_user_ext");
        let user_guard = user_homes.pi_agent_home.join("extensions").join("fastsh-guard.ts");
        fs::create_dir_all(user_guard.parent().unwrap()).unwrap();
        let custom_src = "export default function mine() { return 'keep'; }\n";
        fs::write(&user_guard, custom_src).unwrap();

        let udry = run_install_with_opts(&user_homes, &exe, true, None, true, false).unwrap();
        assert!(udry.contains("would skip") && udry.contains("user-owned file"), "{udry}");
        let ulive = run_install_with_opts(&user_homes, &exe, false, None, true, false).unwrap();
        assert!(ulive.contains("skipped") && ulive.contains("user-owned file"), "{ulive}");
        assert_eq!(fs::read_to_string(&user_guard).unwrap(), custom_src);
        assert!(!user_guard.with_extension("ts.fastsh.bak").exists());

        run_uninstall_with_paths(&user_homes, false).unwrap();
        assert_eq!(fs::read_to_string(&user_guard).unwrap(), custom_src);

        let _ = fs::remove_dir_all(&dry_base);
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&user_base);
    }

    #[test]
    fn dsh_desktop_and_custom_profile_discovery_and_readonly_write() {
        let (base, homes) = temp_homes("dsh_desktop_profiles");
        let profiles_dir = homes.user_profile.join(".dsh").join("profiles");
        let desktop_cfg = profiles_dir.join("desktop").join("cordis.patch.yml");
        let custom_cfg = profiles_dir.join("work").join("cordis.patch.yml");
        let diag_cfg = profiles_dir.join("desktop-diag").join("cordis.patch.yml");
        let nm_cfg = profiles_dir.join("node_modules").join("cordis.patch.yml");
        for p in [&desktop_cfg, &custom_cfg, &diag_cfg, &nm_cfg] {
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, "[]\n").unwrap();
        }
        // 将 desktop 配置设为只读，验证 atomic_write_text 能安全处理只读位
        let mut ro = fs::metadata(&desktop_cfg).unwrap().permissions();
        ro.set_readonly(true);
        fs::set_permissions(&desktop_cfg, ro).unwrap();

        let src_exe = std::env::current_exe().unwrap();
        let out = run_install_with_options(
            &homes,
            &src_exe,
            &InstallOptions {
                dry_run: false,
                root: None,
                with_rules: true,
                no_hooks: false,
                soft_rules: false,
                agents: &["dsh".to_string()],
                in_place: true,
            },
        )
        .unwrap();
        assert!(out.contains("DSH Desktop"), "out: {out}");
        assert!(out.contains("DSH (work)"), "out: {out}");
        assert!(!out.contains("desktop-diag"), "out: {out}");
        assert!(!out.contains("node_modules"), "out: {out}");

        for p in [&desktop_cfg, &custom_cfg] {
            let txt = fs::read_to_string(p).unwrap();
            assert!(txt.contains(DSH_MCP_START), "{txt}");
            assert!(txt.contains(DSH_HOOK_START), "{txt}");
            assert!(dsh_guard_path(p).is_file());
        }
        // 诊断目录与 node_modules 保持原样不被污染
        assert_eq!(fs::read_to_string(&diag_cfg).unwrap(), "[]\n");
        assert_eq!(fs::read_to_string(&nm_cfg).unwrap(), "[]\n");

        // 卸载时同步清理 desktop 与自定义 profile
        let un = run_uninstall_with_paths(&homes, false).unwrap();
        assert!(un.contains("DSH Desktop"), "un: {un}");
        for p in [&desktop_cfg, &custom_cfg] {
            assert!(!dsh_guard_path(p).exists());
            let after = fs::read_to_string(p).unwrap();
            assert!(!after.contains("mcp-fastsh"), "{after}");
        }

        // 权限被拒提示校验
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        assert!(permission_denied_hint(&denied, true).contains("--in-place"));
        assert!(permission_denied_hint(&denied, false).contains("Controlled Folder Access"));

        let _ = fs::remove_dir_all(&base);
    }
}
