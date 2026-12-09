mod builtins_code;
mod builtins_text;
mod diff;
mod digest;
mod encoding;
mod install;
mod metrics;
mod output;
mod runner_win;
mod session;
mod shell;
mod ui;
mod web;
mod workspace_cache;

use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use clap::{Parser, Subcommand};
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::{schemars, tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt};
use serde::Deserialize;

use session::SessionManager;
use shell::BatchJob;

#[derive(Parser)]
#[command(name = "fastsh", version, about = "Fast native Windows 11 command runner & MCP server")]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Run a single POSIX/bash command in-process (or isolated external process)
    Run {
        /// Command string to execute
        cmd: String,
        /// Working directory (accepts /f/..., F:/..., F:\...)
        #[arg(long)]
        cwd: Option<String>,
        /// Timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
    },
    /// Run multiple independent commands in parallel across CPU threads
    Batch {
        /// Commands to run in parallel
        cmds: Vec<String>,
        /// Default working directory for all jobs
        #[arg(long)]
        cwd: Option<String>,
        /// Maximum parallel concurrency (default: CPU count, capped at 32)
        #[arg(long)]
        max_concurrency: Option<usize>,
        /// Default per-job timeout in milliseconds
        #[arg(long)]
        timeout_ms: Option<u64>,
        /// Read JSON array of strings or {id?, cmd, cwd?, timeout_ms?, after?, after_any?} objects from stdin
        #[arg(long)]
        stdin: bool,
        /// Stop launching remaining jobs after the first failure
        #[arg(long)]
        fail_fast: bool,
    },
    /// Run 1-second latency profiler and Windows 11 Dev Drive check
    Doctor,
    /// Auto-configure fastsh for installed AI coding agents
    Install {
        /// Preview detected agents and target config paths without modifying files
        #[arg(long)]
        dry_run: bool,
        /// Optional safety fence directory passed as `--root` in generated MCP configs
        #[arg(long)]
        root: Option<String>,
        /// Also write concise fastsh usage rules and enforcement hooks for detected agents
        #[arg(long)]
        with_rules: bool,
        /// Skip installing PreToolUse enforcement hooks when using --with-rules
        #[arg(long)]
        no_hooks: bool,
        /// Write read-only-first guidance rules without installing PreToolUse enforcement hooks
        #[arg(long)]
        soft_rules: bool,
        /// Only configure specific agent IDs (repeatable, e.g. --agent antigravity)
        #[arg(long = "agent")]
        agents: Vec<String>,
        /// Register the current binary path in place without copying to %LOCALAPPDATA%\fastsh
        #[arg(long)]
        in_place: bool,
    },
    /// Remove fastsh from detected AI coding agent configs
    Uninstall {
        /// Preview changes without modifying files
        #[arg(long)]
        dry_run: bool,
    },
    /// Evaluate a PreToolUse hook payload from stdin for antigravity, claude-code, or zcode
    Hook {
        /// Target agent host: antigravity, claude-code, or zcode
        host: String,
    },
    /// Start MCP stdio server
    Mcp {
        /// Restrict file mutations and cwd inside this root directory (also reads FASTSH_ROOT)
        #[arg(long)]
        root: Option<String>,
    },
    /// Print instant measured efficiency & health summary from the local ledger
    Stats {
        /// Rolling window: 24h, 7d, or all
        #[arg(long, default_value = "24h")]
        window: String,
        /// Output machine-readable JSON snapshot
        #[arg(long)]
        json: bool,
    },
    /// Launch local zero-dependency web dashboard on 127.0.0.1
    Ui {
        /// Port to bind on 127.0.0.1 (0 picks an ephemeral port)
        #[arg(long, default_value_t = 0)]
        port: u16,
        /// Print URL instead of opening the browser
        #[arg(long)]
        no_open: bool,
        /// Open in regular browser tab instead of compact app window
        #[arg(long)]
        browser: bool,
    },
}

/// CLI `fastsh batch --stdin` 对象条目定义：完整支持 DAG 依赖并禁止静默忽略未知字段。
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StdinBatchJobObj {
    id: Option<String>,
    cmd: String,
    cwd: Option<String>,
    timeout_ms: Option<u64>,
    #[serde(default)]
    after: Vec<String>,
    #[serde(default)]
    after_any: Vec<String>,
}

/// 解析 `fastsh batch --stdin` 的 JSON 数组载荷。
///
/// 支持纯字符串数组或完整对象数组（含 `id` / `after` / `after_any` DAG 字段），
/// 若对象中出现拼写错误或未知字段则立即报错，避免静默丢弃依赖关系。
fn parse_stdin_batch_jobs(
    raw: &str,
    default_cwd: Option<&str>,
    default_timeout_ms: Option<u64>,
) -> anyhow::Result<Vec<BatchJob>> {
    let values: Vec<serde_json::Value> = serde_json::from_str(raw)?;
    let mut jobs = Vec::with_capacity(values.len());
    for (idx, val) in values.into_iter().enumerate() {
        match val {
            serde_json::Value::String(c) => jobs.push(BatchJob {
                id: None,
                cmd: c,
                cwd: default_cwd.map(str::to_string),
                timeout_ms: default_timeout_ms,
                after: Vec::new(),
                after_any: Vec::new(),
            }),
            serde_json::Value::Object(_) => {
                let obj: StdinBatchJobObj = serde_json::from_value(val)
                    .map_err(|e| anyhow::anyhow!("batch --stdin job #{}: {e}", idx + 1))?;
                jobs.push(BatchJob {
                    id: obj.id,
                    cmd: obj.cmd,
                    cwd: obj.cwd.or_else(|| default_cwd.map(str::to_string)),
                    timeout_ms: obj.timeout_ms.or(default_timeout_ms),
                    after: obj.after,
                    after_any: obj.after_any,
                });
            }
            other => {
                anyhow::bail!(
                    "batch --stdin job #{}: expected string or object, got {}",
                    idx + 1,
                    other
                );
            }
        }
    }
    Ok(jobs)
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunArgs {
    /// POSIX/bash command string (supports &&, ||, |, redirects, globs, /dev/null, /f/... or F:\... paths)
    cmd: String,
    /// Optional working directory (accepts /f/..., F:/..., or F:\...)
    cwd: Option<String>,
    /// Optional timeout in milliseconds
    timeout_ms: Option<u64>,
    /// Fold repetitive build/test chatter and duplicate lines (default false)
    compact: Option<bool>,
    /// Max response bytes before smart digest or spill to %TEMP% (default 8800 on Antigravity, 16384 otherwise; 0 disables)
    max_output_bytes: Option<usize>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct BatchJobArg {
    /// Optional job ID for DAG dependencies (`$OUT_<id>` / `$FILE_<id>`)
    id: Option<String>,
    /// POSIX/bash command string to execute
    cmd: String,
    /// Optional working directory for this job (defaults to top-level `cwd`)
    cwd: Option<String>,
    /// Optional timeout in milliseconds for this job (defaults to top-level `timeout_ms`)
    timeout_ms: Option<u64>,
    /// Wait for these job IDs to succeed (`exit 0`) before starting
    after: Option<Vec<String>>,
    /// Wait for these job IDs to finish (any exit status) before starting
    after_any: Option<Vec<String>>,
    /// Success output only. Failures and dependency data are preserved.
    #[serde(default)]
    output: output::JobOutput,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct RunBatchArgs {
    /// Shorthand command strings sharing top-level `cwd` (use this or `jobs`)
    cmds: Option<Vec<String>>,
    /// Detailed job objects supporting per-job `cwd` and DAG `id`/`after` dependencies
    jobs: Option<Vec<BatchJobArg>>,
    /// Default working directory for all jobs in this batch
    cwd: Option<String>,
    /// Default per-job timeout in milliseconds
    timeout_ms: Option<u64>,
    /// Maximum concurrent jobs (defaults to CPU count, up to 32)
    max_concurrency: Option<usize>,
    /// Total batch response byte cap (default 8800; 0 disables)
    max_output_bytes: Option<usize>,
    /// Fold repetitive build/test chatter and duplicate lines (default false)
    compact: Option<bool>,
    /// Cancel unstarted jobs on first failure (default false)
    fail_fast: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SessionArgs {
    /// Session action: "start", "read", "write", or "kill"
    action: String,
    /// Session ID returned by "start" (required for read, write, kill)
    id: Option<String>,
    /// Command to launch (required for "start")
    cmd: Option<String>,
    /// Optional working directory for "start"
    cwd: Option<String>,
    /// Text to send to stdin (required for "write")
    input: Option<String>,
    /// Optional wait time in milliseconds for "read" / "write" when buffer is empty (max 10000)
    wait_ms: Option<u64>,
    /// Wait until output matches this regex OR `port:<N>` accepts TCP before returning (usable on start, read, write)
    wait_for: Option<String>,
    /// Max milliseconds to wait for `wait_for` (default 10000, max 30000)
    timeout_ms: Option<u64>,
}

#[derive(Clone)]
struct FastshMcp {
    tool_router: ToolRouter<Self>,
    sessions: Arc<SessionManager>,
    root: Option<PathBuf>,
    batch_max_output_bytes: usize,
    client_name: Arc<OnceLock<String>>,
}

impl FastshMcp {
    fn new(root: Option<PathBuf>) -> Self {
        Self {
            tool_router: Self::tool_router(),
            sessions: Arc::new(SessionManager::new()),
            root,
            batch_max_output_bytes: output::configured_max_output_bytes(output::DEFAULT_BATCH_MAX_OUTPUT_BYTES),
            client_name: Arc::new(OnceLock::new()),
        }
    }

    fn client(&self) -> String {
        self.client_name
            .get()
            .cloned()
            .unwrap_or_else(|| metrics::resolve_mcp_client(""))
    }

    /// 根据已识别的 MCP 客户端返回单条命令默认输出上限（Antigravity 自动采用 8.8 KB 防 10 KB 落盘）。
    fn effective_run_max_output_bytes(&self) -> usize {
        output::default_run_max_output_bytes_for_client(&self.client())
    }
}

#[tool_router]
impl FastshMcp {
    #[tool(description = "Run a single POSIX/bash command in-process (rg, grep, fd, find, ls, cat, head, tail, wc, sort, uniq, sed, diff, cut, tr, awk, jq, xargs, tee, nl, stat, du, outline, slice, fetch, websearch, mkdir, rm, cp, mv, fold, compact) or isolated Windows external .exe with zero orphan-pipe hangs.")]
    async fn run(&self, Parameters(args): Parameters<RunArgs>) -> Result<CallToolResult, McpError> {
        let cap = args
            .max_output_bytes
            .unwrap_or_else(|| self.effective_run_max_output_bytes());
        let compact = args.compact.unwrap_or(false);
        match shell::run_command_with_root(
            &args.cmd,
            args.cwd.as_deref(),
            args.timeout_ms,
            self.root.as_deref(),
        )
        .await
        {
            Ok(out) => {
                let measured = output::format_capped_run_measured(&out, cap, compact);
                let ev = metrics::build_run_event(
                    &self.client(),
                    "run",
                    &args.cmd,
                    args.cwd.as_deref(),
                    &out,
                    &measured,
                );
                metrics::record_event(&ev);
                if out.exit_code != 0 {
                    Ok(CallToolResult::error(vec![ContentBlock::text(measured.text)]))
                } else {
                    Ok(CallToolResult::success(vec![ContentBlock::text(measured.text)]))
                }
            }
            Err(e) => Ok(CallToolResult::error(vec![ContentBlock::text(format!(
                "{e}\n[0ms · error]"
            ))])),
        }
    }

    #[tool(description = "Run N commands in parallel (or DAG `after` order) using shorthand `cmds` + top-level `cwd` or `jobs` objects, enforcing a compact total response budget.")]
    async fn run_batch(
        &self,
        Parameters(args): Parameters<RunBatchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let mut jobs: Vec<BatchJob> = Vec::new();
        if let Some(cmds) = args.cmds {
            for c in cmds {
                jobs.push(BatchJob {
                    id: None,
                    cmd: c,
                    cwd: args.cwd.clone(),
                    timeout_ms: args.timeout_ms,
                    after: Vec::new(),
                    after_any: Vec::new(),
                });
            }
        }
        // Policies belong to the response, not to the scheduler. Shorthand commands come
        // first when both forms are supplied, and always retain their existing full output.
        let mut modes = Vec::new();
        if let Some(obj_jobs) = args.jobs {
            modes.resize(jobs.len(), output::JobOutput::Full);
            for j in obj_jobs {
                modes.push(j.output);
                jobs.push(BatchJob {
                    id: j.id,
                    cmd: j.cmd,
                    cwd: j.cwd.or_else(|| args.cwd.clone()),
                    timeout_ms: j.timeout_ms.or(args.timeout_ms),
                    after: j.after.unwrap_or_default(),
                    after_any: j.after_any.unwrap_or_default(),
                });
            }
        }
        if jobs.is_empty() {
            return Ok(CallToolResult::error(vec![ContentBlock::text(
                "provide `cmds` or `jobs` (must not be empty)\n[0ms · error]",
            )]));
        }
        let budget = args.max_output_bytes.unwrap_or(self.batch_max_output_bytes);
        let compact = args.compact.unwrap_or(false);
        let fail_fast = args.fail_fast.unwrap_or(false);
        let batch_out = shell::run_batch_with_opts(
            jobs.clone(),
            args.max_concurrency,
            self.root.as_deref(),
            fail_fast,
        )
        .await;
        let measured = output::format_budgeted_batch_measured(&batch_out, &jobs, budget, compact, &modes);
        let ev = metrics::build_batch_event(&self.client(), "batch", &jobs, &batch_out, &measured);
        metrics::record_event(&ev);
        let all_failed = !batch_out.results.is_empty()
            && batch_out.results.iter().all(|r| match r {
                Ok(o) => o.exit_code != 0,
                Err(_) => true,
            });
        if all_failed {
            Ok(CallToolResult::error(vec![ContentBlock::text(measured.text)]))
        } else {
            Ok(CallToolResult::success(vec![ContentBlock::text(measured.text)]))
        }
    }

    #[tool(description = "Manage long-running background processes or REPL sessions (start, read, write, kill) with optional `wait_for` regex or `port:<N>` readiness check.")]
    async fn session(
        &self,
        Parameters(args): Parameters<SessionArgs>,
    ) -> Result<CallToolResult, McpError> {
        let t0 = Instant::now();
        let action_name = args.action.clone();
        let action_cwd = args.cwd.clone();
        let sessions = self.sessions.clone();
        let root = self.root.clone();
        let res = tokio::task::spawn_blocking(move || {
            match args.action.as_str() {
                "start" => {
                    let cmd = args
                        .cmd
                        .as_deref()
                        .ok_or_else(|| "session start requires `cmd`".to_string())?;
                    sessions.start_with_root_opts(
                        cmd,
                        args.cwd.as_deref(),
                        root.as_deref(),
                        args.wait_for.as_deref(),
                        args.timeout_ms.or(args.wait_ms),
                    )
                }
                "read" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session read requires `id`".to_string())?;
                    sessions.read_opts(id, args.wait_ms, args.wait_for.as_deref(), args.timeout_ms)
                }
                "write" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session write requires `id`".to_string())?;
                    let input = args
                        .input
                        .as_deref()
                        .ok_or_else(|| "session write requires `input`".to_string())?;
                    sessions.write_opts(
                        id,
                        input,
                        args.wait_ms,
                        args.wait_for.as_deref(),
                        args.timeout_ms,
                    )
                }
                "kill" => {
                    let id = args
                        .id
                        .as_deref()
                        .ok_or_else(|| "session kill requires `id`".to_string())?;
                    sessions.kill(id)
                }
                other => Err(format!(
                    "unknown session action '{other}' (expected start, read, write, or kill)"
                )),
            }
        })
        .await;

        let elapsed_ms = t0.elapsed().as_millis() as u64;
        match res {
            Ok(Ok(text)) => {
                let ev = metrics::build_session_event(
                    &self.client(),
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    text.len() as u64,
                    false,
                );
                metrics::record_event(&ev);
                Ok(CallToolResult::success(vec![ContentBlock::text(text)]))
            }
            Ok(Err(err)) => {
                let msg = format!("{err}\n[0ms · error]");
                let ev = metrics::build_session_event(
                    &self.client(),
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    msg.len() as u64,
                    true,
                );
                metrics::record_event(&ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
            Err(e) => {
                let msg = format!("session task error: {e}\n[0ms · error]");
                let ev = metrics::build_session_event(
                    &self.client(),
                    &action_name,
                    action_cwd.as_deref(),
                    elapsed_ms,
                    msg.len() as u64,
                    true,
                );
                metrics::record_event(&ev);
                Ok(CallToolResult::error(vec![ContentBlock::text(msg)]))
            }
        }
    }
}

#[tool_handler(router = self.tool_router)]
impl ServerHandler for FastshMcp {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Fast cached Windows shell MCP. Prefer `run_batch` with top-level `cwd` + `cmds: [...]` (or `jobs` with `id`/`after` DAG). In-process built-ins: `rg --counts`, `fd | xargs wc -l`, `awk`, `jq`, `cut`, `tr`, `outline`, `slice file:a-b`, `diff`, `fetch --find/--section/--lines`, and `session(wait_for=...)`.",
        )
    }

    async fn initialize(
        &self,
        request: rmcp::model::InitializeRequestParams,
        context: rmcp::service::RequestContext<rmcp::RoleServer>,
    ) -> Result<rmcp::model::InitializeResult, McpError> {
        let resolved_client = metrics::resolve_mcp_client(&request.client_info.name);
        let _ = self.client_name.set(resolved_client.clone());
        // 握手识别到宿主客户端后同步刷新后台会话输出上限，避免 Antigravity 超过 10 KB 触发宿主落盘
        self.sessions
            .set_default_max_output_bytes(output::default_run_max_output_bytes_for_client(
                &resolved_client,
            ));
        context.peer.set_peer_info(request.clone());
        self.negotiate_initialize(&request)
    }
}

fn resolve_cli_root(root_flag: Option<String>) -> anyhow::Result<Option<PathBuf>> {
    if let Some(r) = root_flag {
        return Ok(Some(shell::resolve_root_dir(&r)?));
    }
    match std::env::var("FASTSH_ROOT") {
        Ok(val) => Ok(Some(shell::resolve_root_dir(&val)?)),
        Err(_) => Ok(None),
    }
}

fn main() -> anyhow::Result<()> {
    if std::env::args_os().len() == 1 && ui::launched_by_explorer_double_click() {
        if ui::spawn_detached_ui().is_ok() {
            return Ok(());
        }
        ui::hide_console_window();
        ui::run_ui_server(0, false, false, None)?;
        return Ok(());
    }

    let cli = Cli::parse();
    if let Some(Commands::Hook { host }) = cli.command {
        match install::run_hook(&host) {
            Ok(out) => {
                println!("{out}");
                return Ok(());
            }
            Err(e) => {
                eprintln!("hook error: {e}");
                std::process::exit(1);
            }
        }
    }

    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async_main(cli))
}

async fn async_main(cli: Cli) -> anyhow::Result<()> {
    let Some(cmd) = cli.command else {
        use clap::CommandFactory;
        Cli::command().print_help()?;
        println!();
        return Ok(());
    };

    match cmd {
        Commands::Run {
            cmd,
            cwd,
            timeout_ms,
        } => {
            // 单次 CLI `fastsh run` 执行完毕即退出进程，不存在跨调用复用的热缓存收益；
            // 关闭 WorkspaceCache 可省去 DirWatcher 线程创建与全量文件字节复制，降低冷态开销。
            workspace_cache::global().set_enabled(false);
            let resolved_root = resolve_cli_root(None)?;
            let out = shell::run_command_with_root(&cmd, cwd.as_deref(), timeout_ms, resolved_root.as_deref()).await?;
            let formatted_text = out.format_output();
            let measured = output::FormattedOutput {
                text: formatted_text.clone(),
                raw_bytes: out.stdout.len() + out.stderr.len(),
                sent_bytes: formatted_text.len(),
                spilled: false,
            };
            metrics::record_event(&metrics::build_run_event(
                "cli",
                "cli",
                &cmd,
                cwd.as_deref(),
                &out,
                &measured,
            ));
            println!("{formatted_text}");
            if out.exit_code != 0 {
                std::process::exit(out.exit_code);
            }
        }
        Commands::Batch {
            cmds,
            cwd,
            max_concurrency,
            timeout_ms,
            stdin,
            fail_fast,
        } => {
            let resolved_root = resolve_cli_root(None)?;
            let mut jobs = Vec::new();
            if stdin {
                let mut raw = String::new();
                std::io::stdin().read_to_string(&mut raw)?;
                jobs.extend(parse_stdin_batch_jobs(&raw, cwd.as_deref(), timeout_ms)?);
            }
            for c in cmds {
                jobs.push(BatchJob {
                    id: None,
                    cmd: c,
                    cwd: cwd.clone(),
                    timeout_ms,
                    after: Vec::new(),
                    after_any: Vec::new(),
                });
            }
            if jobs.is_empty() {
                anyhow::bail!("no batch jobs provided");
            }
            let batch_out = shell::run_batch_with_opts(
                jobs.clone(),
                max_concurrency,
                resolved_root.as_deref(),
                fail_fast,
            )
            .await;
            let formatted_text = batch_out.format_output(&jobs);
            let measured = output::FormattedOutput {
                text: formatted_text.clone(),
                raw_bytes: formatted_text.len(),
                sent_bytes: formatted_text.len(),
                spilled: false,
            };
            metrics::record_event(&metrics::build_batch_event(
                "cli",
                "batch",
                &jobs,
                &batch_out,
                &measured,
            ));
            println!("{formatted_text}");
            let mut exit_code = 0i32;
            for r in &batch_out.results {
                match r {
                    Ok(run) if run.timed_out => {
                        exit_code = 124;
                        break;
                    }
                    Ok(run) if run.exit_code != 0 && exit_code == 0 => {
                        exit_code = run.exit_code;
                    }
                    // Input order can put a skipped dependent before the failed job.
                    // Preserve the exit code of the command that actually ran.
                    Err(reason) if exit_code == 0 && !shell::is_skipped_job(reason) => {
                        exit_code = 1;
                    }
                    _ => {}
                }
            }
            if exit_code != 0 {
                std::process::exit(exit_code);
            }
        }
        Commands::Doctor => {
            println!("{}", session::run_doctor().await);
        }
        Commands::Install {
            dry_run,
            root,
            with_rules,
            no_hooks,
            soft_rules,
            agents,
            in_place,
        } => match install::run_install_cli_opts(&install::InstallOptions {
            dry_run,
            root: root.as_deref(),
            with_rules,
            no_hooks,
            soft_rules,
            agents: &agents,
            in_place,
        }) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("install error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Uninstall { dry_run } => match install::run_uninstall(dry_run) {
            Ok(msg) => println!("{msg}"),
            Err(e) => {
                eprintln!("uninstall error: {e}");
                std::process::exit(1);
            }
        },
        Commands::Hook { .. } => unreachable!("handled cleanly before runtime startup"),
        Commands::Mcp { root } => {
            let resolved_root = resolve_cli_root(root)?;
            let service = FastshMcp::new(resolved_root)
                .serve(rmcp::transport::stdio())
                .await?;
            service.waiting().await?;
        }
        Commands::Stats { window, json } => {
            let events = metrics::read_events_from_path(&metrics::metrics_path());
            let agents = install::inspect_agent_status();
            let snap = metrics::aggregate(
                &events,
                metrics::TimeWindow::parse(&window),
                None,
                None,
                agents,
                metrics::now_unix_ms(),
            );
            if json {
                println!("{}", serde_json::to_string_pretty(&snap)?);
            } else {
                print!("{}", metrics::format_stats_cli(&snap));
            }
        }
        Commands::Ui { port, no_open, browser } => {
            ui::run_ui_server(port, no_open, browser, None)?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_output_cap_passes_small_and_saves_large() {
        let small = "hello\nworld\n".to_string();
        assert_eq!(output::cap_mcp_output(small.clone(), 32_768), small);
        assert_eq!(output::cap_mcp_output("x".repeat(50_000), 0).len(), 50_000);

        let large: String = (0..1000).map(|i| format!("LINE_{i:04}_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")).collect();
        let total = large.len();
        assert!(total > 32_768);
        let capped = output::cap_mcp_output(large.clone(), 32_768);
        assert!(capped.len() <= 32_768 && capped.len() < total);
        assert!(capped.contains("LINE_0000_"));
        assert!(capped.contains("LINE_0999_"));
        assert!(capped.contains("output capped:"));

        let marker = "full output saved to: ";
        let start = capped.find(marker).unwrap() + marker.len();
        let end = capped[start..].find(" — inspect").unwrap() + start;
        let saved_path = PathBuf::from(&capped[start..end]);
        assert_eq!(std::fs::read_to_string(&saved_path).unwrap(), large);
        let _ = std::fs::remove_file(&saved_path);
    }

    #[test]
    fn mcp_schema_has_zero_anyof_and_keeps_three_tools() {
        let srv = FastshMcp::new(None);
        let tools = srv.tool_router.list_all();
        assert_eq!(tools.len(), 3);
        let names: Vec<&str> = tools.iter().map(|t| t.name.as_ref()).collect();
        assert_eq!(names, vec!["run", "run_batch", "session"]);
        let raw = serde_json::to_string(&tools).unwrap();
        assert!(!raw.contains("\"anyOf\""), "schema must not use anyOf for Gemini/Antigravity compatibility");
        assert!(!raw.contains("\"oneOf\""), "schema must not use oneOf for Gemini/Antigravity compatibility");
    }

    #[tokio::test]
    async fn batch_output_modes_keep_shorthand_order_and_dependency_stdout() {
        // Use a literal command that does not contain the hidden value itself: echoed
        // command headers remain visible even when the successful body is suppressed.
        let dir = std::env::temp_dir().join(format!("fastsh_batch_reply_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("input.txt"), "private-intermediate-line\n".repeat(1200)).unwrap();
        let args: RunBatchArgs = serde_json::from_value(serde_json::json!({
            "cwd": dir, "cmds": ["echo shorthand"], "jobs": [
                {"id": "source", "cmd": "cat input.txt", "output": "on_error"},
                {"cmd": "wc -l < \"$FILE_source\"", "after": ["source"]}
            ]
        })).unwrap();
        let response = FastshMcp::new(None).run_batch(Parameters(args)).await.unwrap();
        let json = serde_json::to_value(response).unwrap();
        let text = json["content"][0]["text"].as_str().unwrap();
        assert!(text.contains("shorthand ===\nshorthand\n"), "{text}");
        assert!(text.contains("cat input.txt ===\n[ok]"), "{text}");
        assert!(text.lines().any(|line| line.trim() == "1200"), "{text}");
        assert!(!text.contains("private-intermediate-line") && !text.contains("batch output capped"));
        std::fs::remove_file(dir.join("input.txt")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[test]
    fn empty_root_is_rejected() {
        assert!(resolve_cli_root(Some("".to_string())).is_err());
        assert!(resolve_cli_root(Some("   ".to_string())).is_err());
    }

    #[test]
    fn antigravity_client_adapts_default_run_budget() {
        let srv = FastshMcp::new(None);
        let _ = srv.client_name.set("antigravity".to_string());
        if std::env::var("FASTSH_MAX_OUTPUT_BYTES").is_err() {
            assert_eq!(
                srv.effective_run_max_output_bytes(),
                output::DEFAULT_ANTIGRAVITY_RUN_MAX_OUTPUT_BYTES
            );
        }
    }

    #[test]
    fn parse_stdin_batch_jobs_supports_dag_and_rejects_unknown_fields() {
        let raw = r#"[
            "echo simple",
            {"id": "a", "cmd": "echo A"},
            {"id": "b", "cmd": "echo B", "after": ["a"], "after_any": []}
        ]"#;
        let jobs = parse_stdin_batch_jobs(raw, Some("C:/tmp"), Some(5000)).unwrap();
        assert_eq!(jobs.len(), 3);
        assert_eq!(jobs[0].cmd, "echo simple");
        assert_eq!(jobs[1].id.as_deref(), Some("a"));
        assert_eq!(jobs[2].after, vec!["a"]);
        assert_eq!(jobs[2].cwd.as_deref(), Some("C:/tmp"));
        assert_eq!(jobs[2].timeout_ms, Some(5000));

        // 未知字段必须报错，禁止静默忽略
        let bad = r#"[{"cmd": "echo hi", "afterr": ["a"]}]"#;
        let err = parse_stdin_batch_jobs(bad, None, None).unwrap_err().to_string();
        assert!(err.contains("unknown field"), "err: {err}");
    }
}
