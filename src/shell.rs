use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aho_corasick::AhoCorasick;
use deno_task_shell::parser::{
    self, CommandInner, IoFile, PipelineInner, Sequence, SequentialList, WordPart,
};
use deno_task_shell::{
    execute_with_pipes, pipe, EnvChange, ExecuteResult, KillSignal, ShellCommand,
    ShellCommandContext, ShellPipeReader, ShellPipeWriter, ShellState, SignalKind,
};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use glob::Pattern;
use grep_matcher::{Captures, Matcher};
use grep_regex::RegexMatcherBuilder;
use grep_searcher::{
    BinaryDetection, SearcherBuilder, Sink, SinkContext, SinkContextKind, SinkFinish, SinkMatch,
};
use ignore::{WalkBuilder, WalkState};

use crate::builtins_code::{JqCommand, OutlineCommand, SliceCommand};
use crate::builtins_text::{
    AwkCommand, CompactCommand, CutCommand, DateCommand, DuCommand, EnvCommand, FoldCommand,
    NlCommand, PathUtilCommand, PathUtilKind, PrintfCommand, StatCommand, TeeCommand, TouchCommand,
    TrCommand, WhichCommand, XargsCommand,
};
use crate::diff::{self, DiffOp};
use crate::encoding::{
    fallback_encoding_from_env_map, file_needs_fallback, for_each_decoded_line,
    for_each_decoded_slice_line, probe_needs_fallback, resolve_encoding_mode, to_grep_encoding,
    EncodingMode, IconvCommand, PipeReaderAdapter, FALLBACK_PROBE_BYTES,
};
use crate::output;
use crate::runner_win::{self, OwnedHandle};
use crate::web;
use crate::workspace_cache::{self, CachedFileEntry, DirWatcher};

static ACTIVE_WALKS: AtomicUsize = AtomicUsize::new(0);

struct WalkPermit;
impl WalkPermit {
    fn acquire() -> Self {
        ACTIVE_WALKS.fetch_add(1, Ordering::Relaxed);
        Self
    }
    fn threads(&self) -> usize {
        let cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4);
        let active = ACTIVE_WALKS.load(Ordering::Relaxed).max(1);
        (cpus / active).clamp(1, 8)
    }
}
impl Drop for WalkPermit {
    fn drop(&mut self) {
        ACTIVE_WALKS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Execution telemetry collected during a shell run.
#[derive(Debug, Clone)]
pub struct SourceRef {
    pub url: String,
    pub cache_path: Option<PathBuf>,
    pub kind: String,
    pub query: Option<String>,
    pub keep_links: bool,
    #[allow(dead_code)]
    pub filtered: bool,
}

#[derive(Debug, Default)]
pub struct ExecStats {
    pub used_builtin: AtomicBool,
    pub used_external: AtomicBool,
    pub reaped_helpers: AtomicUsize,
    pub timed_out: AtomicBool,
    pub abort_flag: AtomicBool,
    /// 记录本次命令执行链路（含管道上游）是否触发过 `--root` 越界拦截，防止被管道下游 exit 0 掩盖。
    pub root_blocked: AtomicBool,
    pub web_tag: Mutex<Option<String>>,
    pub hint: Mutex<Option<String>>,
    pub source_ref: Mutex<Option<SourceRef>>,
    pub web_raw_bytes: AtomicUsize,
    pub web_hits: AtomicUsize,
    pub web_cached_hits: AtomicUsize,
}

/// Output of a single `run_command` execution.
#[derive(Debug, Clone)]
pub struct RunOutput {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub elapsed_ms: u128,
    pub elapsed_us: u128,
    pub used_builtin: bool,
    pub used_external: bool,
    pub reaped_helpers: usize,
    pub timed_out: bool,
    pub web_tag: Option<String>,
    pub hint: Option<String>,
    pub source_ref: Option<SourceRef>,
    pub web_raw_bytes: usize,
    pub web_hits: usize,
    pub web_cached_hits: usize,
}

impl RunOutput {
    pub fn timing_footer(&self) -> String {
        let time_str = if self.web_tag.is_some() && self.elapsed_us < 1000 {
            format!("{:.1}ms", self.elapsed_us as f64 / 1000.0)
        } else {
            format!("{}ms", self.elapsed_ms)
        };
        let label = match (&self.web_tag, self.used_builtin, self.used_external) {
            (Some(tag), _, false) => tag.clone(),
            (_, _, false) => "built-in".to_string(),
            (_, false, true) => "external".to_string(),
            (_, true, true) => "mixed".to_string(),
        };
        let mut parts = vec![time_str, label];
        if self.reaped_helpers == 1 {
            parts.push("closed 1 background helper".to_string());
        } else if self.reaped_helpers > 1 {
            parts.push(format!("closed {} background helpers", self.reaped_helpers));
        }
        if let Some(ref h) = self.hint {
            if !h.is_empty() {
                parts.push(h.clone());
            }
        }
        if self.timed_out {
            parts.push("timed out".to_string());
        } else if self.exit_code != 0 {
            parts.push(format!("exit {}", self.exit_code));
        }
        format!("[{}]", parts.join(" · "))
    }

    pub fn format_output(&self) -> String {
        let mut out = String::new();
        if !self.stdout.is_empty() {
            out.push_str(&self.stdout);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        if !self.stderr.is_empty() {
            if !out.is_empty() {
                out.push_str("[stderr]\n");
            }
            out.push_str(&self.stderr);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(&self.timing_footer());
        out
    }
}

/// Single job in a `run_batch` fan-out or DAG.
#[derive(Debug, Clone)]
pub struct BatchJob {
    pub id: Option<String>,
    pub cmd: String,
    pub cwd: Option<String>,
    pub timeout_ms: Option<u64>,
    pub after: Vec<String>,
    pub after_any: Vec<String>,
}

/// Result of a `run_batch` execution.
#[derive(Debug, Clone)]
pub struct BatchOutput {
    pub results: Vec<Result<RunOutput, String>>,
    pub total_elapsed_ms: u128,
}

/// The scheduler returns this prefix only for jobs that never started. Keep
/// those separate from real execution errors in CLI, MCP and metrics.
pub(crate) fn is_skipped_job(reason: &str) -> bool {
    reason.starts_with("skipped:")
}

impl BatchOutput {
    pub fn format_output(&self, cmds: &[BatchJob]) -> String {
        let mut out = String::new();
        let mut builtin_count = 0usize;
        let mut external_count = 0usize;
        let mut error_count = 0usize;
        let mut skipped_count = 0usize;

        for (i, (job, res)) in cmds.iter().zip(self.results.iter()).enumerate() {
            if i > 0 {
                out.push_str("\n\n");
            }
            out.push_str(&format!("=== [{}] {} ===\n", i + 1, job.cmd));
            match res {
                Ok(run) => {
                    if run.used_external {
                        external_count += 1;
                    } else {
                        builtin_count += 1;
                    }
                    if run.exit_code != 0 || run.timed_out {
                        error_count += 1;
                    }
                    out.push_str(&run.format_output());
                }
                Err(err) => {
                    if is_skipped_job(err) {
                        skipped_count += 1;
                    } else {
                        error_count += 1;
                    }
                    out.push_str(&format!("error: {err}\n[0ms · error]"));
                }
            }
        }

        let total = self.results.len();
        let mut footer_parts = vec![
            format!("{}ms", self.total_elapsed_ms),
            format!("{total} jobs"),
        ];
        if external_count == 0 {
            footer_parts.push(format!("{builtin_count} built-in"));
        } else if builtin_count == 0 {
            footer_parts.push(format!("{external_count} external"));
        } else {
            footer_parts.push(format!("{builtin_count} built-in, {external_count} external"));
        }
        if error_count > 0 {
            footer_parts.push(format!("{error_count} failed"));
        }
        if skipped_count > 0 {
            footer_parts.push(format!("{skipped_count} skipped"));
        }
        out.push_str(&format!("\n\n[{}]", footer_parts.join(" · ")));
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PathAccess {
    Read,
    Write,
    Unlink,
}

#[derive(Clone)]
pub(crate) struct ExecCtx {
    pub stats: Arc<ExecStats>,
    pub root: Option<PathBuf>,
    pub abort_event: Option<Arc<OwnedHandle>>,
    pub allowed_read_files: Arc<Vec<PathBuf>>,
}

impl ExecCtx {
    pub fn resolve_path(
        &self,
        cwd: &Path,
        raw: &str,
        access: PathAccess,
    ) -> Result<PathBuf, String> {
        let candidate = resolve_arg_path(cwd, raw);
        match &self.root {
            Some(r) => match check_path_within_root_access(r, &candidate, access) {
                Ok(p) => Ok(p),
                Err(err) => {
                    if access == PathAccess::Read {
                        if let Ok(canon) = canonicalize_clean(&candidate) {
                            let in_job_allowlist = !self.allowed_read_files.is_empty()
                                && self.allowed_read_files.iter().any(|allowed| {
                                    path_starts_with_ci(allowed, &canon)
                                        && path_starts_with_ci(&canon, allowed)
                                });
                            // 放行本进程亲手创建的溢流 spill 文件（仅只读），解决 `--root` 下
                            // 输出截断后无法用 `slice`/`rg`/`cat` 读回溢流文件的自相矛盾。
                            if in_job_allowlist || output::is_registered_spill_file(&canon) {
                                return Ok(canon);
                            }
                        }
                    }
                    self.stats.root_blocked.store(true, Ordering::Relaxed);
                    Err(err)
                }
            },
            None => Ok(candidate),
        }
    }
}

/// Normalizes `/f/...`, `F:/...`, and `F:\...` into a native Windows `PathBuf`.
pub fn normalize_windows_path(raw: &str) -> PathBuf {
    let trimmed = raw.trim();
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() {
        if bytes.len() == 2 {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            return PathBuf::from(format!("{drive}:\\"));
        }
        if bytes[2] == b'/' || bytes[2] == b'\\' {
            let drive = (bytes[1] as char).to_ascii_uppercase();
            let rest = trimmed[3..].replace('/', "\\");
            return PathBuf::from(format!("{drive}:\\{rest}"));
        }
    }
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let drive = (bytes[0] as char).to_ascii_uppercase();
        let rest = &trimmed[2..];
        let normalized_rest = rest.replace('/', "\\");
        if normalized_rest.is_empty() {
            return PathBuf::from(format!("{drive}:\\"));
        }
        return PathBuf::from(format!("{drive}:{normalized_rest}"));
    }
    PathBuf::from(trimmed.replace('/', "\\"))
}

/// Canonicalizes an existing path and strips the Windows `\\?\` verbatim prefix
/// when the resulting path fits safely below `MAX_PATH` (260 UTF-16 code units).
///
/// 对接近或超过 260 字符的超长路径保留 `\\?\` 前缀，避免未开启系统全局长路径的
/// Windows 主机在后续 `fs::metadata` / `File::open` 时报 `os error 2/3`。
pub fn canonicalize_clean(path: &Path) -> io::Result<PathBuf> {
    let canon = fs::canonicalize(path)?;
    let s = canon.to_string_lossy();
    if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
        let candidate = format!(r"\\{stripped}");
        if candidate.encode_utf16().count() < 248 {
            Ok(PathBuf::from(candidate))
        } else {
            Ok(canon)
        }
    } else if let Some(stripped) = s.strip_prefix(r"\\?\") {
        if stripped.encode_utf16().count() < 248 {
            Ok(PathBuf::from(stripped))
        } else {
            Ok(canon)
        }
    } else {
        Ok(canon)
    }
}

/// Resolves and canonicalizes a `--root` fence directory.
pub fn resolve_root_dir(raw: &str) -> anyhow::Result<PathBuf> {
    if raw.trim().is_empty() {
        anyhow::bail!("root path cannot be empty");
    }
    let abs = resolve_cwd(Some(raw))?;
    let clean = canonicalize_clean(&abs)?;
    if !clean.is_dir() {
        anyhow::bail!("root path is not a directory: {}", clean.display());
    }
    Ok(clean)
}

fn normalize_lexical_components(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    out
}

fn path_starts_with_ci(candidate: &Path, root: &Path) -> bool {
    let c_comps: Vec<String> = candidate
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    let r_comps: Vec<String> = root
        .components()
        .map(|c| c.as_os_str().to_string_lossy().to_ascii_lowercase())
        .collect();
    c_comps.len() >= r_comps.len() && c_comps[..r_comps.len()] == r_comps[..]
}

fn blocked_root_err() -> String {
    "[blocked by --root: path escapes allowed root]".to_string()
}

/// Fail-closed root containment check for Read, Write, and Unlink operations.
pub(crate) fn check_path_within_root_access(
    root: &Path,
    candidate: &Path,
    access: PathAccess,
) -> Result<PathBuf, String> {
    use std::path::Component;
    let clean_root = canonicalize_clean(root).map_err(|_| blocked_root_err())?;

    // Reject drive-relative paths like `D:foo` unless already joined cleanly
    let mut comps = candidate.components();
    if let Some(Component::Prefix(pref)) = comps.next() {
        if !candidate.has_root() {
            let _ = pref;
            return Err(blocked_root_err());
        }
    }

    let abs = std::path::absolute(candidate).map_err(|_| blocked_root_err())?;
    let raw_comps: Vec<Component<'_>> = abs.components().collect();
    let mut cur = PathBuf::new();

    for (idx, comp) in raw_comps.iter().enumerate() {
        let is_last = idx + 1 == raw_comps.len();
        match comp {
            Component::Prefix(p) => cur.push(p.as_os_str()),
            Component::RootDir => cur.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if !cur.pop() {
                    return Err(blocked_root_err());
                }
            }
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) => {
                        let is_sym = meta.file_type().is_symlink();
                        if is_last && access == PathAccess::Unlink && is_sym {
                            // Removing/moving a symlink inside root: verify its parent resolves inside root.
                            let parent = cur.parent().ok_or_else(blocked_root_err)?;
                            let clean_parent =
                                canonicalize_clean(parent).map_err(|_| blocked_root_err())?;
                            if !path_starts_with_ci(&clean_parent, &clean_root) {
                                return Err(blocked_root_err());
                            }
                            return Ok(clean_parent.join(seg));
                        }
                        if is_sym || meta.is_dir() || is_last {
                            // Canonicalize existing directory / reparse point right away so a later `..`
                            // cannot lexically undo a junction that crossed out of root.
                            cur = canonicalize_clean(&cur).map_err(|_| blocked_root_err())?;
                        } else {
                            // Non-dir file in intermediate position: fail closed.
                            cur = canonicalize_clean(&cur).map_err(|_| blocked_root_err())?;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(_) => return Err(blocked_root_err()),
                }
            }
        }
    }

    let final_clean = normalize_lexical_components(&cur);
    if path_starts_with_ci(&final_clean, &clean_root) {
        Ok(final_clean)
    } else {
        Err(blocked_root_err())
    }
}

/// Ensures `candidate` (existing or not yet created) stays inside canonical `root`.
pub fn check_path_within_root(root: &Path, candidate: &Path) -> Result<PathBuf, String> {
    check_path_within_root_access(root, candidate, PathAccess::Write)
}

/// Resolves an optional `cwd` string without `\\?\` verbatim prefixes.
pub fn resolve_cwd(cwd: Option<&str>) -> anyhow::Result<PathBuf> {
    let base = std::env::current_dir()?;
    let target = match cwd {
        Some(raw) if !raw.trim().is_empty() => {
            let p = normalize_windows_path(raw);
            if p.is_absolute() {
                p
            } else {
                base.join(p)
            }
        }
        _ => base,
    };
    let abs = std::path::absolute(&target)?;
    Ok(abs)
}

pub(crate) fn resolve_arg_path(cwd: &Path, raw: &str) -> PathBuf {
    use std::path::Component;
    let trimmed = raw.trim();
    // 直接返回规范化前的 cwd，避免拼出冗余的 `cwd\.` 干扰缓存键与遍历路径
    if trimmed == "." {
        return cwd.to_path_buf();
    }
    let p = normalize_windows_path(trimmed);
    if p.is_absolute() || matches!(p.components().next(), Some(Component::Prefix(_))) {
        p
    } else {
        cwd.join(p)
    }
}

/// Normalizes `/f/...`, `/dev/null`, and `F:\...` tokens inside a POSIX command string
/// before passing it to `deno_task_shell::parser::parse`.
pub fn preprocess_command(cmd: &str) -> String {
    let bytes = cmd.as_bytes();
    let mut out = String::with_capacity(cmd.len() + 8);
    let mut i = 0;
    let mut in_single_quote = false;
    let mut in_double_quote = false;

    while i < bytes.len() {
        let ch = cmd[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();

        if ch == '\'' && !in_double_quote {
            in_single_quote = !in_single_quote;
            out.push(ch);
            i += ch_len;
            continue;
        }

        if in_single_quote {
            out.push(ch);
            i += ch_len;
            continue;
        }

        if in_double_quote
            && ch == '\\'
            && i + 1 < bytes.len()
            && matches!(bytes[i + 1], b'\\' | b'"')
        {
            out.push('\\');
            out.push(bytes[i + 1] as char);
            i += 2;
            continue;
        }

        if ch == '"' {
            in_double_quote = !in_double_quote;
            out.push(ch);
            i += ch_len;
            continue;
        }

        // Convert MSYS/Git-Bash drive path `/f/foo` or `/dev/null` at a token boundary
        let at_boundary = i == 0
            || matches!(
                bytes[i - 1],
                b' ' | b'\t' | b'\n' | b'\r' | b'=' | b'>' | b'<' | b'(' | b'"' | b';' | b',' | b'|' | b'&'
            );

        if at_boundary && !in_double_quote && bytes[i..].starts_with(b"/dev/null") {
            let after = bytes.get(i + 9).copied();
            if after.is_none()
                || matches!(
                    after,
                    Some(b' ' | b'\t' | b'\n' | b'\r' | b';' | b'|' | b'&' | b')' | b'>' | b'<')
                )
            {
                out.push_str("NUL");
                i += 9;
                continue;
            }
        }

        if at_boundary
            && !in_double_quote
            && ch == '/'
            && i + 2 < bytes.len()
            && bytes[i + 1].is_ascii_alphabetic()
            && bytes[i + 2] == b'/'
        {
            let drive = (bytes[i + 1] as char).to_ascii_uppercase();
            out.push(drive);
            out.push(':');
            out.push('/');
            i += 3;
            continue;
        }

        // Convert `F:\foo\bar` outside single quotes to `F:/foo/bar` so POSIX parser
        // does not strip backslashes as escape sequences. Inside double quotes, continue
        // across spaces and parentheses until the closing `"` or newline; a trailing `\`
        // directly before `"` inside a Windows path (e.g. `"C:\中文\"`) is normalized to `/`
        // so it does not escape the closing quote.
        if at_boundary
            && ch.is_ascii_alphabetic()
            && i + 2 < bytes.len()
            && bytes[i + 1] == b':'
            && (bytes[i + 2] == b'\\' || bytes[i + 2] == b'/')
        {
            let drive = ch.to_ascii_uppercase();
            out.push(drive);
            out.push(':');
            out.push('/');
            i += 3;
            while i < bytes.len() {
                let next = cmd[i..].chars().next().unwrap();
                if in_double_quote && next == '\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    out.push('/');
                    i += 1;
                    break;
                }
                let stop = if in_double_quote {
                    matches!(next, '"' | '\n' | '\r')
                } else {
                    matches!(next, ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '>' | '<' | ')' | '"' | '\'')
                };
                if stop {
                    break;
                }
                if next == '\\' {
                    out.push('/');
                } else {
                    out.push(next);
                }
                i += next.len_utf8();
            }
            continue;
        }

        // Convert relative Windows backslash paths (`.\foo\bar` / `..\foo\bar`) at token
        // boundaries outside single quotes to POSIX slashes so backslashes are not stripped.
        let rel_win_prefix_len = if at_boundary && ch == '.' {
            if bytes[i..].starts_with(b".\\") {
                Some(2usize)
            } else if bytes[i..].starts_with(b"..\\") {
                Some(3usize)
            } else {
                None
            }
        } else {
            None
        };
        if let Some(plen) = rel_win_prefix_len {
            if plen == 2 {
                out.push_str("./");
            } else {
                out.push_str("../");
            }
            i += plen;
            while i < bytes.len() {
                let next = cmd[i..].chars().next().unwrap();
                if in_double_quote && next == '\\' && i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    out.push('/');
                    i += 1;
                    break;
                }
                let stop = if in_double_quote {
                    matches!(next, '"' | '\n' | '\r')
                } else {
                    matches!(next, ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '>' | '<' | ')' | '"' | '\'')
                };
                if stop {
                    break;
                }
                if next == '\\' {
                    out.push('/');
                } else {
                    out.push(next);
                }
                i += next.len_utf8();
            }
            continue;
        }

        out.push(ch);
        i += ch_len;
    }

    out
}

pub fn is_builtin_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "awk"
            | "basename"
            | "cat"
            | "cd"
            | "compact"
            | "cp"
            | "cut"
            | "date"
            | "diff"
            | "dirname"
            | "du"
            | "echo"
            | "env"
            | "exit"
            | "export"
            | "fd"
            | "fetch"
            | "find"
            | "fold"
            | "grep"
            | "head"
            | "iconv"
            | "jq"
            | "ls"
            | "mkdir"
            | "mv"
            | "nl"
            | "outline"
            | "printf"
            | "pwd"
            | "realpath"
            | "rg"
            | "rm"
            | "sed"
            | "set"
            | "shopt"
            | "sleep"
            | "slice"
            | "sort"
            | "stat"
            | "tail"
            | "tee"
            | "test"
            | "["
            | "touch"
            | "tr"
            | "true"
            | "false"
            | ":"
            | "uniq"
            | "unset"
            | "wc"
            | "websearch"
            | "which"
            | "xargs"
    )
}

fn parse_head_limit_from_pipeline(inner: &PipelineInner) -> Option<usize> {
    if let PipelineInner::Command(c) = inner {
        if let CommandInner::Simple(s) = &c.inner {
            let first = s
                .args
                .first()
                .and_then(literal_word_text)
                .map(|v| v.to_ascii_lowercase());
            if first.as_deref() == Some("head") {
                let rest: Vec<String> = s.args.iter().skip(1).filter_map(literal_word_text).collect();
                if rest.is_empty() {
                    return Some(10);
                }
                if rest.len() == 2 && (rest[0] == "-n" || rest[0] == "--lines") {
                    return rest[1].parse::<usize>().ok();
                }
                if rest.len() == 1 {
                    if let Some(n) = rest[0].strip_prefix("-n") {
                        return n.parse::<usize>().ok();
                    }
                    if let Some(n) = rest[0].strip_prefix('-') {
                        if n.chars().all(|ch| ch.is_ascii_digit()) {
                            return n.parse::<usize>().ok();
                        }
                    }
                }
            }
        }
    }
    None
}

type FetchPipeSpec = (Vec<String>, bool, Option<usize>);
type CachedByteRecord = (PathBuf, u64, u128, Arc<Vec<u8>>);
type SharedCachedByteRecords = Arc<Mutex<Vec<CachedByteRecord>>>;

#[derive(Default)]
struct AstWalkInfo {
    has_builtin: bool,
    externals: Vec<String>,
    builtin_aliases: HashSet<String>,
    fetch_pipes: Vec<FetchPipeSpec>,
    has_unpiped_fetch: bool,
    is_single_fetch: bool,
    sim_cwd: Option<PathBuf>,
    subst_depth: usize,
    extra_env_upper: HashSet<String>,
}

fn check_redirect_within_root(
    redirect: &Option<parser::Redirect>,
    sim_cwd: Option<&Path>,
    root: Option<&Path>,
) -> Result<(), String> {
    let (Some(redir), Some(r)) = (redirect.as_ref(), root) else {
        return Ok(());
    };
    match &redir.io_file {
        IoFile::Fd(_) => Ok(()),
        IoFile::Word(w) => {
            let Some(raw) = literal_word_text(w) else {
                return Err(
                    "[blocked by --root: dynamic shell redirection is not allowed under --root]"
                        .to_string(),
                );
            };
            if raw.eq_ignore_ascii_case("NUL") {
                return Ok(());
            }
            let p = normalize_windows_path(&raw);
            let cand = if p.is_absolute() || matches!(p.components().next(), Some(std::path::Component::Prefix(_))) {
                p
            } else if let Some(cur) = sim_cwd {
                cur.join(p)
            } else {
                return Err(
                    "[blocked by --root: relative redirection after dynamic/conditional cd is not allowed under --root]"
                        .to_string(),
                );
            };
            check_path_within_root_access(r, &cand, PathAccess::Write)?;
            Ok(())
        }
    }
}

fn collect_ast_commands(
    list: &SequentialList,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    if info.sim_cwd.is_none() {
        info.sim_cwd = Some(cwd.to_path_buf());
    }
    if list.items.len() == 1 {
        if let Sequence::Pipeline(p) = &list.items[0].sequence {
            if let PipelineInner::Command(c) = &p.inner {
                if c.redirect.is_none() {
                    if let CommandInner::Simple(s) = &c.inner {
                        let first_lower = s
                            .args
                            .first()
                            .and_then(literal_word_text)
                            .map(|v| v.to_ascii_lowercase());
                        if first_lower.as_deref() == Some("fetch") {
                            info.is_single_fetch = true;
                        }
                    }
                }
            }
        }
    }
    for item in &list.items {
        collect_sequence(&item.sequence, cwd, root, info)?;
    }
    Ok(())
}

fn collect_sequence(
    seq: &Sequence,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    match seq {
        Sequence::ShellVar(ev) => {
            if root.is_some() && ev.name.eq_ignore_ascii_case("PWD") {
                return Err(
                    "[blocked by --root: direct PWD assignment is not allowed under --root]"
                        .to_string(),
                );
            }
            if ev.name.bytes().any(|b| b.is_ascii_lowercase()) {
                if info.subst_depth > 0 {
                    return Err(format!(
                        "lowercase assignment `{}=` inside $(...) is not supported: use an UPPERCASE name",
                        ev.name
                    ));
                }
                let upper = ev.name.to_ascii_uppercase();
                if upper == "PWD"
                    || std::env::var_os(&ev.name).is_some()
                    || info.extra_env_upper.contains(&upper)
                {
                    return Err(format!(
                        "`{}=` collides with an environment variable (names are case-insensitive on Windows): use another name, or `export` to override it",
                        ev.name
                    ));
                }
            }
            info.has_builtin = true;
            collect_word_subcommands(&ev.value, cwd, root, info)?;
        }
        Sequence::Pipeline(p) => collect_pipeline_inner(&p.inner, cwd, root, info)?,
        Sequence::BooleanList(b) => {
            let before = info.sim_cwd.clone();
            collect_sequence(&b.current, cwd, root, info)?;
            if b.op == parser::BooleanListOperator::Or && info.sim_cwd != before {
                info.sim_cwd = None;
            }
            collect_sequence(&b.next, cwd, root, info)?;
            if b.op == parser::BooleanListOperator::Or && info.sim_cwd != before {
                info.sim_cwd = None;
            }
        }
    }
    Ok(())
}

fn collect_pipeline_inner(
    inner: &PipelineInner,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    match inner {
        PipelineInner::Command(c) => {
            check_redirect_within_root(&c.redirect, info.sim_cwd.as_deref(), root)?;
            if let CommandInner::Simple(s) = &c.inner {
                let first_lower = s
                    .args
                    .first()
                    .and_then(literal_word_text)
                    .map(|v| v.to_ascii_lowercase());
                if first_lower.as_deref() == Some("fetch") {
                    info.has_unpiped_fetch = true;
                }
            }
            collect_command(&c.inner, cwd, root, info)?;
        }
        PipelineInner::PipeSequence(ps) => {
            check_redirect_within_root(&ps.current.redirect, info.sim_cwd.as_deref(), root)?;
            if let CommandInner::Simple(s) = &ps.current.inner {
                let first_lower = s
                    .args
                    .first()
                    .and_then(literal_word_text)
                    .map(|v| v.to_ascii_lowercase());
                if first_lower.as_deref() == Some("fetch") {
                    let arg_key: Vec<String> = s
                        .args
                        .iter()
                        .skip(1)
                        .filter_map(literal_word_text)
                        .collect();
                    let head_limit = parse_head_limit_from_pipeline(&ps.next);
                    info.fetch_pipes.push((arg_key, true, head_limit));
                }
            }
            collect_command(&ps.current.inner, cwd, root, info)?;
            collect_pipeline_inner(&ps.next, cwd, root, info)?;
        }
    }
    Ok(())
}

fn collect_command(
    inner: &CommandInner,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    match inner {
        CommandInner::Simple(simple) => {
            for ev in &simple.env_vars {
                if root.is_some() && ev.name.eq_ignore_ascii_case("PWD") {
                    return Err(
                        "[blocked by --root: direct PWD assignment is not allowed under --root]"
                            .to_string(),
                    );
                }
                collect_word_subcommands(&ev.value, cwd, root, info)?;
            }
            for w in &simple.args {
                collect_word_subcommands(w, cwd, root, info)?;
            }
            if let Some(first) = simple.args.first() {
                if let Some(name) = literal_word_text(first) {
                    if is_builtin_name(&name) {
                        info.has_builtin = true;
                        let lower = name.to_ascii_lowercase();
                        if name != lower {
                            info.builtin_aliases.insert(name.clone());
                        }
                        if let Some(r) = root {
                            if lower == "export" {
                                for arg_w in simple.args.iter().skip(1) {
                                    if let Some(raw) = literal_word_text(arg_w) {
                                        let var_name = raw.split('=').next().unwrap_or("");
                                        if var_name.eq_ignore_ascii_case("PWD") {
                                            return Err(
                                                "[blocked by --root: cannot export PWD under --root]"
                                                    .to_string(),
                                            );
                                        }
                                    }
                                }
                            } else if lower == "cd" {
                                if simple.args.len() == 1 {
                                    info.sim_cwd = Some(r.to_path_buf());
                                } else if simple.args.len() == 2 {
                                    if let Some(raw) = literal_word_text(&simple.args[1]) {
                                        if raw == "-" {
                                            info.sim_cwd = None;
                                        } else if let Some(ref cur) = info.sim_cwd {
                                            let cand = resolve_arg_path(cur, &raw);
                                            if let Ok(ok_dir) = check_path_within_root_access(r, &cand, PathAccess::Read) {
                                                info.sim_cwd = Some(ok_dir);
                                            } else {
                                                info.sim_cwd = None;
                                            }
                                        }
                                    } else {
                                        info.sim_cwd = None;
                                    }
                                } else {
                                    info.sim_cwd = None;
                                }
                            }
                        }
                    } else if !info.externals.contains(&name) {
                        info.externals.push(name);
                    }
                } else {
                    info.sim_cwd = None;
                }
            }
        }
        CommandInner::Subshell(sub) => {
            let saved_cwd = info.sim_cwd.clone();
            collect_ast_commands(sub, cwd, root, info)?;
            info.sim_cwd = saved_cwd;
        }
    }
    Ok(())
}

fn collect_word_subcommands(
    word: &parser::Word,
    cwd: &Path,
    root: Option<&Path>,
    info: &mut AstWalkInfo,
) -> Result<(), String> {
    for part in word.parts() {
        match part {
            WordPart::Command(sub) => {
                info.subst_depth += 1;
                let res = collect_ast_commands(sub, cwd, root, info);
                info.subst_depth -= 1;
                res?;
            }
            WordPart::Quoted(inner) => {
                for p in inner {
                    if let WordPart::Command(sub) = p {
                        info.subst_depth += 1;
                        let res = collect_ast_commands(sub, cwd, root, info);
                        info.subst_depth -= 1;
                        res?;
                    }
                }
            }
            WordPart::Brace(words) => {
                for w in words {
                    collect_word_subcommands(w, cwd, root, info)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

/// `deno_task_shell` uppercases variable names on read (`get_var`) and `export`,
/// whereas `Sequence::ShellVar` stores them verbatim. Uppercasing assignment names
/// keeps `$name` expansion consistent on Windows.
fn uppercase_var_names(list: &mut SequentialList) {
    for item in &mut list.items {
        uppercase_sequence(&mut item.sequence);
    }
}

fn uppercase_sequence(seq: &mut Sequence) {
    match seq {
        Sequence::ShellVar(ev) => ev.name.make_ascii_uppercase(),
        Sequence::Pipeline(p) => uppercase_pipeline(&mut p.inner),
        Sequence::BooleanList(b) => {
            uppercase_sequence(&mut b.current);
            uppercase_sequence(&mut b.next);
        }
    }
}

fn uppercase_pipeline(inner: &mut PipelineInner) {
    match inner {
        PipelineInner::Command(c) => {
            if let CommandInner::Subshell(sub) = &mut c.inner {
                uppercase_var_names(sub);
            }
        }
        PipelineInner::PipeSequence(ps) => {
            if let CommandInner::Subshell(sub) = &mut ps.current.inner {
                uppercase_var_names(sub);
            }
            uppercase_pipeline(&mut ps.next);
        }
    }
}

fn literal_word_text(word: &parser::Word) -> Option<String> {
    let mut s = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) => s.push_str(t),
            WordPart::Quoted(inner) => {
                for p in inner {
                    if let WordPart::Text(t) = p {
                        s.push_str(t);
                    } else {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }
    Some(s)
}

fn build_custom_commands(
    ctx: &ExecCtx,
    info: &AstWalkInfo,
    deadline: Option<Instant>,
) -> HashMap<String, Rc<dyn ShellCommand>> {
    let mut map: HashMap<String, Rc<dyn ShellCommand>> = HashMap::new();
    map.insert("rg".to_string(), Rc::new(SearchCommand { is_rg: true, ctx: ctx.clone() }));
    map.insert("grep".to_string(), Rc::new(SearchCommand { is_rg: false, ctx: ctx.clone() }));
    map.insert("fd".to_string(), Rc::new(FdCommand { ctx: ctx.clone() }));
    map.insert("find".to_string(), Rc::new(FindCommand { ctx: ctx.clone() }));
    map.insert("ls".to_string(), Rc::new(LsCommand { ctx: ctx.clone() }));
    map.insert("cat".to_string(), Rc::new(CatCommand { ctx: ctx.clone() }));
    map.insert("head".to_string(), Rc::new(HeadCommand { ctx: ctx.clone() }));
    map.insert("tail".to_string(), Rc::new(TailCommand { ctx: ctx.clone() }));
    map.insert("wc".to_string(), Rc::new(WcCommand { ctx: ctx.clone() }));
    map.insert("sort".to_string(), Rc::new(SortCommand { ctx: ctx.clone() }));
    map.insert("uniq".to_string(), Rc::new(UniqCommand { ctx: ctx.clone() }));
    map.insert("sed".to_string(), Rc::new(SedCommand { ctx: ctx.clone() }));
    map.insert("diff".to_string(), Rc::new(DiffCommand { ctx: ctx.clone() }));
    map.insert("[".to_string(), Rc::new(BracketTestCommand { stats: ctx.stats.clone() }));
    map.insert("cut".to_string(), Rc::new(CutCommand { ctx: ctx.clone() }));
    map.insert("tr".to_string(), Rc::new(TrCommand { stats: ctx.stats.clone() }));
    map.insert("tee".to_string(), Rc::new(TeeCommand { ctx: ctx.clone() }));
    map.insert("xargs".to_string(), Rc::new(XargsCommand { ctx: ctx.clone() }));
    map.insert("nl".to_string(), Rc::new(NlCommand { ctx: ctx.clone() }));
    map.insert("stat".to_string(), Rc::new(StatCommand { ctx: ctx.clone() }));
    map.insert("du".to_string(), Rc::new(DuCommand { ctx: ctx.clone() }));
    map.insert("basename".to_string(), Rc::new(PathUtilCommand { ctx: ctx.clone(), kind: PathUtilKind::Basename }));
    map.insert("dirname".to_string(), Rc::new(PathUtilCommand { ctx: ctx.clone(), kind: PathUtilKind::Dirname }));
    map.insert("realpath".to_string(), Rc::new(PathUtilCommand { ctx: ctx.clone(), kind: PathUtilKind::Realpath }));
    map.insert("touch".to_string(), Rc::new(TouchCommand { ctx: ctx.clone() }));
    map.insert("printf".to_string(), Rc::new(PrintfCommand { stats: ctx.stats.clone() }));
    map.insert("which".to_string(), Rc::new(WhichCommand { stats: ctx.stats.clone() }));
    map.insert("date".to_string(), Rc::new(DateCommand { stats: ctx.stats.clone() }));
    map.insert("env".to_string(), Rc::new(EnvCommand { ctx: ctx.clone() }));
    map.insert("fold".to_string(), Rc::new(FoldCommand { ctx: ctx.clone() }));
    map.insert("compact".to_string(), Rc::new(CompactCommand { ctx: ctx.clone() }));
    map.insert("awk".to_string(), Rc::new(AwkCommand { ctx: ctx.clone() }));
    map.insert("jq".to_string(), Rc::new(JqCommand { ctx: ctx.clone() }));
    map.insert("iconv".to_string(), Rc::new(IconvCommand { ctx: ctx.clone() }));
    map.insert("outline".to_string(), Rc::new(OutlineCommand { ctx: ctx.clone() }));
    map.insert("slice".to_string(), Rc::new(SliceCommand { ctx: ctx.clone() }));
    map.insert(
        "fetch".to_string(),
        Rc::new(FetchCommand {
            ctx: ctx.clone(),
            fetch_pipes: Arc::new(info.fetch_pipes.clone()),
            has_unpiped_fetch: info.has_unpiped_fetch,
            is_single_fetch: info.is_single_fetch,
        }),
    );
    map.insert("websearch".to_string(), Rc::new(WebsearchCommand { stats: ctx.stats.clone() }));
    map.insert("mkdir".to_string(), Rc::new(GuardedMkdirCommand { ctx: ctx.clone() }));
    map.insert("rm".to_string(), Rc::new(GuardedRmCommand { ctx: ctx.clone() }));
    map.insert("cp".to_string(), Rc::new(GuardedCpCommand { ctx: ctx.clone() }));
    map.insert("mv".to_string(), Rc::new(GuardedMvCommand { ctx: ctx.clone() }));
    map.insert("unset".to_string(), Rc::new(WindowsUnsetCommand { stats: ctx.stats.clone() }));
    if let Some(ref root_dir) = ctx.root {
        map.insert("cd".to_string(), Rc::new(GuardedCdCommand { stats: ctx.stats.clone(), root: root_dir.clone() }));
    }
    for alias in &info.builtin_aliases {
        let lower = alias.to_ascii_lowercase();
        if let Some(target) = map.get(&lower).cloned() {
            map.insert(alias.clone(), target);
        }
    }
    for ext_name in &info.externals {
        if !map.contains_key(ext_name) {
            map.insert(
                ext_name.clone(),
                Rc::new(ExternalWinCommand {
                    command_name: ext_name.clone(),
                    ctx: ctx.clone(),
                    deadline,
                }),
            );
        }
    }
    map
}

struct WindowsUnsetCommand {
    stats: Arc<ExecStats>,
}

impl ShellCommand for WindowsUnsetCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let mut after_dashdash = false;
        let mut names = Vec::new();
        for arg in arg_strings(&context.args) {
            if !after_dashdash && arg == "--" {
                after_dashdash = true;
                continue;
            }
            if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
                for ch in arg[1..].chars() {
                    if ch != 'v' {
                        let _ = context.stderr.write_line(&format!("unset: unsupported flag: -{ch}"));
                        return Box::pin(futures::future::ready(ExecuteResult::Continue(
                            1,
                            Vec::new(),
                            Vec::new(),
                        )));
                    }
                }
                continue;
            }
            names.push(arg);
        }
        let mut changes = Vec::new();
        for name in names {
            let upper = name.to_ascii_uppercase();
            changes.push(EnvChange::UnsetVar(OsString::from(&upper)));
            if upper != name {
                changes.push(EnvChange::UnsetVar(OsString::from(&name)));
            }
        }
        Box::pin(futures::future::ready(ExecuteResult::Continue(
            0,
            changes,
            Vec::new(),
        )))
    }
}

async fn write_pipes_async(
    mut stdout: ShellPipeWriter,
    mut stderr: ShellPipeWriter,
    out: Vec<u8>,
    err: Vec<u8>,
) {
    if out.is_empty() && err.is_empty() {
        return;
    }
    let _ = tokio::task::spawn_blocking(move || {
        if !out.is_empty() {
            let _ = stdout.write_all(&out);
        }
        if !err.is_empty() {
            let _ = stderr.write_all(&err);
        }
    })
    .await;
}

struct FetchCommand {
    ctx: ExecCtx,
    fetch_pipes: Arc<Vec<FetchPipeSpec>>,
    has_unpiped_fetch: bool,
    is_single_fetch: bool,
}

impl ShellCommand for FetchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        let fetch_pipes = self.fetch_pipes.clone();
        let has_unpiped_fetch = self.has_unpiped_fetch;
        let is_single_fetch = self.is_single_fetch;
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let stdout = context.stdout;
            let mut stderr = context.stderr;

            if args.iter().any(|a| a == "--help" || a == "-h") {
                const FETCH_HELP: &str = concat!(
                    "fastsh built-in fetch (smart web distiller with local cache & proxy support)\n\n",
                    "USAGE:\n",
                    "    fetch [OPTIONS] <URL>\n\n",
                    "OPTIONS:\n",
                    "    --raw                Keep raw HTML/body without markdown distillation\n",
                    "    --fresh              Bypass local TTL cache and re-fetch\n",
                    "    --links              Preserve hyperlinks in distilled markdown\n",
                    "    --lines, -n A-B      Extract line range (or first N lines)\n",
                    "    --find REGEX         Show sections matching regex with breadcrumb headers\n",
                    "    --section HEADING    Show section matching heading query\n",
                    "    --query, --q TERMS   BM25-ranked excerpt matching query terms\n",
                    "    --max-chars N        Truncate output to N characters\n",
                    "    --timeout MS         Request timeout in milliseconds\n",
                    "    --proxy URL          Explicit HTTP/HTTPS/SOCKS5 proxy (overrides env/system proxy)\n",
                    "    --no-proxy           Bypass all environment and Windows system proxies\n",
                    "    -o, --output FILE    Save fetched content (or binary download) to FILE\n",
                    "    -h, --help           Print this help text\n\n",
                    "PROXY RESOLUTION ORDER:\n",
                    "    --no-proxy > --proxy > FASTSH_PROXY > HTTP_PROXY/HTTPS_PROXY/ALL_PROXY (inline or process env) > Windows system proxy\n",
                    "    TLS uses user-space rustls (Mozilla webpki-roots); set FASTSH_CA_BUNDLE or SSL_CERT_FILE to trust extra PEM CAs.\n",
                );
                write_pipes_async(stdout, stderr, FETCH_HELP.as_bytes().to_vec(), Vec::new()).await;
                return ExecuteResult::from_exit_code(0);
            }

            let (is_piped, pipe_lines) = if let Some((_, piped, lines)) =
                fetch_pipes.iter().find(|(ak, _, _)| *ak == args)
            {
                (*piped, *lines)
            } else if !has_unpiped_fetch && fetch_pipes.len() == 1 {
                (fetch_pipes[0].1, fetch_pipes[0].2)
            } else {
                (false, None)
            };

            let opts = match parse_fetch_args(&args, &cwd, pipe_lines.map(|n| (1, n)), &ctx) {
                Ok(o) => o,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    let code = if msg.starts_with("[blocked by --root") { 1 } else { 2 };
                    return ExecuteResult::from_exit_code(code);
                }
            };

            let out_saved = opts.out_file.clone();
            let res = web::fetch_url_with_env(opts, &env).await;
            if let Some(p) = out_saved {
                if res.exit_code == 0 {
                    workspace_cache::global().invalidate_file_mutation(&p, true);
                }
            }
            if let Ok(mut tag) = ctx.stats.web_tag.lock() {
                *tag = Some(res.web_tag);
            }
            ctx.stats.web_hits.fetch_add(1, Ordering::Relaxed);
            ctx.stats.web_raw_bytes.fetch_add(res.original_bytes, Ordering::Relaxed);
            if res.from_cache {
                ctx.stats.web_cached_hits.fetch_add(1, Ordering::Relaxed);
            }
            if is_single_fetch && !is_piped {
                if let Ok(mut sr) = ctx.stats.source_ref.lock() {
                    *sr = res.source_ref;
                }
            }
            write_pipes_async(stdout, stderr, res.stdout.into_bytes(), res.stderr.into_bytes()).await;
            ExecuteResult::from_exit_code(res.exit_code)
        }
        .boxed_local()
    }
}

fn parse_fetch_line_range(v: &str) -> Result<(usize, usize), String> {
    if let Some((a, b)) = v.split_once('-') {
        let start: usize = a
            .trim()
            .parse()
            .map_err(|_| format!("fetch: invalid --lines '{v}' (expected N or START-END)"))?;
        let end: usize = b
            .trim()
            .parse()
            .map_err(|_| format!("fetch: invalid --lines '{v}' (expected N or START-END)"))?;
        if start == 0 || end < start {
            return Err(format!(
                "fetch: invalid --lines '{v}' (expected 1 <= START <= END)"
            ));
        }
        Ok((start, end))
    } else {
        let n: usize = v
            .trim()
            .parse()
            .map_err(|_| format!("fetch: invalid --lines '{v}' (expected N or START-END)"))?;
        if n == 0 {
            return Err(format!("fetch: invalid --lines '{v}' (must be >= 1)"));
        }
        Ok((1, n))
    }
}

fn parse_fetch_args(
    args: &[String],
    cwd: &Path,
    default_lines: Option<(usize, usize)>,
    ctx: &ExecCtx,
) -> Result<web::FetchOptions, String> {
    let mut url: Option<String> = None;
    let mut raw = false;
    let mut fresh = false;
    let mut keep_links = false;
    let mut max_chars = 0usize;
    let mut lines = default_lines;
    let mut find: Option<String> = None;
    let mut section: Option<String> = None;
    let mut query: Option<String> = None;
    let mut timeout_ms: Option<u64> = None;
    let mut out_file: Option<PathBuf> = None;
    let mut proxy: Option<String> = None;
    let mut no_proxy = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--raw" => raw = true,
            "--fresh" => fresh = true,
            "--links" => keep_links = true,
            "--no-proxy" => no_proxy = true,
            "--proxy" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --proxy requires a URL")?;
                proxy = Some(v.clone());
            }
            s if s.starts_with("--proxy=") => {
                proxy = Some(s[8..].to_string());
            }
            "--max-chars" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --max-chars requires a number")?;
                max_chars = v.parse().map_err(|_| format!("fetch: invalid --max-chars '{v}'"))?;
            }
            "--lines" | "-n" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --lines requires N or START-END")?;
                lines = Some(parse_fetch_line_range(v)?);
            }
            "--find" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --find requires a regex")?;
                find = Some(v.clone());
            }
            "--section" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --section requires a heading query")?;
                section = Some(v.clone());
            }
            "--query" | "--q" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --query requires search terms")?;
                query = Some(v.clone());
            }
            "--timeout" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: --timeout requires milliseconds")?;
                timeout_ms = Some(v.parse().map_err(|_| format!("fetch: invalid --timeout '{v}'"))?);
            }
            "-o" | "--output" => {
                i += 1;
                let v = args.get(i).ok_or("fetch: -o requires a file path")?;
                out_file = Some(ctx.resolve_path(cwd, v, PathAccess::Write)?);
            }
            s if s.starts_with("--max-chars=") => {
                let v = &s[12..];
                max_chars = v.parse().map_err(|_| format!("fetch: invalid --max-chars '{v}'"))?;
            }
            s if s.starts_with("--lines=") => {
                let v = &s[8..];
                lines = Some(parse_fetch_line_range(v)?);
            }
            s if s.starts_with("--find=") => find = Some(s[7..].to_string()),
            s if s.starts_with("--section=") => section = Some(s[10..].to_string()),
            s if s.starts_with("--query=") => query = Some(s[8..].to_string()),
            s if s.starts_with("--q=") => query = Some(s[4..].to_string()),
            s if s.starts_with("--timeout=") => {
                let v = &s[10..];
                timeout_ms = Some(v.parse().map_err(|_| format!("fetch: invalid --timeout '{v}'"))?);
            }
            s if s.starts_with("-o") && s.len() > 2 => {
                out_file = Some(ctx.resolve_path(cwd, &s[2..], PathAccess::Write)?);
            }
            s if s.starts_with('-') => {
                return Err(format!("fetch: unsupported flag '{s}'"));
            }
            _ => {
                if url.is_some() {
                    return Err(format!("fetch: unexpected extra argument '{arg}'"));
                }
                url = Some(arg.clone());
            }
        }
        i += 1;
    }

    let url = url.ok_or_else(|| "fetch: missing URL (usage: fetch <url> [--raw] [--fresh] [--links] [--lines A-B] [--find RE] [--section HD] [--query Q] [--proxy URL] [--no-proxy] [-o FILE])".to_string())?;
    Ok(web::FetchOptions {
        url,
        raw,
        fresh,
        keep_links,
        max_chars,
        lines,
        find,
        section,
        query,
        timeout_ms,
        out_file,
        proxy,
        no_proxy,
    })
}

struct WebsearchCommand {
    stats: Arc<ExecStats>,
}

impl ShellCommand for WebsearchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let stats = self.stats.clone();
        async move {
            let args = arg_strings(&context.args);
            let stdout = context.stdout;
            let mut stderr = context.stderr;

            let env = context.state.env_vars().clone();
            let opts = match parse_websearch_args(&args) {
                Ok(o) => o,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return ExecuteResult::from_exit_code(2);
                }
            };

            let res = web::run_websearch_with_env(opts, &env).await;
            if let Ok(mut tag) = stats.web_tag.lock() {
                *tag = Some(res.web_tag);
            }
            stats.web_hits.fetch_add(res.fetched_pages.max(1), Ordering::Relaxed);
            stats.web_raw_bytes.fetch_add(res.original_bytes, Ordering::Relaxed);
            stats.web_cached_hits.fetch_add(res.cached_hits, Ordering::Relaxed);
            write_pipes_async(stdout, stderr, res.stdout.into_bytes(), res.stderr.into_bytes()).await;
            ExecuteResult::from_exit_code(res.exit_code)
        }
        .boxed_local()
    }
}

fn parse_websearch_args(args: &[String]) -> Result<web::SearchOptions, String> {
    let mut query_parts: Vec<String> = Vec::new();
    let mut limit: usize = 8;
    let mut fetch_count: usize = 0;
    let mut max_chars: Option<usize> = None;
    let mut fresh = false;
    let mut timeout_ms: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "--fresh" => fresh = true,
            "-n" | "--limit" => {
                i += 1;
                let v = args.get(i).ok_or("websearch: -n requires a number")?;
                limit = v.parse().map_err(|_| format!("websearch: invalid -n '{v}'"))?;
            }
            "--fetch" => {
                i += 1;
                let v = args.get(i).ok_or("websearch: --fetch requires a number")?;
                fetch_count = v.parse().map_err(|_| format!("websearch: invalid --fetch '{v}'"))?;
            }
            "--max-chars" => {
                i += 1;
                let v = args.get(i).ok_or("websearch: --max-chars requires a number")?;
                max_chars = Some(v.parse().map_err(|_| format!("websearch: invalid --max-chars '{v}'"))?);
            }
            "--timeout" => {
                i += 1;
                let v = args.get(i).ok_or("websearch: --timeout requires milliseconds")?;
                timeout_ms = Some(v.parse().map_err(|_| format!("websearch: invalid --timeout '{v}'"))?);
            }
            s if s.starts_with("--fetch=") => {
                let v = &s[8..];
                fetch_count = v.parse().map_err(|_| format!("websearch: invalid --fetch '{v}'"))?;
            }
            s if s.starts_with("--max-chars=") => {
                let v = &s[12..];
                max_chars = Some(v.parse().map_err(|_| format!("websearch: invalid --max-chars '{v}'"))?);
            }
            s if s.starts_with("--timeout=") => {
                let v = &s[10..];
                timeout_ms = Some(v.parse().map_err(|_| format!("websearch: invalid --timeout '{v}'"))?);
            }
            s if s.starts_with("-n") && s.len() > 2 => {
                let v = &s[2..];
                limit = v.parse().map_err(|_| format!("websearch: invalid -n '{v}'"))?;
            }
            s if s.starts_with('-') => {
                return Err(format!("websearch: unsupported flag '{s}'"));
            }
            _ => query_parts.push(arg.clone()),
        }
        i += 1;
    }

    if query_parts.is_empty() {
        return Err("websearch: missing query (usage: websearch <query> [-n 8] [--fetch N] [--max-chars N])".to_string());
    }
    let effective_limit = limit.max(fetch_count).max(1);
    Ok(web::SearchOptions {
        query: query_parts.join(" "),
        limit: effective_limit,
        fetch_count,
        max_chars,
        fresh,
        timeout_ms,
    })
}

struct PipeReadAdapter(ShellPipeReader);

impl io::Read for PipeReadAdapter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

struct ExternalWinCommand {
    command_name: String,
    ctx: ExecCtx,
    deadline: Option<Instant>,
}

impl ShellCommand for ExternalWinCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_external.store(true, Ordering::Relaxed);
        let command_name = self.command_name.clone();
        let ctx = self.ctx.clone();
        let deadline = self.deadline;

        async move {
            if let Some(code) = context.state.kill_signal().aborted_code() {
                return ExecuteResult::from_exit_code(code);
            }
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let args = context.args;
            let has_stdin = stdin_is_connected(&context.stdin);
            let stdin_opt = if has_stdin {
                Some(PipeReadAdapter(context.stdin))
            } else {
                None
            };
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;

            let stats_for_ext = ctx.stats.clone();
            let abort_ev = ctx.abort_event.clone();
            let code = tokio::task::spawn_blocking(move || {
                let exe = match runner_win::resolve_executable(OsStr::new(&command_name), &cwd, &env) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        return if msg.contains("command not found") { 127 } else { 1 };
                    }
                };
                match runner_win::run_external(
                    &exe,
                    &args,
                    &cwd,
                    &env,
                    stdin_opt,
                    deadline,
                    &stats_for_ext.abort_flag,
                    abort_ev.as_deref(),
                ) {
                    Ok(ext) => {
                        if ext.reaped_helpers > 0 {
                            stats_for_ext
                                .reaped_helpers
                                .fetch_add(ext.reaped_helpers, Ordering::Relaxed);
                        }
                        if ext.timed_out {
                            stats_for_ext.timed_out.store(true, Ordering::Relaxed);
                        }
                        if !ext.stdout.is_empty() {
                            // 外部控制台程序在非 UTF-8 Windows 代码页（如 CP936）下输出的文本先转为 UTF-8，
                            // 确保管道下游（如 head/rg）及最终结果不出现 U+FFFD 乱码。
                            let out_utf8 = crate::encoding::transcode_console_bytes_if_text(&ext.stdout);
                            let _ = stdout.write_all(&out_utf8);
                        }
                        if !ext.stderr.is_empty() {
                            let err_utf8 = crate::encoding::transcode_console_bytes_if_text(&ext.stderr);
                            let _ = stderr.write_all(&err_utf8);
                        }
                        ext.exit_code
                    }
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        1
                    }
                }
            })
            .await
            .unwrap_or(1);

            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

/// Runs a single command string in `deno_task_shell` with embedded multi-threaded built-ins.
pub async fn run_command(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
) -> anyhow::Result<RunOutput> {
    run_command_with_root(cmd, cwd, timeout_ms, None).await
}

/// Runs a single command string, optionally fenced inside canonical `root`.
pub async fn run_command_with_root(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
) -> anyhow::Result<RunOutput> {
    run_command_with_root_and_env(cmd, cwd, timeout_ms, root, None).await
}

fn quick_error_output(start: Instant, msg: &str, exit_code: i32) -> RunOutput {
    let elapsed = start.elapsed();
    RunOutput {
        stdout: String::new(),
        stderr: if msg.ends_with('\n') {
            msg.to_string()
        } else {
            format!("{msg}\n")
        },
        exit_code,
        elapsed_ms: elapsed.as_millis(),
        elapsed_us: elapsed.as_micros(),
        used_builtin: true,
        used_external: false,
        reaped_helpers: 0,
        timed_out: false,
        web_tag: None,
        hint: None,
        source_ref: None,
        web_raw_bytes: 0,
        web_hits: 0,
        web_cached_hits: 0,
    }
}

async fn run_command_with_root_and_env(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
    extra_env: Option<&HashMap<OsString, OsString>>,
) -> anyhow::Result<RunOutput> {
    run_command_with_root_env_and_files(cmd, cwd, timeout_ms, root, extra_env, Vec::new()).await
}

fn is_fast_builtin(name: &str) -> bool {
    matches!(
        name,
        "awk" | "basename" | "cat" | "compact" | "cut" | "date" | "diff" | "dirname" | "du" | "echo" | "fd"
            | "fold" | "grep" | "head" | "iconv" | "jq" | "ls" | "nl" | "outline" | "printf" | "pwd"
            | "realpath" | "rg" | "sed" | "slice" | "sort" | "stat" | "tail" | "tr" | "true"
            | "false" | ":" | "uniq" | "wc"
    )
}

fn is_instant_builtin(name: &str) -> bool {
    matches!(
        name,
        "echo" | "true" | "false" | ":" | "pwd" | "basename" | "dirname" | "realpath" | "date"
    )
}

fn literal_argv_word(word: &parser::Word) -> Option<String> {
    let mut out = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) if !t.bytes().any(|b| matches!(b, b'*' | b'?' | b'[')) => out.push_str(t),
            WordPart::Quoted(inner) => {
                for p in inner {
                    if let WordPart::Text(t) = p { out.push_str(t); } else { return None; }
                }
            }
            _ => return None,
        }
    }
    Some(out)
}

fn literal_simple_command(list: &SequentialList) -> Option<(String, Vec<String>)> {
    let [item] = list.items.as_slice() else { return None };
    if item.is_async { return None; }
    let Sequence::Pipeline(p) = &item.sequence else { return None };
    if p.negated { return None; }
    let PipelineInner::Command(c) = &p.inner else { return None };
    if c.redirect.is_some() { return None; }
    let CommandInner::Simple(s) = &c.inner else { return None };
    if !s.env_vars.is_empty() || s.args.is_empty() { return None; }
    let mut args = Vec::with_capacity(s.args.len());
    for w in &s.args { args.push(literal_argv_word(w)?); }
    Some((args.remove(0), args))
}

/// Execute simple literal commands without constructing a shell and a second pair of
/// output pipes. The caller has already validated the AST and handles timeouts and
/// job-specific environments on the full shell path.
async fn try_direct_command(
    list: &SequentialList,
    cwd: &Path,
    root: Option<&Path>,
    allowed_read_files: &Arc<Vec<PathBuf>>,
    start: Instant,
) -> anyhow::Result<Option<RunOutput>> {
    let Some((name, args)) = literal_simple_command(list) else {
        return Ok(None);
    };
    let lower = name.to_ascii_lowercase();
    // Reserved builtins and history syntax need Deno's own dispatch and diagnostics.
    let external = !is_builtin_name(&name) && !name.is_empty() && !name.starts_with('!');
    let direct_builtin = is_fast_builtin(&lower)
        && (!matches!(lower.as_str(), "echo" | "true" | "false" | ":" | "pwd") || name == lower)
        && (lower != "pwd" || !args.iter().any(|a| a.starts_with('-')));
    if !external && !direct_builtin {
        return Ok(None);
    }
    let stats = Arc::new(ExecStats::default());
    stats.used_builtin.store(direct_builtin, Ordering::Relaxed);
    let ctx = ExecCtx {
        stats: stats.clone(),
        root: root.map(|p| p.to_path_buf()),
        abort_event: None,
        allowed_read_files: Arc::clone(allowed_read_files),
    };
    let (exit_code, stdout, stderr, used_external) = if is_instant_builtin(&lower) {
        dispatch_subcommand(&lower, &args, cwd, &HashMap::new(), &ctx)
    } else {
        let cwd_owned = cwd.to_path_buf();
        let ctx_owned = ctx.clone();
        tokio::task::spawn_blocking(move || {
            // ShellState normalizes Windows environment keys and sets PWD to the job's
            // working directory. Preserve both for children, including batch wrappers.
            let mut env = HashMap::new();
            if external {
                env = runner_win::cached_process_env().into_iter()
                    .map(|(key, value)| (key.to_ascii_uppercase(), value)).collect();
                env.insert(OsString::from("PWD"), cwd_owned.as_os_str().to_owned());
            }
            dispatch_subcommand(&name, &args, &cwd_owned, &env, &ctx_owned)
        })
        .await
        .map_err(|e| anyhow::anyhow!("direct command task failed: {e}"))?
    };
    if used_external {
        stats.used_external.store(true, Ordering::Relaxed);
    }
    let elapsed = start.elapsed();
    Ok(Some(RunOutput {
        stdout, stderr, exit_code, used_builtin: direct_builtin, timed_out: stats.timed_out.load(Ordering::Relaxed),
        elapsed_ms: elapsed.as_millis(), elapsed_us: elapsed.as_micros(),
        used_external: stats.used_external.load(Ordering::Relaxed),
        reaped_helpers: stats.reaped_helpers.load(Ordering::Relaxed),
        web_tag: stats.web_tag.lock().ok().and_then(|g| g.clone()),
        hint: stats.hint.lock().ok().and_then(|g| g.clone()),
        source_ref: stats.source_ref.lock().ok().and_then(|g| g.clone()),
        web_raw_bytes: stats.web_raw_bytes.load(Ordering::Relaxed),
        web_hits: stats.web_hits.load(Ordering::Relaxed),
        web_cached_hits: stats.web_cached_hits.load(Ordering::Relaxed),
    }))
}

async fn run_command_with_root_env_and_files(
    cmd: &str,
    cwd: Option<&str>,
    timeout_ms: Option<u64>,
    root: Option<&Path>,
    extra_env: Option<&HashMap<OsString, OsString>>,
    allowed_read_files: Vec<PathBuf>,
) -> anyhow::Result<RunOutput> {
    let start = Instant::now();
    let root_owned = root
        .map(|r| canonicalize_clean(r).map_err(|_| blocked_root_err()))
        .transpose()
        .map_err(anyhow::Error::msg)?;
    let resolved_cwd = match (&root_owned, cwd) {
        (Some(r), None) => r.clone(),
        (Some(r), Some(raw)) if raw.trim().is_empty() => r.clone(),
        (Some(r), Some(raw)) => {
            let candidate = resolve_arg_path(r, raw);
            match check_path_within_root_access(r, &candidate, PathAccess::Read) {
                Ok(ok_path) => ok_path,
                Err(msg) => return Ok(quick_error_output(start, &msg, 1)),
            }
        }
        (None, _) => resolve_cwd(cwd)?,
    };
    if root_owned.is_some() && !resolved_cwd.is_dir() {
        return Ok(quick_error_output(
            start,
            &format!("cwd is not an existing directory: {}", resolved_cwd.display()),
            1,
        ));
    }

    let normalized_cmd = preprocess_command(cmd);
    let mut list = parser::parse(&normalized_cmd)
        .map_err(|e| anyhow::anyhow!("shell parse error: {e}"))?;

    let mut ast_info = AstWalkInfo::default();
    if let Some(extra) = extra_env {
        ast_info.extra_env_upper = extra
            .keys()
            .map(|k| k.to_string_lossy().to_ascii_uppercase())
            .collect();
    }
    if let Err(msg) = collect_ast_commands(&list, &resolved_cwd, root_owned.as_deref(), &mut ast_info) {
        return Ok(quick_error_output(start, &msg, 1));
    }
    let allowed_read_files = Arc::new(allowed_read_files);
    if timeout_ms.is_none() && extra_env.is_none_or(|env| env.is_empty()) {
        if let Some(out) = try_direct_command(&list, &resolved_cwd, root_owned.as_deref(), &allowed_read_files, start).await? {
            return Ok(out);
        }
    }
    uppercase_var_names(&mut list);

    let stats = Arc::new(ExecStats::default());
    if ast_info.has_builtin {
        stats.used_builtin.store(true, Ordering::Relaxed);
    }
    if !ast_info.externals.is_empty() {
        stats.used_external.store(true, Ordering::Relaxed);
    }

    let abort_event = if timeout_ms.is_some() {
        runner_win::create_manual_reset_event().ok().map(Arc::new)
    } else {
        None
    };

    let mut env_vars = runner_win::cached_process_env();
    if let Some(extra) = extra_env {
        for (k, v) in extra {
            let stale_key = env_vars
                .keys()
                .find(|existing| existing.to_string_lossy().eq_ignore_ascii_case(&k.to_string_lossy()))
                .cloned();
            if let Some(sk) = stale_key {
                env_vars.remove(&sk);
            }
            env_vars.insert(k.clone(), v.clone());
        }
    }
    let handle = tokio::runtime::Handle::current();
    let stats_for_thread = stats.clone();
    let deadline = timeout_ms.map(|ms| Instant::now() + Duration::from_millis(ms));
    let ctx = ExecCtx {
        stats: stats_for_thread.clone(),
        root: root_owned,
        abort_event: abort_event.clone(),
        allowed_read_files,
    };

    let (exit_code, stdout, stderr) = tokio::task::spawn_blocking(move || -> anyhow::Result<(i32, String, String)> {
        let local = tokio::task::LocalSet::new();
        handle.block_on(local.run_until(async move {
            let custom_commands = build_custom_commands(&ctx, &ast_info, deadline);
            let kill_signal = KillSignal::default();
            let state = ShellState::new(env_vars, resolved_cwd, custom_commands, kill_signal.clone());

            let stdin = match File::open("NUL") {
                Ok(f) => ShellPipeReader::from_std(f),
                Err(_) => {
                    let (r, w) = pipe();
                    drop(w);
                    r
                }
            };
            let (stdout_r, stdout_w) = pipe();
            let (stderr_r, stderr_w) = pipe();

            let stdout_handle = stdout_r.pipe_to_string_handle();
            let stderr_handle = stderr_r.pipe_to_string_handle();

            let exec_fut = execute_with_pipes(list, state, stdin, stdout_w, stderr_w);
            let exit_code = if let Some(ms) = timeout_ms {
                let stats_timer = stats_for_thread.clone();
                let kill_timer = kill_signal.clone();
                let ev_timer = abort_event.clone();
                let timer_handle = tokio::task::spawn_local(async move {
                    tokio::time::sleep(Duration::from_millis(ms)).await;
                    stats_timer.timed_out.store(true, Ordering::Relaxed);
                    stats_timer.abort_flag.store(true, Ordering::Relaxed);
                    if let Some(ref ev) = ev_timer {
                        runner_win::signal_event(ev);
                    }
                    kill_timer.send(SignalKind::SIGKILL);
                });
                let code = match tokio::time::timeout(Duration::from_millis(ms.saturating_add(200)), exec_fut).await {
                    Ok(code) => {
                        if stats_for_thread.timed_out.load(Ordering::Relaxed) {
                            124
                        } else {
                            code
                        }
                    }
                    Err(_) => {
                        stats_for_thread.timed_out.store(true, Ordering::Relaxed);
                        stats_for_thread.abort_flag.store(true, Ordering::Relaxed);
                        if let Some(ref ev) = abort_event {
                            runner_win::signal_event(ev);
                        }
                        kill_signal.send(SignalKind::SIGKILL);
                        124
                    }
                };
                timer_handle.abort();
                code
            } else {
                exec_fut.await
            };

            let stdout = stdout_handle.await.unwrap_or_default();
            let stderr = stderr_handle.await.unwrap_or_default();
            Ok((exit_code, stdout, stderr))
        }))
    })
    .await??;

    let elapsed = start.elapsed();
    let elapsed_ms = elapsed.as_millis();
    let elapsed_us = elapsed.as_micros();
    // 只要管道或复合命令中任一环节触发 `--root` 安全越界拒绝，即便末段命令（如 `head`）返回 0，
    // 也必须保持非零退出码，防止调用方把安全拦截误判为执行成功。
    let exit_code = if exit_code == 0
        && (stats.root_blocked.load(Ordering::Relaxed)
            || stderr.contains("[blocked by --root"))
    {
        1
    } else {
        exit_code
    };
    let web_tag = stats.web_tag.lock().ok().and_then(|g| g.clone());
    let hint = stats.hint.lock().ok().and_then(|g| g.clone());
    let source_ref = stats.source_ref.lock().ok().and_then(|g| g.clone());
    Ok(RunOutput {
        stdout,
        stderr,
        exit_code,
        elapsed_ms,
        elapsed_us,
        used_builtin: stats.used_builtin.load(Ordering::Relaxed),
        used_external: stats.used_external.load(Ordering::Relaxed),
        reaped_helpers: stats.reaped_helpers.load(Ordering::Relaxed),
        timed_out: stats.timed_out.load(Ordering::Relaxed),
        web_tag,
        hint,
        source_ref,
        web_raw_bytes: stats.web_raw_bytes.load(Ordering::Relaxed),
        web_hits: stats.web_hits.load(Ordering::Relaxed),
        web_cached_hits: stats.web_cached_hits.load(Ordering::Relaxed),
    })
}

/// Runs N independent commands in parallel across CPU threads.
pub async fn run_batch(jobs: Vec<BatchJob>, max_concurrency: Option<usize>) -> BatchOutput {
    run_batch_with_root(jobs, max_concurrency, None).await
}

/// Runs N commands in parallel, optionally fenced inside canonical `root`.
pub async fn run_batch_with_root(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
) -> BatchOutput {
    run_batch_with_opts(jobs, max_concurrency, root, false).await
}

#[derive(Clone)]
struct JobDone {
    ok: bool,
    out_val: String,
    file_val: Option<PathBuf>,
}

struct BatchTempCleaner(Arc<parking_lot::Mutex<Vec<PathBuf>>>);

impl Drop for BatchTempCleaner {
    fn drop(&mut self) {
        let paths = std::mem::take(&mut *self.0.lock());
        for p in paths {
            let _ = fs::remove_file(p);
        }
    }
}

fn validate_batch_dag(jobs: &[BatchJob]) -> Result<(), String> {
    let mut id_to_idx: HashMap<&str, usize> = HashMap::new();
    let mut id_lower: HashSet<String> = HashSet::new();
    for (i, job) in jobs.iter().enumerate() {
        if let Some(ref id) = job.id {
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
                return Err(format!(
                    "invalid job id '{id}' (must match [A-Za-z0-9_]+)"
                ));
            }
            if !id_lower.insert(id.to_ascii_lowercase()) {
                return Err(format!("duplicate job id '{id}' (case-insensitive collision on Windows)"));
            }
            id_to_idx.insert(id.as_str(), i);
        }
    }
    for job in jobs {
        for dep in job.after.iter().chain(job.after_any.iter()) {
            if !id_to_idx.contains_key(dep.as_str()) {
                return Err(format!("unknown dependency id '{dep}'"));
            }
        }
    }
    // Kahn's topological check for cycles
    let n = jobs.len();
    let mut indeg = vec![0usize; n];
    let mut rev: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (i, job) in jobs.iter().enumerate() {
        let mut seen = HashSet::new();
        for dep in job.after.iter().chain(job.after_any.iter()) {
            let d = id_to_idx[dep.as_str()];
            if seen.insert(d) {
                indeg[i] += 1;
                rev[d].push(i);
            }
        }
    }
    let mut q: VecDeque<usize> = (0..n).filter(|&i| indeg[i] == 0).collect();
    let mut visited = 0usize;
    while let Some(u) = q.pop_front() {
        visited += 1;
        for &v in &rev[u] {
            indeg[v] -= 1;
            if indeg[v] == 0 {
                q.push_back(v);
            }
        }
    }
    if visited != n {
        return Err("dependency cycle detected in run_batch `after` graph".into());
    }
    Ok(())
}

/// Runs N commands in parallel or topological DAG order, with optional fail-fast cancellation.
pub async fn run_batch_with_opts(
    jobs: Vec<BatchJob>,
    max_concurrency: Option<usize>,
    root: Option<&Path>,
    fail_fast: bool,
) -> BatchOutput {
    let start = Instant::now();
    let default_conc = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(8)
        .min(32);
    let has_dependencies = jobs.iter().any(|j| !j.after.is_empty() || !j.after_any.is_empty());
    let has_ids = jobs.iter().any(|j| j.id.is_some());

    // An ID is a label, not a dependency. Unless concurrency is explicitly
    // requested, independent jobs must stop in input order on the first failure.
    // Named jobs still go through DAG validation to catch invalid or duplicate IDs.
    let default_conc = if fail_fast && !has_dependencies { 1 } else { default_conc };
    let conc = max_concurrency.unwrap_or(default_conc).clamp(1, 32);

    if !has_dependencies && !has_ids && !fail_fast {
        let sem = Arc::new(tokio::sync::Semaphore::new(conc));
        let futs = jobs.into_iter().map(|job| {
            let sem = sem.clone();
            async move {
                let _permit = sem
                    .acquire()
                    .await
                    .map_err(|e| format!("semaphore error: {e}"))?;
                run_command_with_root(&job.cmd, job.cwd.as_deref(), job.timeout_ms, root)
                    .await
                    .map_err(|e| e.to_string())
            }
        });
        let results = futures::future::join_all(futs).await;
        return BatchOutput {
            results,
            total_elapsed_ms: start.elapsed().as_millis(),
        };
    }

    if let Err(err) = validate_batch_dag(&jobs) {
        let results = jobs.iter().map(|_| Err(err.clone())).collect();
        return BatchOutput {
            results,
            total_elapsed_ms: start.elapsed().as_millis(),
        };
    }

    let n = jobs.len();
    let sem = Arc::new(tokio::sync::Semaphore::new(conc));
    let notify = Arc::new(tokio::sync::Notify::new());
    let aborted = Arc::new(AtomicBool::new(false));
    let id_map: Arc<HashMap<String, usize>> = Arc::new(
        jobs.iter()
            .enumerate()
            .filter_map(|(i, j)| j.id.as_ref().map(|id| (id.clone(), i)))
            .collect(),
    );
    let referenced_ids: Arc<HashSet<usize>> = Arc::new(
        jobs.iter()
            .flat_map(|j| j.after.iter().chain(j.after_any.iter()))
            .filter_map(|dep| id_map.get(dep).copied())
            .collect(),
    );
    let temp_files = Arc::new(parking_lot::Mutex::new(Vec::<PathBuf>::new()));
    let _temp_cleaner = BatchTempCleaner(temp_files.clone());
    let done_states: Arc<parking_lot::Mutex<Vec<Option<JobDone>>>> =
        Arc::new(parking_lot::Mutex::new(vec![None; n]));

    let futs = jobs.into_iter().map(|job| {
        let sem = sem.clone();
        let notify = notify.clone();
        let aborted = aborted.clone();
        let id_map = id_map.clone();
        let referenced_ids = referenced_ids.clone();
        let temp_files = temp_files.clone();
        let done_states = done_states.clone();
        let my_idx = job
            .id
            .as_ref()
            .and_then(|id| id_map.get(id).copied());

        async move {
            let mut dep_env: HashMap<OsString, OsString> = HashMap::new();
            let mut dep_allowed_files: Vec<PathBuf> = Vec::new();
            let mut skip_reason: Option<String> = None;
            let has_after_any = !job.after_any.is_empty();

            if !job.after.is_empty() || has_after_any {
                loop {
                    let mut notified = std::pin::pin!(notify.notified());
                    notified.as_mut().enable();
                    {
                        let guard = done_states.lock();
                        let mut all_ready = true;
                        for dep_id in &job.after {
                            let d_idx = id_map[dep_id];
                            match &guard[d_idx] {
                                None => {
                                    all_ready = false;
                                }
                                Some(st) if !st.ok => {
                                    skip_reason = Some(format!("skipped: dependency '{dep_id}' failed"));
                                    break;
                                }
                                Some(st) => {
                                    dep_env.insert(OsString::from(format!("OUT_{dep_id}")), OsString::from(&st.out_val));
                                    if let Some(ref fp) = st.file_val {
                                        dep_env.insert(
                                            OsString::from(format!("FILE_{dep_id}")),
                                            fp.as_os_str().to_os_string(),
                                        );
                                        dep_allowed_files.push(fp.clone());
                                    }
                                }
                            }
                        }
                        if skip_reason.is_none() {
                            for dep_id in &job.after_any {
                                let d_idx = id_map[dep_id];
                                match &guard[d_idx] {
                                    None => {
                                        all_ready = false;
                                    }
                                    Some(st) => {
                                        dep_env.insert(OsString::from(format!("OUT_{dep_id}")), OsString::from(&st.out_val));
                                        if let Some(ref fp) = st.file_val {
                                            dep_env.insert(
                                                OsString::from(format!("FILE_{dep_id}")),
                                                fp.as_os_str().to_os_string(),
                                            );
                                            dep_allowed_files.push(fp.clone());
                                        }
                                    }
                                }
                            }
                        }
                        if skip_reason.is_some() || all_ready {
                            break;
                        }
                    }
                    if fail_fast && !has_after_any && aborted.load(Ordering::Relaxed) {
                        skip_reason = Some("skipped: fail_fast aborted batch".to_string());
                        break;
                    }
                    notified.await;
                }
            }

            let res: Result<RunOutput, String> = if let Some(reason) = skip_reason {
                Err(reason)
            } else if fail_fast && !has_after_any && aborted.load(Ordering::Relaxed) {
                Err("skipped: fail_fast aborted batch".to_string())
            } else {
                let _permit = sem
                    .acquire()
                    .await
                    .map_err(|e| format!("semaphore error: {e}"))?;
                if fail_fast && !has_after_any && aborted.load(Ordering::Relaxed) {
                    Err("skipped: fail_fast aborted batch".to_string())
                } else {
                    run_command_with_root_env_and_files(
                        &job.cmd,
                        job.cwd.as_deref(),
                        job.timeout_ms,
                        root,
                        if dep_env.is_empty() { None } else { Some(&dep_env) },
                        dep_allowed_files,
                    )
                    .await
                    .map_err(|e| e.to_string())
                }
            };

            let ok = res
                .as_ref()
                .map(|r| r.exit_code == 0 && !r.timed_out)
                .unwrap_or(false);
            if fail_fast && !ok {
                aborted.store(true, Ordering::Relaxed);
            }

            if let Some(idx) = my_idx {
                let (out_val, file_val) = match &res {
                    Ok(r) => {
                        let trimmed = r.stdout.trim_end().to_string();
                        let file_opt = if referenced_ids.contains(&idx) || trimmed.len() > 4096 {
                            crate::output::save_overflow_file(&r.stdout).ok().map(|p| {
                                let canon = canonicalize_clean(&p).unwrap_or(p);
                                temp_files.lock().push(canon.clone());
                                canon
                            })
                        } else {
                            None
                        };
                        let env_val = if trimmed.len() > 16_384 {
                            trimmed[..output::floor_char_boundary(&trimmed, 16_384)].to_string()
                        } else {
                            trimmed
                        };
                        (env_val, file_opt)
                    }
                    Err(_) => (String::new(), None),
                };
                done_states.lock()[idx] = Some(JobDone {
                    ok,
                    out_val,
                    file_val,
                });
                notify.notify_waiters();
            } else if fail_fast && !ok {
                notify.notify_waiters();
            }

            res
        }
    });

    let results = futures::future::join_all(futs).await;
    BatchOutput {
        results,
        total_elapsed_ms: start.elapsed().as_millis(),
    }
}

pub(crate) fn stdin_is_connected(stdin: &ShellPipeReader) -> bool {
    match stdin {
        ShellPipeReader::OsPipe(_) => true,
        ShellPipeReader::StdFile(file) => file
            .metadata()
            .map(|m| m.file_type().is_file())
            .unwrap_or(false),
    }
}

pub(crate) fn arg_strings(args: &[OsString]) -> Vec<String> {
    args.iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect()
}

pub(crate) fn format_path_display(base: &Path, path: &Path) -> String {
    if let Ok(rel) = path.strip_prefix(base) {
        let s = rel.to_string_lossy().replace('\\', "/");
        return if s.is_empty() { ".".to_string() } else { s };
    }
    let b_s = base.to_string_lossy().replace('/', "\\");
    let b_trim = b_s.trim_end_matches('\\');
    let p_s = path.to_string_lossy().replace('/', "\\");
    let b_low = b_trim.to_ascii_lowercase();
    let p_low = p_s.to_ascii_lowercase();
    if p_low == b_low {
        return ".".to_string();
    }
    if p_low.starts_with(&format!("{b_low}\\")) && p_s.is_char_boundary(b_trim.len() + 1) {
        let s = p_s[b_trim.len() + 1..].replace('\\', "/");
        return if s.is_empty() { ".".to_string() } else { s };
    }
    let s = path.to_string_lossy().replace('\\', "/");
    if s.is_empty() { ".".to_string() } else { s }
}

fn type_extensions(ty: &str) -> &'static [&'static str] {
    match ty {
        "rs" | "rust" => &["rs"],
        "py" | "python" => &["py", "pyi"],
        "js" => &["js", "mjs", "cjs", "jsx"],
        "ts" => &["ts", "mts", "cts", "tsx"],
        "luau" | "lua" => &["luau", "lua"],
        "c" => &["c", "h"],
        "cpp" => &["cpp", "cc", "cxx", "hpp", "hh", "h"],
        "json" => &["json", "jsonc"],
        "toml" => &["toml"],
        "md" | "markdown" => &["md", "mdx"],
        "sh" => &["sh", "bash", "zsh"],
        "yaml" | "yml" => &["yaml", "yml"],
        "html" => &["html", "htm"],
        "css" => &["css", "scss"],
        _ => &[],
    }
}

// ============================================================================
// Built-in: `[` (delegates to `deno_task_shell`'s built-in `test`)
// ============================================================================

struct BracketTestCommand {
    stats: Arc<ExecStats>,
}

impl ShellCommand for BracketTestCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        if context.args.last().and_then(|s| s.to_str()) != Some("]") {
            let mut stderr = context.stderr;
            let _ = stderr.write_line("[: missing ']'");
            return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(2)));
        }
        context.args.pop();
        if let Some(test_cmd) = context.state.resolve_custom_command(OsStr::new("test")) {
            test_cmd.execute(context)
        } else {
            Box::pin(futures::future::ready(ExecuteResult::from_exit_code(2)))
        }
    }
}

// ============================================================================
// Built-in: `rg` / `grep` (parallel `ignore` + `grep-searcher` + `grep-regex`)
// ============================================================================

fn is_default_noise_dir(name: &str) -> bool {
    matches!(
        name,
        "target" | "node_modules" | "__pycache__" | ".venv" | ".mypy_cache" | ".pytest_cache"
    )
}

pub(crate) fn root_has_gitignore(roots: &[PathBuf]) -> bool {
    roots.iter().any(|r| {
        r.join(".gitignore").is_file() || r.join(".git").exists() || r.join(".ignore").is_file()
    })
}

fn emit_skipped_hint(stats: &ExecStats, skipped: usize, flag_hint: &str) {
    if skipped > 0 {
        if let Ok(mut h) = stats.hint.lock() {
            *h = Some(format!("{skipped} hidden/ignored skipped (pass {flag_hint} for all)"));
        }
    }
}

struct SearchCommand {
    is_rg: bool,
    ctx: ExecCtx,
}

impl ShellCommand for SearchCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let is_rg = self.is_rg;
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let stdin = stdin_is_connected(&context.stdin).then_some(context.stdin);

            let code = tokio::task::spawn_blocking(move || {
                match run_search_sync(is_rg, &args, &cwd, stdin, Some(&env), &ctx) {
                    Ok((code, out, err)) => {
                        if !out.is_empty() {
                            let _ = stdout.write_all(out.as_bytes());
                        }
                        if !err.is_empty() {
                            let _ = stderr.write_all(err.as_bytes());
                        }
                        code
                    }
                    Err((code, err)) => {
                        let _ = stderr.write_line(&err);
                        code
                    }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

struct SearchSink<'a> {
    matcher: &'a grep_regex::RegexMatcher,
    prefix_name: Option<&'a str>,
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    line_nums: bool,
    out: &'a mut String,
    count: u64,
    found_any: Option<&'a AtomicBool>,
    binary_offset: Option<u64>,
}

fn trim_crlf_bytes(mut s: &[u8]) -> &[u8] {
    while s.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        s = &s[..s.len() - 1];
    }
    s
}

impl SearchSink<'_> {
    /// Print the selected span(s) with the separator appropriate to the original line.
    /// In inverted searches the regex matches are in the context, while selected lines
    /// have no match spans. Reuse the same prefix rules for files, stdin and cached data.
    fn print_line(&mut self, bytes: &[u8], line_number: u64, is_context: bool) -> io::Result<()> {
        use std::fmt::Write as _;

        let separator = if is_context { '-' } else { ':' };
        let mut emit = |part: &[u8]| {
            if let Some(path) = self.prefix_name {
                self.out.push_str(path);
                self.out.push(separator);
            }
            if self.line_nums {
                write!(self.out, "{line_number}{separator}").expect("writing to a String is infallible");
            }
            self.out.push_str(&String::from_utf8_lossy(part));
            self.out.push('\n');
        };
        if self.only_matching && self.invert_match == is_context {
            self.matcher.find_iter(bytes, |m| {
                emit(&bytes[m.start()..m.end()]);
                true
            })?;
        } else {
            emit(bytes);
        }
        Ok(())
    }
}

impl Sink for SearchSink<'_> {
    type Error = io::Error;

    fn matched(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        mat: &SinkMatch<'_>,
    ) -> Result<bool, Self::Error> {
        if let Some(flag) = self.found_any {
            flag.store(true, Ordering::Relaxed);
        }
        if self.quiet || self.files_with_matches {
            self.count += 1;
            return Ok(false);
        }
        let bytes = trim_crlf_bytes(mat.bytes());
        // ripgrep -c -o counts each regex occurrence (including zero-width matches).
        // Inverted results have no matching spans and retain one count per selected line.
        if self.count_only && self.only_matching && !self.invert_match {
            self.matcher.find_iter(bytes, |_| {
                self.count += 1;
                true
            })?;
        } else {
            self.count += 1;
            if !self.count_only {
                self.print_line(bytes, mat.line_number().unwrap_or(0), false)?;
            }
        }
        Ok(true)
    }

    fn context(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        ctx: &SinkContext<'_>,
    ) -> Result<bool, Self::Error> {
        if self.quiet || self.count_only || self.files_with_matches {
            return Ok(true);
        }
        if !matches!(ctx.kind(), SinkContextKind::Before | SinkContextKind::After) {
            return Ok(true);
        }
        self.print_line(trim_crlf_bytes(ctx.bytes()), ctx.line_number().unwrap_or(0), true)?;
        Ok(true)
    }

    fn context_break(&mut self, _searcher: &grep_searcher::Searcher) -> Result<bool, Self::Error> {
        if !self.quiet && !self.count_only && !self.files_with_matches {
            self.out.push_str("--\n");
        }
        Ok(true)
    }

    fn finish(
        &mut self,
        _searcher: &grep_searcher::Searcher,
        finish: &SinkFinish,
    ) -> Result<(), Self::Error> {
        self.binary_offset = finish.binary_byte_offset();
        Ok(())
    }
}

#[allow(clippy::too_many_arguments)]
fn search_slice_matches(
    searcher: &mut grep_searcher::Searcher,
    matcher: &grep_regex::RegexMatcher,
    buf: &[u8],
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    line_nums: bool,
    prefix_name: Option<&str>,
) -> Result<(u64, String, Option<u64>), String> {
    let mut out = String::new();
    let mut sink = SearchSink {
        matcher,
        prefix_name,
        invert_match,
        only_matching,
        quiet,
        count_only,
        files_with_matches,
        line_nums,
        out: &mut out,
        count: 0,
        found_any: None,
        binary_offset: None,
    };
    searcher
        .search_slice(matcher, buf, &mut sink)
        .map_err(|e| format!("search error: {e}"))?;
    let count = sink.count;
    let binary_offset = sink.binary_offset;
    Ok((count, out, binary_offset))
}

fn build_searcher(
    bin_det: BinaryDetection,
    invert_match: bool,
    before_ctx: usize,
    after_ctx: usize,
    max_count: Option<u64>,
    grep_encoding: Option<grep_searcher::Encoding>,
    bom_sniffing: bool,
) -> grep_searcher::Searcher {
    let mut b = SearcherBuilder::new();
    b.binary_detection(bin_det)
        .line_terminator(grep_matcher::LineTerminator::crlf())
        .line_number(true)
        .invert_match(invert_match)
        .before_context(before_ctx)
        .after_context(after_ctx)
        .max_matches(max_count)
        .bom_sniffing(bom_sniffing);
    if grep_encoding.is_some() {
        b.encoding(grep_encoding);
    }
    b.build()
}

fn search_exit_code(found: bool, quiet: bool, had_error: bool) -> i32 {
    if had_error && !(quiet && found) {
        2
    } else {
        i32::from(!found)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaseMode {
    Sensitive,
    Insensitive,
    Smart,
}

impl CaseMode {
    fn apply(self, builder: &mut RegexMatcherBuilder) {
        match self {
            Self::Sensitive => {}
            Self::Insensitive => {
                builder.case_insensitive(true);
            }
            Self::Smart => {
                builder.case_smart(true);
            }
        }
    }
}

const RG_BUILTIN_HELP: &str = r#"fastsh built-in rg (ripgrep-compatible in-process searcher)

USAGE:
    rg [OPTIONS] PATTERN [PATH ...]
    rg --files [OPTIONS] [PATH ...]

SUPPORTED OPTIONS:
    -i, --ignore-case          Case-insensitive search
    -S, --smart-case           Smart case (insensitive unless pattern has uppercase)
    -s, --case-sensitive       Case-sensitive search
    -F, --fixed-strings        Treat pattern as literal string
    -w, --word-regexp          Only match whole words
    -v, --invert-match         Invert matching
    -n, --line-number          Show line numbers (default)
    -N, --no-line-number       Suppress line numbers
    -l, --files-with-matches   Print only paths with at least one match
        --files-without-match  Print only paths with zero matches
    -c, --count                Print count of matching lines per file
        --counts               Print tab-separated per-pattern hit counts
        --files                List files that would be searched
    -q, --quiet                Suppress output; exit 0 on first match
    -o, --only-matching        Print only matched parts of a line
    -H, --with-filename        Always print file path prefix
    -I, --no-filename          Suppress file path prefix
    -e, --regexp PATTERN       Specify pattern (repeatable)
    -g, --glob GLOB            Include/exclude files matching glob (! to exclude)
        --iglob GLOB           Case-insensitive glob filter
    -t, --type TYPE            Only search files matching TYPE (e.g. rust, py, js)
    -T, --type-not TYPE        Exclude files matching TYPE
    -m, --max-count NUM        Limit matches per file
    -A/-B/-C NUM               After / before / both context lines
    -., --hidden               Search hidden files and directories
    -u, --no-ignore            Do not respect .gitignore / .ignore rules
    -L, --follow               Follow symbolic links
    -a, --text                 Search binary files as if they were text
    -E, --encoding ENC         Specify text encoding (auto, none, utf-8, gbk, ...)
    -j, --threads NUM          Limit concurrent worker threads
        --max-depth NUM        Limit directory traversal depth
        --max-filesize SIZE    Skip files larger than SIZE (e.g. 512K, 2M)
    -V, --version              Print version info
    -h, --help                 Print this help text

NOTE:
    Unsupported advanced ripgrep flags (such as -P/--pcre2, -U/--multiline, --json)
    automatically fall back to an external `rg.exe` on PATH when `--root` is not set.
"#;

const FD_BUILTIN_HELP: &str = r#"fastsh built-in fd (fast in-process file finder)

USAGE:
    fd [OPTIONS] [PATTERN] [PATH ...]
    fd [OPTIONS] --search-path PATH [--search-path PATH ...] [PATTERN]

SUPPORTED OPTIONS:
    -H, --hidden               Include hidden files and directories
    -I, --no-ignore            Do not respect .gitignore / .ignore rules
    -i, --ignore-case          Case-insensitive matching
    -s, --case-sensitive       Case-sensitive matching
    -F, --fixed-strings        Treat pattern as literal substring
    -g, --glob                 Match pattern as glob
    -p, --full-path            Match against full relative path
    -a, --absolute-path        Print absolute paths
    -0, --print0               Separate results with NUL
    -L, --follow               Follow symbolic links
    -e, --extension EXT        Filter by file extension (repeatable)
    -t, --type TYPE            Filter by entry type: f (file), d (dir), l (symlink)
    -d, --max-depth NUM        Maximum search depth
    -E, --exclude GLOB         Exclude entries matching glob (repeatable)
        --search-path, --path  Explicit search directory (repeatable, disambiguates multi-root)
    -V, --version              Print version info
    -h, --help                 Print this help text

NOTE:
    Standard `fd <pattern> [paths...]` semantics apply (e.g. `fd -t f . proj` searches
    only inside `proj`). Unsupported advanced flags automatically fall back to external
    `fd.exe` on PATH when `--root` is not set.
"#;

const GREP_BUILTIN_HELP: &str = r#"fastsh built-in grep (in-process POSIX/ERE grep)

USAGE:
    grep [OPTIONS] PATTERN [PATH ...]

COMMON OPTIONS:
    -i, --ignore-case      Case-insensitive matching
    -F, --fixed-strings    Literal substring matching
    -w, --word-regexp      Match whole words only
    -v, --invert-match     Select non-matching lines
    -n, --line-number      Prefix output with line numbers
    -l, --files-with-matches Print only matching filenames
    -c, --count            Print matching line count per file
    -q, --quiet            Suppress normal output
    -o, --only-matching    Print only matched substrings
    -H / -h                Always / never print filename prefix
    -A/-B/-C NUM           Context lines around matches
    -e PATTERN             Additional pattern (repeatable)
    -r, -R                 Recursive directory search
    -a, --text             Process binary files as text
"#;

const LS_BUILTIN_HELP: &str = r#"fastsh built-in ls (in-process directory lister)

USAGE:
    ls [OPTIONS] [PATH ...]

SUPPORTED OPTIONS:
    -a       Show hidden entries including . and ..
    -A       Show hidden entries excluding . and ..
    -l       Long listing format
    -1       One entry per line
    -h       Human-readable file sizes (with -l)
    -R       List subdirectories recursively
    -r       Reverse sort order
    -S       Sort by file size
    -t       Sort by modification time
    -d       List directories themselves, not their contents
    -F       Append indicator (/) to directories
    --help   Print this help text
"#;

/// 解析 `--max-filesize` 的字节大小参数（支持 `K`/`M`/`G` 及可选 `B` 后缀，如 `512K`、`2M`）。
fn parse_filesize_bytes(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty filesize".to_string());
    }
    let upper = s.to_ascii_uppercase();
    let trimmed = upper.strip_suffix('B').unwrap_or(&upper);
    let (num_part, mul): (&str, u64) = if let Some(v) = trimmed.strip_suffix('K') {
        (v, 1024)
    } else if let Some(v) = trimmed.strip_suffix('M') {
        (v, 1024 * 1024)
    } else if let Some(v) = trimmed.strip_suffix('G') {
        (v, 1024 * 1024 * 1024)
    } else {
        (trimmed, 1)
    };
    let n: u64 = num_part
        .trim()
        .parse()
        .map_err(|_| format!("invalid max-filesize '{raw}'"))?;
    n.checked_mul(mul)
        .ok_or_else(|| format!("max-filesize overflow '{raw}'"))
}

#[inline]
fn has_utf16_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF])
}

/// 判定文件前 8 KB 是否应按二进制跳过：排除 UTF-16 BOM 及显式/回退 UTF-16 编码，
/// 避免把 UTF-16 文本中合法的高位 0x00 字节误判为二进制文件。
#[inline]
fn is_non_text_binary_prefix(
    prefix: &[u8],
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
) -> bool {
    if encoding_mode.bom_sniffing() && has_utf16_bom(prefix) {
        return false;
    }
    if let EncodingMode::Explicit(enc) = encoding_mode {
        if enc == encoding_rs::UTF_16LE || enc == encoding_rs::UTF_16BE {
            return false;
        }
    }
    if encoding_mode == EncodingMode::Auto
        && fallback_enc
            .is_some_and(|enc| enc == encoding_rs::UTF_16LE || enc == encoding_rs::UTF_16BE)
    {
        return false;
    }
    memchr::memchr(0, prefix).is_some()
}

fn read_up_to_slice<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    let mut total = 0;
    while total < buf.len() {
        match reader.read(&mut buf[total..]) {
            Ok(0) => break,
            Ok(n) => total += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(total)
}

type SearchCommandResult = Result<(i32, String, String), (i32, String)>;

/// 当内置 `rg` 或 `fd` 遇到暂未实现的复杂标志时，尝试透明回退到系统 PATH 上的外部原生二进制。
///
/// 处于 `--root` 沙箱模式时严禁放行外部进程；同时比对规范化路径以防回退到 `fastsh.exe` 自身造成递归。
fn try_external_tool_fallback(
    cmd_name: &str,
    args: &[String],
    cwd: &Path,
    stdin: Option<ShellPipeReader>,
    env: Option<&HashMap<OsString, OsString>>,
    ctx: &ExecCtx,
) -> Option<SearchCommandResult> {
    if ctx.root.is_some() {
        return None;
    }
    let env_owned: HashMap<OsString, OsString> = match env {
        Some(map) if !map.is_empty() => map.clone(),
        _ => runner_win::cached_process_env(),
    };
    let exe = runner_win::resolve_executable(OsStr::new(cmd_name), cwd, &env_owned).ok()?;
    if let (Ok(cur), Ok(target)) = (
        std::env::current_exe().and_then(|p| canonicalize_clean(&p)),
        canonicalize_clean(&exe),
    ) {
        if cur.to_string_lossy().eq_ignore_ascii_case(&target.to_string_lossy()) {
            return None;
        }
    }
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let stdin_opt = stdin.map(PipeReadAdapter);
    match runner_win::run_external(
        &exe,
        &os_args,
        cwd,
        &env_owned,
        stdin_opt,
        None,
        &ctx.stats.abort_flag,
        ctx.abort_event.as_deref(),
    ) {
        Ok(ext) => {
            ctx.stats.used_external.store(true, Ordering::Relaxed);
            if ext.reaped_helpers > 0 {
                ctx.stats
                    .reaped_helpers
                    .fetch_add(ext.reaped_helpers, Ordering::Relaxed);
            }
            if ext.timed_out {
                ctx.stats.timed_out.store(true, Ordering::Relaxed);
            }
            let out_bytes = crate::encoding::transcode_console_bytes_if_text(&ext.stdout);
            let err_bytes = crate::encoding::transcode_console_bytes_if_text(&ext.stderr);
            Some(Ok((
                ext.exit_code,
                String::from_utf8_lossy(&out_bytes).into_owned(),
                String::from_utf8_lossy(&err_bytes).into_owned(),
            )))
        }
        Err(e) => Some(Err((
            2,
            format!("{cmd_name}: fallback execution failed: {e}"),
        ))),
    }
}

fn run_search_sync(
    is_rg: bool,
    args: &[String],
    cwd: &Path,
    stdin: Option<ShellPipeReader>,
    env: Option<&HashMap<OsString, OsString>>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), (i32, String)> {
    let stats = &ctx.stats;
    let cmd_name = if is_rg { "rg" } else { "grep" };
    if is_rg && args.len() == 1 && matches!(args[0].as_str(), "-h" | "--help") {
        return Ok((0, RG_BUILTIN_HELP.to_string(), String::new()));
    }
    let mut case_mode = CaseMode::Sensitive;
    let mut fixed_strings = false;
    let mut word_regexp = false;
    let mut invert_match = false;
    let mut show_line_numbers: Option<bool> = None;
    let mut files_with_matches = false;
    let mut files_without_match = false;
    let mut count_only = false;
    let mut per_pattern_counts = false;
    let mut files_mode = false;
    let mut quiet = false;
    let mut only_matching = false;
    let mut text_mode = false;
    let mut follow_links = false;
    let mut encoding_mode = EncodingMode::Auto;
    let mut hidden = !is_rg;
    let mut no_ignore = !is_rg;
    let mut force_heading: Option<bool> = None;
    let mut max_count: Option<u64> = None;
    let mut max_depth: Option<usize> = None;
    let mut max_filesize: Option<u64> = None;
    let mut threads_override: Option<usize> = None;
    let mut before_ctx: usize = 0;
    let mut after_ctx: usize = 0;
    let mut globs: Vec<GlobRule> = Vec::new();
    let mut types: Vec<String> = Vec::new();
    let mut types_not: Vec<String> = Vec::new();
    let mut patterns: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();
    let mut after_dashdash = false;

    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with("--") {
            match arg.as_str() {
                "--help" => {
                    return Ok((
                        0,
                        if is_rg { RG_BUILTIN_HELP } else { GREP_BUILTIN_HELP }.to_string(),
                        String::new(),
                    ));
                }
                "--version" => {
                    return Ok((
                        0,
                        format!("fastsh built-in {cmd_name} {}\n", env!("CARGO_PKG_VERSION")),
                        String::new(),
                    ));
                }
                "--ignore-case" => case_mode = CaseMode::Insensitive,
                "--smart-case" => case_mode = CaseMode::Smart,
                "--case-sensitive" => case_mode = CaseMode::Sensitive,
                "--fixed-strings" => fixed_strings = true,
                "--word-regexp" => word_regexp = true,
                "--invert-match" => invert_match = true,
                "--line-number" => show_line_numbers = Some(true),
                "--no-line-number" => show_line_numbers = Some(false),
                "--files-with-matches" => files_with_matches = true,
                "--files-without-match" => files_without_match = true,
                "--count" => count_only = true,
                "--counts" => per_pattern_counts = true,
                "--files" => files_mode = true,
                "--quiet" => quiet = true,
                "--only-matching" => only_matching = true,
                "--hidden" => hidden = true,
                "--no-ignore" => no_ignore = true,
                "--with-filename" => force_heading = Some(true),
                "--no-filename" => force_heading = Some(false),
                "--no-ignore-vcs" | "--no-ignore-dot" | "--no-ignore-global" | "--no-ignore-parent" => {
                    no_ignore = true
                }
                "--follow" => follow_links = true,
                "--sort" => {
                    if args.get(i + 1).is_some_and(|v| !v.starts_with('-')) {
                        i += 1;
                    }
                }
                "--text" => text_mode = true,
                "--recursive" | "--extended-regexp" | "--no-heading" | "--heading" | "--column"
                | "--stats" | "--color" | "--crlf" | "--mmap" | "--no-mmap" | "--no-messages"
                | "--one-file-system" | "--line-buffered" | "--trim" | "--no-config" | "--vimgrep" => {}
                s if s.starts_with("--color=") || s.starts_with("--sort=") => {}
                "--glob" => {
                    i += 1;
                    let g = args.get(i).ok_or((2, format!("{cmd_name}: --glob requires a value")))?;
                    push_glob(&mut globs, g, false)?;
                }
                "--iglob" => {
                    i += 1;
                    let g = args.get(i).ok_or((2, format!("{cmd_name}: --iglob requires a value")))?;
                    push_glob(&mut globs, g, true)?;
                }
                "--type" => {
                    i += 1;
                    let t = args.get(i).ok_or((2, format!("{cmd_name}: --type requires a value")))?;
                    types.push(t.to_ascii_lowercase());
                }
                "--type-not" => {
                    i += 1;
                    let t = args.get(i).ok_or((2, format!("{cmd_name}: --type-not requires a value")))?;
                    types_not.push(t.to_ascii_lowercase());
                }
                "--max-count" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --max-count requires a number")))?;
                    max_count = Some(v.parse().map_err(|_| (2, format!("{cmd_name}: invalid max-count '{v}'")))?);
                }
                "--max-depth" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --max-depth requires a number")))?;
                    max_depth = Some(v.parse().map_err(|_| (2, format!("{cmd_name}: invalid max-depth '{v}'")))?);
                }
                "--max-filesize" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --max-filesize requires a value")))?;
                    max_filesize = Some(parse_filesize_bytes(v).map_err(|e| (2, format!("{cmd_name}: {e}")))?);
                }
                "--threads" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --threads requires a number")))?;
                    threads_override = Some(v.parse().map_err(|_| (2, format!("{cmd_name}: invalid threads '{v}'")))?);
                }
                "--before-context" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --before-context requires a number")))?;
                    before_ctx = v.parse().map_err(|_| (2, format!("{cmd_name}: invalid context '{v}'")))?;
                }
                "--after-context" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --after-context requires a number")))?;
                    after_ctx = v.parse().map_err(|_| (2, format!("{cmd_name}: invalid context '{v}'")))?;
                }
                "--context" => {
                    i += 1;
                    let v = args.get(i).ok_or((2, format!("{cmd_name}: --context requires a number")))?;
                    let n: usize = v.parse().map_err(|_| (2, format!("{cmd_name}: invalid context '{v}'")))?;
                    before_ctx = n;
                    after_ctx = n;
                }
                "--regexp" => {
                    i += 1;
                    let p = args.get(i).ok_or((2, format!("{cmd_name}: --regexp requires a pattern")))?;
                    patterns.push(p.clone());
                }
                "--encoding" => {
                    i += 1;
                    let enc_name = args
                        .get(i)
                        .ok_or((2, format!("{cmd_name}: --encoding requires an encoding name")))?;
                    encoding_mode =
                        resolve_encoding_mode(enc_name).map_err(|e| (2, format!("{cmd_name}: {e}")))?;
                }
                s if s.starts_with("--encoding=") => {
                    encoding_mode =
                        resolve_encoding_mode(&s[11..]).map_err(|e| (2, format!("{cmd_name}: {e}")))?;
                }
                s if s.starts_with("--glob=") => push_glob(&mut globs, &s[7..], false)?,
                s if s.starts_with("--iglob=") => push_glob(&mut globs, &s[8..], true)?,
                s if s.starts_with("--type=") => types.push(s[7..].to_ascii_lowercase()),
                s if s.starts_with("--type-not=") => types_not.push(s[11..].to_ascii_lowercase()),
                s if s.starts_with("--max-count=") => {
                    max_count = Some(s[12..].parse().map_err(|_| (2, format!("{cmd_name}: invalid max-count")))?);
                }
                s if s.starts_with("--max-depth=") => {
                    max_depth = Some(s[12..].parse().map_err(|_| (2, format!("{cmd_name}: invalid max-depth")))?);
                }
                s if s.starts_with("--max-filesize=") => {
                    max_filesize = Some(parse_filesize_bytes(&s[15..]).map_err(|e| (2, format!("{cmd_name}: {e}")))?);
                }
                s if s.starts_with("--threads=") => {
                    threads_override = Some(s[10..].parse().map_err(|_| (2, format!("{cmd_name}: invalid threads")))?);
                }
                _ => {
                    if is_rg {
                        if let Some(res) = try_external_tool_fallback("rg", args, cwd, stdin, env, ctx) {
                            return res;
                        }
                        return Err((
                            2,
                            format!(
                                "rg: unsupported flag '{arg}' in built-in rg (run 'rg --help' for supported flags, or install ripgrep 'rg.exe' on PATH for automatic fallback)"
                            ),
                        ));
                    }
                    return Err((2, format!("{cmd_name}: unsupported flag '{arg}'")));
                }
            }
            i += 1;
            continue;
        }

        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'V' if is_rg => {
                        return Ok((
                            0,
                            format!("fastsh built-in rg {}\n", env!("CARGO_PKG_VERSION")),
                            String::new(),
                        ));
                    }
                    'i' => case_mode = CaseMode::Insensitive,
                    'S' => case_mode = CaseMode::Smart,
                    'F' => fixed_strings = true,
                    'w' => word_regexp = true,
                    'v' => invert_match = true,
                    'n' => show_line_numbers = Some(true),
                    'N' => show_line_numbers = Some(false),
                    'l' => files_with_matches = true,
                    'c' => count_only = true,
                    'q' => quiet = true,
                    'o' => only_matching = true,
                    'H' => force_heading = Some(true),
                    'h' | 'I' => force_heading = Some(false),
                    's' => case_mode = CaseMode::Sensitive,
                    '.' => hidden = true,
                    'u' => no_ignore = true,
                    'a' => text_mode = true,
                    'L' => follow_links = true,
                    'r' | 'R' => {}
                    'E' => {
                        if is_rg {
                            let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-E")?;
                            encoding_mode = resolve_encoding_mode(&val)
                                .map_err(|e| (2, format!("{cmd_name}: {e}")))?;
                            break;
                        }
                    }
                    'g' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-g")?;
                        push_glob(&mut globs, &val, false)?;
                        break;
                    }
                    't' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-t")?;
                        types.push(val.to_ascii_lowercase());
                        break;
                    }
                    'T' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-T")?;
                        types_not.push(val.to_ascii_lowercase());
                        break;
                    }
                    'j' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-j")?;
                        threads_override = Some(val.parse().map_err(|_| (2, format!("{cmd_name}: invalid -j '{val}'")))?);
                        break;
                    }
                    'm' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-m")?;
                        max_count = Some(val.parse().map_err(|_| (2, format!("{cmd_name}: invalid -m '{val}'")))?);
                        break;
                    }
                    'A' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-A")?;
                        after_ctx = val.parse().map_err(|_| (2, format!("{cmd_name}: invalid -A '{val}'")))?;
                        break;
                    }
                    'B' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-B")?;
                        before_ctx = val.parse().map_err(|_| (2, format!("{cmd_name}: invalid -B '{val}'")))?;
                        break;
                    }
                    'C' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-C")?;
                        let n: usize = val.parse().map_err(|_| (2, format!("{cmd_name}: invalid -C '{val}'")))?;
                        before_ctx = n;
                        after_ctx = n;
                        break;
                    }
                    'e' => {
                        let val = take_short_val(&chars, j, args, &mut i, cmd_name, "-e")?;
                        patterns.push(val);
                        break;
                    }
                    other => {
                        if is_rg {
                            if let Some(res) = try_external_tool_fallback("rg", args, cwd, stdin, env, ctx) {
                                return res;
                            }
                            return Err((
                                2,
                                format!(
                                    "rg: unsupported flag '-{other}' in built-in rg (run 'rg --help' for supported flags, or install ripgrep 'rg.exe' on PATH for automatic fallback)"
                                ),
                            ));
                        }
                        return Err((2, format!("{cmd_name}: unsupported flag '-{other}'")));
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }

        positional.push(arg.clone());
        i += 1;
    }

    // grep ignores context with -o and counts lines with -c -o. Normalize its flags
    // once so the shared searcher can apply ripgrep semantics on every input path.
    if !is_rg && only_matching {
        before_ctx = 0;
        after_ctx = 0;
        if count_only {
            only_matching = false;
        }
    }

    let mut pos_iter = positional.into_iter();
    if !files_mode && patterns.is_empty() {
        let pat = pos_iter
            .next()
            .ok_or_else(|| (2, format!("{cmd_name}: missing search pattern")))?;
        patterns.push(pat);
    }
    let path_args: Vec<String> = pos_iter.collect();

    let path_error_code = if is_rg { 2 } else { 1 };
    if files_mode {
        let roots: Vec<PathBuf> = if path_args.is_empty() {
            vec![ctx
                .resolve_path(cwd, ".", PathAccess::Read)
                .map_err(|m| (path_error_code, m))?]
        } else {
            path_args
                .iter()
                .map(|p| {
                    ctx.resolve_path(cwd, p, PathAccess::Read)
                        .map_err(|m| (path_error_code, m))
                })
                .collect::<Result<Vec<_>, _>>()?
        };
        return run_rg_files(
            &roots,
            cwd,
            hidden,
            no_ignore,
            follow_links,
            max_depth,
            &globs,
            &types,
            &types_not,
            stats,
        );
    }

    let roots: Vec<PathBuf> = if path_args.is_empty() && stdin.is_some() {
        Vec::new()
    } else if path_args.is_empty() {
        vec![ctx
            .resolve_path(cwd, ".", PathAccess::Read)
            .map_err(|m| (path_error_code, m))?]
    } else {
        path_args
            .iter()
            .map(|p| {
                ctx.resolve_path(cwd, p, PathAccess::Read)
                    .map_err(|m| (path_error_code, m))
            })
            .collect::<Result<Vec<_>, _>>()?
    };

    let fallback_enc = if encoding_mode == EncodingMode::Auto {
        fallback_encoding_from_env_map(env)
    } else {
        None
    };

    if per_pattern_counts {
        return run_rg_counts(
            cwd,
            &roots,
            &patterns,
            fixed_strings,
            case_mode,
            word_regexp,
            hidden,
            no_ignore,
            follow_links,
            text_mode,
            encoding_mode,
            fallback_enc,
            max_depth,
            &globs,
            &types,
            &types_not,
            stdin,
        );
    }

    let patterns_may_span_lines = patterns
        .iter()
        .any(|p| p.contains('\n') || p.contains('\r') || p.contains("(?s") || p.contains("\\n"));

    let mut builder = RegexMatcherBuilder::new();
    builder.fixed_strings(fixed_strings);
    builder.crlf(true);
    // Enable `(?m)` so `^` and `$` match every line boundary rather than whole-buffer ends.
    builder.multi_line(true);
    case_mode.apply(&mut builder);
    if word_regexp {
        builder.word(true);
    }
    let matcher = builder
        .build_many(&patterns)
        .map_err(|e| (2, format!("{cmd_name}: invalid pattern: {e}")))?;

    let explicit_grep_enc = match encoding_mode {
        EncodingMode::Explicit(enc) => to_grep_encoding(enc),
        EncodingMode::Auto | EncodingMode::None => None,
    };
    let bom_sniffing = encoding_mode.bom_sniffing();

    // Piped stdin search when no path arguments are given and stdin is connected
    if let Some(stdin) = stdin.filter(|_| path_args.is_empty()) {
        let mut buf = Vec::new();
        stdin.pipe_to(&mut buf)
            .map_err(|e| (2, format!("{cmd_name}: stdin read error: {e}")))?;
        let line_nums = show_line_numbers.unwrap_or(false);
        let bin_det = if text_mode {
            BinaryDetection::none()
        } else {
            BinaryDetection::convert(b'\x00')
        };
        let use_fb = encoding_mode == EncodingMode::Auto
            && fallback_enc.is_some_and(|fb| {
                probe_needs_fallback(
                    &buf[..buf.len().min(FALLBACK_PROBE_BYTES)],
                    buf.len() <= FALLBACK_PROBE_BYTES,
                    fb,
                    text_mode,
                )
            });
        let searcher_enc = if use_fb {
            fallback_enc.and_then(to_grep_encoding)
        } else {
            explicit_grep_enc
        };
        let mut searcher = build_searcher(
            bin_det,
            invert_match,
            before_ctx,
            after_ctx,
            max_count,
            searcher_enc,
            if use_fb { false } else { bom_sniffing },
        );
        let (match_count, mut out, binary_offset) = search_slice_matches(
            &mut searcher,
            &matcher,
            &buf,
            invert_match,
            only_matching,
            quiet,
            count_only,
            files_with_matches,
            line_nums,
            None,
        )
        .map_err(|e| (2, format!("{cmd_name}: {e}")))?;
        if files_without_match {
            if match_count == 0 {
                return Ok((0, "(standard input)\n".to_string(), String::new()));
            }
            return Ok((1, String::new(), String::new()));
        }
        if quiet {
            return Ok((if match_count > 0 { 0 } else { 1 }, String::new(), String::new()));
        }
        if files_with_matches && match_count > 0 {
            out = "(standard input)\n".to_string();
        } else if count_only && (match_count > 0 || !is_rg) {
            // An empty ripgrep count omits the input, just as it does for a file.
            out = format!("{match_count}\n");
        } else if !text_mode && match_count > 0 {
            if let Some(off) = binary_offset {
                out = format!("binary file matches (found \"\\0\" byte around offset {off})\n");
            }
        }
        return Ok((if match_count > 0 { 0 } else { 1 }, out, String::new()));
    }

    if !is_rg && path_args.is_empty() {
        return Err((2, "grep: no input paths or stdin provided".to_string()));
    }

    let single_file = roots.len() == 1 && roots[0].is_file();
    let show_prefix = force_heading.unwrap_or(!single_file);
    let line_nums = show_line_numbers.unwrap_or(is_rg);

    // Hot cache fast path when searching a single watched directory (skip when -L/--follow is requested)
    if !follow_links && roots.len() == 1 && roots[0].is_dir() {
        if let Some(tree) = workspace_cache::global().get_tree(&roots[0], hidden, no_ignore, max_depth) {
            return search_cached_tree(
                is_rg,
                &tree.entries,
                cwd,
                &matcher,
                patterns_may_span_lines,
                &types,
                &types_not,
                &globs,
                invert_match,
                only_matching,
                quiet,
                count_only,
                files_with_matches,
                files_without_match,
                show_prefix,
                line_nums,
                text_mode,
                encoding_mode,
                fallback_enc,
                before_ctx,
                after_ctx,
                max_count,
                max_filesize,
                threads_override,
            );
        }
    }

    let cache = workspace_cache::global();
    let walk_ticket: Option<(Arc<DirWatcher>, u64)> =
        if !follow_links && roots.len() == 1 && roots[0].is_dir() && !quiet && cache.is_enabled() {
            cache.begin_watched_walk(&roots[0])
        } else {
            None
        };
    let record_tree = walk_ticket.is_some();

    let results: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let collected_tree: Arc<Mutex<Vec<CachedFileEntry>>> = Arc::new(Mutex::new(Vec::new()));
    let collected_bytes: SharedCachedByteRecords = Arc::new(Mutex::new(Vec::new()));
    let errors: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let found_any = Arc::new(AtomicBool::new(false));
    let explicit_files: Arc<HashSet<PathBuf>> =
        Arc::new(roots.iter().filter(|r| r.is_file()).cloned().collect());
    let cwd_owned = cwd.to_path_buf();
    let base_root = roots.first().cloned().unwrap_or_else(|| cwd.to_path_buf());

    struct FlushSearch {
        local: Vec<(String, String)>,
        local_bytes: Vec<CachedByteRecord>,
        local_bytes_total: usize,
        local_errs: Vec<String>,
        shared: Arc<Mutex<Vec<(String, String)>>>,
        shared_bytes: SharedCachedByteRecords,
        shared_errs: Arc<Mutex<Vec<String>>>,
    }
    impl Drop for FlushSearch {
        fn drop(&mut self) {
            if !self.local.is_empty() {
                if let Ok(mut g) = self.shared.lock() {
                    g.append(&mut self.local);
                }
            }
            if !self.local_bytes.is_empty() {
                if let Ok(mut g) = self.shared_bytes.lock() {
                    g.append(&mut self.local_bytes);
                }
            }
            if !self.local_errs.is_empty() {
                if let Ok(mut g) = self.shared_errs.lock() {
                    g.append(&mut self.local_errs);
                }
            }
        }
    }

    // 构造可复用的单文件搜索闭包：
    // 1. 线程本地复用 `read_buf` 缓冲，消除小文件逐个 `Vec` + `Arc` 分配；
    // 2. 8 KB 头部检测二进制文件提前早退，不读剩余字节；
    // 3. 非反转且无特殊编码场景优先用 `matcher.is_match` 做 SIMD 整块预过滤，直接跳过 99% 未命中文件；
    // 4. 超过 512 KB 的文件直接复用已打开的 `File` 句柄调用 `search_file`，避免二次 `CreateFileW`。
    let make_file_processor = || {
        let matcher = matcher.clone();
        let results = results.clone();
        let collected_bytes = collected_bytes.clone();
        let errors = errors.clone();
        let found_any = found_any.clone();
        let explicit_files = explicit_files.clone();
        let cwd_owned = cwd_owned.clone();
        let mut flush = FlushSearch {
            local: Vec::new(),
            local_bytes: Vec::new(),
            local_bytes_total: 0,
            local_errs: Vec::new(),
            shared: results,
            shared_bytes: collected_bytes,
            shared_errs: errors,
        };
        let walk_bin_det = if text_mode {
            BinaryDetection::none()
        } else {
            BinaryDetection::quit(b'\x00')
        };
        let mut walk_searcher = build_searcher(
            walk_bin_det.clone(),
            invert_match,
            before_ctx,
            after_ctx,
            max_count,
            explicit_grep_enc.clone(),
            bom_sniffing,
        );
        let mut explicit_searcher = if !text_mode && !explicit_files.is_empty() {
            Some(build_searcher(
                BinaryDetection::convert(b'\x00'),
                invert_match,
                before_ctx,
                after_ctx,
                max_count,
                explicit_grep_enc.clone(),
                bom_sniffing,
            ))
        } else {
            None
        };
        let mut fallback_walk_searcher = if encoding_mode == EncodingMode::Auto {
            fallback_enc.and_then(to_grep_encoding).map(|ge| {
                build_searcher(
                    walk_bin_det,
                    invert_match,
                    before_ctx,
                    after_ctx,
                    max_count,
                    Some(ge),
                    false,
                )
            })
        } else {
            None
        };
        let mut read_buf: Vec<u8> = Vec::with_capacity(64 * 1024);

        move |path: &Path| -> bool {
            if quiet && found_any.load(Ordering::Relaxed) {
                return false;
            }
            let display = format_path_display(&cwd_owned, path);
            let is_explicit = explicit_files.contains(path);

            let mut file = match File::open(path) {
                Ok(f) => f,
                Err(err) => {
                    flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                    return true;
                }
            };
            let meta = match file.metadata() {
                Ok(m) => m,
                Err(err) => {
                    flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                    return true;
                }
            };
            let (sz, mt) = workspace_cache::metadata_sig(&meta);
            if max_filesize.is_some_and(|limit| sz > limit) {
                return true;
            }

            let active_searcher = if !text_mode && is_explicit {
                explicit_searcher.as_mut().unwrap_or(&mut walk_searcher)
            } else {
                &mut walk_searcher
            };

            if sz <= workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64 {
                read_buf.clear();
                let is_binary: bool;
                if sz <= 8192 {
                    if let Err(err) = file.read_to_end(&mut read_buf) {
                        flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                        return true;
                    }
                    is_binary = is_non_text_binary_prefix(&read_buf, encoding_mode, fallback_enc);
                    if is_binary && !text_mode && !is_explicit {
                        return true;
                    }
                } else {
                    read_buf.resize(8192, 0);
                    let first_n = match read_up_to_slice(&mut file, &mut read_buf) {
                        Ok(n) => n,
                        Err(err) => {
                            flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                            return true;
                        }
                    };
                    read_buf.truncate(first_n);
                    is_binary = is_non_text_binary_prefix(&read_buf, encoding_mode, fallback_enc);
                    if is_binary && !text_mode && !is_explicit {
                        return true;
                    }
                    if first_n == 8192 {
                        read_buf.reserve((sz as usize).saturating_sub(first_n));
                        if let Err(err) = file.read_to_end(&mut read_buf) {
                            flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                            return true;
                        }
                    }
                }

                // 仅在启用目录树缓存且未超单线程 8 MB 预算时克隆一份文本字节入内存缓存
                let raw_has_nul = memchr::memchr(0, &read_buf[..read_buf.len().min(8192)]).is_some();
                if record_tree
                    && !quiet
                    && !raw_has_nul
                    && flush.local_bytes_total < 8 * 1024 * 1024
                {
                    flush.local_bytes_total += read_buf.len();
                    flush
                        .local_bytes
                        .push((path.to_path_buf(), sz, mt, Arc::new(read_buf.clone())));
                }

                let use_fb = encoding_mode == EncodingMode::Auto
                    && fallback_enc.is_some_and(|fb| {
                        probe_needs_fallback(
                            &read_buf[..read_buf.len().min(FALLBACK_PROBE_BYTES)],
                            read_buf.len() <= FALLBACK_PROBE_BYTES,
                            fb,
                            text_mode,
                        )
                    });

                // SIMD 整块快速预检：跳过 99% 未命中文件的逐行切分与 SearchSink 构造
                let can_simd_prefilter = !use_fb
                    && !matches!(encoding_mode, EncodingMode::Explicit(_))
                    && !has_utf16_bom(&read_buf);
                if can_simd_prefilter {
                    let scan_slice = read_buf.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&read_buf);
                    if !invert_match && !files_without_match {
                        match matcher.is_match(scan_slice) {
                            Ok(false) => return true,
                            Ok(true) if !is_explicit && !patterns_may_span_lines && (quiet || files_with_matches) => {
                                found_any.store(true, Ordering::Relaxed);
                                if quiet {
                                    return false;
                                }
                                flush.local.push((display.clone(), format!("{display}\n")));
                                return true;
                            }
                            _ => {}
                        }
                    } else if files_without_match && !invert_match && !is_explicit && !patterns_may_span_lines {
                        if let Ok(matched) = matcher.is_match(scan_slice) {
                            if !matched {
                                found_any.store(true, Ordering::Relaxed);
                                flush.local.push((display.clone(), format!("{display}\n")));
                            }
                            return true;
                        }
                    }
                }

                let mut file_out = String::new();
                let prefix_opt = if show_prefix { Some(display.as_str()) } else { None };
                let mut sink = SearchSink {
                    matcher: &matcher,
                    prefix_name: prefix_opt,
                    invert_match,
                    only_matching,
                    quiet: quiet || files_without_match,
                    count_only,
                    files_with_matches: files_with_matches || files_without_match,
                    line_nums,
                    out: &mut file_out,
                    count: 0,
                    found_any: if files_without_match { None } else { Some(&found_any) },
                    binary_offset: None,
                };
                let s = if use_fb {
                    fallback_walk_searcher.as_mut().unwrap_or(active_searcher)
                } else {
                    active_searcher
                };
                if let Err(err) = s.search_slice(&matcher, &read_buf, &mut sink) {
                    flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                    return true;
                }
                let count = sink.count;
                let binary_offset = sink.binary_offset;
                if files_without_match {
                    if count == 0 {
                        found_any.store(true, Ordering::Relaxed);
                        flush.local.push((display.clone(), format!("{display}\n")));
                    }
                    return true;
                }
                if count > 0 {
                    if files_with_matches {
                        file_out = format!("{display}\n");
                    } else if count_only {
                        file_out = if show_prefix {
                            format!("{display}:{count}\n")
                        } else {
                            format!("{count}\n")
                        };
                    } else if !text_mode && is_explicit {
                        if let Some(off) = binary_offset {
                            file_out = if show_prefix {
                                format!("{display}: binary file matches (found \"\\0\" byte around offset {off})\n")
                            } else {
                                format!("binary file matches (found \"\\0\" byte around offset {off})\n")
                            };
                        }
                    }
                    if !file_out.is_empty() {
                        flush.local.push((display, file_out));
                    }
                }
                return !(quiet && found_any.load(Ordering::Relaxed));
            }

            // >512 KB 大文件：复用当前已打开的 `File` 句柄直接搜索，彻底消除二次 `CreateFileW`
            let use_fb = if encoding_mode == EncodingMode::Auto {
                if let Some(fb) = fallback_enc {
                    read_buf.resize(FALLBACK_PROBE_BYTES + 1, 0);
                    let probed = match read_up_to_slice(&mut file, &mut read_buf) {
                        Ok(n) => {
                            let complete = n <= FALLBACK_PROBE_BYTES;
                            probe_needs_fallback(
                                &read_buf[..n.min(FALLBACK_PROBE_BYTES)],
                                complete,
                                fb,
                                text_mode,
                            )
                        }
                        Err(_) => false,
                    };
                    if file.seek(SeekFrom::Start(0)).is_err() {
                        return true;
                    }
                    probed
                } else {
                    false
                }
            } else {
                false
            };

            let mut file_out = String::new();
            let prefix_opt = if show_prefix { Some(display.as_str()) } else { None };
            let mut sink = SearchSink {
                matcher: &matcher,
                prefix_name: prefix_opt,
                invert_match,
                only_matching,
                quiet: quiet || files_without_match,
                count_only,
                files_with_matches: files_with_matches || files_without_match,
                line_nums,
                out: &mut file_out,
                count: 0,
                found_any: if files_without_match { None } else { Some(&found_any) },
                binary_offset: None,
            };
            let s = if use_fb {
                fallback_walk_searcher.as_mut().unwrap_or(active_searcher)
            } else {
                active_searcher
            };
            if let Err(err) = s.search_file(&matcher, &file, &mut sink) {
                flush.local_errs.push(format!("{cmd_name}: {display}: {err}\n"));
                return true;
            }
            let count = sink.count;
            let binary_offset = sink.binary_offset;
            if files_without_match {
                if count == 0 {
                    found_any.store(true, Ordering::Relaxed);
                    flush.local.push((display.clone(), format!("{display}\n")));
                }
                return true;
            }
            if count > 0 {
                if files_with_matches {
                    file_out = format!("{display}\n");
                } else if count_only {
                    file_out = if show_prefix {
                        format!("{display}:{count}\n")
                    } else {
                        format!("{count}\n")
                    };
                } else if !text_mode && is_explicit {
                    if let Some(off) = binary_offset {
                        file_out = if show_prefix {
                            format!("{display}: binary file matches (found \"\\0\" byte around offset {off})\n")
                        } else {
                            format!("binary file matches (found \"\\0\" byte around offset {off})\n")
                        };
                    }
                }
                if !file_out.is_empty() {
                    flush.local.push((display, file_out));
                }
            }
            !(quiet && found_any.load(Ordering::Relaxed))
        }
    };

    // 单一常规文件走直通快路径（零线程池与 WalkBuilder 构造开销）
    let direct_file_type = if single_file {
        fs::symlink_metadata(&roots[0])
            .ok()
            .map(|meta| meta.file_type())
            .filter(|ft| ft.is_file())
    } else {
        None
    };
    if direct_file_type.is_some() {
        let display = format_path_display(&cwd_owned, &roots[0]);
        if matches_type_and_glob(&roots[0], &display, &types, &types_not, &globs) {
            let mut proc_file = make_file_processor();
            let _ = proc_file(&roots[0]);
        }
    } else {
        // 流水线并行引擎：遍历线程专注 `FindNextFileW` 与 ignore/glob 过滤并分批投喂，
        // N 个工作线程立即并发执行 `CreateFileW` + 读入 + SIMD 预检，彻底解决平铺单目录
        // 在 `WalkBuilder::build_parallel()` 下退化为单线程串行的冷态瓶颈。
        let permit = WalkPermit::acquire();
        let workers = threads_override
            .map(|t| t.clamp(1, 16))
            .unwrap_or_else(|| permit.threads());
        let apply_default_noise = !no_ignore && !root_has_gitignore(&roots);
        let walk = build_walk_opts(
            &roots,
            is_rg,
            hidden,
            no_ignore,
            follow_links,
            max_depth,
            apply_default_noise,
            1,
        );

        let (tx, rx) = std::sync::mpsc::sync_channel::<Vec<PathBuf>>(workers * 4);
        let shared_rx = parking_lot::Mutex::new(rx);

        std::thread::scope(|scope| {
            for _ in 0..workers {
                let rx_ref = &shared_rx;
                let mut proc_file = make_file_processor();
                scope.spawn(move || loop {
                    let batch = {
                        let guard = rx_ref.lock();
                        guard.recv()
                    };
                    let Ok(paths) = batch else {
                        break;
                    };
                    for p in paths {
                        if !proc_file(&p) {
                            return;
                        }
                    }
                });
            }

            let mut local_tree: Vec<CachedFileEntry> = Vec::new();
            let mut local_errs: Vec<String> = Vec::new();
            let mut batch: Vec<PathBuf> = Vec::with_capacity(16);

            for entry in walk.build() {
                if quiet && found_any.load(Ordering::Relaxed) {
                    break;
                }
                let entry = match entry {
                    Ok(e) => e,
                    Err(err) => {
                        local_errs.push(format!("{cmd_name}: {err}\n"));
                        continue;
                    }
                };
                let ft = entry.file_type();
                let is_f = ft.map(|t| t.is_file()).unwrap_or(false);
                let is_d = ft.map(|t| t.is_dir()).unwrap_or(false);
                let is_l = ft.map(|t| t.is_symlink()).unwrap_or(false);
                let path = entry.path();
                if record_tree && (is_f || (is_d && entry.depth() > 0)) {
                    local_tree.push(CachedFileEntry {
                        abs_path: path.to_path_buf(),
                        rel_path: format_path_display(&base_root, path),
                        file_name: path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("")
                            .to_string(),
                        ext_lower: if is_f {
                            path.extension()
                                .and_then(|e| e.to_str())
                                .map(|e| e.to_ascii_lowercase())
                                .unwrap_or_default()
                        } else {
                            String::new()
                        },
                        is_dir: is_d,
                        is_file: is_f,
                        is_symlink: is_l,
                    });
                }
                if !is_f {
                    continue;
                }
                let display = format_path_display(&cwd_owned, path);
                if !matches_type_and_glob(path, &display, &types, &types_not, &globs) {
                    continue;
                }
                batch.push(path.to_path_buf());
                if batch.len() >= 16 {
                    let to_send = std::mem::replace(&mut batch, Vec::with_capacity(16));
                    if tx.send(to_send).is_err() {
                        break;
                    }
                }
            }
            if !batch.is_empty() {
                let _ = tx.send(batch);
            }
            drop(tx);

            if !local_tree.is_empty() {
                if let Ok(mut g) = collected_tree.lock() {
                    g.append(&mut local_tree);
                }
            }
            if !local_errs.is_empty() {
                if let Ok(mut g) = errors.lock() {
                    g.append(&mut local_errs);
                }
            }
        });
    }

    let err_out = errors.lock().map_err(|_| (2, "lock poisoned".to_string()))?.concat();
    let code = search_exit_code(
        found_any.load(Ordering::Relaxed),
        quiet,
        is_rg && !err_out.is_empty(),
    );

    // A failed walk may have omitted a directory from the snapshot.
    if let Some(ticket) = walk_ticket.filter(|_| err_out.is_empty()) {
        let tree_vec = std::mem::take(&mut *collected_tree.lock().unwrap_or_else(|e| e.into_inner()));
        cache.put_tree(
            &roots[0],
            hidden,
            no_ignore,
            max_depth,
            tree_vec,
            0,
            Some(ticket),
        );
        let batch_bytes = std::mem::take(&mut *collected_bytes.lock().unwrap_or_else(|e| e.into_inner()));
        cache.put_file_bytes_batch_under(&roots[0], batch_bytes);
    }

    if quiet {
        let err_out = if is_rg { err_out } else { String::new() };
        return Ok((code, String::new(), err_out));
    }

    let mut collected = results.lock().map_err(|_| (2, "lock poisoned".to_string()))?;
    collected.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (_, chunk) in collected.iter() {
        out.push_str(chunk);
    }

    Ok((code, out, err_out))
}

pub(crate) fn build_walk(
    roots: &[PathBuf],
    standard_filters: bool,
    hidden: bool,
    no_ignore: bool,
    max_depth: Option<usize>,
    apply_default_noise: bool,
    threads: usize,
) -> WalkBuilder {
    build_walk_opts(
        roots,
        standard_filters,
        hidden,
        no_ignore,
        false,
        max_depth,
        apply_default_noise,
        threads,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_walk_opts(
    roots: &[PathBuf],
    standard_filters: bool,
    hidden: bool,
    no_ignore: bool,
    follow_links: bool,
    max_depth: Option<usize>,
    apply_default_noise: bool,
    threads: usize,
) -> WalkBuilder {
    let mut wb = WalkBuilder::new(&roots[0]);
    for r in roots.iter().skip(1) {
        wb.add(r);
    }
    wb.standard_filters(standard_filters)
        .require_git(false)
        .hidden(!hidden)
        .git_ignore(!no_ignore)
        .git_global(!no_ignore)
        .git_exclude(!no_ignore)
        .ignore(!no_ignore)
        .follow_links(follow_links)
        .max_depth(max_depth)
        .threads(threads);
    if apply_default_noise {
        let root_set: Vec<PathBuf> = roots.to_vec();
        wb.filter_entry(move |e| {
            if e.depth() > 0 && e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                let name = e.file_name().to_string_lossy();
                if is_default_noise_dir(&name) && !root_set.iter().any(|r| r == e.path()) {
                    return false;
                }
            }
            true
        });
    }
    wb
}

fn cached_search_bytes(path: &Path, text_mode: bool) -> io::Result<Option<Arc<Vec<u8>>>> {
    let cache = workspace_cache::global();
    if let Some(bytes) = cache.get_cached_bytes(path) {
        return Ok(Some(bytes));
    }
    let meta = fs::metadata(path)?;
    if !text_mode && meta.len() <= workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64 {
        return cache.read_file_for_watched_walk(path).map(Some);
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn search_cached_tree(
    is_rg: bool,
    entries: &[CachedFileEntry],
    cwd: &Path,
    matcher: &grep_regex::RegexMatcher,
    patterns_may_span_lines: bool,
    types: &[String],
    types_not: &[String],
    globs: &[GlobRule],
    invert_match: bool,
    only_matching: bool,
    quiet: bool,
    count_only: bool,
    files_with_matches: bool,
    files_without_match: bool,
    show_prefix: bool,
    line_nums: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    before_ctx: usize,
    after_ctx: usize,
    max_count: Option<u64>,
    max_filesize: Option<u64>,
    threads_override: Option<usize>,
) -> Result<(i32, String, String), (i32, String)> {
    if entries.is_empty() {
        return Ok((1, String::new(), String::new()));
    }
    let _permit = WalkPermit::acquire();
    let workers = threads_override
        .map(|t| t.clamp(1, 16))
        .unwrap_or_else(|| _permit.threads())
        .min(entries.len())
        .max(1);
    let chunk_sz = entries.len().div_ceil(workers);
    let found_any = AtomicBool::new(false);
    let shard_results = std::sync::Mutex::new(Vec::<(String, String)>::new());
    let explicit_grep_enc = match encoding_mode {
        EncodingMode::Explicit(enc) => to_grep_encoding(enc),
        EncodingMode::Auto | EncodingMode::None => None,
    };
    let bom_sniffing = encoding_mode.bom_sniffing();
    let errors = Mutex::new(Vec::<String>::new());
    // 缓存树中的 `e.abs_path` 已经过 `canonicalize_clean` 展开（例如将 8.3 短路径
    // `RUNNER~1` 展开为 `runneradmin`），这里仅对 `cwd` 做一次规范化即可确保相对路径稳定。
    let display_base = canonicalize_clean(cwd).unwrap_or_else(|_| cwd.to_path_buf());

    std::thread::scope(|s| {
        for chunk in entries.chunks(chunk_sz) {
            let found_any_ref = &found_any;
            let shard_results_ref = &shard_results;
            let explicit_grep_enc_worker = explicit_grep_enc.clone();
            let errors = &errors;
            let display_base_ref = &display_base;
            s.spawn(move || {
                let mut local = Vec::new();
                let bin_det = if text_mode {
                    BinaryDetection::none()
                } else {
                    BinaryDetection::quit(b'\x00')
                };
                let mut searcher = build_searcher(
                    bin_det.clone(),
                    invert_match,
                    before_ctx,
                    after_ctx,
                    max_count,
                    explicit_grep_enc_worker,
                    bom_sniffing,
                );
                let mut fallback_searcher = if encoding_mode == EncodingMode::Auto {
                    fallback_enc.and_then(to_grep_encoding).map(|ge| {
                        build_searcher(bin_det, invert_match, before_ctx, after_ctx, max_count, Some(ge), false)
                    })
                } else {
                    None
                };
                for e in chunk {
                    if quiet && found_any_ref.load(Ordering::Relaxed) {
                        break;
                    }
                    if !e.is_file {
                        continue;
                    }
                    let display = format_path_display(display_base_ref, &e.abs_path);
                    if !matches_type_and_glob(&e.abs_path, &display, types, types_not, globs) {
                        continue;
                    }
                    let cached = cached_search_bytes(&e.abs_path, text_mode);
                    match cached {
                        Ok(Some(bytes)) => {
                            if max_filesize.is_some_and(|limit| bytes.len() as u64 > limit) {
                                continue;
                            }
                            let is_binary = !text_mode
                                && is_non_text_binary_prefix(
                                    &bytes[..bytes.len().min(8192)],
                                    encoding_mode,
                                    fallback_enc,
                                );
                            if is_binary {
                                continue;
                            }
                            let use_fb = encoding_mode == EncodingMode::Auto
                                && fallback_enc.is_some_and(|fb| {
                                    probe_needs_fallback(
                                        &bytes[..bytes.len().min(FALLBACK_PROBE_BYTES)],
                                        bytes.len() <= FALLBACK_PROBE_BYTES,
                                        fb,
                                        text_mode,
                                    )
                                });
                            // 热态内存缓存同样享受 SIMD 整块预过滤，2000 小文件热搜压至个位数毫秒
                            if !use_fb
                                && !matches!(encoding_mode, EncodingMode::Explicit(_))
                                && !has_utf16_bom(&bytes)
                            {
                                let scan_slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&bytes);
                                if !invert_match && !files_without_match {
                                    match matcher.is_match(scan_slice) {
                                        Ok(false) => continue,
                                        Ok(true) if !patterns_may_span_lines && (quiet || files_with_matches) => {
                                            found_any_ref.store(true, Ordering::Relaxed);
                                            if quiet {
                                                break;
                                            }
                                            local.push((display.clone(), format!("{display}\n")));
                                            continue;
                                        }
                                        _ => {}
                                    }
                                } else if files_without_match && !invert_match && !patterns_may_span_lines {
                                    if let Ok(matched) = matcher.is_match(scan_slice) {
                                        if !matched {
                                            found_any_ref.store(true, Ordering::Relaxed);
                                            local.push((display.clone(), format!("{display}\n")));
                                        }
                                        continue;
                                    }
                                }
                            }
                            let mut file_out = String::new();
                            let prefix_opt = if show_prefix { Some(display.as_str()) } else { None };
                            let mut sink = SearchSink {
                                matcher,
                                prefix_name: prefix_opt,
                                invert_match,
                                only_matching,
                                quiet: quiet || files_without_match,
                                count_only,
                                files_with_matches: files_with_matches || files_without_match,
                                line_nums,
                                out: &mut file_out,
                                count: 0,
                                found_any: if files_without_match { None } else { Some(found_any_ref) },
                                binary_offset: None,
                            };
                            let active = if use_fb {
                                fallback_searcher.as_mut().unwrap_or(&mut searcher)
                            } else {
                                &mut searcher
                            };
                            if let Err(err) = active.search_slice(matcher, &bytes, &mut sink) {
                                if is_rg {
                                    if let Ok(mut errors) = errors.lock() {
                                        errors.push(format!("rg: {display}: {err}\n"));
                                    }
                                }
                                continue;
                            }
                            let count = sink.count;
                            if files_without_match {
                                if count == 0 {
                                    found_any_ref.store(true, Ordering::Relaxed);
                                    local.push((display.clone(), format!("{display}\n")));
                                }
                                continue;
                            }
                            if count > 0 {
                                if quiet {
                                    break;
                                }
                                if files_with_matches {
                                    file_out = format!("{display}\n");
                                } else if count_only {
                                    file_out = if show_prefix {
                                        format!("{display}:{count}\n")
                                    } else {
                                        format!("{count}\n")
                                    };
                                }
                                if !file_out.is_empty() {
                                    local.push((display, file_out));
                                }
                            }
                        }
                        Ok(None) => {
                            if let Some(limit) = max_filesize {
                                if fs::metadata(&e.abs_path).is_ok_and(|m| m.len() > limit) {
                                    continue;
                                }
                            }
                            let mut file_out = String::new();
                            let prefix_opt = if show_prefix { Some(display.as_str()) } else { None };
                            let mut sink = SearchSink {
                                matcher,
                                prefix_name: prefix_opt,
                                invert_match,
                                only_matching,
                                quiet: quiet || files_without_match,
                                count_only,
                                files_with_matches: files_with_matches || files_without_match,
                                line_nums,
                                out: &mut file_out,
                                count: 0,
                                found_any: if files_without_match { None } else { Some(found_any_ref) },
                                binary_offset: None,
                            };
                            let use_fb = encoding_mode == EncodingMode::Auto
                                && fallback_enc
                                    .is_some_and(|fb| file_needs_fallback(&e.abs_path, fb, text_mode));
                            let active = if use_fb {
                                fallback_searcher.as_mut().unwrap_or(&mut searcher)
                            } else {
                                &mut searcher
                            };
                            if let Err(err) = active.search_path(matcher, &e.abs_path, &mut sink) {
                                if is_rg {
                                    if let Ok(mut errors) = errors.lock() {
                                        errors.push(format!("rg: {display}: {err}\n"));
                                    }
                                }
                                continue;
                            }
                            let count = sink.count;
                            if files_without_match {
                                if count == 0 {
                                    found_any_ref.store(true, Ordering::Relaxed);
                                    local.push((display.clone(), format!("{display}\n")));
                                }
                                continue;
                            }
                            if count > 0 {
                                if quiet {
                                    break;
                                }
                                if files_with_matches {
                                    file_out = format!("{display}\n");
                                } else if count_only {
                                    file_out = if show_prefix {
                                        format!("{display}:{count}\n")
                                    } else {
                                        format!("{count}\n")
                                    };
                                }
                                if !file_out.is_empty() {
                                    local.push((display, file_out));
                                }
                            }
                        }
                        Err(err) => {
                            if is_rg {
                                if let Ok(mut errors) = errors.lock() {
                                    errors.push(format!("rg: {display}: {err}\n"));
                                }
                            }
                        }
                    }
                }
                if !local.is_empty() {
                    if let Ok(mut g) = shard_results_ref.lock() {
                        g.extend(local);
                    }
                }
            });
        }
    });

    let err_out = errors.into_inner().map_err(|_| (2, "lock poisoned".to_string()))?.concat();
    let code = search_exit_code(found_any.load(Ordering::Relaxed), quiet, !err_out.is_empty());
    if quiet {
        return Ok((code, String::new(), err_out));
    }
    let mut matched_pairs = shard_results.into_inner().unwrap_or_default();
    matched_pairs.sort_by(|a, b| a.0.cmp(&b.0));
    let mut out = String::new();
    for (_, chunk) in matched_pairs {
        out.push_str(&chunk);
    }
    Ok((code, out, err_out))
}

#[allow(clippy::too_many_arguments)]
fn run_rg_counts(
    cwd: &Path,
    roots: &[PathBuf],
    patterns: &[String],
    fixed_strings: bool,
    case_mode: CaseMode,
    word_regexp: bool,
    hidden: bool,
    no_ignore: bool,
    follow_links: bool,
    text_mode: bool,
    encoding_mode: EncodingMode,
    fallback_enc: Option<&'static encoding_rs::Encoding>,
    max_depth: Option<usize>,
    globs: &[GlobRule],
    types: &[String],
    types_not: &[String],
    stdin: Option<ShellPipeReader>,
) -> Result<(i32, String, String), (i32, String)> {
    let mut counts = vec![0usize; patterns.len()];
    let all_lower = !patterns.iter().any(|p| p.chars().any(|c| c.is_uppercase()));
    let all_has_upper = patterns.iter().all(|p| p.chars().any(|c| c.is_uppercase()));
    let ac_ci = match case_mode {
        CaseMode::Insensitive => Some(true),
        CaseMode::Smart => {
            if all_lower {
                Some(true)
            } else if all_has_upper {
                Some(false)
            } else {
                None
            }
        }
        CaseMode::Sensitive => Some(false),
    };
    let use_ac = fixed_strings && !word_regexp && ac_ci.is_some();
    let ac = if use_ac {
        let ci = ac_ci.unwrap();
        let norm_pats: Vec<String> = if ci {
            patterns.iter().map(|p| p.to_ascii_lowercase()).collect()
        } else {
            patterns.to_vec()
        };
        Some((AhoCorasick::new(&norm_pats).map_err(|e| (2, format!("rg: {e}")))?, ci))
    } else {
        None
    };
    let matchers: Vec<grep_regex::RegexMatcher> = if ac.is_none() {
        patterns
            .iter()
            .map(|p| {
                let mut b = RegexMatcherBuilder::new();
                b.fixed_strings(fixed_strings);
                case_mode.apply(&mut b);
                if word_regexp {
                    b.word(true);
                }
                b.build(p).map_err(|e| (2, format!("rg: invalid pattern '{p}': {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?
    } else {
        Vec::new()
    };

    let count_line = |raw_line: &[u8], acc: &mut [usize], seen: &mut [bool]| {
        let line = trim_crlf_bytes(raw_line);
        if let Some((ref automaton, ci)) = ac {
            seen.fill(false);
            let hay_cow;
            let hay: &[u8] = if ci {
                hay_cow = line.to_ascii_lowercase();
                &hay_cow
            } else {
                line
            };
            for m in automaton.find_overlapping_iter(hay) {
                let pid = m.pattern().as_usize();
                if !seen[pid] {
                    seen[pid] = true;
                    acc[pid] += 1;
                }
            }
        } else {
            for (idx, rm) in matchers.iter().enumerate() {
                if rm.is_match(line).unwrap_or(false) {
                    acc[idx] += 1;
                }
            }
        }
    };

    let cache = workspace_cache::global();
    let tree = if !follow_links && roots.len() == 1 && roots[0].is_dir() {
        cache.get_tree(&roots[0], hidden, no_ignore, max_depth)
    } else {
        None
    };
    let errors = Mutex::new(Vec::new());
    if let Some(stdin) = stdin.filter(|_| roots.is_empty()) {
        let mut seen = vec![false; patterns.len()];
        for_each_decoded_line(
            PipeReaderAdapter(stdin),
            encoding_mode,
            fallback_enc,
            text_mode,
            |line| count_line(line, &mut counts, &mut seen),
        )
        .map_err(|e| (2, format!("rg: {e}")))?;
    } else if let Some(tree) = tree {
        let entries = &tree.entries;
        if !entries.is_empty() {
            let permit = WalkPermit::acquire();
            let workers = permit.threads().min(entries.len()).max(1);
            let chunk_sz = entries.len().div_ceil(workers);
            let total_acc = Mutex::new(vec![0usize; patterns.len()]);
            let n_pats = patterns.len();
            let display_base = canonicalize_clean(cwd).unwrap_or_else(|_| cwd.to_path_buf());
            std::thread::scope(|s| {
                for chunk in entries.chunks(chunk_sz) {
                    let count_line_ref = &count_line;
                    let total_acc_ref = &total_acc;
                    let errors = &errors;
                    let display_base_ref = &display_base;
                    s.spawn(move || {
                        let mut local = vec![0usize; n_pats];
                        let mut seen = vec![false; n_pats];
                        for e in chunk {
                            if !e.is_file || !matches_type_and_glob(&e.abs_path, &e.rel_path, types, types_not, globs) {
                                continue;
                            }
                            let result = match cached_search_bytes(&e.abs_path, text_mode) {
                                Ok(Some(bytes)) => {
                                    for_each_decoded_slice_line(
                                        &bytes,
                                        encoding_mode,
                                        fallback_enc,
                                        text_mode,
                                        |line| count_line_ref(line, &mut local, &mut seen),
                                    );
                                    Ok(())
                                }
                                Ok(None) => File::open(&e.abs_path).and_then(|file| {
                                    for_each_decoded_line(
                                        file,
                                        encoding_mode,
                                        fallback_enc,
                                        text_mode,
                                        |line| count_line_ref(line, &mut local, &mut seen),
                                    )
                                }),
                                Err(err) => Err(err),
                            };
                            if let Err(err) = result {
                                if let Ok(mut errors) = errors.lock() {
                                    let display = format_path_display(display_base_ref, &e.abs_path);
                                    errors.push(format!("rg: {display}: {err}\n"));
                                }
                            }
                        }
                        if let Ok(mut g) = total_acc_ref.lock() {
                            for (d, src) in g.iter_mut().zip(local.iter()) {
                                *d += *src;
                            }
                        }
                    });
                }
            });
            counts = total_acc.into_inner().unwrap_or(counts);
        }
    } else if !roots.is_empty() {
        let permit = WalkPermit::acquire();
        let walk_ticket = if !follow_links && roots.len() == 1 && roots[0].is_dir() && cache.is_enabled() {
            cache.begin_watched_walk(&roots[0])
        } else {
            None
        };
        let record_tree = walk_ticket.is_some();
        let wb = build_walk_opts(roots, true, hidden, no_ignore, follow_links, max_depth, !no_ignore && !root_has_gitignore(roots), permit.threads());
        let counts_shared = Arc::new(Mutex::new(vec![0usize; patterns.len()]));
        let tree_entries = Arc::new(Mutex::new(Vec::<CachedFileEntry>::new()));
        let bytes_shared = Arc::new(Mutex::new(Vec::<(PathBuf, u64, u128, Arc<Vec<u8>>)>::new()));
        let types = Arc::new(types.to_vec());
        let types_not = Arc::new(types_not.to_vec());
        let globs = Arc::new(globs.to_vec());
        let ac = Arc::new(ac);
        let matchers = Arc::new(matchers);
        let base_root = roots[0].clone();

        struct FlushCounts {
            local: Vec<usize>,
            local_tree: Vec<CachedFileEntry>,
            local_bytes: Vec<CachedByteRecord>,
            local_bytes_total: usize,
            shared: Arc<Mutex<Vec<usize>>>,
            shared_tree: Arc<Mutex<Vec<CachedFileEntry>>>,
            shared_bytes: SharedCachedByteRecords,
        }
        impl Drop for FlushCounts {
            fn drop(&mut self) {
                if let Ok(mut g) = self.shared.lock() {
                    for (dst, src) in g.iter_mut().zip(self.local.iter()) {
                        *dst += *src;
                    }
                }
                if !self.local_tree.is_empty() {
                    if let Ok(mut g) = self.shared_tree.lock() {
                        g.append(&mut self.local_tree);
                    }
                }
                if !self.local_bytes.is_empty() {
                    if let Ok(mut g) = self.shared_bytes.lock() {
                        g.append(&mut self.local_bytes);
                    }
                }
            }
        }

        let n_pats = patterns.len();
        wb.build_parallel().run(|| {
            let counts_shared = counts_shared.clone();
            let tree_entries = tree_entries.clone();
            let bytes_shared = bytes_shared.clone();
            let types = types.clone();
            let types_not = types_not.clone();
            let globs = globs.clone();
            let ac = ac.clone();
            let matchers = matchers.clone();
            let base_root = base_root.clone();
            let errors = &errors;
            let mut flush = FlushCounts {
                local: vec![0usize; n_pats],
                local_tree: Vec::new(),
                local_bytes: Vec::new(),
                local_bytes_total: 0,
                shared: counts_shared,
                shared_tree: tree_entries,
                shared_bytes: bytes_shared,
            };
            let mut seen = vec![false; n_pats];
            Box::new(move |entry| {
                let e = match entry {
                    Ok(e) => e,
                    Err(err) => {
                        if let Ok(mut errors) = errors.lock() {
                            errors.push(format!("rg: {err}\n"));
                        }
                        return WalkState::Continue;
                    }
                };
                let ft = e.file_type();
                let is_f = ft.map(|t| t.is_file()).unwrap_or(false);
                let is_d = ft.map(|t| t.is_dir()).unwrap_or(false);
                let is_l = ft.map(|t| t.is_symlink()).unwrap_or(false);
                let p = e.path();
                let rel = format_path_display(&base_root, p);
                if record_tree && (is_f || (is_d && e.depth() > 0)) {
                    flush.local_tree.push(CachedFileEntry {
                        abs_path: p.to_path_buf(),
                        rel_path: rel.clone(),
                        file_name: e.file_name().to_string_lossy().into_owned(),
                        ext_lower: if is_f {
                            p.extension().and_then(|x| x.to_str()).map(|x| x.to_ascii_lowercase()).unwrap_or_default()
                        } else {
                            String::new()
                        },
                        is_dir: is_d,
                        is_file: is_f,
                        is_symlink: is_l,
                    });
                }
                if !is_f || !matches_type_and_glob(p, &rel, &types, &types_not, &globs) {
                    return WalkState::Continue;
                }
                let count_slice_fn = |line_raw: &[u8], acc: &mut [usize], seen_buf: &mut [bool]| {
                    let line = trim_crlf_bytes(line_raw);
                    if line.is_empty() {
                        return;
                    }
                    if let Some((ref automaton, ci)) = *ac {
                        seen_buf.fill(false);
                        let hay_cow;
                        let hay: &[u8] = if ci {
                            hay_cow = line.to_ascii_lowercase();
                            &hay_cow
                        } else {
                            line
                        };
                        for m in automaton.find_overlapping_iter(hay) {
                            let pid = m.pattern().as_usize();
                            if !seen_buf[pid] {
                                seen_buf[pid] = true;
                                acc[pid] += 1;
                            }
                        }
                    } else {
                        for (idx, rm) in matchers.iter().enumerate() {
                            if rm.is_match(line).unwrap_or(false) {
                                acc[idx] += 1;
                            }
                        }
                    }
                };
                let result = (|| -> io::Result<()> {
                    let mut file = File::open(p)?;
                    let (sz, mt) = workspace_cache::metadata_sig(&file.metadata()?);
                    if sz <= workspace_cache::MAX_SINGLE_CACHED_FILE_BYTES as u64 {
                        let mut bytes = Vec::with_capacity(sz as usize);
                        file.read_to_end(&mut bytes)?;
                        for_each_decoded_slice_line(
                            &bytes,
                            encoding_mode,
                            fallback_enc,
                            text_mode,
                            |line| count_slice_fn(line, &mut flush.local, &mut seen),
                        );
                        let is_bin = memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_some();
                        if record_tree && !is_bin && flush.local_bytes_total < 8 * 1024 * 1024 {
                            flush.local_bytes_total += bytes.len();
                            flush.local_bytes.push((p.to_path_buf(), sz, mt, Arc::new(bytes)));
                        }
                    } else {
                        for_each_decoded_line(
                            file,
                            encoding_mode,
                            fallback_enc,
                            text_mode,
                            |line| count_slice_fn(line, &mut flush.local, &mut seen),
                        )?;
                    }
                    Ok(())
                })();
                if let Err(err) = result {
                    if let Ok(mut errors) = errors.lock() {
                        let display = format_path_display(cwd, p);
                        errors.push(format!("rg: {display}: {err}\n"));
                    }
                }
                WalkState::Continue
            })
        });

        let had_errors = !errors.lock().map_err(|_| (2, "lock poisoned".to_string()))?.is_empty();
        if let Some(ticket) = walk_ticket.filter(|_| !had_errors) {
            let t = std::mem::take(&mut *tree_entries.lock().unwrap_or_else(|e| e.into_inner()));
            cache.put_tree(&roots[0], hidden, no_ignore, max_depth, t, 0, Some(ticket));
            let b = std::mem::take(&mut *bytes_shared.lock().unwrap_or_else(|e| e.into_inner()));
            cache.put_file_bytes_batch_under(&roots[0], b);
        }
        counts = std::mem::take(&mut *counts_shared.lock().unwrap_or_else(|e| e.into_inner()));
    }

    let mut out = String::new();
    let any = counts.iter().any(|&c| c > 0);
    for (pat, c) in patterns.iter().zip(counts.iter()) {
        out.push_str(&format!("{pat}\t{c}\n"));
    }
    let err_out = errors.into_inner().map_err(|_| (2, "lock poisoned".to_string()))?.concat();
    Ok((search_exit_code(any, false, !err_out.is_empty()), out, err_out))
}

#[allow(clippy::too_many_arguments)]
fn run_rg_files(
    roots: &[PathBuf],
    cwd: &Path,
    hidden: bool,
    no_ignore: bool,
    follow_links: bool,
    max_depth: Option<usize>,
    globs: &[GlobRule],
    types: &[String],
    types_not: &[String],
    stats: &ExecStats,
) -> Result<(i32, String, String), (i32, String)> {
    if !follow_links && roots.len() == 1 && roots[0].is_dir() {
        if let Some(tree) = workspace_cache::global().get_tree(&roots[0], hidden, no_ignore, max_depth) {
            let display_base = canonicalize_clean(cwd).unwrap_or_else(|_| cwd.to_path_buf());
            let mut list: Vec<String> = tree
                .entries
                .iter()
                .filter_map(|e| {
                    if !e.is_file {
                        return None;
                    }
                    let display = format_path_display(&display_base, &e.abs_path);
                    matches_type_and_glob(&e.abs_path, &display, types, types_not, globs)
                        .then_some(display)
                })
                .collect();
            list.sort();
            emit_skipped_hint(stats, tree.skipped_ignored, "--hidden --no-ignore");
            let code = if list.is_empty() { 1 } else { 0 };
            let mut out = list.join("\n");
            if !out.is_empty() {
                out.push('\n');
            }
            return Ok((code, out, String::new()));
        }
    }

    let permit = WalkPermit::acquire();
    let cache = workspace_cache::global();
    let walk_ticket = if !follow_links && roots.len() == 1 && roots[0].is_dir() && cache.is_enabled() {
        cache.begin_watched_walk(&roots[0])
    } else {
        None
    };
    let record_tree = walk_ticket.is_some();
    let wb = build_walk_opts(
        roots,
        true,
        hidden,
        no_ignore,
        follow_links,
        max_depth,
        !no_ignore && !root_has_gitignore(roots),
        permit.threads(),
    );

    let files = Arc::new(Mutex::new(Vec::<String>::new()));
    let tree_entries = Arc::new(Mutex::new(Vec::<CachedFileEntry>::new()));
    let errors = Arc::new(Mutex::new(Vec::<String>::new()));
    let globs = Arc::new(globs.to_vec());
    let types = Arc::new(types.to_vec());
    let types_not = Arc::new(types_not.to_vec());
    let cwd_owned = cwd.to_path_buf();
    let base_root = roots[0].clone();

    struct FlushFiles {
        local: Vec<String>,
        local_tree: Vec<CachedFileEntry>,
        shared: Arc<Mutex<Vec<String>>>,
        shared_tree: Arc<Mutex<Vec<CachedFileEntry>>>,
    }
    impl Drop for FlushFiles {
        fn drop(&mut self) {
            if !self.local.is_empty() {
                if let Ok(mut g) = self.shared.lock() {
                    g.append(&mut self.local);
                }
            }
            if !self.local_tree.is_empty() {
                if let Ok(mut g) = self.shared_tree.lock() {
                    g.append(&mut self.local_tree);
                }
            }
        }
    }

    wb.build_parallel().run(|| {
        let files = files.clone();
        let tree_entries = tree_entries.clone();
        let errors = errors.clone();
        let globs = globs.clone();
        let types = types.clone();
        let types_not = types_not.clone();
        let cwd_owned = cwd_owned.clone();
        let base_root = base_root.clone();
        let mut flush = FlushFiles {
            local: Vec::new(),
            local_tree: Vec::new(),
            shared: files,
            shared_tree: tree_entries,
        };
        Box::new(move |entry| {
            match entry {
                Ok(e) => {
                    let ft = e.file_type();
                    let is_f = ft.map(|t| t.is_file()).unwrap_or(false);
                    let is_d = ft.map(|t| t.is_dir()).unwrap_or(false);
                    let is_l = ft.map(|t| t.is_symlink()).unwrap_or(false);
                    if record_tree && (is_f || (is_d && e.depth() > 0)) {
                        flush.local_tree.push(CachedFileEntry {
                            abs_path: e.path().to_path_buf(),
                            rel_path: format_path_display(&base_root, e.path()),
                            file_name: e.file_name().to_string_lossy().into_owned(),
                            ext_lower: if is_f {
                                e.path().extension().and_then(|x| x.to_str()).map(|x| x.to_ascii_lowercase()).unwrap_or_default()
                            } else {
                                String::new()
                            },
                            is_dir: is_d,
                            is_file: is_f,
                            is_symlink: is_l,
                        });
                    }
                    if is_f {
                        let display = format_path_display(&cwd_owned, e.path());
                        if matches_type_and_glob(e.path(), &display, &types, &types_not, &globs) {
                            flush.local.push(display);
                        }
                    }
                }
                Err(err) => {
                    if let Ok(mut errs) = errors.lock() {
                        errs.push(format!("rg: {err}\n"));
                    }
                }
            }
            WalkState::Continue
        })
    });

    let err_out = errors.lock().map_err(|_| (2, "lock poisoned".to_string()))?.concat();
    if let Some(ticket) = walk_ticket.filter(|_| err_out.is_empty()) {
        let t = std::mem::take(&mut *tree_entries.lock().unwrap_or_else(|e| e.into_inner()));
        cache.put_tree(&roots[0], hidden, no_ignore, max_depth, t, 0, Some(ticket));
    }

    let mut list = files.lock().map_err(|_| (2, "lock poisoned".to_string()))?;
    list.sort();
    let code = search_exit_code(!list.is_empty(), false, !err_out.is_empty());
    let mut out = list.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok((code, out, err_out))
}

#[derive(Clone)]
struct GlobRule {
    exclude: bool,
    case_insensitive: bool,
    pattern: Pattern,
}

fn push_glob(
    globs: &mut Vec<GlobRule>,
    raw: &str,
    case_insensitive: bool,
) -> Result<(), (i32, String)> {
    let (exclude, pat_str) = if let Some(stripped) = raw.strip_prefix('!') {
        (true, stripped)
    } else {
        (false, raw)
    };
    let pat = Pattern::new(pat_str).map_err(|e| (2, format!("invalid glob '{raw}': {e}")))?;
    globs.push(GlobRule {
        exclude,
        case_insensitive,
        pattern: pat,
    });
    Ok(())
}

fn matches_type_and_glob(
    path: &Path,
    display: &str,
    types: &[String],
    types_not: &[String],
    globs: &[GlobRule],
) -> bool {
    if !types.is_empty() || !types_not.is_empty() {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        let ext_matches = |t: &String| -> bool {
            let exts = type_extensions(t);
            if exts.is_empty() {
                ext == *t
            } else {
                exts.contains(&ext.as_str())
            }
        };
        if !types.is_empty() && !types.iter().any(ext_matches) {
            return false;
        }
        if !types_not.is_empty() && types_not.iter().any(ext_matches) {
            return false;
        }
    }

    if globs.is_empty() {
        return true;
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or(display);

    let has_include = globs.iter().any(|r| !r.exclude);
    let mut included = !has_include;
    for rule in globs {
        let opts = glob::MatchOptions {
            case_sensitive: !rule.case_insensitive,
            ..Default::default()
        };
        let hit = rule.pattern.matches_with(display, opts)
            || rule.pattern.matches_with(file_name, opts);
        if rule.exclude {
            if hit {
                return false;
            }
        } else if hit {
            included = true;
        }
    }
    included
}

fn take_short_val(
    chars: &[char],
    j: usize,
    args: &[String],
    i: &mut usize,
    cmd_name: &str,
    flag: &str,
) -> Result<String, (i32, String)> {
    if j + 1 < chars.len() {
        Ok(chars[j + 1..].iter().collect())
    } else {
        *i += 1;
        args.get(*i)
            .cloned()
            .ok_or_else(|| (2, format!("{cmd_name}: {flag} requires a value")))
    }
}

// ============================================================================
// Built-in: `fd` and `find`
// ============================================================================

struct FdCommand {
    ctx: ExecCtx,
}

impl ShellCommand for FdCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                match run_fd_sync(&args, &cwd, Some(&env), &ctx) {
                    Ok((code, out, err)) => {
                        if !out.is_empty() {
                            let _ = stdout.write_all(out.as_bytes());
                        }
                        if !err.is_empty() {
                            let _ = stderr.write_all(err.as_bytes());
                        }
                        code
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("fd: {e}"));
                        if e.starts_with("[blocked by --root") { 1 } else { 2 }
                    }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn run_fd_sync(
    args: &[String],
    cwd: &Path,
    env: Option<&HashMap<OsString, OsString>>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), String> {
    let stats = &ctx.stats;
    let mut hidden = false;
    let mut no_ignore = false;
    let mut follow_links = false;
    let mut case_mode = CaseMode::Smart;
    let mut fixed_strings = false;
    let mut glob_mode = false;
    let mut full_path = false;
    let mut absolute_path = false;
    let mut null_sep = false;
    let mut max_depth: Option<usize> = None;
    let mut exts: Vec<String> = Vec::new();
    let mut types: Vec<char> = Vec::new();
    let mut excludes: Vec<Pattern> = Vec::new();
    let mut search_paths: Vec<String> = Vec::new();
    let mut positional: Vec<String> = Vec::new();

    let mut i = 0;
    let mut after_dashdash = false;
    let mut used_dashdash = false;
    while i < args.len() {
        let arg = &args[i];
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            used_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with("--") {
            match arg.as_str() {
                "--help" => return Ok((0, FD_BUILTIN_HELP.to_string(), String::new())),
                "--version" => {
                    return Ok((
                        0,
                        format!("fastsh built-in fd {}\n", env!("CARGO_PKG_VERSION")),
                        String::new(),
                    ));
                }
                "--hidden" => hidden = true,
                "--no-ignore" => no_ignore = true,
                "--follow" => follow_links = true,
                "--ignore-case" => case_mode = CaseMode::Insensitive,
                "--case-sensitive" => case_mode = CaseMode::Sensitive,
                "--fixed-strings" => fixed_strings = true,
                "--glob" => glob_mode = true,
                "--full-path" => full_path = true,
                "--absolute-path" => absolute_path = true,
                "--print0" => null_sep = true,
                "--color" => {}
                s if s.starts_with("--color=") => {}
                "--extension" => {
                    i += 1;
                    let v = args.get(i).ok_or("--extension requires a value")?;
                    exts.push(v.trim_start_matches('.').to_ascii_lowercase());
                }
                "--type" => {
                    i += 1;
                    let v = args.get(i).ok_or("--type requires a value")?;
                    let Some(c) = v.chars().next().filter(|c| matches!(c, 'f' | 'd' | 'l')) else {
                        return Err(format!("invalid --type '{v}' (expected f, d, or l)"));
                    };
                    if v.len() > 1 {
                        return Err(format!("invalid --type '{v}' (expected f, d, or l)"));
                    }
                    types.push(c);
                }
                "--max-depth" => {
                    i += 1;
                    let v = args.get(i).ok_or("--max-depth requires a value")?;
                    max_depth = Some(v.parse().map_err(|_| format!("invalid max-depth '{v}'"))?);
                }
                "--exclude" => {
                    i += 1;
                    let v = args.get(i).ok_or("--exclude requires a value")?;
                    excludes.push(Pattern::new(v).map_err(|e| format!("invalid exclude '{v}': {e}"))?);
                }
                "--search-path" | "--path" => {
                    i += 1;
                    let v = args.get(i).ok_or("--search-path requires a value")?;
                    search_paths.push(v.clone());
                }
                s if s.starts_with("--search-path=") => {
                    search_paths.push(s[14..].to_string());
                }
                s if s.starts_with("--path=") => {
                    search_paths.push(s[7..].to_string());
                }
                _ => {
                    if let Some(res) = try_external_tool_fallback("fd", args, cwd, None, env, ctx) {
                        return res.map_err(|(_, msg)| msg);
                    }
                    return Err(format!(
                        "unsupported flag '{arg}' in built-in fd (run 'fd --help' for supported flags, or install 'fd.exe' on PATH for automatic fallback)"
                    ));
                }
            }
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            let chars: Vec<char> = arg[1..].chars().collect();
            let mut j = 0;
            while j < chars.len() {
                match chars[j] {
                    'h' => return Ok((0, FD_BUILTIN_HELP.to_string(), String::new())),
                    'V' => {
                        return Ok((
                            0,
                            format!("fastsh built-in fd {}\n", env!("CARGO_PKG_VERSION")),
                            String::new(),
                        ));
                    }
                    'H' => hidden = true,
                    'I' => no_ignore = true,
                    'L' => follow_links = true,
                    'i' => case_mode = CaseMode::Insensitive,
                    's' => case_mode = CaseMode::Sensitive,
                    'F' => fixed_strings = true,
                    'g' => glob_mode = true,
                    'p' => full_path = true,
                    'a' => absolute_path = true,
                    '0' => null_sep = true,
                    'e' => {
                        let v = take_short_val(&chars, j, args, &mut i, "fd", "-e").map_err(|(_, m)| m)?;
                        exts.push(v.trim_start_matches('.').to_ascii_lowercase());
                        break;
                    }
                    't' => {
                        let v = take_short_val(&chars, j, args, &mut i, "fd", "-t").map_err(|(_, m)| m)?;
                        let Some(c) = v.chars().next().filter(|c| matches!(c, 'f' | 'd' | 'l')) else {
                            return Err(format!("invalid -t '{v}' (expected f, d, or l)"));
                        };
                        if v.len() > 1 {
                            return Err(format!("invalid -t '{v}' (expected f, d, or l)"));
                        }
                        types.push(c);
                        break;
                    }
                    'd' => {
                        let v = take_short_val(&chars, j, args, &mut i, "fd", "-d").map_err(|(_, m)| m)?;
                        max_depth = Some(v.parse().map_err(|_| format!("invalid -d '{v}'"))?);
                        break;
                    }
                    'E' => {
                        let v = take_short_val(&chars, j, args, &mut i, "fd", "-E").map_err(|(_, m)| m)?;
                        excludes.push(Pattern::new(&v).map_err(|e| format!("invalid -E '{v}': {e}"))?);
                        break;
                    }
                    other => {
                        if let Some(res) = try_external_tool_fallback("fd", args, cwd, None, env, ctx) {
                            return res.map_err(|(_, msg)| msg);
                        }
                        return Err(format!(
                            "unsupported flag '-{other}' in built-in fd (run 'fd --help' for supported flags, or install 'fd.exe' on PATH for automatic fallback)"
                        ));
                    }
                }
                j += 1;
            }
            i += 1;
            continue;
        }
        positional.push(arg.clone());
        i += 1;
    }

    // 严格遵守标准 `fd <pattern> [paths...]` 语义，尤其确保 `.`（正则通配任意字符）永远
    // 作为 pattern 解析，避免 `fd -t f . <dir>` 把当前工作目录误并入搜索根导致结果越界。
    // 消歧与多目录规则：
    // 1. 若用户显式传入 `--search-path` / `--path`，则搜索根以这些显式路径为准，位置参数首项为 pattern；
    // 2. 若命令行包含 `--`，之后严格按 `<pattern> [paths...]` 解析，绝不触发目录启发式；
    // 3. 仅当未传 `--`/`--search-path`/`--glob`/`--fixed-strings`/`--full-path`，且传入 >= 2 个位置参数、
    //    首参数不是 `.`/`..` 且不含任何正则元字符（含 `.`）、全部参数均为允许范围内的真实目录时，
    //    才兼容 `fd -t f src docs` 多目录写法；
    // 4. 仅当传入 1 个位置参数且带 `-e`/`-t` 过滤条件、且该参数显式带路径分隔符/盘符（如 `src/`）且为真实目录时，
    //    直接作为单目录根处理（单 `.` 按标准语义既匹配任意字符又搜索 CWD，结果同样准确）。
    let looks_like_regex_pattern = |s: &str| -> bool {
        s.bytes().any(|b| {
            matches!(
                b,
                b'.' | b'*' | b'?' | b'[' | b']' | b'(' | b')' | b'|' | b'^' | b'$' | b'+'
            )
        })
    };
    let looks_like_explicit_dir_arg = |s: &str| -> bool {
        s == "."
            || s == ".."
            || s.contains('/')
            || s.contains('\\')
            || (s.len() >= 2 && s.as_bytes()[1] == b':')
    };

    let (pattern_opt, roots): (Option<String>, Vec<PathBuf>) = if !search_paths.is_empty() {
        let mut iter = positional.into_iter();
        let pat = iter.next();
        let mut all_paths = search_paths;
        all_paths.extend(iter);
        let resolved_roots = all_paths
            .into_iter()
            .map(|p| ctx.resolve_path(cwd, &p, PathAccess::Read))
            .collect::<Result<Vec<_>, _>>()?;
        (pat, resolved_roots)
    } else if positional.is_empty() {
        (None, vec![ctx.resolve_path(cwd, ".", PathAccess::Read)?])
    } else if !used_dashdash
        && !glob_mode
        && !fixed_strings
        && !full_path
        && positional.len() >= 2
        && positional[0] != "."
        && positional[0] != ".."
        && !looks_like_regex_pattern(&positional[0])
        && positional
            .iter()
            .all(|p| ctx.resolve_path(cwd, p, PathAccess::Read).is_ok_and(|rp| rp.is_dir()))
    {
        let resolved_roots = positional
            .into_iter()
            .map(|p| ctx.resolve_path(cwd, &p, PathAccess::Read))
            .collect::<Result<Vec<_>, _>>()?;
        (None, resolved_roots)
    } else if !used_dashdash
        && !glob_mode
        && !fixed_strings
        && !full_path
        && positional.len() == 1
        && (!exts.is_empty() || !types.is_empty())
        && looks_like_explicit_dir_arg(&positional[0])
        && ctx
            .resolve_path(cwd, &positional[0], PathAccess::Read)
            .is_ok_and(|rp| rp.is_dir())
    {
        let only_root = ctx.resolve_path(cwd, &positional[0], PathAccess::Read)?;
        (None, vec![only_root])
    } else {
        let mut iter = positional.into_iter();
        let pat = iter.next().unwrap();
        let rest: Vec<PathBuf> = iter
            .map(|p| ctx.resolve_path(cwd, &p, PathAccess::Read))
            .collect::<Result<Vec<_>, _>>()?;
        let roots = if rest.is_empty() {
            vec![ctx.resolve_path(cwd, ".", PathAccess::Read)?]
        } else {
            rest
        };
        (Some(pat), roots)
    };

    let glob_pat = if glob_mode {
        match &pattern_opt {
            Some(p) => Some(Pattern::new(p).map_err(|e| format!("invalid glob '{p}': {e}"))?),
            None => None,
        }
    } else {
        None
    };

    let regex_matcher = if !glob_mode {
        if let Some(p) = &pattern_opt {
            let mut b = RegexMatcherBuilder::new();
            b.fixed_strings(fixed_strings);
            case_mode.apply(&mut b);
            Some(b.build(p).map_err(|e| format!("invalid pattern '{p}': {e}"))?)
        } else {
            None
        }
    } else {
        None
    };

    let match_entry = |abs: &Path, rel: &str, file_name: &str, ext_lower: &str, is_file: bool, is_dir: bool, is_symlink: bool| -> Option<String> {
        if !types.is_empty() {
            let matches_t = types.iter().any(|t| match t {
                'f' => is_file,
                'd' => is_dir,
                'l' => is_symlink,
                _ => false,
            });
            if !matches_t {
                return None;
            }
        }
        if !exts.is_empty() && !exts.iter().any(|x| x == ext_lower) {
            return None;
        }
        if excludes.iter().any(|p| p.matches(rel) || p.matches(file_name)) {
            return None;
        }
        let target_str = if full_path { rel } else { file_name };
        if let Some(gp) = &glob_pat {
            if !gp.matches(target_str) {
                return None;
            }
        }
        if let Some(rm) = &regex_matcher {
            if !matches!(rm.is_match(target_str.as_bytes()), Ok(true)) {
                return None;
            }
        }
        Some(if absolute_path {
            abs.to_string_lossy().replace('\\', "/")
        } else {
            rel.to_string()
        })
    };

    // Hot cache fast path when scanning a single watched directory
    if !follow_links && roots.len() == 1 && roots[0].is_dir() {
        if let Some(tree) = workspace_cache::global().get_tree(&roots[0], hidden, no_ignore, max_depth) {
            let display_base = canonicalize_clean(cwd).unwrap_or_else(|_| cwd.to_path_buf());
            let mut list: Vec<String> = tree
                .entries
                .iter()
                .filter_map(|e| {
                    let rel = format_path_display(&display_base, &e.abs_path);
                    match_entry(&e.abs_path, &rel, &e.file_name, &e.ext_lower, e.is_file, e.is_dir, e.is_symlink)
                })
                .collect();
            list.sort();
            emit_skipped_hint(stats, tree.skipped_ignored, "-HI");
            let mut out = if null_sep { list.join("\0") } else { list.join("\n") };
            if !out.is_empty() {
                out.push(if null_sep { '\0' } else { '\n' });
            }
            return Ok((0, out, String::new()));
        }
    }

    let permit = WalkPermit::acquire();
    let cache = workspace_cache::global();
    let walk_ticket = if !follow_links && roots.len() == 1 && roots[0].is_dir() && cache.is_enabled() {
        cache.begin_watched_walk(&roots[0])
    } else {
        None
    };
    let record_tree = walk_ticket.is_some();
    let apply_default_noise = !no_ignore && !root_has_gitignore(&roots);
    let wb = build_walk_opts(&roots, true, hidden, no_ignore, follow_links, max_depth, apply_default_noise, permit.threads());

    let out_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let tree_entries = Arc::new(Mutex::new(Vec::<CachedFileEntry>::new()));
    let walk_failed = AtomicBool::new(false);
    let exts = Arc::new(exts);
    let types = Arc::new(types);
    let excludes = Arc::new(excludes);
    let cwd_owned = cwd.to_path_buf();
    let base_root = roots[0].clone();

    struct FlushFd {
        local: Vec<String>,
        local_tree: Vec<CachedFileEntry>,
        shared: Arc<Mutex<Vec<String>>>,
        shared_tree: Arc<Mutex<Vec<CachedFileEntry>>>,
    }
    impl Drop for FlushFd {
        fn drop(&mut self) {
            if !self.local.is_empty() {
                if let Ok(mut g) = self.shared.lock() {
                    g.append(&mut self.local);
                }
            }
            if !self.local_tree.is_empty() {
                if let Ok(mut g) = self.shared_tree.lock() {
                    g.append(&mut self.local_tree);
                }
            }
        }
    }

    wb.build_parallel().run(|| {
        let out_paths = out_paths.clone();
        let tree_entries = tree_entries.clone();
        let walk_failed = &walk_failed;
        let exts = exts.clone();
        let types = types.clone();
        let excludes = excludes.clone();
        let cwd_owned = cwd_owned.clone();
        let base_root = base_root.clone();
        let glob_pat = glob_pat.clone();
        let regex_matcher = regex_matcher.clone();
        let mut flush = FlushFd {
            local: Vec::new(),
            local_tree: Vec::new(),
            shared: out_paths,
            shared_tree: tree_entries,
        };

        Box::new(move |entry| {
            let e = match entry {
                Ok(e) => e,
                Err(_) => {
                    walk_failed.store(true, Ordering::Relaxed);
                    return WalkState::Continue;
                }
            };
            if e.depth() == 0 {
                return WalkState::Continue;
            }
            let path = e.path();
            let ft = e.file_type();
            let is_f = ft.map(|f| f.is_file()).unwrap_or(false);
            let is_d = ft.map(|f| f.is_dir()).unwrap_or(false);
            let is_l = ft.map(|f| f.is_symlink()).unwrap_or(false);
            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let ext = path
                .extension()
                .and_then(|x| x.to_str())
                .map(|x| x.to_ascii_lowercase())
                .unwrap_or_default();

            if record_tree && (is_f || is_d) {
                flush.local_tree.push(CachedFileEntry {
                    abs_path: path.to_path_buf(),
                    rel_path: format_path_display(&base_root, path),
                    file_name: file_name.to_string(),
                    ext_lower: if is_f { ext.clone() } else { String::new() },
                    is_dir: is_d,
                    is_file: is_f,
                    is_symlink: is_l,
                });
            }

            if !types.is_empty() {
                let matches_t = types.iter().any(|t| match t {
                    'f' => is_f,
                    'd' => is_d,
                    'l' => is_l,
                    _ => false,
                });
                if !matches_t {
                    return WalkState::Continue;
                }
            }

            if !exts.is_empty() && !exts.contains(&ext) {
                return WalkState::Continue;
            }

            let rel = format_path_display(&cwd_owned, path);
            let fname_or_rel = if file_name.is_empty() { &rel } else { file_name };
            if excludes.iter().any(|p| p.matches(&rel) || p.matches(fname_or_rel)) {
                return WalkState::Continue;
            }

            let target_str = if full_path { rel.as_str() } else { fname_or_rel };
            if let Some(gp) = &glob_pat {
                if !gp.matches(target_str) {
                    return WalkState::Continue;
                }
            }
            if let Some(rm) = &regex_matcher {
                match rm.is_match(target_str.as_bytes()) {
                    Ok(true) => {}
                    _ => return WalkState::Continue,
                }
            }

            let final_str = if absolute_path {
                path.to_string_lossy().replace('\\', "/")
            } else {
                rel
            };
            flush.local.push(final_str);
            WalkState::Continue
        })
    });

    // Quick root check for skipped hidden/ignored notice when !hidden && !no_ignore
    let skipped_note = if !hidden && !no_ignore && roots.len() == 1 && roots[0].is_dir() {
        let mut hidden_root_count = 0usize;
        if let Ok(rd) = fs::read_dir(&roots[0]) {
            for ent in rd.flatten() {
                let n = ent.file_name().to_string_lossy().into_owned();
                if n.starts_with('.') || (apply_default_noise && is_default_noise_dir(&n)) {
                    hidden_root_count += 1;
                }
            }
        }
        hidden_root_count
    } else {
        0
    };

    if let Some(ticket) = walk_ticket.filter(|_| !walk_failed.load(Ordering::Relaxed)) {
        let t = std::mem::take(&mut *tree_entries.lock().unwrap_or_else(|e| e.into_inner()));
        cache.put_tree(&roots[0], hidden, no_ignore, max_depth, t, skipped_note, Some(ticket));
    }
    emit_skipped_hint(stats, skipped_note, "-HI");

    let mut list = out_paths.lock().map_err(|_| "lock poisoned".to_string())?;
    list.sort();
    let mut out = if null_sep {
        list.join("\0")
    } else {
        list.join("\n")
    };
    if !out.is_empty() {
        out.push(if null_sep { '\0' } else { '\n' });
    }
    Ok((0, out, String::new()))
}

struct FindCommand {
    ctx: ExecCtx,
}

impl ShellCommand for FindCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let env = context.state.env_vars().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                match run_find_sync(&args, &cwd, &env, &ctx) {
                    Ok((code, out, err)) => {
                        if !out.is_empty() {
                            let _ = stdout.write_all(out.as_bytes());
                        }
                        if !err.is_empty() {
                            let _ = stderr.write_all(err.as_bytes());
                        }
                        code
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("find: {e}"));
                        if e.starts_with("[blocked by --root") { 1 } else { 2 }
                    }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn run_find_sync(
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
) -> Result<(i32, String, String), String> {
    let stats = &ctx.stats;
    let mut roots = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if a.starts_with('-') || a == "!" {
            break;
        }
        roots.push(ctx.resolve_path(cwd, a, PathAccess::Read)?);
        i += 1;
    }
    if roots.is_empty() {
        roots.push(ctx.resolve_path(cwd, ".", PathAccess::Read)?);
    }

    let mut max_depth: Option<usize> = None;
    let mut min_depth: usize = 0;
    let mut type_filter: Option<(bool, char)> = None;
    let mut name_filters: Vec<(bool, bool, Pattern)> = Vec::new();
    let mut path_filters: Vec<(bool, Pattern)> = Vec::new();
    let mut exec_cmd: Option<(String, Vec<String>, bool)> = None; // (cmd, template_args, batch_plus)

    let mut next_negated = false;
    while i < args.len() {
        let a = &args[i];
        match a.as_str() {
            "!" | "-not" => {
                next_negated = !next_negated;
                i += 1;
            }
            "-maxdepth" => {
                i += 1;
                let v = args.get(i).ok_or("-maxdepth requires a value")?;
                max_depth = Some(v.parse().map_err(|_| format!("invalid -maxdepth '{v}'"))?);
                next_negated = false;
                i += 1;
            }
            "-mindepth" => {
                i += 1;
                let v = args.get(i).ok_or("-mindepth requires a value")?;
                min_depth = v.parse().map_err(|_| format!("invalid -mindepth '{v}'"))?;
                next_negated = false;
                i += 1;
            }
            "-type" => {
                i += 1;
                let v = args.get(i).ok_or("-type requires a value")?;
                let c = v.chars().next().ok_or("empty -type")?;
                type_filter = Some((next_negated, c));
                next_negated = false;
                i += 1;
            }
            "-name" => {
                i += 1;
                let v = args.get(i).ok_or("-name requires a pattern")?;
                let pat = Pattern::new(v).map_err(|e| format!("invalid -name '{v}': {e}"))?;
                name_filters.push((next_negated, false, pat));
                next_negated = false;
                i += 1;
            }
            "-iname" => {
                i += 1;
                let v = args.get(i).ok_or("-iname requires a pattern")?;
                let pat = Pattern::new(&v.to_ascii_lowercase()).map_err(|e| format!("invalid -iname '{v}': {e}"))?;
                name_filters.push((next_negated, true, pat));
                next_negated = false;
                i += 1;
            }
            "-path" => {
                i += 1;
                let v = args.get(i).ok_or("-path requires a pattern")?;
                let pat = Pattern::new(v).map_err(|e| format!("invalid -path '{v}': {e}"))?;
                path_filters.push((next_negated, pat));
                next_negated = false;
                i += 1;
            }
            "-exec" => {
                i += 1;
                let mut cmd_parts = Vec::new();
                let mut batch_plus = false;
                while i < args.len() {
                    if args[i] == ";" {
                        break;
                    }
                    if args[i] == "+" {
                        batch_plus = true;
                        break;
                    }
                    cmd_parts.push(args[i].clone());
                    i += 1;
                }
                if i >= args.len() {
                    return Err("-exec missing ';' or '+' terminator".to_string());
                }
                if cmd_parts.is_empty() {
                    return Err("-exec missing command".to_string());
                }
                let prog = cmd_parts.remove(0);
                exec_cmd = Some((prog, cmd_parts, batch_plus));
                next_negated = false;
                i += 1;
            }
            "-print" | "-a" | "-and" => {
                next_negated = false;
                i += 1;
            }
            other => return Err(format!("unsupported expression '{other}'")),
        }
    }

    let permit = WalkPermit::acquire();
    let mut wb = WalkBuilder::new(&roots[0]);
    for r in roots.iter().skip(1) {
        wb.add(r);
    }
    wb.standard_filters(false)
        .max_depth(max_depth)
        .threads(permit.threads());

    let out_paths = Arc::new(Mutex::new(Vec::<String>::new()));
    let type_filter = Arc::new(type_filter);
    let name_filters = Arc::new(name_filters);
    let path_filters = Arc::new(path_filters);
    let cwd_owned = cwd.to_path_buf();

    struct FlushFind {
        local: Vec<String>,
        shared: Arc<Mutex<Vec<String>>>,
    }
    impl Drop for FlushFind {
        fn drop(&mut self) {
            if !self.local.is_empty() {
                if let Ok(mut g) = self.shared.lock() {
                    g.append(&mut self.local);
                }
            }
        }
    }

    wb.build_parallel().run(|| {
        let out_paths = out_paths.clone();
        let type_filter = type_filter.clone();
        let name_filters = name_filters.clone();
        let path_filters = path_filters.clone();
        let cwd_owned = cwd_owned.clone();
        let mut flush = FlushFind {
            local: Vec::new(),
            shared: out_paths,
        };

        Box::new(move |entry| {
            let e = match entry {
                Ok(e) => e,
                Err(_) => return WalkState::Continue,
            };
            if e.depth() < min_depth {
                return WalkState::Continue;
            }
            let path = e.path();
            let ft = e.file_type();

            if let Some((neg, tc)) = *type_filter {
                let m = match tc {
                    'f' => ft.map(|f| f.is_file()).unwrap_or(false),
                    'd' => ft.map(|f| f.is_dir()).unwrap_or(false),
                    'l' => ft.map(|f| f.is_symlink()).unwrap_or(false),
                    _ => false,
                };
                if m == neg {
                    return WalkState::Continue;
                }
            }

            let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let file_name_lower = file_name.to_ascii_lowercase();
            for (neg, ci, pat) in name_filters.iter() {
                let m = if *ci {
                    pat.matches(&file_name_lower)
                } else {
                    pat.matches(file_name)
                };
                if m == *neg {
                    return WalkState::Continue;
                }
            }

            let rel = format_path_display(&cwd_owned, path);
            for (neg, pat) in path_filters.iter() {
                if pat.matches(&rel) == *neg {
                    return WalkState::Continue;
                }
            }

            flush.local.push(rel);
            WalkState::Continue
        })
    });

    let mut list = out_paths.lock().map_err(|_| "lock poisoned".to_string())?;
    list.sort();

    if let Some((prog, tpl, batch_plus)) = exec_cmd {
        if list.is_empty() {
            return Ok((0, String::new(), String::new()));
        }
        let mut overall_code = 0;
        let mut all_out = String::new();
        let mut all_err = String::new();
        if batch_plus {
            let mut full_args = Vec::new();
            let mut substituted = false;
            for t in &tpl {
                if t == "{}" {
                    full_args.extend(list.iter().cloned());
                    substituted = true;
                } else {
                    full_args.push(t.clone());
                }
            }
            if !substituted {
                full_args.extend(list.iter().cloned());
            }
            let (code, o, e, used_ext) =
                dispatch_subcommand(&prog, &full_args, cwd, env, ctx);
            if used_ext {
                stats.used_external.store(true, Ordering::Relaxed);
            }
            overall_code = code;
            all_out.push_str(&o);
            all_err.push_str(&e);
        } else {
            for item in list.iter() {
                let full_args: Vec<String> = tpl.iter().map(|t| t.replace("{}", item)).collect();
                let (code, o, e, used_ext) =
                    dispatch_subcommand(&prog, &full_args, cwd, env, ctx);
                if used_ext {
                    stats.used_external.store(true, Ordering::Relaxed);
                }
                if code != 0 {
                    overall_code = code;
                }
                all_out.push_str(&o);
                all_err.push_str(&e);
            }
        }
        return Ok((overall_code, all_out, all_err));
    }

    let mut out = list.join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok((0, out, String::new()))
}

// ============================================================================
// Built-in: `ls`
// ============================================================================

struct LsCommand {
    ctx: ExecCtx,
}

impl ShellCommand for LsCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;

            let code = tokio::task::spawn_blocking(move || match run_ls_sync(&args, &cwd, &ctx) {
                Ok((code, out, err)) => {
                    if !out.is_empty() {
                        let _ = stdout.write_all(out.as_bytes());
                    }
                    if !err.is_empty() {
                        let _ = stderr.write_all(err.as_bytes());
                    }
                    code
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("ls: {e}"));
                    if e.starts_with("[blocked by --root") { 1 } else { 2 }
                }
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

#[derive(Default, Clone, Copy)]
struct LsOpts {
    all: bool,
    almost_all: bool,
    long: bool,
    human: bool,
    recursive: bool,
    reverse: bool,
    sort_size: bool,
    sort_time: bool,
    dir_only: bool,
}

fn run_ls_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> Result<(i32, String, String), String> {
    let mut opts = LsOpts::default();
    let mut targets = Vec::new();
    let mut after_dashdash = false;

    for arg in args {
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && arg == "--help" {
            return Ok((0, LS_BUILTIN_HELP.to_string(), String::new()));
        }
        if !after_dashdash && arg == "--version" {
            return Ok((
                0,
                format!("fastsh built-in ls {}\n", env!("CARGO_PKG_VERSION")),
                String::new(),
            ));
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'a' => opts.all = true,
                    'A' => opts.almost_all = true,
                    'l' => opts.long = true,
                    '1' => {}
                    'h' => opts.human = true,
                    'R' => opts.recursive = true,
                    'r' => opts.reverse = true,
                    'S' => opts.sort_size = true,
                    't' => opts.sort_time = true,
                    'd' => opts.dir_only = true,
                    'F' => {}
                    other => return Err(format!("unsupported flag '-{other}'")),
                }
            }
            continue;
        }
        targets.push(arg.clone());
    }

    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut exit_code = 0;

    let mut files = Vec::new();
    let mut dirs = Vec::new();

    for t in &targets {
        let resolved = match ctx.resolve_path(cwd, t, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                exit_code = 1;
                continue;
            }
        };
        match fs::metadata(&resolved) {
            Ok(meta) => {
                if opts.dir_only || !meta.is_dir() {
                    files.push((t.clone(), resolved, meta));
                } else {
                    dirs.push((t.clone(), resolved));
                }
            }
            Err(e) => {
                if t == "." {
                    err.push_str(&format!(
                        "ls: cannot access '.' ({}): {e}\n",
                        resolved.display()
                    ));
                } else {
                    err.push_str(&format!("ls: cannot access '{t}': {e}\n"));
                }
                exit_code = 1;
            }
        }
    }

    if !files.is_empty() {
        sort_ls_entries(&mut files, opts);
        for (name, _, meta) in &files {
            format_ls_entry(&mut out, name, meta, opts);
        }
    }

    let show_headers = targets.len() > 1 || opts.recursive;
    let mut visited: HashSet<PathBuf> = HashSet::new();
    for (idx, (display, dir_path)) in dirs.iter().enumerate() {
        if !files.is_empty() || idx > 0 {
            out.push('\n');
        }
        list_dir_recursive(&mut out, &mut err, &mut exit_code, display, dir_path, opts, show_headers, &mut visited);
    }

    Ok((exit_code, out, err))
}

#[allow(clippy::too_many_arguments)]
fn list_dir_recursive(
    out: &mut String,
    err: &mut String,
    exit_code: &mut i32,
    display: &str,
    dir_path: &Path,
    opts: LsOpts,
    show_header: bool,
    visited: &mut HashSet<PathBuf>,
) {
    if opts.recursive {
        if let Ok(canon) = canonicalize_clean(dir_path) {
            let ci = PathBuf::from(canon.to_string_lossy().to_ascii_lowercase());
            if !visited.insert(ci) {
                return;
            }
        }
    }
    if show_header {
        out.push_str(&format!("{display}:\n"));
    }
    let read_dir = match fs::read_dir(dir_path) {
        Ok(rd) => rd,
        Err(e) => {
            err.push_str(&format!("ls: cannot open '{display}': {e}\n"));
            *exit_code = 1;
            return;
        }
    };

    let mut entries = Vec::new();
    if opts.all && !opts.almost_all {
        if let Ok(m) = fs::metadata(dir_path) {
            entries.push((".".to_string(), dir_path.to_path_buf(), m));
        }
        if let Some(parent) = dir_path.parent() {
            if let Ok(m) = fs::metadata(parent) {
                entries.push(("..".to_string(), parent.to_path_buf(), m));
            }
        }
    }

    for entry in read_dir.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !opts.all && !opts.almost_all && name.starts_with('.') {
            continue;
        }
        if let Ok(meta) = entry.metadata() {
            entries.push((name, entry.path(), meta));
        }
    }

    sort_ls_entries(&mut entries, opts);
    let mut subdirs = Vec::new();
    for (name, path, meta) in &entries {
        format_ls_entry(out, name, meta, opts);
        if opts.recursive && meta.is_dir() && name != "." && name != ".." {
            let sub_disp = if display == "." {
                name.clone()
            } else {
                format!("{}/{}", display.trim_end_matches('/'), name)
            };
            subdirs.push((sub_disp, path.clone()));
        }
    }

    for (sub_disp, sub_path) in subdirs {
        out.push('\n');
        list_dir_recursive(out, err, exit_code, &sub_disp, &sub_path, opts, true, visited);
    }
}

fn sort_ls_entries(entries: &mut [(String, PathBuf, fs::Metadata)], opts: LsOpts) {
    entries.sort_by(|a, b| {
        let ord = if opts.sort_size {
            b.2.len().cmp(&a.2.len()).then_with(|| a.0.cmp(&b.0))
        } else if opts.sort_time {
            let ta = a.2.modified().unwrap_or(UNIX_EPOCH);
            let tb = b.2.modified().unwrap_or(UNIX_EPOCH);
            tb.cmp(&ta).then_with(|| a.0.cmp(&b.0))
        } else {
            a.0.to_ascii_lowercase().cmp(&b.0.to_ascii_lowercase())
        };
        if opts.reverse { ord.reverse() } else { ord }
    });
}

fn format_ls_entry(out: &mut String, name: &str, meta: &fs::Metadata, opts: LsOpts) {
    if !opts.long {
        if meta.is_dir() {
            out.push_str(&format!("{name}/\n"));
        } else {
            out.push_str(&format!("{name}\n"));
        }
        return;
    }

    let kind = if meta.is_dir() { 'd' } else if meta.is_symlink() { 'l' } else { '-' };
    let ro = if meta.permissions().readonly() { "r-x" } else { "rwx" };
    let size_str = if opts.human {
        format_human_size(meta.len())
    } else {
        meta.len().to_string()
    };
    let mtime = meta.modified().ok().map(format_system_time).unwrap_or_else(|| "---- -- -- --:--".to_string());
    let suffix = if meta.is_dir() { "/" } else { "" };
    out.push_str(&format!("{kind}{ro}{ro}{ro} {size_str:>8} {mtime} {name}{suffix}\n"));
}

fn format_human_size(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "K", "M", "G", "T"];
    let mut size = bytes as f64;
    let mut unit = 0;
    while size >= 1024.0 && unit < UNITS.len() - 1 {
        size /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{size:.1}{}", UNITS[unit])
    }
}

fn format_system_time(st: SystemTime) -> String {
    let secs = st.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64;
    // Civil date from unix timestamp (Howard Hinnant's algorithm)
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = y + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02} {hour:02}:{min:02}")
}

// ============================================================================
// Built-in: `cat`
// ============================================================================

struct CatCommand {
    ctx: ExecCtx,
}

impl ShellCommand for CatCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_cat_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn run_cat_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut number_all = false;
    let mut number_nonblank = false;
    let mut squeeze_blank = false;
    let mut files = Vec::new();
    let mut after_dashdash = false;

    for arg in args {
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'n' => number_all = true,
                    'b' => number_nonblank = true,
                    's' => squeeze_blank = true,
                    other => {
                        let _ = stderr.write_line(&format!("cat: unsupported flag '-{other}'"));
                        return 1;
                    }
                }
            }
            continue;
        }
        files.push(arg.clone());
    }

    if files.is_empty() {
        files.push("-".to_string());
    }

    let mut exit_code = 0;
    let mut line_num = 1usize;
    let mut prev_blank = false;

    for path_str in files {
        if !number_all && !number_nonblank && !squeeze_blank {
            if path_str == "-" {
                if let Err(e) = stdin.clone().pipe_to_sender(stdout.clone()) {
                    let _ = stderr.write_line(&format!("cat: {e}"));
                    exit_code = 1;
                }
            } else {
                let full = match ctx.resolve_path(cwd, &path_str, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        exit_code = 1;
                        continue;
                    }
                };
                match File::open(&full) {
                    Ok(mut f) => {
                        let mut buf = vec![0u8; 64 * 1024];
                        loop {
                            match f.read(&mut buf) {
                                Ok(0) => break,
                                Ok(n) => {
                                    if stdout.write_all(&buf[..n]).is_err() {
                                        break;
                                    }
                                }
                                Err(e) => {
                                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                                    exit_code = 1;
                                    break;
                                }
                            }
                        }
                    }
                    Err(e) => {
                        let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                        exit_code = 1;
                    }
                }
            }
            continue;
        }

        let reader: Box<dyn BufRead> = if path_str == "-" {
            Box::new(BufReader::with_capacity(64 * 1024, PipeReadAdapter(stdin.clone())))
        } else {
            let full = match ctx.resolve_path(cwd, &path_str, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                    continue;
                }
            };
            match File::open(&full) {
                Ok(f) => Box::new(BufReader::with_capacity(64 * 1024, f)),
                Err(e) => {
                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                    exit_code = 1;
                    continue;
                }
            }
        };

        let mut reader = reader;
        let mut line = String::new();
        loop {
            line.clear();
            match reader.read_line(&mut line) {
                Ok(0) => break,
                Ok(_) => {
                    let is_blank = line == "\n" || line == "\r\n";
                    if squeeze_blank && is_blank && prev_blank {
                        continue;
                    }
                    prev_blank = is_blank;
                    if number_nonblank {
                        if is_blank {
                            let _ = stdout.write_all(line.as_bytes());
                        } else {
                            let _ = stdout.write_all(format!("{line_num:6}\t{line}").as_bytes());
                            line_num += 1;
                        }
                    } else if number_all {
                        let _ = stdout.write_all(format!("{line_num:6}\t{line}").as_bytes());
                        line_num += 1;
                    } else {
                        let _ = stdout.write_all(line.as_bytes());
                    }
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("cat: {path_str}: {e}"));
                    exit_code = 1;
                    break;
                }
            }
        }
    }

    exit_code
}

// ============================================================================
// Built-in: `head` & `tail`
// ============================================================================

struct HeadCommand {
    ctx: ExecCtx,
}

impl ShellCommand for HeadCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        execute_head_or_tail(context, self.ctx.clone(), true)
    }
}

struct TailCommand {
    ctx: ExecCtx,
}

impl ShellCommand for TailCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        execute_head_or_tail(context, self.ctx.clone(), false)
    }
}

enum SliceCount {
    Lines(usize),
    FromLine(usize),
    Bytes(usize),
}

fn parse_slice_line_count(is_head: bool, v: &str) -> Result<SliceCount, String> {
    if !is_head {
        if let Some(plus) = v.strip_prefix('+') {
            return plus
                .parse::<usize>()
                .map(|n| SliceCount::FromLine(n.max(1)))
                .map_err(|_| format!("invalid line count '{v}'"));
        }
    }
    v.parse::<usize>()
        .map(SliceCount::Lines)
        .map_err(|_| format!("invalid line count '{v}'"))
}

fn execute_head_or_tail(
    context: ShellCommandContext,
    ctx: ExecCtx,
    is_head: bool,
) -> LocalBoxFuture<'static, ExecuteResult> {
    async move {
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let stdin = context.stdin;
        let mut stdout = context.stdout;
        let mut stderr = context.stderr;
        let code = tokio::task::spawn_blocking(move || {
            run_head_or_tail_sync(is_head, &args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
        })
        .await
        .unwrap_or(1);
        ExecuteResult::from_exit_code(code)
    }
    .boxed_local()
}

fn run_head_or_tail_sync(
    is_head: bool,
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let cmd_name = if is_head { "head" } else { "tail" };
    let mut count = SliceCount::Lines(10);
    let mut quiet = false;
    let mut verbose = false;
    let mut files = Vec::new();
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        match arg.as_str() {
            "-q" | "--quiet" | "--silent" => quiet = true,
            "-v" | "--verbose" => verbose = true,
            "-n" | "--lines" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = stderr.write_line(&format!("{cmd_name}: -n requires a value"));
                    return 1;
                };
                match parse_slice_line_count(is_head, v) {
                    Ok(c) => count = c,
                    Err(msg) => {
                        let _ = stderr.write_line(&format!("{cmd_name}: {msg}"));
                        return 1;
                    }
                }
            }
            "-c" | "--bytes" => {
                i += 1;
                let Some(v) = args.get(i) else {
                    let _ = stderr.write_line(&format!("{cmd_name}: -c requires a value"));
                    return 1;
                };
                match v.parse::<usize>() {
                    Ok(n) => count = SliceCount::Bytes(n),
                    Err(_) => {
                        let _ = stderr.write_line(&format!("{cmd_name}: invalid byte count '{v}'"));
                        return 1;
                    }
                }
            }
            s if s.starts_with("-n") && s.len() > 2 => {
                match parse_slice_line_count(is_head, &s[2..]) {
                    Ok(c) => count = c,
                    Err(msg) => {
                        let _ = stderr.write_line(&format!("{cmd_name}: {msg}"));
                        return 1;
                    }
                }
            }
            s if s.starts_with('-') && s.len() > 1 && s[1..].chars().all(|c| c.is_ascii_digit()) => {
                match s[1..].parse::<usize>() {
                    Ok(n) => count = SliceCount::Lines(n),
                    Err(_) => {
                        let _ = stderr.write_line(&format!("{cmd_name}: invalid count '{s}'"));
                        return 1;
                    }
                }
            }
            _ => files.push(arg.clone()),
        }
        i += 1;
    }

    if files.is_empty() {
        files.push("-".to_string());
    }

    let show_headers = verbose || (!quiet && files.len() > 1);
    let mut exit_code = 0;

    for (idx, path_str) in files.iter().enumerate() {
        let mut reader: Box<dyn BufRead> = if path_str == "-" {
            Box::new(BufReader::with_capacity(64 * 1024, PipeReadAdapter(stdin.clone())))
        } else {
            let full = match ctx.resolve_path(cwd, path_str, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                    continue;
                }
            };
            match File::open(&full) {
                Ok(f) => Box::new(BufReader::with_capacity(64 * 1024, f)),
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {path_str}: {e}"));
                    exit_code = 1;
                    continue;
                }
            }
        };

        if show_headers {
            if idx > 0 {
                let _ = stdout.write_all(b"\n");
            }
            let title = if path_str == "-" { "standard input" } else { path_str.as_str() };
            let _ = stdout.write_line(&format!("==> {title} <=="));
        }

        match (&count, is_head) {
            (SliceCount::Lines(n), true) => {
                let mut line = Vec::new();
                for _ in 0..*n {
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let _ = stdout.write_all(&line);
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            }
            (SliceCount::Bytes(n), true) => {
                let mut remaining = *n;
                let mut buf = [0u8; 8192];
                while remaining > 0 {
                    let to_read = remaining.min(buf.len());
                    match reader.read(&mut buf[..to_read]) {
                        Ok(0) => break,
                        Ok(got) => {
                            let _ = stdout.write_all(&buf[..got]);
                            remaining -= got;
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            }
            (SliceCount::Lines(n), false) => {
                if *n == 0 {
                    continue;
                }
                let mut ring: VecDeque<Vec<u8>> = VecDeque::with_capacity((*n).min(1024));
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if ring.len() == *n {
                                ring.pop_front();
                            }
                            ring.push_back(line.clone());
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
                for l in ring {
                    let _ = stdout.write_all(&l);
                }
            }
            (SliceCount::FromLine(start_line), false) => {
                let mut cur = 1usize;
                let mut line = Vec::new();
                loop {
                    line.clear();
                    match reader.read_until(b'\n', &mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            if cur >= *start_line {
                                let _ = stdout.write_all(&line);
                            }
                            cur += 1;
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
            }
            (SliceCount::Bytes(n), false) => {
                if *n == 0 {
                    continue;
                }
                let mut ring: VecDeque<u8> = VecDeque::with_capacity((*n).min(65536));
                let mut buf = [0u8; 8192];
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(got) => {
                            for &b in &buf[..got] {
                                if ring.len() == *n {
                                    ring.pop_front();
                                }
                                ring.push_back(b);
                            }
                        }
                        Err(e) => {
                            let _ = stderr.write_line(&format!("{cmd_name}: {e}"));
                            exit_code = 1;
                            break;
                        }
                    }
                }
                let (s1, s2) = ring.as_slices();
                let _ = stdout.write_all(s1);
                let _ = stdout.write_all(s2);
            }
            (SliceCount::FromLine(_), true) => {}
        }
    }

    exit_code
}

// ============================================================================
// Built-in: `wc`
// ============================================================================

struct WcCommand {
    ctx: ExecCtx,
}

#[derive(Default, Clone, Copy)]
struct WcCounts {
    lines: usize,
    words: usize,
    bytes: usize,
    chars: usize,
    max_line: usize,
}

impl ShellCommand for WcCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_wc_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn run_wc_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut show_l = false;
    let mut show_w = false;
    let mut show_c = false;
    let mut show_m = false;
    let mut show_max = false;
    let mut files = Vec::new();
    let mut after_dashdash = false;

    for arg in args {
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'l' => show_l = true,
                    'w' => show_w = true,
                    'c' => show_c = true,
                    'm' => show_m = true,
                    'L' => show_max = true,
                    other => {
                        let _ = stderr.write_line(&format!("wc: unsupported flag '-{other}'"));
                        return 1;
                    }
                }
            }
        } else {
            files.push(arg.clone());
        }
    }

    if !show_l && !show_w && !show_c && !show_m && !show_max {
        show_l = true;
        show_w = true;
        show_c = true;
    }

    let is_stdin_only = files.is_empty();
    if is_stdin_only {
        files.push("-".to_string());
    }

    let mut total = WcCounts::default();
    let mut rows: Vec<(WcCounts, Option<String>)> = Vec::new();
    let mut exit_code = 0;
    let parallel = files.len() > 1 && files.iter().all(|f| f != "-");
    if parallel {
        let n = std::thread::available_parallelism().map(|p| p.get()).unwrap_or(4).min(files.len()).max(1);
        let mut loaded = Vec::new();
        std::thread::scope(|scope| {
            let mut jobs = Vec::new();
            for c in files.chunks(files.len().div_ceil(n)) {
                jobs.push(scope.spawn(|| {
                    c.iter().map(|f| -> Result<WcCounts, String> {
                        let full = ctx.resolve_path(cwd, f, PathAccess::Read)?;
                        let data = workspace_cache::global().read_file_verified(&full).map_err(|e| format!("wc: {f}: {e}"))?;
                        Ok(count_wc(&data, show_w, show_m, show_max))
                    }).collect::<Vec<_>>()
                }));
            }
            for job in jobs {
                loaded.extend(job.join().unwrap_or_else(|e| std::panic::resume_unwind(e)));
            }
        });
        for (f, res) in files.iter().zip(loaded) {
            match res {
                Ok(c) => {
                    total.lines += c.lines; total.words += c.words; total.bytes += c.bytes; total.chars += c.chars;
                    total.max_line = total.max_line.max(c.max_line);
                    rows.push((c, Some(f.clone())));
                }
                Err(msg) => { let _ = stderr.write_line(&msg); exit_code = 1; }
            }
        }
    }
    if !parallel {
    for f in &files {
        let mut owned_buf = Vec::new();
        let data_slice: Arc<Vec<u8>> = if f == "-" {
            if let Err(e) = stdin.clone().pipe_to(&mut owned_buf) {
                let _ = stderr.write_line(&format!("wc: {f}: {e}"));
                exit_code = 1;
                continue;
            }
            Arc::new(owned_buf)
        } else {
            let full = match ctx.resolve_path(cwd, f, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    exit_code = 1;
                    continue;
                }
            };
            match workspace_cache::global().read_file_verified(&full) {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr.write_line(&format!("wc: {f}: {e}"));
                    exit_code = 1;
                    continue;
                }
            }
        };
        let counts = count_wc(&data_slice, show_w, show_m, show_max);
        total.lines += counts.lines;
        total.words += counts.words;
        total.bytes += counts.bytes;
        total.chars += counts.chars;
        total.max_line = total.max_line.max(counts.max_line);
        rows.push((counts, if is_stdin_only { None } else { Some(f.clone()) }));
    }
    }

    let multi = rows.len() > 1;
    let only_one_metric = [show_l, show_w, show_c, show_m, show_max]
        .iter()
        .filter(|&&b| b)
        .count()
        == 1;

    for (counts, name) in &rows {
        let line = format_wc_row(
            *counts,
            name.as_deref(),
            show_l,
            show_w,
            show_c,
            show_m,
            show_max,
            only_one_metric && name.is_none(),
        );
        let _ = stdout.write_line(&line);
    }
    if multi {
        let line = format_wc_row(total, Some("total"), show_l, show_w, show_c, show_m, show_max, false);
        let _ = stdout.write_line(&line);
    }

    exit_code
}

fn count_wc(data: &[u8], need_words: bool, need_chars: bool, need_max: bool) -> WcCounts {
    let lines = memchr::memchr_iter(b'\n', data).count();
    let mut words = 0usize;
    let mut max_line = 0usize;

    if need_words || need_max {
        let mut in_word = false;
        let mut cur_line_len = 0usize;
        for &b in data {
            if need_max {
                if b == b'\n' {
                    max_line = max_line.max(cur_line_len);
                    cur_line_len = 0;
                } else if b != b'\r' {
                    cur_line_len += 1;
                }
            }
            if need_words {
                if b.is_ascii_whitespace() {
                    in_word = false;
                } else if !in_word {
                    in_word = true;
                    words += 1;
                }
            }
        }
        if need_max {
            max_line = max_line.max(cur_line_len);
        }
    }

    let chars = if need_chars {
        String::from_utf8_lossy(data).chars().count()
    } else {
        0
    };
    WcCounts {
        lines,
        words,
        bytes: data.len(),
        chars,
        max_line,
    }
}

#[allow(clippy::too_many_arguments)]
fn format_wc_row(
    c: WcCounts,
    name: Option<&str>,
    show_l: bool,
    show_w: bool,
    show_c: bool,
    show_m: bool,
    show_max: bool,
    compact_single: bool,
) -> String {
    let mut vals = Vec::new();
    if show_l {
        vals.push(c.lines);
    }
    if show_w {
        vals.push(c.words);
    }
    if show_m {
        vals.push(c.chars);
    }
    if show_c {
        vals.push(c.bytes);
    }
    if show_max {
        vals.push(c.max_line);
    }
    if compact_single && vals.len() == 1 {
        return vals[0].to_string();
    }
    let mut out = vals
        .iter()
        .map(|v| format!("{v:>7}"))
        .collect::<Vec<_>>()
        .join(" ");
    if let Some(n) = name {
        out.push(' ');
        out.push_str(n);
    }
    out
}

// ============================================================================
// `--root` Guarded Mutating Built-ins (`cd`, `mkdir`, `rm`, `cp`, `mv`)
// ============================================================================

struct GuardedCdCommand {
    stats: Arc<ExecStats>,
    root: PathBuf,
}

impl ShellCommand for GuardedCdCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let target = if args.is_empty() {
            self.root.clone()
        } else if args[0] == "-" {
            context
                .state
                .get_var(OsStr::new("OLDPWD"))
                .map(PathBuf::from)
                .unwrap_or_else(|| self.root.clone())
        } else {
            resolve_arg_path(&cwd, &args[0])
        };

        match check_path_within_root(&self.root, &target) {
            Ok(clean) => {
                if !clean.is_dir() {
                    let _ = context
                        .stderr
                        .write_line(&format!("cd: {}: Not a directory", target.display()));
                    return Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)));
                }
                Box::pin(futures::future::ready(ExecuteResult::Continue(
                    0,
                    vec![EnvChange::Cd(clean)],
                    Vec::new(),
                )))
            }
            Err(msg) => {
                self.stats.root_blocked.store(true, Ordering::Relaxed);
                let _ = context.stderr.write_line(&msg);
                Box::pin(futures::future::ready(ExecuteResult::from_exit_code(1)))
            }
        }
    }
}

struct GuardedMkdirCommand {
    ctx: ExecCtx,
}

fn run_mkdir_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let mut parents = false;
    let mut paths = Vec::new();
    let mut after_dashdash = false;
    for a in args {
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && (a == "-p" || a == "--parents") {
            parents = true;
        } else if !after_dashdash && a.starts_with('-') {
            return (1, String::new(), format!("mkdir: unsupported flag '{a}'\n"));
        } else {
            paths.push(a.clone());
        }
    }
    if paths.is_empty() {
        return (1, String::new(), "mkdir: missing operand\n".to_string());
    }
    let mut code = 0;
    let mut err = String::new();
    for raw in paths {
        match ctx.resolve_path(cwd, &raw, PathAccess::Write) {
            Ok(clean) => {
                let res = if parents {
                    fs::create_dir_all(&clean)
                } else {
                    fs::create_dir(&clean)
                };
                if let Err(e) = res {
                    err.push_str(&format!("mkdir: {raw}: {e}\n"));
                    code = 1;
                } else {
                    workspace_cache::global().invalidate_file_mutation(&clean, true);
                }
            }
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
            }
        }
    }
    (code, String::new(), err)
}

impl ShellCommand for GuardedMkdirCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_mkdir_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

struct GuardedRmCommand {
    ctx: ExecCtx,
}

fn run_rm_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let mut recursive = false;
    let mut force = false;
    let mut remove_empty_dirs = false;
    let mut paths = Vec::new();
    let mut after_dashdash = false;
    for a in args {
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && a.starts_with('-') && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'r' | 'R' => recursive = true,
                    'f' => force = true,
                    'd' => remove_empty_dirs = true,
                    other => {
                        return (1, String::new(), format!("rm: unsupported flag '-{other}'\n"));
                    }
                }
            }
        } else {
            paths.push(a.clone());
        }
    }
    if paths.is_empty() && !force {
        return (1, String::new(), "rm: missing operand\n".to_string());
    }
    let mut code = 0;
    let mut err = String::new();
    for raw in paths {
        let clean = match ctx.resolve_path(cwd, &raw, PathAccess::Unlink) {
            Ok(c) => c,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        if let Some(ref root_dir) = ctx.root {
            if path_starts_with_ci(root_dir, &clean) && path_starts_with_ci(&clean, root_dir) {
                err.push_str("[blocked by --root: cannot delete root directory]\n");
                code = 1;
                continue;
            }
        }
        let meta = match fs::symlink_metadata(&clean) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                if !force {
                    err.push_str(&format!("rm: {raw}: No such file or directory\n"));
                    code = 1;
                }
                continue;
            }
            Err(e) => {
                err.push_str(&format!("rm: {raw}: {e}\n"));
                code = 1;
                continue;
            }
        };
        let res = if meta.file_type().is_symlink() {
            // Never recurse through a symlink/junction target; remove only the link itself.
            fs::remove_file(&clean).or_else(|_| fs::remove_dir(&clean))
        } else if meta.is_dir() {
            if recursive {
                fs::remove_dir_all(&clean)
            } else if remove_empty_dirs {
                fs::remove_dir(&clean)
            } else {
                err.push_str(&format!("rm: {raw}: is a directory\n"));
                code = 1;
                continue;
            }
        } else {
            fs::remove_file(&clean)
        };
        if let Err(e) = res {
            err.push_str(&format!("rm: {raw}: {e}\n"));
            code = 1;
        } else {
            workspace_cache::global().invalidate_file_mutation(&clean, true);
        }
    }
    (code, String::new(), err)
}

impl ShellCommand for GuardedRmCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_rm_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

struct GuardedCpCommand {
    ctx: ExecCtx,
}

fn run_cp_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let mut recursive = false;
    let mut paths = Vec::new();
    let mut after_dashdash = false;
    for a in args {
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && a.starts_with('-') && a.len() > 1 {
            for c in a[1..].chars() {
                match c {
                    'r' | 'R' => recursive = true,
                    'f' | 'p' => {}
                    other => {
                        return (1, String::new(), format!("cp: unsupported flag '-{other}'\n"));
                    }
                }
            }
        } else {
            paths.push(a.clone());
        }
    }
    if paths.len() < 2 {
        return (1, String::new(), "cp: missing file operand\n".to_string());
    }
    let dst_raw = paths.pop().unwrap();
    let dst = match ctx.resolve_path(cwd, &dst_raw, PathAccess::Write) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    if paths.len() > 1 && !dst.is_dir() {
        return (1, String::new(), format!("cp: target '{dst_raw}' is not a directory\n"));
    }
    let mut code = 0;
    let mut err = String::new();
    for src_raw in &paths {
        let src = match ctx.resolve_path(cwd, src_raw, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        let target_cand = if dst.is_dir() {
            match src.file_name() {
                Some(n) => dst.join(n),
                None => dst.clone(),
            }
        } else {
            dst.clone()
        };
        let target = match ctx.root {
            Some(ref r) => match check_path_within_root_access(r, &target_cand, PathAccess::Write) {
                Ok(p) => p,
                Err(msg) => {
                    err.push_str(&format!("{msg}\n"));
                    code = 1;
                    continue;
                }
            },
            None => target_cand,
        };
        if let (Ok(sc), Ok(tc)) = (canonicalize_clean(&src), canonicalize_clean(&target)) {
            if path_starts_with_ci(&sc, &tc) && path_starts_with_ci(&tc, &sc) {
                err.push_str(&format!("cp: '{src_raw}' and '{}' are the same file\n", target.display()));
                code = 1;
                continue;
            }
        }
        if src.is_dir() {
            if let Ok(sc) = canonicalize_clean(&src) {
                let tn = canonicalize_clean(&target).unwrap_or_else(|_| normalize_lexical_components(&target));
                if path_starts_with_ci(&tn, &sc) {
                    err.push_str(&format!("cp: cannot copy directory '{src_raw}' into itself\n"));
                    code = 1;
                    continue;
                }
            }
        }
        let res = if src.is_dir() {
            if recursive {
                copy_dir_recursive(&src, &target)
            } else {
                Err(io::Error::new(io::ErrorKind::InvalidInput, "omitting directory (pass -r)"))
            }
        } else {
            fs::copy(&src, &target).map(|_| ())
        };
        if let Err(e) = res {
            err.push_str(&format!("cp: {src_raw}: {e}\n"));
            code = 1;
        } else {
            workspace_cache::global().invalidate_file_mutation(&target, true);
        }
    }
    (code, String::new(), err)
}

impl ShellCommand for GuardedCpCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_cp_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let ty = entry.file_type()?;
        if ty.is_symlink() {
            continue;
        }
        let out_path = dst.join(entry.file_name());
        if ty.is_dir() {
            copy_dir_recursive(&entry.path(), &out_path)?;
        } else {
            fs::copy(entry.path(), &out_path)?;
        }
    }
    Ok(())
}

struct GuardedMvCommand {
    ctx: ExecCtx,
}

fn run_mv_sync(args: &[String], cwd: &Path, ctx: &ExecCtx) -> (i32, String, String) {
    let mut paths = Vec::new();
    let mut after_dashdash = false;
    for a in args {
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && a.starts_with('-') && a.len() > 1 {
            if a != "-f" {
                return (1, String::new(), format!("mv: unsupported flag '{a}'\n"));
            }
        } else {
            paths.push(a.clone());
        }
    }
    if paths.len() < 2 {
        return (1, String::new(), "mv: missing file operand\n".to_string());
    }
    let dst_raw = paths.pop().unwrap();
    let dst = match ctx.resolve_path(cwd, &dst_raw, PathAccess::Write) {
        Ok(p) => p,
        Err(msg) => return (1, String::new(), format!("{msg}\n")),
    };
    if paths.len() > 1 && !dst.is_dir() {
        return (1, String::new(), format!("mv: target '{dst_raw}' is not a directory\n"));
    }
    let mut code = 0;
    let mut err = String::new();
    for src_raw in &paths {
        let src = match ctx.resolve_path(cwd, src_raw, PathAccess::Unlink) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        let target_cand = if dst.is_dir() {
            match src.file_name() {
                Some(n) => dst.join(n),
                None => dst.clone(),
            }
        } else {
            dst.clone()
        };
        let target = match ctx.root {
            Some(ref r) => match check_path_within_root_access(r, &target_cand, PathAccess::Write) {
                Ok(p) => p,
                Err(msg) => {
                    err.push_str(&format!("{msg}\n"));
                    code = 1;
                    continue;
                }
            },
            None => target_cand,
        };
        if src.is_dir() {
            if let Ok(sc) = canonicalize_clean(&src) {
                let tn = canonicalize_clean(&target).unwrap_or_else(|_| normalize_lexical_components(&target));
                if path_starts_with_ci(&tn, &sc) {
                    err.push_str(&format!("mv: cannot move '{src_raw}' into a subdirectory of itself\n"));
                    code = 1;
                    continue;
                }
            }
        }
        if let Err(e) = fs::rename(&src, &target) {
            err.push_str(&format!("mv: {src_raw}: {e}\n"));
            code = 1;
        } else {
            workspace_cache::global().invalidate_file_mutation(&src, true);
            workspace_cache::global().invalidate_file_mutation(&target, true);
        }
    }
    (code, String::new(), err)
}

impl ShellCommand for GuardedMvCommand {
    fn execute(&self, mut context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let args = arg_strings(&context.args);
        let cwd = context.state.cwd().clone();
        let (code, _, err) = run_mv_sync(&args, &cwd, &self.ctx);
        if !err.is_empty() {
            let _ = context.stderr.write_all(err.as_bytes());
        }
        Box::pin(futures::future::ready(ExecuteResult::from_exit_code(code)))
    }
}

// ============================================================================
// Built-in: `sort`
// ============================================================================

struct SortCommand {
    ctx: ExecCtx,
}

impl ShellCommand for SortCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_sort_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) fn read_text_inputs(
    files: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: &ShellPipeReader,
    cmd_name: &str,
    stderr: &mut ShellPipeWriter,
) -> Result<Vec<String>, i32> {
    let targets = if files.is_empty() {
        vec!["-".to_string()]
    } else {
        files.to_vec()
    };
    let mut lines = Vec::new();
    for f in targets {
        let data: Arc<Vec<u8>> = if f == "-" {
            let mut buf = Vec::new();
            if let Err(e) = stdin.clone().pipe_to(&mut buf) {
                let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                return Err(2);
            }
            Arc::new(buf)
        } else {
            let full = match ctx.resolve_path(cwd, &f, PathAccess::Read) {
                Ok(p) => p,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    return Err(1);
                }
            };
            match workspace_cache::global().read_file_verified(&full) {
                Ok(b) => b,
                Err(e) => {
                    let _ = stderr.write_line(&format!("{cmd_name}: {f}: {e}"));
                    return Err(2);
                }
            }
        };
        let s = String::from_utf8_lossy(&data);
        for line in s.lines() {
            lines.push(line.to_string());
        }
    }
    Ok(lines)
}

fn leading_numeric_prefix(s: &str) -> f64 {
    let trimmed = s.trim_start();
    let mut end = 0;
    let mut seen_digit = false;
    let mut seen_dot = false;
    for (idx, ch) in trimmed.char_indices() {
        if idx == 0 && (ch == '-' || ch == '+') {
            end = idx + ch.len_utf8();
        } else if ch.is_ascii_digit() {
            seen_digit = true;
            end = idx + 1;
        } else if ch == '.' && !seen_dot {
            seen_dot = true;
            end = idx + 1;
        } else {
            break;
        }
    }
    if !seen_digit {
        return 0.0;
    }
    trimmed[..end].parse::<f64>().unwrap_or(0.0)
}

fn parse_human_sort_num(s: &str) -> f64 {
    let trimmed = s.trim_start();
    let mut end = 0;
    for (idx, ch) in trimmed.char_indices() {
        if (idx == 0 && (ch == '-' || ch == '+')) || ch.is_ascii_digit() || ch == '.' {
            end = idx + ch.len_utf8();
        } else {
            break;
        }
    }
    if end == 0 {
        return 0.0;
    }
    let base = trimmed[..end].parse::<f64>().unwrap_or(0.0);
    let mul = match trimmed[end..].chars().next().map(|c| c.to_ascii_uppercase()) {
        Some('K') => 1024.0,
        Some('M') => 1024.0 * 1024.0,
        Some('G') => 1024.0 * 1024.0 * 1024.0,
        Some('T') => 1024.0 * 1024.0 * 1024.0 * 1024.0,
        _ => 1.0,
    };
    base * mul
}

fn sort_key_slice(line: &str, key_col: Option<usize>, field_sep: Option<char>) -> &str {
    let Some(k) = key_col else {
        return line;
    };
    let idx = k.saturating_sub(1);
    match field_sep {
        Some(sep) => line.split(sep).nth(idx).unwrap_or(""),
        None => line.split_whitespace().nth(idx).unwrap_or(""),
    }
}

struct SortItem {
    line: String,
    key_start: usize,
    key_end: usize,
    num: f64,
}

fn sort_key_span(line: &str, key_col: Option<usize>, field_sep: Option<char>) -> (usize, usize) {
    if key_col.is_none() {
        return (0, line.len());
    }
    let key = sort_key_slice(line, key_col, field_sep);
    let start = (key.as_ptr() as usize).wrapping_sub(line.as_ptr() as usize);
    if start.saturating_add(key.len()) > line.len() { (0, 0) } else { (start, start + key.len()) }
}

fn parse_sort_key_spec(
    spec: &str,
    key_col: &mut Option<usize>,
    numeric: &mut bool,
    reverse: &mut bool,
    human: &mut bool,
    ignore_case: &mut bool,
) -> Result<(), String> {
    let mut parts = spec.split(',');
    let start = parts.next().unwrap_or("");
    let digits_end = start
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(start.len());
    let col = start[..digits_end]
        .parse::<usize>()
        .ok()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("sort: invalid key specification '{spec}'"))?;
    *key_col = Some(col);
    for part in std::iter::once(&start[digits_end..]).chain(parts) {
        for ch in part.chars() {
            match ch {
                '0'..='9' | '.' | 'b' => {}
                'n' => *numeric = true,
                'r' => *reverse = true,
                'h' => *human = true,
                'f' => *ignore_case = true,
                other => {
                    return Err(format!("sort: unsupported key modifier '-{other}' in '{spec}'"));
                }
            }
        }
    }
    Ok(())
}

fn run_sort_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut reverse = false;
    let mut numeric = false;
    let mut human = false;
    let mut unique = false;
    let mut ignore_case = false;
    let mut key_col: Option<usize> = None;
    let mut field_sep: Option<char> = None;
    let mut files = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && arg == "-k" {
            i += 1;
            let Some(v) = args.get(i) else {
                let _ = stderr.write_line("sort: option '-k' requires an argument");
                return 2;
            };
            if let Err(msg) = parse_sort_key_spec(
                v,
                &mut key_col,
                &mut numeric,
                &mut reverse,
                &mut human,
                &mut ignore_case,
            ) {
                let _ = stderr.write_line(&msg);
                return 2;
            }
            i += 1;
            continue;
        }
        if !after_dashdash && arg == "-t" {
            i += 1;
            if let Some(v) = args.get(i) {
                field_sep = v.chars().next();
            }
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with("-k") && arg.len() > 2 {
            if let Err(msg) = parse_sort_key_spec(
                &arg[2..],
                &mut key_col,
                &mut numeric,
                &mut reverse,
                &mut human,
                &mut ignore_case,
            ) {
                let _ = stderr.write_line(&msg);
                return 2;
            }
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with("-t") && arg.len() > 2 {
            field_sep = arg[2..].chars().next();
            i += 1;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'r' => reverse = true,
                    'n' => numeric = true,
                    'h' => human = true,
                    'u' => unique = true,
                    'f' => ignore_case = true,
                    other => {
                        let _ = stderr.write_line(&format!("sort: unsupported flag '-{other}'"));
                        return 2;
                    }
                }
            }
        } else {
            files.push(arg.clone());
        }
        i += 1;
    }

    let lines = match read_text_inputs(&files, cwd, ctx, &stdin, "sort", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };
    let mut items: Vec<SortItem> = lines.into_iter().map(|line| {
        let (key_start, key_end) = sort_key_span(&line, key_col, field_sep);
        let key = &line[key_start..key_end];
        let num = if human { parse_human_sort_num(key) } else if numeric { leading_numeric_prefix(key) } else { 0.0 };
        SortItem { line, key_start, key_end, num }
    }).collect();

    items.sort_by(|a, b| {
        let ka = &a.line[a.key_start..a.key_end];
        let kb = &b.line[b.key_start..b.key_end];
        let ord = if human {
            a.num.total_cmp(&b.num).then_with(|| a.line.cmp(&b.line))
        } else if numeric {
            a.num.total_cmp(&b.num).then_with(|| {
                if ignore_case {
                    ka.to_ascii_lowercase().cmp(&kb.to_ascii_lowercase())
                } else {
                    ka.cmp(kb)
                }
            })
        } else if ignore_case {
            ka.to_ascii_lowercase().cmp(&kb.to_ascii_lowercase())
        } else {
            ka.cmp(kb)
        };
        if reverse { ord.reverse() } else { ord }
    });

    if unique {
        items.dedup_by(|a, b| {
            if human || numeric {
                a.num == b.num
            } else if ignore_case {
                a.line[a.key_start..a.key_end].eq_ignore_ascii_case(&b.line[b.key_start..b.key_end])
            } else {
                a.line[a.key_start..a.key_end] == b.line[b.key_start..b.key_end]
            }
        });
    }

    if !items.is_empty() {
        let mut out = items.iter().map(|item| item.line.as_str()).collect::<Vec<_>>().join("\n");
        out.push('\n');
        let _ = stdout.write_all(out.as_bytes());
    }
    0
}

// ============================================================================
// Built-in: `uniq`
// ============================================================================

struct UniqCommand {
    ctx: ExecCtx,
}

impl ShellCommand for UniqCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_uniq_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn run_uniq_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut show_count = false;
    let mut only_dups = false;
    let mut only_unique = false;
    let mut ignore_case = false;
    let mut files = Vec::new();
    let mut after_dashdash = false;

    for arg in args {
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            continue;
        }
        if !after_dashdash && arg.starts_with('-') && arg.len() > 1 {
            for ch in arg[1..].chars() {
                match ch {
                    'c' => show_count = true,
                    'd' => only_dups = true,
                    'u' => only_unique = true,
                    'i' => ignore_case = true,
                    other => {
                        let _ = stderr.write_line(&format!("uniq: unsupported flag '-{other}'"));
                        return 2;
                    }
                }
            }
        } else {
            files.push(arg.clone());
        }
    }

    let input_files: Vec<String> = files.into_iter().take(1).collect();
    let lines = match read_text_inputs(&input_files, cwd, ctx, &stdin, "uniq", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };

    let mut groups: Vec<(String, usize)> = Vec::new();
    for line in lines {
        let same = groups.last().is_some_and(|(prev, _)| {
            if ignore_case {
                prev.eq_ignore_ascii_case(&line)
            } else {
                prev == &line
            }
        });
        if same {
            if let Some(last) = groups.last_mut() {
                last.1 += 1;
            }
        } else {
            groups.push((line, 1));
        }
    }

    let mut out = String::new();
    for (line, count) in groups {
        if only_dups && count < 2 {
            continue;
        }
        if only_unique && count > 1 {
            continue;
        }
        if show_count {
            out.push_str(&format!("{count:>7} {line}\n"));
        } else {
            out.push_str(&format!("{line}\n"));
        }
    }
    if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    0
}

// ============================================================================
// Built-in: `sed` (line/range print, deletion, regex s/// substitution)
// ============================================================================

struct SedCommand {
    ctx: ExecCtx,
}

impl ShellCommand for SedCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_sed_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

#[derive(Clone)]
enum SedAddr {
    All,
    Line(usize),
    Last,
    Range(usize, Option<usize>), // None end = $
    Regex(grep_regex::RegexMatcher),
}

impl SedAddr {
    fn matches(&self, lnum: usize, total_lines: usize, line: &str) -> bool {
        use grep_matcher::Matcher;
        match self {
            Self::All => true,
            Self::Line(n) => lnum == *n,
            Self::Last => lnum == total_lines,
            Self::Range(start, end) => lnum >= *start && end.map(|e| lnum <= e).unwrap_or(true),
            Self::Regex(m) => m.is_match(line.as_bytes()).unwrap_or(false),
        }
    }
}

enum SedAction {
    Print,
    Delete,
    Sub {
        matcher: grep_regex::RegexMatcher,
        repl: String,
        global: bool,
        print_on_match: bool,
    },
}

struct SedRule {
    addr: SedAddr,
    action: SedAction,
}

fn parse_sed_addr_prefix(s: &str) -> Result<(SedAddr, &str), String> {
    let trimmed = s.trim_start();
    if trimmed.is_empty() {
        return Err("empty sed command".to_string());
    }
    if let Some(rest_after_slash) = trimmed.strip_prefix('/') {
        let mut pat = String::new();
        let mut chars = rest_after_slash.char_indices();
        let mut end_idx = None;
        while let Some((idx, ch)) = chars.next() {
            if ch == '\\' {
                if let Some((_, next_ch)) = chars.next() {
                    if next_ch != '/' {
                        pat.push('\\');
                    }
                    pat.push(next_ch);
                }
            } else if ch == '/' {
                end_idx = Some(idx + 1);
                break;
            } else {
                pat.push(ch);
            }
        }
        let end = end_idx.ok_or("sed: unterminated regex address")?;
        let matcher = RegexMatcherBuilder::new()
            .build(&pat)
            .map_err(|e| format!("sed: invalid address regex '{pat}': {e}"))?;
        return Ok((SedAddr::Regex(matcher), rest_after_slash[end..].trim_start()));
    }

    if let Some(rest) = trimmed.strip_prefix('$') {
        return Ok((SedAddr::Last, rest.trim_start()));
    }

    let num_end = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    if num_end == 0 {
        return Ok((SedAddr::All, trimmed));
    }
    let start_n: usize = trimmed[..num_end]
        .parse()
        .map_err(|_| "sed: invalid line number".to_string())?;
    let rest = trimmed[num_end..].trim_start();
    if let Some(after_comma) = rest.strip_prefix(',') {
        let after_comma = after_comma.trim_start();
        if let Some(rem) = after_comma.strip_prefix('$') {
            return Ok((SedAddr::Range(start_n, None), rem.trim_start()));
        }
        let end_digits = after_comma
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(after_comma.len());
        if end_digits == 0 {
            return Err("sed: invalid range end".to_string());
        }
        let end_n: usize = after_comma[..end_digits]
            .parse()
            .map_err(|_| "sed: invalid range end".to_string())?;
        return Ok((
            SedAddr::Range(start_n, Some(end_n)),
            after_comma[end_digits..].trim_start(),
        ));
    }
    Ok((SedAddr::Line(start_n), rest))
}

fn parse_delimited_part(s: &str, delim: char) -> Result<(String, &str), String> {
    let mut out = String::new();
    let mut chars = s.char_indices();
    while let Some((idx, ch)) = chars.next() {
        if ch == '\\' {
            if let Some((_, next_ch)) = chars.next() {
                if next_ch == delim {
                    out.push(delim);
                } else {
                    out.push('\\');
                    out.push(next_ch);
                }
            } else {
                out.push('\\');
            }
        } else if ch == delim {
            return Ok((out, &s[idx + ch.len_utf8()..]));
        } else {
            out.push(ch);
        }
    }
    Err(format!("sed: unterminated '{delim}' delimiter"))
}

fn bre_to_ere_parens(pat: &str) -> String {
    let mut out = String::with_capacity(pat.len());
    let mut chars = pat.chars().peekable();
    let mut in_class = false;
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some(esc @ ('(' | ')' | '{' | '}' | '+' | '?' | '|')) if !in_class => out.push(esc),
                Some(next) => {
                    out.push('\\');
                    out.push(next);
                }
                None => out.push('\\'),
            }
        } else if ch == '[' && !in_class {
            in_class = true;
            out.push(ch);
        } else if ch == ']' && in_class {
            in_class = false;
            out.push(ch);
        } else if matches!(ch, '(' | ')' | '{' | '}' | '+' | '?' | '|') && !in_class {
            out.push('\\');
            out.push(ch);
        } else {
            out.push(ch);
        }
    }
    out
}

fn parse_sed_script(script: &str, extended: bool) -> Result<Vec<SedRule>, String> {
    let mut rules = Vec::new();
    // Split on ';' only outside s/// expressions? Simple approach: iterate char-by-char
    // or parse commands sequentially, consuming optional ';' separators between rules.
    let mut rem = script.trim();
    while !rem.is_empty() {
        rem = rem.trim_start_matches([';', ' ', '\t', '\r', '\n']);
        if rem.is_empty() {
            break;
        }
        let (addr, cmd_rest) = parse_sed_addr_prefix(rem)?;
        let Some(first) = cmd_rest.chars().next() else {
            return Err("sed: missing command after address".to_string());
        };
        match first {
            'p' => {
                rules.push(SedRule {
                    addr,
                    action: SedAction::Print,
                });
                rem = &cmd_rest[1..];
            }
            'd' => {
                rules.push(SedRule {
                    addr,
                    action: SedAction::Delete,
                });
                rem = &cmd_rest[1..];
            }
            's' => {
                let after_s = &cmd_rest[1..];
                let delim = after_s
                    .chars()
                    .next()
                    .ok_or("sed: missing delimiter after 's'")?;
                let after_d1 = &after_s[delim.len_utf8()..];
                let (pat, after_pat) = parse_delimited_part(after_d1, delim)?;
                let (repl, after_repl) = parse_delimited_part(after_pat, delim)?;
                let flag_end = after_repl
                    .find(|c: char| !c.is_ascii_alphabetic())
                    .unwrap_or(after_repl.len());
                let flags = &after_repl[..flag_end];
                let mut global = false;
                let mut case_insensitive = false;
                let mut print_on_match = false;
                for f in flags.chars() {
                    match f {
                        'g' => global = true,
                        'i' | 'I' => case_insensitive = true,
                        'p' => print_on_match = true,
                        other => return Err(format!("sed: unsupported s-flag '{other}'")),
                    }
                }
                let regex_pat = if extended {
                    pat.clone()
                } else {
                    bre_to_ere_parens(&pat)
                };
                let matcher = RegexMatcherBuilder::new()
                    .case_insensitive(case_insensitive)
                    .build(&regex_pat)
                    .map_err(|e| format!("sed: invalid pattern '{pat}': {e}"))?;
                rules.push(SedRule {
                    addr,
                    action: SedAction::Sub {
                        matcher,
                        repl,
                        global,
                        print_on_match,
                    },
                });
                rem = &after_repl[flag_end..];
            }
            other => return Err(format!("sed: unsupported command '{other}'")),
        }
    }
    Ok(rules)
}

fn expand_sed_replacement(repl: &str, bytes: &[u8], caps: &impl Captures) -> String {
    let mut out = String::with_capacity(repl.len());
    let mut chars = repl.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '&' {
            if let Some(m) = caps.get(0) {
                out.push_str(&String::from_utf8_lossy(&bytes[m.start()..m.end()]));
            }
        } else if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('&') => out.push('&'),
                Some('\\') => out.push('\\'),
                Some(d) if d.is_ascii_digit() => {
                    let idx = (d as u8 - b'0') as usize;
                    if let Some(m) = caps.get(idx) {
                        out.push_str(&String::from_utf8_lossy(&bytes[m.start()..m.end()]));
                    }
                }
                Some(other) => out.push(other),
                None => out.push('\\'),
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn apply_sed_sub(
    line: &str,
    matcher: &grep_regex::RegexMatcher,
    repl: &str,
    global: bool,
) -> (String, bool) {
    let Ok(mut caps) = matcher.new_captures() else {
        return (line.to_string(), false);
    };
    let mut out = Vec::with_capacity(line.len());
    let mut last_end = 0usize;
    let mut matched = false;
    let bytes = line.as_bytes();

    let _ = matcher.captures_iter(bytes, &mut caps, |c| {
        let Some(full) = c.get(0) else {
            return false;
        };
        if full.start() < last_end || full.end() > bytes.len() {
            return false;
        }
        matched = true;
        out.extend_from_slice(&bytes[last_end..full.start()]);
        out.extend_from_slice(expand_sed_replacement(repl, bytes, c).as_bytes());
        last_end = full.end();
        global
    });

    if !matched {
        return (line.to_string(), false);
    }
    out.extend_from_slice(&bytes[last_end..]);
    (String::from_utf8_lossy(&out).into_owned(), true)
}

fn run_sed_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut suppress_default = false;
    let mut extended = false;
    let mut in_place: Option<String> = None;
    let mut scripts = Vec::new();
    let mut files = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash {
            match arg.as_str() {
                "-n" | "--quiet" | "--silent" => suppress_default = true,
                "-E" | "-r" => extended = true,
                "-i" | "--in-place" => in_place = Some(String::new()),
                s if s.starts_with("--in-place=") => in_place = Some(s[11..].to_string()),
                s if s.starts_with("-i") && s.len() > 2 => in_place = Some(s[2..].to_string()),
                "-e" => {
                    i += 1;
                    let Some(s) = args.get(i) else {
                        let _ = stderr.write_line("sed: -e requires an expression");
                        return 2;
                    };
                    scripts.push(s.clone());
                }
                s if s.starts_with('-') && s.len() > 1 => {
                    let _ = stderr.write_line(&format!("sed: unsupported flag '{s}'"));
                    return 2;
                }
                _ => {
                    if scripts.is_empty() {
                        scripts.push(arg.clone());
                    } else {
                        files.push(arg.clone());
                    }
                }
            }
        } else if scripts.is_empty() {
            scripts.push(arg.clone());
        } else {
            files.push(arg.clone());
        }
        i += 1;
    }

    if scripts.is_empty() {
        let _ = stderr.write_line("sed: missing script");
        return 2;
    }

    let mut rules = Vec::new();
    for sc in &scripts {
        match parse_sed_script(sc, extended) {
            Ok(mut r) => rules.append(&mut r),
            Err(e) => {
                let _ = stderr.write_line(&e);
                return 2;
            }
        }
    }

    let apply_lines = |lines: Vec<String>| -> String {
        let total = lines.len();
        let mut out = String::new();
        for (idx, raw_line) in lines.into_iter().enumerate() {
            let lnum = idx + 1;
            let mut line = raw_line;
            let mut deleted = false;
            for rule in &rules {
                if !rule.addr.matches(lnum, total, &line) {
                    continue;
                }
                match &rule.action {
                    SedAction::Print => {
                        out.push_str(&line);
                        out.push('\n');
                    }
                    SedAction::Delete => {
                        deleted = true;
                        break;
                    }
                    SedAction::Sub { matcher, repl, global, print_on_match } => {
                        let (new_line, changed) = apply_sed_sub(&line, matcher, repl, *global);
                        line = new_line;
                        if changed && *print_on_match {
                            out.push_str(&line);
                            out.push('\n');
                        }
                    }
                }
            }
            if !deleted && !suppress_default {
                out.push_str(&line);
                out.push('\n');
            }
        }
        out
    };

    if let Some(backup_ext) = in_place {
        if files.is_empty() {
            let _ = stderr.write_line("sed: -i requires at least one file");
            return 2;
        }
        let mut code = 0;
        for f in &files {
            let clean = match ctx.resolve_path(cwd, f, PathAccess::Write) {
                Ok(c) => c,
                Err(msg) => {
                    let _ = stderr.write_line(&msg);
                    code = 1;
                    continue;
                }
            };
            match fs::read_to_string(&clean) {
                Ok(raw) => {
                    if !backup_ext.is_empty() {
                        let mut bak_os = clean.as_os_str().to_os_string();
                        bak_os.push(&backup_ext);
                        let bak_cand = PathBuf::from(bak_os);
                        let bak_path = match ctx.root {
                            Some(ref r) => match check_path_within_root_access(r, &bak_cand, PathAccess::Write) {
                                Ok(b) => b,
                                Err(msg) => {
                                    let _ = stderr.write_line(&msg);
                                    code = 1;
                                    continue;
                                }
                            },
                            None => bak_cand,
                        };
                        if let Err(e) = fs::write(&bak_path, raw.as_bytes()) {
                            let _ = stderr.write_line(&format!("sed: {f}{backup_ext}: {e}"));
                            code = 2;
                            continue;
                        }
                        workspace_cache::global().invalidate_file_mutation(&bak_path, true);
                    }
                    let lines: Vec<String> = raw.lines().map(|l| l.to_string()).collect();
                    let updated = apply_lines(lines);
                    if let Err(e) = fs::write(&clean, updated.as_bytes()) {
                        let _ = stderr.write_line(&format!("sed: {f}: {e}"));
                        code = 2;
                    } else {
                        workspace_cache::global().invalidate_file_mutation(&clean, false);
                    }
                }
                Err(e) => {
                    let _ = stderr.write_line(&format!("sed: {f}: {e}"));
                    code = 2;
                }
            }
        }
        return code;
    }

    let lines = match read_text_inputs(&files, cwd, ctx, &stdin, "sed", stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };

    let out = apply_lines(lines);
    if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    0
}

// ============================================================================
// Built-in: `diff` (Myers linear-space unified diff)
// ============================================================================

struct DiffCommand {
    ctx: ExecCtx,
}

impl ShellCommand for DiffCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_diff_sync(&args, &cwd, &ctx, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn format_unified_hunks(a: &[String], b: &[String], ops: &[DiffOp], ctx: usize) -> String {
    let ctx = ctx.min(100_000);
    let change_indices: Vec<usize> = ops
        .iter()
        .enumerate()
        .filter_map(|(idx, op)| (!matches!(op, DiffOp::Equal(_, _))).then_some(idx))
        .collect();
    if change_indices.is_empty() {
        return String::new();
    }

    let mut groups: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(ctx);
        let end = idx.saturating_add(ctx).saturating_add(1).min(ops.len());
        if let Some(last) = groups.last_mut() {
            if start <= last.1 {
                last.1 = end;
                continue;
            }
        }
        groups.push((start, end));
    }

    let mut out = String::new();
    for (g_start, g_end) in groups {
        let mut a_before = 0usize;
        let mut b_before = 0usize;
        for op in &ops[..g_start] {
            match *op {
                DiffOp::Equal(_, _) => {
                    a_before += 1;
                    b_before += 1;
                }
                DiffOp::Delete(_) => a_before += 1,
                DiffOp::Insert(_) => b_before += 1,
            }
        }

        let slice = &ops[g_start..g_end];
        let mut a_start = None;
        let mut b_start = None;
        let mut a_count = 0usize;
        let mut b_count = 0usize;
        for op in slice {
            match *op {
                DiffOp::Equal(ai, bi) => {
                    if a_start.is_none() {
                        a_start = Some(ai + 1);
                    }
                    if b_start.is_none() {
                        b_start = Some(bi + 1);
                    }
                    a_count += 1;
                    b_count += 1;
                }
                DiffOp::Delete(ai) => {
                    if a_start.is_none() {
                        a_start = Some(ai + 1);
                    }
                    a_count += 1;
                }
                DiffOp::Insert(bi) => {
                    if b_start.is_none() {
                        b_start = Some(bi + 1);
                    }
                    b_count += 1;
                }
            }
        }
        let sa = if a_count == 0 {
            a_before
        } else {
            a_start.unwrap_or(a_before + 1)
        };
        let sb = if b_count == 0 {
            b_before
        } else {
            b_start.unwrap_or(b_before + 1)
        };
        out.push_str(&format!("@@ -{sa},{a_count} +{sb},{b_count} @@\n"));
        for op in slice {
            match *op {
                DiffOp::Equal(ai, _) => out.push_str(&format!(" {}\n", a[ai])),
                DiffOp::Delete(ai) => out.push_str(&format!("-{}\n", a[ai])),
                DiffOp::Insert(bi) => out.push_str(&format!("+{}\n", b[bi])),
            }
        }
    }
    out
}

fn run_diff_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut context_lines = 3usize;
    let mut brief = false;
    let mut ignore_case = false;
    let mut ignore_ws = false;
    let mut files = Vec::new();
    let mut after_dashdash = false;
    let mut i = 0;

    while i < args.len() {
        let arg = &args[i];
        if !after_dashdash && arg == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash {
            match arg.as_str() {
                "-u" | "--unified" | "-N" => {}
                "-q" | "--brief" => brief = true,
                "-i" => ignore_case = true,
                "-b" | "-w" => ignore_ws = true,
                "-U" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        let _ = stderr.write_line("diff: -U requires a number");
                        return 2;
                    };
                    match v.parse::<usize>() {
                        Ok(n) => context_lines = n,
                        Err(_) => {
                            let _ = stderr.write_line(&format!("diff: invalid context '{v}'"));
                            return 2;
                        }
                    }
                }
                s if s.starts_with("-U") && s.len() > 2 => match s[2..].parse::<usize>() {
                    Ok(n) => context_lines = n,
                    Err(_) => {
                        let _ = stderr.write_line(&format!("diff: invalid context '{s}'"));
                        return 2;
                    }
                },
                s if s.starts_with('-') && s.len() > 1 => {
                    let _ = stderr.write_line(&format!("diff: unsupported flag '{s}'"));
                    return 2;
                }
                _ => files.push(arg.clone()),
            }
        } else {
            files.push(arg.clone());
        }
        i += 1;
    }

    if files.len() != 2 {
        let _ = stderr.write_line("diff: expected 2 file arguments (usage: diff [-u] <file1> <file2>)");
        return 2;
    }

    let read_lines = |p: &str, stderr: &mut ShellPipeWriter| -> Result<Vec<String>, i32> {
        let full = match ctx.resolve_path(cwd, p, PathAccess::Read) {
            Ok(resolved) => resolved,
            Err(msg) => {
                let _ = stderr.write_line(&msg);
                return Err(1);
            }
        };
        match workspace_cache::global().read_file_verified(&full) {
            Ok(b) => Ok(String::from_utf8_lossy(&b).lines().map(|l| l.to_string()).collect()),
            Err(e) => {
                let _ = stderr.write_line(&format!("diff: {p}: {e}"));
                Err(2)
            }
        }
    };

    let a_lines = match read_lines(&files[0], stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };
    let b_lines = match read_lines(&files[1], stderr) {
        Ok(l) => l,
        Err(c) => return c,
    };

    let ops = diff::compute_diff_ops(&a_lines, &b_lines, ignore_case, ignore_ws);
    let differs = ops.iter().any(|op| !matches!(op, DiffOp::Equal(_, _)));
    if !differs {
        return 0;
    }

    if brief {
        let _ = stdout.write_line(&format!("Files {} and {} differ", files[0], files[1]));
        return 1;
    }

    let mut out = format!("--- {}\n+++ {}\n", files[0], files[1]);
    out.push_str(&format_unified_hunks(&a_lines, &b_lines, &ops, context_lines));
    let _ = stdout.write_all(out.as_bytes());
    1
}

fn run_with_captured_pipes<F>(f: F) -> (i32, String, String)
where
    F: FnOnce(ShellPipeReader, &mut ShellPipeWriter, &mut ShellPipeWriter) -> i32,
{
    let stdin = match File::open("NUL") {
        Ok(f) => ShellPipeReader::from_std(f),
        Err(_) => {
            let (r, w) = pipe();
            drop(w);
            r
        }
    };
    let (out_r, mut out_w) = pipe();
    let (err_r, mut err_w) = pipe();

    std::thread::scope(|s| {
        let t_out = s.spawn(move || {
            let mut v = Vec::new();
            let _ = out_r.pipe_to(&mut v);
            v
        });
        let t_err = s.spawn(move || {
            let mut v = Vec::new();
            let _ = err_r.pipe_to(&mut v);
            v
        });
        let code = f(stdin, &mut out_w, &mut err_w);
        drop(out_w);
        drop(err_w);
        let out_bytes = t_out.join().unwrap_or_default();
        let err_bytes = t_err.join().unwrap_or_default();
        (
            code,
            String::from_utf8_lossy(&out_bytes).into_owned(),
            String::from_utf8_lossy(&err_bytes).into_owned(),
        )
    })
}

/// Shared subcommand dispatcher for `xargs`, `env`, and `find -exec` (direct zero-injection fast path).
pub(crate) fn dispatch_subcommand(
    cmd_name: &str,
    args: &[String],
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    ctx: &ExecCtx,
) -> (i32, String, String, bool) {
    let lower = cmd_name.to_ascii_lowercase();
    match lower.as_str() {
        "echo" => {
            let mut s = args.join(" ");
            s.push('\n');
            return (0, s, String::new(), false);
        }
        "true" | ":" => return (0, String::new(), String::new(), false),
        "false" => return (1, String::new(), String::new(), false),
        "pwd" => {
            return (0, format!("{}\n", cwd.display()), String::new(), false);
        }
        "wc" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                run_wc_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "rg" | "grep" => {
            // This dispatcher has no input stream. Search already returns owned output,
            // so no OS pipes, reader threads or intermediate byte copies are needed.
            let res = run_search_sync(lower == "rg", args, cwd, None, Some(env), ctx);
            let used_ext = ctx.stats.used_external.load(Ordering::Relaxed);
            return match res {
                Ok((code, out, err)) => (code, out, err, used_ext),
                Err((code, err)) => (code, String::new(), format!("{err}\n"), used_ext),
            };
        }
        "fd" => {
            let res = run_fd_sync(args, cwd, Some(env), ctx);
            let used_ext = ctx.stats.used_external.load(Ordering::Relaxed);
            return match res {
                Ok((code, out, err)) => (code, out, err, used_ext),
                Err(e) => (
                    if e.starts_with("[blocked by --root") { 1 } else { 2 },
                    String::new(),
                    format!("fd: {e}\n"),
                    used_ext,
                ),
            };
        }
        "ls" => {
            return match run_ls_sync(args, cwd, ctx) {
                Ok((code, out, err)) => (code, out, err, false),
                Err(e) => (
                    if e.starts_with("[blocked by --root") { 1 } else { 2 },
                    String::new(),
                    format!("ls: {e}\n"),
                    false,
                ),
            };
        }
        "cat" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                run_cat_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "head" | "tail" => {
            let is_head = lower == "head";
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                run_head_or_tail_sync(is_head, args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "sort" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                run_sort_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "uniq" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                run_uniq_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "sed" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                run_sed_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "diff" => {
            let (c, o, e) = run_with_captured_pipes(|_stdin, stdout, stderr| {
                run_diff_sync(args, cwd, ctx, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "mkdir" => {
            let (c, o, e) = run_mkdir_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "rm" => {
            let (c, o, e) = run_rm_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "cp" => {
            let (c, o, e) = run_cp_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "mv" => {
            let (c, o, e) = run_mv_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "outline" => {
            let (c, o, e) = crate::builtins_code::run_outline_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "slice" => {
            let (c, o, e) = crate::builtins_code::run_slice_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "jq" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_code::run_jq_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "iconv" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::encoding::run_iconv_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "cut" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_cut_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "tr" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_tr_sync(args, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "tee" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_tee_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "nl" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_nl_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "stat" => {
            let (c, o, e) = crate::builtins_text::run_stat_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "du" => {
            let (c, o, e) = crate::builtins_text::run_du_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "basename" => {
            let (c, o, e) = crate::builtins_text::run_path_util_sync(PathUtilKind::Basename, args, cwd, ctx);
            return (c, o, e, false);
        }
        "dirname" => {
            let (c, o, e) = crate::builtins_text::run_path_util_sync(PathUtilKind::Dirname, args, cwd, ctx);
            return (c, o, e, false);
        }
        "realpath" => {
            let (c, o, e) = crate::builtins_text::run_path_util_sync(PathUtilKind::Realpath, args, cwd, ctx);
            return (c, o, e, false);
        }
        "touch" => {
            let (c, o, e) = crate::builtins_text::run_touch_sync(args, cwd, ctx);
            return (c, o, e, false);
        }
        "printf" => {
            let (c, o, e) = crate::builtins_text::run_printf_sync(args);
            return (c, o, e, false);
        }
        "which" => {
            let (c, o, e) = crate::builtins_text::run_which_sync(args, cwd, env);
            return (c, o, e, false);
        }
        "date" => {
            let (c, o, e) = crate::builtins_text::run_date_sync(args);
            return (c, o, e, false);
        }
        "fold" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_fold_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "compact" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_compact_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "awk" => {
            let (c, o, e) = run_with_captured_pipes(|stdin, stdout, stderr| {
                crate::builtins_text::run_awk_sync(args, cwd, ctx, stdin, stdout, stderr)
            });
            return (c, o, e, false);
        }
        "env" => {
            let (c, o, e) = run_with_captured_pipes(|_stdin, stdout, stderr| {
                crate::builtins_text::run_env_sync(args, cwd, env, ctx, stdout, stderr)
            });
            return (c, o, e, false);
        }
        _ => {}
    }

    let exe = match runner_win::resolve_executable(OsStr::new(cmd_name), cwd, env) {
        Ok(p) => p,
        Err(msg) => {
            return (
                if msg.contains("command not found") { 127 } else { 1 },
                String::new(),
                format!("{msg}\n"),
                true,
            )
        }
    };
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    match runner_win::run_external::<std::io::Empty>(
        &exe,
        &os_args,
        cwd,
        env,
        None,
        None,
        &ctx.stats.abort_flag,
        ctx.abort_event.as_deref(),
    ) {
        Ok(ext) => {
            // The native runner owns process isolation, pipe draining and cleanup on
            // both execution paths. Include its cleanup result in the caller's report.
            ctx.stats.reaped_helpers.fetch_add(ext.reaped_helpers, Ordering::Relaxed);
            if ext.timed_out {
                ctx.stats.timed_out.store(true, Ordering::Relaxed);
            }
            (
                ext.exit_code,
                crate::encoding::decode_console_bytes(&ext.stdout).into_owned(),
                crate::encoding::decode_console_bytes(&ext.stderr).into_owned(),
                true,
            )
        }
        Err(msg) => (1, String::new(), format!("{msg}\n"), true),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preprocess_double_quoted_spaces_and_special_dirs() {
        assert_eq!(
            preprocess_command(r#"ls "C:\Profiles\Jane Doe\.cargo\bin\fastsh.exe""#),
            r#"ls "C:/Profiles/Jane Doe/.cargo/bin/fastsh.exe""#
        );
        assert_eq!(
            preprocess_command(r#"cat "C:\Program Files (x86)\Foo\$bar\baz.txt""#),
            r#"cat "C:/Program Files (x86)/Foo/$bar/baz.txt""#
        );
    }

    #[test]
    fn preprocess_preserves_flags_and_quotes() {
        assert_eq!(preprocess_command("cmd /c echo ok"), "cmd /c echo ok");
        assert_eq!(
            preprocess_command("/f/work/repos/fastsh"),
            "F:/work/repos/fastsh"
        );
        assert_eq!(
            preprocess_command(r#"echo "it's F:\a\b""#),
            r#"echo "it's F:/a/b""#
        );
        assert_eq!(
            preprocess_command(r#"echo 'C:\keep\single\quotes'"#),
            r#"echo 'C:\keep\single\quotes'"#
        );
    }

    #[test]
    fn root_fence_allows_inside_and_blocks_escapes() {
        let base = std::env::temp_dir().join(format!("fastsh_root_unit_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("repo");
        let sibling = base.join("repo2");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::create_dir_all(&sibling).unwrap();

        let clean_root = canonicalize_clean(&root).unwrap();
        assert!(check_path_within_root(&clean_root, &clean_root.join("sub\\new.txt")).is_ok());
        assert!(check_path_within_root(&clean_root, &clean_root.join("sub\\..\\ok.txt")).is_ok());
        assert!(check_path_within_root(&clean_root, &clean_root.join("..\\repo2\\secret.txt")).is_err());
        assert!(check_path_within_root(&clean_root, &sibling).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn root_fence_blocks_mutating_builtins_and_cwd_escape() {
        let base = std::env::temp_dir().join(format!("fastsh_root_async_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let root = base.join("sandbox");
        let outside = base.join("outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let out_cwd = run_command_with_root("pwd", Some(&outside.to_string_lossy()), None, Some(&root))
            .await
            .unwrap();
        assert_eq!(out_cwd.exit_code, 1);
        assert!(out_cwd.stderr.contains("blocked by --root"));

        let out_mkdir = run_command_with_root("mkdir ../escape_dir", None, None, Some(&root))
            .await
            .unwrap();
        assert_eq!(out_mkdir.exit_code, 1);
        assert!(out_mkdir.stderr.contains("blocked by --root"));
        assert!(!base.join("escape_dir").exists());

        let out_cd = run_command_with_root("cd .. && pwd", None, None, Some(&root))
            .await
            .unwrap();
        assert_eq!(out_cd.exit_code, 1);
        assert!(out_cd.stderr.contains("blocked by --root"));

        let out_fetch = run_command_with_root(
            "fetch https://example.com -o ../escaped.bin",
            None,
            None,
            Some(&root),
        )
        .await
        .unwrap();
        assert_eq!(out_fetch.exit_code, 1);
        assert!(out_fetch.stderr.contains("blocked by --root"));

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn glue_builtins_sort_uniq_sed_diff_work() {
        let base = std::env::temp_dir().join(format!("fastsh_glue_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        fs::write(base.join("nums.txt"), "10\n2\n1\n2\n").unwrap();
        let res_sort = run_command(
            "cat nums.txt | sort -rn -u",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res_sort.exit_code, 0);
        assert_eq!(res_sort.stdout.lines().collect::<Vec<_>>(), vec!["10", "2", "1"]);

        fs::write(base.join("dups.txt"), "a\na\nb\nc\nc\n").unwrap();
        let res_uniq = run_command(
            "cat dups.txt | uniq -d",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res_uniq.stdout.trim(), "a\nc");

        fs::write(base.join("lines.txt"), "one\ntwo\nthree\nfour\n").unwrap();
        let res_sed1 = run_command(
            "cat lines.txt | sed -n '2,3p'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res_sed1.stdout.trim(), "two\nthree");

        fs::write(base.join("foo.txt"), "foo 123\nfoo 456\n").unwrap();
        let res_sed2 = run_command(
            "cat foo.txt | sed 's|foo \\([0-9]*\\)|bar:\\1|g'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res_sed2.stdout.trim(), "bar:123\nbar:456");

        let res_sed2_ext = run_command(
            "cat foo.txt | sed -E 's|foo ([0-9]*)|baz:\\1|g'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res_sed2_ext.stdout.trim(), "baz:123\nbaz:456");

        fs::write(base.join("del.txt"), "keep\ndrop\nkeep2\n").unwrap();
        let res_sed3 = run_command(
            "cat del.txt | sed '2d'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res_sed3.stdout.trim(), "keep\nkeep2");

        fs::write(base.join("a.txt"), "alpha\nbeta\ngamma\n").unwrap();
        fs::write(base.join("b.txt"), "alpha\nBETA2\ngamma\n").unwrap();
        let res_diff_same = run_command("diff -u a.txt a.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(res_diff_same.exit_code, 0);
        assert!(res_diff_same.stdout.is_empty());

        let res_diff_chg = run_command("diff -u a.txt b.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(res_diff_chg.exit_code, 1);
        assert!(res_diff_chg.stdout.contains("-beta"));
        assert!(res_diff_chg.stdout.contains("+BETA2"));

        let res_diff_miss = run_command("diff a.txt missing.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(res_diff_miss.exit_code, 2);

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn piped_rg_counts_gitignore_without_git_and_devnull_work() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_rg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("ignored_dir")).unwrap();
        fs::write(base.join(".gitignore"), "ignored_dir/\n").unwrap();
        fs::write(base.join("src/a.rs"), "pub fn alpha() {}\nfn beta() {}\n").unwrap();
        fs::write(base.join("ignored_dir/b.rs"), "pub fn alpha() {}\n").unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        // Piped rg without -n previously returned empty exit 1 due to line_number(false) panic guard
        let piped = run_command("cat src/a.rs | rg alpha", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(piped.exit_code, 0);
        assert_eq!(piped.stdout.trim(), "pub fn alpha() {}");

        // rg -N in files works too
        let no_lnum = run_command("rg -N beta src/a.rs", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(no_lnum.exit_code, 0);
        assert_eq!(no_lnum.stdout.trim(), "fn beta() {}");

        // rg -o returns only matching text
        let only = run_command("rg -o \"fn [a-z]+\" src/a.rs", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(only.exit_code, 0);
        assert!(only.stdout.contains("fn alpha"));
        assert!(!only.stdout.contains("()"));

        // rg --counts scans once for multiple patterns and honors .gitignore without .git
        let counts = run_command("rg --counts -F -e \"fn alpha\" -e \"fn beta\" .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(counts.exit_code, 0);
        assert!(counts.stdout.contains("fn alpha\t1"));
        assert!(counts.stdout.contains("fn beta\t1"));

        // fd honors .gitignore even without .git
        let fd_res = run_command("fd -t f .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert!(fd_res.stdout.contains("src/a.rs"));
        assert!(!fd_res.stdout.contains("ignored_dir/b.rs"));

        // /dev/null normalization
        let null_res = run_command("echo secret > /dev/null && echo ok", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(null_res.exit_code, 0);
        assert_eq!(null_res.stdout.trim(), "ok");

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn new_builtins_cut_tr_xargs_awk_jq_outline_slice_sed_sort_work() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_bi_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("app.log"),
            "ip=1.1.1.1 status=500 path=/a\nip=2.2.2.2 status=200 path=/b\nip=1.1.1.1 status=500 path=/a\n",
        )
        .unwrap();
        fs::write(
            base.join("data.json"),
            r#"[{"name":"a","n":10},{"name":"b","n":50}]"#,
        )
        .unwrap();
        fs::write(
            base.join("code.rs"),
            "pub struct Foo {\n    x: i32,\n}\npub fn run_it() -> i32 {\n    42\n}\n",
        )
        .unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        let cut_tr = run_command("echo a:B:c | cut -d: -f2 | tr A-Z a-z", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(cut_tr.stdout.trim(), "b");

        let xargs_res = run_command("fd -e rs . | xargs wc -l", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(xargs_res.exit_code, 0);
        assert!(xargs_res.stdout.contains("code.rs"));

        let awk_res = run_command(
            "awk '/status=500/ { c[$1]++ } END { for (k in c) print k, c[k] }' app.log",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_res.exit_code, 0);
        assert!(awk_res.stdout.contains("ip=1.1.1.1 2"));

        let jq_res = run_command("jq -r '.[] | select(.n > 20) | .name' data.json", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(jq_res.stdout.trim(), "b");

        let out_res = run_command("outline code.rs", Some(&cwd_str), None).await.unwrap();
        assert!(out_res.stdout.contains("code.rs:1: pub struct Foo"));
        assert!(out_res.stdout.contains("code.rs:4: pub fn run_it() -> i32"));

        let slice_res = run_command("slice code.rs:4-6", Some(&cwd_str), None).await.unwrap();
        assert!(slice_res.stdout.contains("4: pub fn run_it() -> i32"));
        assert!(slice_res.stdout.contains("5:     42"));

        let sed_i = run_command("sed -i 's/42/99/' code.rs && cat code.rs", Some(&cwd_str), None)
            .await
            .unwrap();
        assert!(sed_i.stdout.contains("99"));

        let sort_k = run_command("printf 'b 2\\na 10\\n' | sort -k 2 -n", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(sort_k.stdout.lines().collect::<Vec<_>>(), vec!["b 2", "a 10"]);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn batch_dag_after_and_fail_fast_work() {
        let jobs = vec![
            BatchJob {
                id: Some("step1".into()),
                cmd: "echo payload_42".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: Some("step2".into()),
                cmd: "echo got_$OUT_step1".into(),
                cwd: None,
                timeout_ms: None,
                after: vec!["step1".into()],
                after_any: vec![],
            },
            BatchJob {
                id: Some("failer".into()),
                cmd: "false".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: Some("skipped_dep".into()),
                cmd: "echo should_not_run".into(),
                cwd: None,
                timeout_ms: None,
                after: vec!["failer".into()],
                after_any: vec![],
            },
        ];
        let out = run_batch_with_opts(jobs, Some(4), None, false).await;
        assert_eq!(out.results[1].as_ref().unwrap().stdout.trim(), "got_payload_42");
        assert!(out.results[3].as_ref().unwrap_err().contains("skipped: dependency 'failer' failed"));
    }

    #[tokio::test]
    async fn awk_supports_c_style_for_and_nested_if_aggregation() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_awk_for_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(
            base.join("req.log"),
            "ts=1 status=500 ip=10.0.0.2 path=/checkout\n\
             ts=2 status=200 ip=10.0.0.1 path=/health\n\
             ts=3 ip=10.0.0.1 status=500 path=/orders\n\
             ts=4 path=/checkout status=500 ip=10.0.0.2\n",
        )
        .unwrap();
        let cwd_str = base.to_string_lossy().into_owned();
        let res = run_command(
            "awk '/status=500/ { t++; for (i=1; i<=NF; i++) { if ($i ~ /^ip=/) ips[substr($i,4)]++; else if ($i ~ /^path=/) paths[substr($i,6)]++ } } END { print \"total:\", t; for (k in ips) print \"ip\", k, ips[k]; for (k in paths) print \"path\", k, paths[k] }' req.log",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        let lines: Vec<&str> = res.stdout.lines().collect();
        assert_eq!(
            lines,
            vec![
                "total: 3",
                "ip 10.0.0.1 1",
                "ip 10.0.0.2 2",
                "path /checkout 2",
                "path /orders 1",
            ]
        );

        let while_res = run_command(
            "awk 'BEGIN { i=0; while (i<5) { i++; if (i==2) continue; if (i==4) break; s+=i } print s }'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(while_res.exit_code, 0);
        assert_eq!(while_res.stdout.trim(), "4");

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn rg_supports_dash_big_i_no_filename() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_rgi_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("a.log"), "status=500 ip=1.1.1.1\nstatus=200 ok\n").unwrap();
        fs::write(base.join("b.log"), "status=500 ip=2.2.2.2\n").unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        let res = run_command("rg -I -N 'status=500' a.log b.log", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0, "stderr: {}", res.stderr);
        let lines: Vec<&str> = res.stdout.lines().collect();
        assert_eq!(lines, vec!["status=500 ip=1.1.1.1", "status=500 ip=2.2.2.2"]);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn rg_and_fd_case_mode_flags_last_flag_wins() {
        for flag in ["--case-sensitive", "-s"] {
            let cmd = format!("echo Needle | rg -i {flag} '^needle$'");
            let result = run_command(&cmd, None, None).await.unwrap();
            assert_eq!(result.exit_code, 1, "{cmd}: {}", result.stderr);
            assert!(result.stdout.is_empty(), "{cmd}: {}", result.stdout);

            let cmd = format!("echo Needle | rg {flag} -i '^needle$'");
            let result = run_command(&cmd, None, None).await.unwrap();
            assert_eq!(result.exit_code, 0, "{cmd}: {}", result.stderr);
            assert_eq!(result.stdout.trim_end(), "Needle", "{cmd}");
        }

        for flag in ["-S", "--smart-case"] {
            let cmd = format!("echo needle | rg -i {flag} '^Needle$'");
            let res = run_command(&cmd, None, None).await.unwrap();
            assert_eq!(res.exit_code, 1, "{cmd}: {}", res.stderr);
            assert!(res.stdout.is_empty(), "{cmd}: {}", res.stdout);

            let cmd = format!("echo needle | rg {flag} -i '^Needle$'");
            let res = run_command(&cmd, None, None).await.unwrap();
            assert_eq!(res.exit_code, 0, "{cmd}: {}", res.stderr);
            assert_eq!(res.stdout.trim_end(), "needle", "{cmd}");
        }

        let r_counts = run_command("echo needle | rg --counts -i -S -F -e 'Needle'", None, None)
            .await
            .unwrap();
        assert_eq!(r_counts.exit_code, 1, "stderr: {}", r_counts.stderr);
        assert_eq!(r_counts.stdout, "Needle\t0\n");

        let base = std::env::temp_dir().join(format!("fastsh_fd_case_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        fs::write(base.join("needle.txt"), "").unwrap();
        fs::write(base.join("sub").join("Needle.txt"), "").unwrap();
        let cwd = base.to_string_lossy().into_owned();

        for flag in ["-s", "--case-sensitive"] {
            let cmd = format!("fd -i {flag} 'Needle'");
            let res = run_command(&cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(res.exit_code, 0, "{cmd}: {}", res.stderr);
            let lines: Vec<&str> = res.stdout.lines().collect();
            assert_eq!(lines.len(), 1, "{cmd}: {}", res.stdout);
            assert!(lines[0].ends_with("Needle.txt"), "{cmd}: {}", res.stdout);

            let cmd = format!("fd {flag} -i 'Needle'");
            let res = run_command(&cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(res.exit_code, 0, "{cmd}: {}", res.stderr);
            assert!(res.stdout.contains("Needle.txt") && res.stdout.contains("needle.txt"), "{cmd}: {}", res.stdout);
        }

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn literal_external_matches_shell_environment_arguments_and_streams() {
        let base = std::env::temp_dir().join(format!("fastsh_literal_ext_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let script = base.join("check args.cmd");
        // Exercise the batch wrapper's quoting, the job's PWD, both output streams and
        // a failing exit code. A timeout deliberately selects the full shell as oracle.
        fs::write(&script, b"@echo off\r\necho [%~1][%~2][%~3]\r\necho %PWD%\r\necho diagnostics 1>&2\r\nexit /b 7\r\n").unwrap();
        let cwd = base.to_string_lossy();
        let command = r#""./check args.cmd" "two words" "" "*.txt""#;
        let direct = run_command(command, Some(&cwd), None).await.unwrap();
        let shell = run_command(command, Some(&cwd), Some(10_000)).await.unwrap();
        assert_eq!(direct.exit_code, 7);
        assert_eq!(direct.exit_code, shell.exit_code);
        assert_eq!(direct.stdout, shell.stdout);
        assert!(direct.stdout.contains("[two words][][*.txt]"), "{}", direct.stdout);
        assert!(direct.stdout.to_lowercase().contains(&cwd.to_lowercase()));
        assert_eq!(direct.stderr, shell.stderr);
        assert!(direct.stderr.contains("diagnostics"));
        assert!(direct.used_external && !direct.used_builtin && !direct.timed_out);
        fs::remove_file(script).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[tokio::test]
    async fn explicit_file_search_preserves_filters_prefixes_and_fresh_contents() {
        let base = std::env::temp_dir().join(format!("fastsh_explicit_file_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("sample.txt");
        let cwd = base.to_string_lossy();
        fs::write(&path, "before\nhit\nafter\n").unwrap();
        let found = run_command("rg -H -C 1 hit sample.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(found.exit_code, 0);
        assert_eq!(found.stdout, "sample.txt-1-before\nsample.txt:2:hit\nsample.txt-3-after\n");
        let filtered = run_command("rg -g '*.rs' hit sample.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(filtered.exit_code, 1);
        assert!(filtered.stdout.is_empty() && filtered.stderr.is_empty());
        // An ordinary external write must be visible immediately to the next explicit lookup.
        fs::write(&path, "miss\n").unwrap();
        let changed = run_command("rg -c hit sample.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(changed.exit_code, 1);
        assert!(changed.stdout.is_empty() && changed.stderr.is_empty());
        fs::remove_file(path).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[tokio::test]
    async fn rg_only_matching_counts_spans_and_keeps_context_across_sources() {
        let base = std::env::temp_dir().join(format!("fastsh_rg_only_matches_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("input.txt"), "top\naa\nnext\nskip\nbefore\nxaa!\nend\n").unwrap();
        let cwd = base.to_string_lossy();
        let context = "1-top\n2:a\n2:a\n3-next\n--\n5-before\n6:a\n6:a\n7-end\n";

        // Suppress paths in directory results to compare explicit, cold and warm
        // searches to the same stdin oracle. The pattern must exclude the context lines.
        for source in ["pipe", "input.txt", ".", "."] {
            let command = |args: &str| match source {
                "pipe" => format!("cat input.txt | rg -I {args}"),
                path => format!("rg -I {args} {path}"),
            };
            for (args, expected) in [("-c -o a", "4\n"), ("-n -o -C1 a", context)] {
                let out = run_command(&command(args), Some(&cwd), None).await.unwrap();
                assert_eq!(out.exit_code, 0, "{source} {args}: {}", out.stderr);
                assert_eq!(out.stdout, expected, "{source} {args}");
            }
        }

        // Empty matches advance through the regex iterator. grep -c -o counts lines
        // and grep -o ignores context, unlike rg. Neither command needs an external tool.
        for (cmd, expected) in [
            ("printf 'aa\\nx\\n\\n' | rg -c -o '^|a'", "4\n"),
            ("printf 'aa\\nx\\n\\n' | rg -m1 -c -o '^|a'", "2\n"),
            ("printf 'aa\\nx\\n' | grep -c -o a", "1\n"),
            ("printf 'aa\\nx\\n' | grep -n -o -C1 a", "1:a\n1:a\n"),
            ("printf 'xx aa xx\\nx\\n' | rg -v -n -o -C1 a", "1-a\n1-a\n2:x\n"),
        ] {
            let out = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(out.exit_code, 0, "{cmd}: {}", out.stderr);
            assert_eq!(out.stdout, expected, "{cmd}");
        }
        workspace_cache::global().unwatch_root(&base);
        fs::remove_file(base.join("input.txt")).unwrap();
        fs::remove_dir(base).unwrap();
    }

    #[tokio::test]
    async fn rg_distinguishes_read_errors_from_no_matches() {
        let base = std::env::temp_dir().join(format!("fastsh_rg_status_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("match.txt"), "needle\n").unwrap();
        let cwd = base.to_string_lossy();

        for (cmd, code, has_match, has_error) in [
            ("rg needle match.txt", 0, true, false),
            ("rg absent match.txt", 1, false, false),
            ("rg needle missing.txt", 2, false, true),
            ("rg --files missing.txt", 2, false, true),
            ("rg needle missing.txt match.txt", 2, true, true),
            ("rg -q absent match.txt", 1, false, false),
            ("rg -q needle missing.txt", 2, false, true),
        ] {
            let result = run_command(cmd, Some(&cwd), None).await.unwrap();
            assert_eq!(result.exit_code, code, "{cmd}: {}", result.stderr);
            assert_eq!(result.stdout.contains("needle"), has_match, "{cmd}");
            assert_eq!(result.stderr.contains("missing.txt"), has_error, "{cmd}");
        }

        let quiet_match = run_command("rg -q needle missing.txt match.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(quiet_match.exit_code, 0);
        assert!(quiet_match.stdout.is_empty());

        let counts = run_command("rg --counts -F needle missing.txt match.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(counts.exit_code, 2);
        assert_eq!(counts.stdout, "needle\t1\n");
        assert!(counts.stderr.contains("missing.txt"));

        fs::remove_file(base.join("match.txt")).unwrap();
        fs::remove_dir(&base).unwrap();
    }

    #[tokio::test]
    async fn rg_reports_unreadable_files_by_name() {
        use std::os::windows::fs::OpenOptionsExt;

        let base = std::env::temp_dir().join(format!("fastsh_rg_locked_{}", std::process::id()));
        fs::create_dir_all(&base).unwrap();
        let path = base.join("locked.txt");
        fs::write(&path, "needle\n").unwrap();
        let locked = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&path)
            .unwrap();

        let entries = [CachedFileEntry {
            abs_path: path.clone(),
            rel_path: "locked.txt".into(),
            file_name: "locked.txt".into(),
            ext_lower: "txt".into(),
            is_dir: false,
            is_file: true,
            is_symlink: false,
        }];
        let matcher = RegexMatcherBuilder::new().build("needle").unwrap();
        for quiet in [false, true] {
            let (code, stdout, stderr) = search_cached_tree(
                true, &entries, &base, &matcher, false, &[], &[], &[], false, false, quiet, false,
                false, false, true, true, false, EncodingMode::Auto, None, 0, 0, None, None, None,
            )
            .unwrap();
            assert_eq!(code, 2, "quiet={quiet}: {stderr}");
            assert!(stdout.is_empty());
            assert!(stderr.contains("locked.txt"), "quiet={quiet}: {stderr}");
        }

        let cwd = base.to_string_lossy();
        let counts = run_command("rg --counts -F needle locked.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(counts.exit_code, 2);
        assert_eq!(counts.stdout, "needle\t0\n");
        assert!(counts.stderr.contains("rg: locked.txt:"), "{}", counts.stderr);

        drop(locked);
        fs::remove_file(path).unwrap();
        fs::remove_dir(&base).unwrap();
    }

    #[tokio::test]
    async fn root_fence_blocks_reads_redirects_pwd_uppercase_and_symlinks() {
        let base = std::env::temp_dir().join(format!("fastsh_root_hardening_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let inside = base.join("inside");
        let outside = base.join("outside");
        fs::create_dir_all(inside.join("sub")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        let secret = outside.join("secret.txt");
        fs::write(&secret, "top_secret_token\n{\"k\":1}\n").unwrap();
        fs::write(inside.join("local.txt"), "hello\n").unwrap();
        let cwd_str = inside.to_string_lossy().into_owned();

        // Read escapes across built-ins must fail
        for cmd in [
            "cat ../outside/secret.txt",
            "head ../outside/secret.txt",
            "rg top_secret ../outside",
            "jq . ../outside/secret.txt",
            "awk '{print}' ../outside/secret.txt",
            "outline ../outside",
            "slice ../outside/secret.txt:1-2",
            "stat ../outside/secret.txt",
            "du ../outside",
            "realpath ../outside/secret.txt",
        ] {
            let r = run_command_with_root(cmd, Some(&cwd_str), None, Some(&inside))
                .await
                .unwrap();
            assert_ne!(r.exit_code, 0, "expected blocked read for `{cmd}`");
            assert!(
                r.stderr.contains("[blocked by --root"),
                "expected --root msg for `{cmd}`, got: {}",
                r.stderr
            );
        }

        // Redirects, simulated cd+redirect, PWD=, and uppercase built-ins must be blocked
        for cmd in [
            "echo pwn > ../outside/pwn.txt",
            "cd .. && echo pwn > outside/pwn.txt",
            "cat < ../outside/secret.txt",
            "PWD=/c/Windows echo pwn",
            "export PWD=/c/Windows && echo pwn",
            "CAT ../outside/secret.txt",
            "RM ../outside/secret.txt",
        ] {
            let r = run_command_with_root(cmd, Some(&cwd_str), None, Some(&inside))
                .await
                .unwrap();
            assert_ne!(r.exit_code, 0, "expected blocked cmd `{cmd}`");
            assert!(
                r.stderr.contains("[blocked by --root"),
                "expected --root msg for `{cmd}`, got: {} (out: {})",
                r.stderr,
                r.stdout
            );
        }
        assert!(secret.is_file());
        assert!(!outside.join("pwn.txt").exists());

        // Symlink test (best-effort if Windows user has symlink privilege)
        #[cfg(windows)]
        {
            let link_path = inside.join("escape_link.txt");
            if std::os::windows::fs::symlink_file(&secret, &link_path).is_ok() {
                let r_read = run_command_with_root("cat escape_link.txt", Some(&cwd_str), None, Some(&inside))
                    .await
                    .unwrap();
                assert_ne!(r_read.exit_code, 0);
                assert!(r_read.stderr.contains("[blocked by --root"));

                let r_tail = run_command_with_root(
                    "cat nonexistent/../escape_link.txt",
                    Some(&cwd_str),
                    None,
                    Some(&inside),
                )
                .await
                .unwrap();
                assert_ne!(r_tail.exit_code, 0);
                assert!(r_tail.stderr.contains("[blocked by --root"));

                // rm unlinks symlink inside root without deleting outside target
                let r_rm = run_command_with_root("rm escape_link.txt", Some(&cwd_str), None, Some(&inside))
                    .await
                    .unwrap();
                assert_eq!(r_rm.exit_code, 0, "stderr: {}", r_rm.stderr);
                assert!(!link_path.exists());
                assert!(secret.is_file());
            }
        }

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn comprehensive_builtin_and_dag_regressions() {
        let base = std::env::temp_dir().join(format!("fastsh_v2_remed_reg_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("sub")).unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        // 1. rg -C 1, rg -o UTF-8, fd -0, diff 0-count hunks, sed -i.bak
        fs::write(base.join("ctx.txt"), "before\nhit_αβ\nafter\n").unwrap();
        let rg_c = run_command("rg -C 1 hit_ ctx.txt", Some(&cwd_str), None).await.unwrap();
        assert_eq!(rg_c.exit_code, 0);
        assert!(rg_c.stdout.contains("1-before"));
        assert!(rg_c.stdout.contains("2:hit_αβ"));
        assert!(rg_c.stdout.contains("3-after"));

        let rg_o = run_command("rg -o 'αβ' ctx.txt", Some(&cwd_str), None).await.unwrap();
        assert_eq!(rg_o.exit_code, 0);
        assert_eq!(rg_o.stdout.trim(), "2:αβ");

        let fd_0 = run_command("fd -t f -0 .", Some(&cwd_str), None).await.unwrap();
        assert_eq!(fd_0.exit_code, 0);
        assert!(fd_0.stdout.ends_with('\0'));

        fs::write(base.join("d1.txt"), "same\n").unwrap();
        fs::write(base.join("d2.txt"), "same\nextra\n").unwrap();
        let diff_res = run_command("diff -u d1.txt d2.txt", Some(&cwd_str), None).await.unwrap();
        assert_eq!(diff_res.exit_code, 1);
        assert!(diff_res.stdout.contains("+extra"));

        fs::write(base.join("utf.txt"), "héllo world\n").unwrap();
        let sed_i = run_command("sed -i.bak 's/héllo/hi/' utf.txt && cat utf.txt && cat utf.txt.bak", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(sed_i.exit_code, 0);
        assert!(sed_i.stdout.contains("hi world"));
        assert!(sed_i.stdout.contains("héllo world"));

        // 2. DAG validation + after_any under fail_fast=true
        let bad_dag = vec![BatchJob {
            id: Some("bad-id".into()),
            cmd: "echo hi".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        }];
        let bad_out = run_batch_with_opts(bad_dag, None, None, false).await;
        assert!(bad_out.results[0].is_err());

        let dup_dag = vec![
            BatchJob { id: Some("Foo".into()), cmd: "echo 1".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: Some("foo".into()), cmd: "echo 2".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
        ];
        let dup_out = run_batch_with_opts(dup_dag, None, None, false).await;
        assert!(dup_out.results[0].is_err());

        let fail_fast_dag = vec![
            BatchJob { id: Some("bad".into()), cmd: "false".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: Some("cleanup".into()), cmd: "echo cleaned_up".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec!["bad".into()] },
        ];
        let ff_out = run_batch_with_opts(fail_fast_dag, Some(2), None, true).await;
        assert_eq!(ff_out.results[1].as_ref().unwrap().stdout.trim(), "cleaned_up");

        // 3. awk multiline, END-only NR, exit runs END, $1=, gsub &, delete, printf %s literal
        let awk_multi = run_command(
            "printf 'a 1\nb 2\n' | awk '{\n  c[$1] += $2\n}\nEND {\n  delete c[\"a\"]\n  for (k in c) print k, c[k]\n}'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_multi.exit_code, 0, "stderr: {}", awk_multi.stderr);
        assert_eq!(awk_multi.stdout.trim(), "b 2");

        let awk_end = run_command("awk 'END { print NR }' d2.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(awk_end.stdout.trim(), "2");

        let awk_exit = run_command(
            "awk 'BEGIN { exit 3 } END { print \"end_ran\" }'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_exit.exit_code, 3);
        assert_eq!(awk_exit.stdout.trim(), "end_ran");

        let awk_field_gsub = run_command(
            "printf 'foo bar\n' | awk '{ $1 = \"X\"; gsub(/bar/, \"[&]\"); printf \"%s:%s\\n\", $0, \"p\\\\nq\" }'",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(awk_field_gsub.exit_code, 0, "stderr: {}", awk_field_gsub.stderr);
        assert_eq!(awk_field_gsub.stdout.trim(), r"X [bar]:p\nq");

        // 4. POSIX fold vs compact
        let fold_res = run_command(
            "printf 'one two three\n' | fold -s -w 7",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(fold_res.stdout.lines().collect::<Vec<_>>(), vec!["one ", "two ", "three"]);

        let compact_res = run_command(
            "printf '   Compiling a v0.1.0\n   Compiling b v0.1.0\n   Compiling c v0.1.0\n   Compiling d v0.1.0\n   Compiling e v0.1.0\n' | compact",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert!(compact_res.stdout.contains("folded 5 build/compile"));

        // 5. xargs FIFO order, -r empty, -I{} line split
        let xargs_fifo = run_command(
            "printf '1 2 3 4\n' | xargs -P 2 -n 1 echo",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(xargs_fifo.stdout.lines().collect::<Vec<_>>(), vec!["1", "2", "3", "4"]);

        let xargs_r = run_command("printf '' | xargs -r echo nope", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(xargs_r.exit_code, 0);
        assert!(xargs_r.stdout.is_empty());

        let xargs_i = run_command("printf 'a b\nc d\n' | xargs -I{} echo [{}]", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(xargs_i.stdout.lines().collect::<Vec<_>>(), vec!["[a b]", "[c d]"]);

        // 6. du single file + -d 1, touch preserves content & rejects missing parent, env -u/VAR=VAL
        let du_file = run_command("du -d 1 d2.txt", Some(&cwd_str), None).await.unwrap();
        assert_eq!(du_file.exit_code, 0);
        assert!(du_file.stdout.contains("d2.txt"));

        let touch_res = run_command("touch d1.txt && cat d1.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(touch_res.exit_code, 0);
        assert_eq!(touch_res.stdout.trim(), "same");

        let touch_missing_parent = run_command("touch missing_dir/file.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_ne!(touch_missing_parent.exit_code, 0);

        let env_res = run_command("env DROPME=1 env -u DROPME KEEP=42 env", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(env_res.exit_code, 0);
        assert!(!env_res.stdout.contains("DROPME="));
        assert!(env_res.stdout.contains("KEEP=42"));

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn fetch_cli_flags_pipes_root_fence_and_sourceref_work() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let mut big_doc = String::from("# Loopback Paper\n\n## Intro\nLine 4 intro.\n\n");
        for i in 1..=260 {
            big_doc.push_str(&format!(
                "Line {i}: Detailed analysis of ReAdDirectoryChangesW and max_output_bytes in section {i} with padding text so doc clears 30KB easily.\n"
            ));
        }
        let body_arc = Arc::new(big_doc);
        assert!(body_arc.len() > 30_000);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body_srv = body_arc.clone();
        let srv = tokio::spawn(async move {
            for _ in 0..8 {
                let Ok((mut sock, _)) = listener.accept().await else { break };
                let body = body_srv.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/markdown; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                });
            }
        });

        let root_dir = std::env::temp_dir().join(format!("fastsh-fetch-root-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root_dir);
        fs::create_dir_all(&root_dir).unwrap();
        let root_str = root_dir.to_string_lossy().to_string();
        let url = format!("http://127.0.0.1:{}/doc?test={}", addr.port(), std::process::id());

        // 1. Flag validation: -q must NOT alias --query; invalid --lines rejected
        let bad_q = run_command(&format!("fetch {url} -q foo"), Some(&root_str), None)
            .await
            .unwrap();
        assert_eq!(bad_q.exit_code, 2);
        assert!(bad_q.stderr.contains("unsupported flag '-q'"));

        let bad_lines = run_command(&format!("fetch {url} --lines 80-42"), Some(&root_str), None)
            .await
            .unwrap();
        assert_eq!(bad_lines.exit_code, 2);

        // 2. Standalone CLI fetch outputs FULL text (> 30KB, zero 24KB chop) AND attaches SourceRef
        let full = run_command_with_root(&format!("fetch {url} --fresh"), Some(&root_str), None, Some(&root_dir))
            .await
            .unwrap();
        assert_eq!(full.exit_code, 0, "stderr: {}", full.stderr);
        assert!(full.stdout.len() > 30_000, "unexpected chop: {}", full.stdout.len());
        assert!(full.stdout.contains("Line 260:"));
        let sr = full.source_ref.as_ref().expect("unpiped single fetch must attach SourceRef");
        let cache_txt = sr.cache_path.clone();

        // 3. Piped fetch sees ALL lines and does NOT attach SourceRef
        let piped = run_command_with_root(&format!("fetch {url} | wc -l"), Some(&root_str), None, Some(&root_dir))
            .await
            .unwrap();
        assert_eq!(piped.exit_code, 0, "stderr: {}", piped.stderr);
        assert!(piped.source_ref.is_none());
        let wc_lines: usize = piped.stdout.trim().parse().unwrap();
        assert!(wc_lines >= 260, "expected >= 260 lines, got {wc_lines}");

        // 4. Inside --root: --lines 42-80 and --query work while -o ../escape is blocked
        let sliced = run_command_with_root(
            &format!("fetch {url} --lines 42-80"),
            Some(&root_str),
            None,
            Some(&root_dir),
        )
        .await
        .unwrap();
        assert_eq!(sliced.exit_code, 0, "stderr: {}", sliced.stderr);
        assert!(sliced.stdout.contains("showing lines 42-80"));

        let queried = run_command_with_root(
            &format!("fetch {url} --query \"max_output_bytes section 10\""),
            Some(&root_str),
            None,
            Some(&root_dir),
        )
        .await
        .unwrap();
        assert_eq!(queried.exit_code, 0, "stderr: {}", queried.stderr);
        assert!(queried.stdout.contains("max_output_bytes"));

        let blocked = run_command_with_root(
            &format!("fetch {url} -o ../escaped.md"),
            Some(&root_str),
            None,
            Some(&root_dir),
        )
        .await
        .unwrap();
        assert_eq!(blocked.exit_code, 1);
        assert!(blocked.stderr.contains("[blocked by --root"));

        srv.abort();
        if let Some(p) = cache_txt {
            let _ = fs::remove_file(&p);
            if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                let _ = fs::remove_file(p.with_file_name(format!("{stem}.meta.json")));
            }
        }
        let _ = fs::remove_dir_all(&root_dir);
    }

    #[tokio::test]
    async fn rm_empty_dir_preprocess_sort_k_rg_smart_case_and_dag_file_under_root() {
        let base = std::env::temp_dir().join(format!("fastsh_issue6_suite_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("empty_d")).unwrap();
        fs::create_dir_all(base.join("keep_d")).unwrap();
        fs::write(base.join("data.txt"), "b 10\na 2\nc 20\n").unwrap();
        fs::write(base.join("src_text.txt"), "foo\nFoo\nBAR\n").unwrap();
        fs::write(base.join(".gitignore"), "ignored.log\n").unwrap();
        fs::write(base.join("ignored.log"), "secret\n").unwrap();
        let cwd = base.to_string_lossy().into_owned();

        // 1. rm rejects empty directory without -r/-d, succeeds with -d
        let rm_err = run_command("rm empty_d", Some(&cwd), None).await.unwrap();
        assert_ne!(rm_err.exit_code, 0);
        assert!(rm_err.stderr.to_ascii_lowercase().contains("is a directory"));
        assert!(base.join("empty_d").is_dir());

        let rm_d = run_command("rm -d keep_d", Some(&cwd), None).await.unwrap();
        assert_eq!(rm_d.exit_code, 0, "stderr: {}", rm_d.stderr);
        assert!(!base.join("keep_d").exists());

        // 2. preprocess_command preserves double-quoted regexes and trailing \\"
        assert_eq!(preprocess_command(r#"sed "/a/d" file.txt"#), r#"sed "/a/d" file.txt"#);
        assert_eq!(preprocess_command(r#"awk "/a/ {print}" file.txt"#), r#"awk "/a/ {print}" file.txt"#);
        assert_eq!(preprocess_command(r#"echo "foo\\" > /dev/null"#), r#"echo "foo\\" > NUL"#);
        assert_eq!(preprocess_command(r#"echo "foo\\"; ls /f/bar"#), r#"echo "foo\\"; ls F:/bar"#);
        let sed_out = run_command(r#"sed "/a/d" data.txt"#, Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(sed_out.exit_code, 0, "stderr: {}", sed_out.stderr);
        assert_eq!(sed_out.stdout.replace("\r\n", "\n"), "b 10\nc 20\n");

        // 3. sort -k 2n and -k 2,2nr
        let s_asc = run_command("sort -k 2n data.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(s_asc.exit_code, 0);
        assert_eq!(s_asc.stdout.replace("\r\n", "\n"), "a 2\nb 10\nc 20\n");
        let s_desc = run_command("sort -k 2,2nr data.txt", Some(&cwd), None).await.unwrap();
        assert_eq!(s_desc.stdout.replace("\r\n", "\n"), "c 20\nb 10\na 2\n");

        // 4. rg --files hint & rg --counts -F -S smart-case
        let fd_res = run_command("fd", Some(&cwd), None).await.unwrap();
        assert!(
            fd_res.hint.as_deref().unwrap_or("").contains("-HI"),
            "fd hint: {:?}",
            fd_res.hint
        );
        let rg_files = run_command("rg --files", Some(&cwd), None).await.unwrap();
        assert!(
            rg_files.hint.as_deref().unwrap_or("").contains("--hidden --no-ignore"),
            "hint: {:?}",
            rg_files.hint
        );
        let rg_cnt_lc = run_command("rg --counts -F -S -e foo src_text.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert!(rg_cnt_lc.stdout.contains("foo\t2"), "out: {}", rg_cnt_lc.stdout);
        let rg_cnt_mix = run_command("rg --counts -F -S -e foo -e BAR src_text.txt", Some(&cwd), None)
            .await
            .unwrap();
        assert!(rg_cnt_mix.stdout.contains("foo\t2"), "out: {}", rg_cnt_mix.stdout);
        assert!(rg_cnt_mix.stdout.contains("BAR\t1"), "out: {}", rg_cnt_mix.stdout);

        // 5. run_batch $FILE_<id> works for small (<=4KB) output under --root and cleans temp file afterwards
        let jobs = vec![
            BatchJob {
                id: Some("a".into()),
                cmd: "echo tiny_payload".into(),
                cwd: Some(cwd.clone()),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: Some("b".into()),
                cmd: r#"echo PATH="$FILE_a"; cat "$FILE_a""#.into(),
                cwd: Some(cwd.clone()),
                timeout_ms: None,
                after: vec!["a".into()],
                after_any: vec![],
            },
        ];
        let batch_res = run_batch_with_root(jobs, Some(2), Some(&base)).await;
        let b_out = batch_res.results[1].as_ref().unwrap();
        assert_eq!(b_out.exit_code, 0, "stderr: {}", b_out.stderr);
        assert!(b_out.stdout.contains("tiny_payload"), "stdout: {}", b_out.stdout);
        let file_line = b_out.stdout.lines().find(|l| l.starts_with("PATH=")).unwrap();
        let leaked_path = PathBuf::from(&file_line["PATH=".len()..]);
        assert!(
            !leaked_path.exists(),
            "batch temp file {} should have been cleaned up",
            leaked_path.display()
        );

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn search_line_anchors_match_every_line_lf_and_crlf() {
        let base = std::env::temp_dir().join(format!("fastsh_anchor_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("lf.txt"), "x total\nkeep\n").unwrap();
        fs::write(base.join("crlf.txt"), "x total\r\nkeep\r\n").unwrap();
        let cwd = base.to_string_lossy().into_owned();
        for file in ["lf.txt", "crlf.txt"] {
            for (cmd, want) in [
                ("grep 'total$'", "x total"),
                ("grep -v ' total$'", "keep"),
                ("grep '^keep'", "keep"),
                ("rg -N 'total$'", "x total"),
                ("cat FILE | grep -v ' total$'", "keep"),
            ] {
                let full_cmd = if cmd.contains("FILE") {
                    cmd.replace("FILE", file)
                } else {
                    format!("{cmd} {file}")
                };
                let out = run_command(&full_cmd, Some(&cwd), None).await.unwrap();
                assert_eq!(out.exit_code, 0, "{full_cmd}: {}", out.stderr);
                assert_eq!(out.stdout.trim_end(), want, "{full_cmd}: {}", out.stderr);
            }
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn lowercase_shell_vars_and_unset_work_on_windows() {
        for (cmd, want) in [
            ("d=build; echo rm -rf $d/x", "rm -rf build/x"),
            ("x=$(echo hi); echo $x", "hi"),
            ("a=1 && b=$a || b=2; echo $b", "1"),
            ("(n=sub; echo $n)", "sub"),
            ("v=1; unset v; echo [$v]", "[]"),
            ("v=1; unset -v v; echo [$v]", "[]"),
            ("k=v; v=1; unset $k; echo [$v]", "[]"),
            ("v=1; UNSET v; echo [$v]", "[]"),
            ("v=1; echo $(unset v; echo [$v])", "[]"),
        ] {
            let out = run_command(cmd, None, None).await.unwrap();
            assert_eq!(out.exit_code, 0, "{cmd}: {}", out.stderr);
            assert_eq!(out.stdout.trim_end(), want, "{cmd}: {}", out.stderr);
        }

        for cmd in ["path=src; echo $path", "pwd=C:/Windows; pwd"] {
            let out = run_command(cmd, None, None).await.unwrap();
            assert_eq!(out.exit_code, 1, "{cmd}: {}", out.stdout);
            assert!(out.stderr.contains("collides with"), "{cmd}: {}", out.stderr);
        }

        let sub = run_command("echo $(q=1; echo $q)", None, None).await.unwrap();
        assert_eq!(sub.exit_code, 1);
        assert!(sub.stderr.contains("inside $(...)"), "{}", sub.stderr);

        // Collision check also protects run_batch-injected $OUT_<id>
        let batch = run_batch(
            vec![
                BatchJob {
                    id: Some("a".into()),
                    cmd: "echo ok".into(),
                    cwd: None,
                    timeout_ms: None,
                    after: vec![],
                    after_any: vec![],
                },
                BatchJob {
                    id: Some("b".into()),
                    cmd: "out_a=bad; echo $out_a".into(),
                    cwd: None,
                    timeout_ms: None,
                    after: vec!["a".into()],
                    after_any: vec![],
                },
            ],
            Some(2),
        )
        .await;
        let b_res = batch.results[1].as_ref().unwrap();
        assert_eq!(b_res.exit_code, 1);
        assert!(b_res.stderr.contains("collides with"), "{}", b_res.stderr);
    }

    #[tokio::test]
    async fn rg_text_flag_searches_binary_files_and_reports_explicit_binary() {
        let base = std::env::temp_dir().join(format!("fastsh_rg_text_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("bin.dat"), b"header\x00\x01\nneedle_match\x00tail\n").unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        // Explicit binary file without -a reports binary match without raw NUL bytes.
        let r_explicit = run_command("rg needle_match bin.dat", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_explicit.exit_code, 0, "stderr: {}", r_explicit.stderr);
        assert!(
            r_explicit.stdout.contains("binary file matches"),
            "stdout: {}",
            r_explicit.stdout
        );
        assert!(!r_explicit.stdout.contains('\0'));

        // Directory walk without -a silently skips binary files (populates cache).
        let r_dir_skip = run_command("rg needle_match .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_dir_skip.exit_code, 1, "stdout: {}", r_dir_skip.stdout);
        assert!(r_dir_skip.stdout.is_empty());

        // -a and --text match lines in NUL-containing files (both explicit and warm cached dir).
        for cmd in ["rg -a needle_match bin.dat", "rg --text needle_match bin.dat", "rg -a needle_match ."] {
            let r = run_command(cmd, Some(&cwd_str), None).await.unwrap();
            assert_eq!(r.exit_code, 0, "{cmd} stderr: {}", r.stderr);
            assert!(r.stdout.contains("needle_match"), "{cmd} stdout: {}", r.stdout);
        }

        // Second directory walk with -a (warm cache) vs without -a (warm cache).
        let r_warm_text = run_command("rg -a needle_match .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_warm_text.exit_code, 0);
        assert!(r_warm_text.stdout.contains("needle_match"));

        let r_warm_skip = run_command("rg needle_match .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_warm_skip.exit_code, 1);

        let r_cnt = run_command("rg -a -c needle_match bin.dat", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_cnt.exit_code, 0);
        assert_eq!(r_cnt.stdout, "1\n");

        let r_files = run_command("rg -a -l needle_match .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_files.exit_code, 0);
        assert!(r_files.stdout.contains("bin.dat"), "stdout: {}", r_files.stdout);

        let r_counts = run_command("rg --counts -a -F -e needle_match .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_counts.exit_code, 0, "stderr: {}", r_counts.stderr);
        assert_eq!(r_counts.stdout, "needle_match\t1\n");

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn outline_does_not_poison_workspace_cache_noise_dirs() {
        let base = std::env::temp_dir().join(format!("fastsh_outline_cache_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("node_modules").join("pkg")).unwrap();
        fs::write(base.join("src").join("lib.rs"), "pub fn clean_symbol() {}\n").unwrap();
        fs::write(
            base.join("node_modules").join("pkg").join("index.js"),
            "function noisySymbol() {}\n",
        )
        .unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        let out_res = run_command("outline .", Some(&cwd_str), None).await.unwrap();
        assert_eq!(out_res.exit_code, 0, "stderr: {}", out_res.stderr);
        assert!(out_res.stdout.contains("clean_symbol"), "{}", out_res.stdout);
        assert!(!out_res.stdout.contains("node_modules"), "{}", out_res.stdout);

        let fd_res = run_command("fd -t f .", Some(&cwd_str), None).await.unwrap();
        assert_eq!(fd_res.exit_code, 0, "stderr: {}", fd_res.stderr);
        assert!(fd_res.stdout.contains("lib.rs"), "{}", fd_res.stdout);
        assert!(!fd_res.stdout.contains("node_modules"), "{}", fd_res.stdout);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn rg_encoding_flag_and_iconv_builtin_handle_cp932_and_gbk() {
        let base = std::env::temp_dir().join(format!("fastsh_encoding_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let jp_text = "こんにちは世界\n確定申告テスト\n行3\n";
        let (sjis_cow, _, _) = encoding_rs::SHIFT_JIS.encode(jp_text);
        let sjis_path = base.join("jp_sjis.csv");
        fs::write(&sjis_path, sjis_cow.as_ref()).unwrap();

        let zh_text = "中文编码测试\n关键词命中\n";
        let (gbk_cow, _, _) = encoding_rs::GBK.encode(zh_text);
        let gbk_path = base.join("zh_gbk.txt");
        fs::write(&gbk_path, gbk_cow.as_ref()).unwrap();

        let utf8_path = base.join("utf8.txt");
        fs::write(&utf8_path, "alpha\nbeta\nfoo123bar\n").unwrap();

        let cwd_str = base.to_string_lossy().into_owned();

        // 1. rg -E cp932 on explicit file, cold directory walk, warm cache walk, and --counts
        let r_file = run_command("rg -E cp932 '確定申告' jp_sjis.csv", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_file.exit_code, 0, "stderr: {}", r_file.stderr);
        assert!(r_file.stdout.contains("確定申告テスト"), "stdout: {}", r_file.stdout);

        let r_walk = run_command("rg --encoding=shift_jis '確定申告' .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_walk.exit_code, 0, "stderr: {}", r_walk.stderr);
        assert!(r_walk.stdout.contains("jp_sjis.csv"), "stdout: {}", r_walk.stdout);

        let r_warm = run_command("rg -E sjis '確定申告' .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_warm.exit_code, 0, "stderr: {}", r_warm.stderr);
        assert!(r_warm.stdout.contains("確定申告テスト"), "stdout: {}", r_warm.stdout);

        let r_gbk = run_command("rg -E gbk '关键词命中' .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_gbk.exit_code, 0, "stderr: {}", r_gbk.stderr);
        assert!(r_gbk.stdout.contains("zh_gbk.txt"), "stdout: {}", r_gbk.stdout);

        let r_counts = run_command("rg --counts -E cp932 -F -e '確定申告' .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_counts.exit_code, 0, "stderr: {}", r_counts.stderr);
        assert_eq!(r_counts.stdout, "確定申告\t1\n");

        // 2. grep -E keeps extended regex semantics (must not treat pattern as encoding)
        let r_grep = run_command("grep -E 'foo[0-9]+bar' utf8.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_grep.exit_code, 0, "stderr: {}", r_grep.stderr);
        assert!(r_grep.stdout.contains("foo123bar"), "stdout: {}", r_grep.stdout);

        // 3. iconv built-in: CP932 -> UTF-8 stdout, pipe into rg, UTF-8 -> CP932 -o, and --root guard
        let r_iconv = run_command("iconv -f cp932 -t utf-8 jp_sjis.csv | rg '確定申告'", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_iconv.exit_code, 0, "stderr: {}", r_iconv.stderr);
        assert!(r_iconv.stdout.contains("確定申告テスト"), "stdout: {}", r_iconv.stdout);

        let r_roundtrip = run_command(
            "iconv -f cp932 -t utf-8 jp_sjis.csv | iconv -f utf-8 -t cp932 -o out_sjis.csv",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_roundtrip.exit_code, 0, "stderr: {}", r_roundtrip.stderr);
        assert_eq!(fs::read(base.join("out_sjis.csv")).unwrap(), sjis_cow.as_ref());

        let r_blocked = run_command_with_root(
            "iconv -f cp932 -t utf-8 jp_sjis.csv -o ../escaped.txt",
            Some(&cwd_str),
            None,
            Some(&base),
        )
        .await
        .unwrap();
        assert_ne!(r_blocked.exit_code, 0);
        assert!(r_blocked.stderr.contains("blocked by --root"), "stderr: {}", r_blocked.stderr);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn rg_inline_fallback_encoding_env_and_utf16_bom_counts() {
        let base = std::env::temp_dir().join(format!(
            "fastsh_inline_enc_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();

        let (sjis_cow, _, _) = encoding_rs::SHIFT_JIS.encode("確定申告ライン\n");
        fs::write(base.join("jp_sjis.csv"), sjis_cow.as_ref()).unwrap();
        fs::write(base.join("utf8.txt"), "utf8_needle\n").unwrap();

        let mut u16_bom = vec![0xFF, 0xFE];
        for unit in "テストUTF16行\n".encode_utf16() {
            u16_bom.extend_from_slice(&unit.to_le_bytes());
        }
        fs::write(base.join("u16le.txt"), &u16_bom).unwrap();

        // > 512 KiB binary file with NUL bytes must be skipped without full-file decode under fallback
        let mut big_bin = vec![0x89u8, 0x50, 0x4E, 0x47, 0x00, 0x0A];
        big_bin.resize(600 * 1024, 0xFF);
        big_bin.extend_from_slice(sjis_cow.as_ref());
        fs::write(base.join("big_bin.dat"), &big_bin).unwrap();

        let cwd_str = base.to_string_lossy().into_owned();

        // Inline FASTSH_FALLBACK_ENCODING works across walk, UTF-8 preservation, and large binary skip
        let r_inline = run_command(
            "FASTSH_FALLBACK_ENCODING=cp932 rg '確定申告' .",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_inline.exit_code, 0, "stderr: {}", r_inline.stderr);
        assert!(r_inline.stdout.contains("jp_sjis.csv"), "stdout: {}", r_inline.stdout);
        assert!(!r_inline.stdout.contains("big_bin.dat"), "stdout: {}", r_inline.stdout);

        let r_utf8 = run_command(
            "FASTSH_FALLBACK_ENCODING=cp932 rg 'utf8_needle' .",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_utf8.exit_code, 0, "stderr: {}", r_utf8.stderr);
        assert!(r_utf8.stdout.contains("utf8.txt"), "stdout: {}", r_utf8.stdout);

        // UTF-16LE BOM works automatically in standard search, --counts, and fallback --counts
        let r_u16 = run_command("rg 'テストUTF16行' .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_u16.exit_code, 0, "stderr: {}", r_u16.stderr);
        assert!(r_u16.stdout.contains("u16le.txt"), "stdout: {}", r_u16.stdout);

        let r_counts_auto = run_command("rg --counts -F -e 'テストUTF16行' .", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_counts_auto.stdout, "テストUTF16行\t1\n");

        let r_counts_fb = run_command(
            "FASTSH_FALLBACK_ENCODING=utf-16le rg --counts -F -e 'テストUTF16行' .",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_counts_fb.stdout, "テストUTF16行\t1\n");

        // `-E none` disables BOM sniffing
        let r_none = run_command("rg -E none 'テストUTF16行' u16le.txt", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_none.exit_code, 1);

        // In-place `iconv -o` succeeds on Windows and invalidates workspace cache
        let r_inplace = run_command(
            "iconv -f cp932 -t utf-8 jp_sjis.csv -o jp_sjis.csv",
            Some(&cwd_str),
            None,
        )
        .await
        .unwrap();
        assert_eq!(r_inplace.exit_code, 0, "stderr: {}", r_inplace.stderr);
        let r_after = run_command("rg '確定申告' jp_sjis.csv", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(r_after.exit_code, 0, "stderr: {}", r_after.stderr);
        assert!(r_after.stdout.contains("確定申告ライン"), "stdout: {}", r_after.stdout);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn fd_handles_multiple_directory_roots_and_preserves_pattern_matching() {
        let base = std::env::temp_dir().join(format!(
            "fastsh-fd-multi-dir-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("src")).unwrap();
        fs::create_dir_all(base.join("docs")).unwrap();
        fs::write(base.join("src/main.rs"), "fn main() {}\n").unwrap();
        fs::write(base.join("src/lib.rs"), "pub fn lib() {}\n").unwrap();
        fs::write(base.join("docs/guide.md"), "# Guide\n").unwrap();

        let cwd_str = base.to_string_lossy().to_string();

        // 多目录位置参数：应枚举 src 与 docs 两个目录下的全部文件，而非把 src 当成正则
        let multi = run_command("fd -t f src docs", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(multi.exit_code, 0, "stderr: {}", multi.stderr);
        assert!(multi.stdout.contains("main.rs"), "stdout: {}", multi.stdout);
        assert!(multi.stdout.contains("lib.rs"), "stdout: {}", multi.stdout);
        assert!(multi.stdout.contains("guide.md"), "stdout: {}", multi.stdout);

        // 带路径分隔符的单目录配合过滤参数：应直接遍历该目录
        let single_dir = run_command("fd -e rs src/", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(single_dir.exit_code, 0, "stderr: {}", single_dir.stderr);
        assert!(single_dir.stdout.contains("main.rs"), "stdout: {}", single_dir.stdout);
        assert!(single_dir.stdout.contains("lib.rs"), "stdout: {}", single_dir.stdout);
        assert!(!single_dir.stdout.contains("guide.md"), "stdout: {}", single_dir.stdout);

        // 标准 `<pattern> <path>` 语法保持不变
        let pat_search = run_command("fd main src", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(pat_search.exit_code, 0, "stderr: {}", pat_search.stderr);
        assert!(pat_search.stdout.contains("main.rs"), "stdout: {}", pat_search.stdout);
        assert!(!pat_search.stdout.contains("lib.rs"), "stdout: {}", pat_search.stdout);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn fail_fast_stops_subsequent_commands_in_plain_batch() {
        let jobs = vec![
            BatchJob {
                id: None,
                cmd: "exit 9".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: None,
                cmd: "echo AFTER".into(),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
        ];
        let mut named = jobs.clone();
        named[0].id = Some("first".into());
        named[1].id = Some("second".into());
        for jobs in [jobs, named] {
            let out = run_batch_with_opts(jobs.clone(), None, None, true).await;
            assert_eq!(out.results[0].as_ref().unwrap().exit_code, 9);
            let err = out.results[1].as_ref().expect_err("second job must be skipped");
            assert!(is_skipped_job(err), "{err}");
            assert!(out.format_output(&jobs).contains("1 failed · 1 skipped"));
        }
    }

    #[tokio::test]
    async fn root_fence_rejection_in_pipeline_preserves_nonzero_exit_code() {
        let base = std::env::temp_dir().join(format!("fastsh-root-pipe-{}", std::process::id()));
        let outside = std::env::temp_dir().join(format!("fastsh-root-out-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("secret.txt"), "topsecret\n").unwrap();

        let cwd_str = base.to_string_lossy().to_string();
        let out_str = outside.to_string_lossy().replace('\\', "/");
        let piped = run_command_with_root(
            &format!("ls \"{out_str}\" | head -n 2"),
            Some(&cwd_str),
            None,
            Some(&base),
        )
        .await
        .unwrap();
        assert_ne!(piped.exit_code, 0, "stdout={} stderr={}", piped.stdout, piped.stderr);
        assert!(piped.stderr.contains("[blocked by --root"), "stderr: {}", piped.stderr);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
        let _ = fs::remove_dir_all(&outside);
    }

    #[test]
    fn preprocess_command_handles_trailing_backslash_and_relative_chinese_paths() {
        assert_eq!(
            preprocess_command(r#"ls "C:\Users\张三\贝尔触摸屏\""#),
            r#"ls "C:/Users/张三/贝尔触摸屏/""#
        );
        assert_eq!(
            preprocess_command(r#"rg Modbus .\贝尔触摸屏\子目录"#),
            r#"rg Modbus ./贝尔触摸屏/子目录"#
        );
        assert_eq!(
            preprocess_command(r#"ls "..\贝尔触摸屏\""#),
            r#"ls "../贝尔触摸屏/""#
        );
    }

    #[tokio::test]
    async fn rg_and_fd_help_version_and_extended_flags() {
        let base = std::env::temp_dir().join(format!("fastsh-rg-ext-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        fs::write(base.join("Alpha.TXT"), "hello world\nneedle here\n").unwrap();
        fs::write(base.join("beta.rs"), "fn main() {}\n").unwrap();
        fs::write(base.join("big.txt"), "needle\n".repeat(400)).unwrap();

        let cwd = base.to_string_lossy().to_string();

        let help = run_command("rg --help", Some(&cwd), None).await.unwrap();
        assert_eq!(help.exit_code, 0);
        assert!(help.stdout.contains("fastsh built-in rg"), "{}", help.stdout);

        let ver = run_command("rg --version", Some(&cwd), None).await.unwrap();
        assert_eq!(ver.exit_code, 0);
        assert!(ver.stdout.contains("fastsh built-in rg"));

        let fd_help = run_command("fd --help", Some(&cwd), None).await.unwrap();
        assert_eq!(fd_help.exit_code, 0);
        assert!(fd_help.stdout.contains("fastsh built-in fd"));

        // --iglob 大小写不敏感过滤 + --max-filesize 跳过 big.txt
        let iglob = run_command("rg -l --iglob '*.txt' --max-filesize 1K needle", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(iglob.exit_code, 0, "stderr={}", iglob.stderr);
        assert_eq!(iglob.stdout.trim(), "Alpha.TXT");

        // -T 排除 rust 文件
        let tnot = run_command("rg --files -T rust", Some(&cwd), None).await.unwrap();
        assert_eq!(tnot.exit_code, 0);
        assert!(!tnot.stdout.contains("beta.rs"), "{}", tnot.stdout);
        assert!(tnot.stdout.contains("Alpha.TXT"), "{}", tnot.stdout);

        // --files-without-match 列出未命中的 beta.rs
        let fwm = run_command("rg --files-without-match needle", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(fwm.exit_code, 0);
        assert_eq!(fwm.stdout.trim(), "beta.rs");

        // 开启 --root 时不允许回退外部进程，给出友好提示且保留 unsupported flag 关键字
        let unsup = run_command_with_root("rg --not-a-real-flag needle", Some(&cwd), None, Some(&base))
            .await
            .unwrap();
        assert_eq!(unsup.exit_code, 2);
        assert!(unsup.stderr.contains("unsupported flag"), "{}", unsup.stderr);
        assert!(unsup.stderr.contains("rg --help"), "{}", unsup.stderr);

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn flat_chinese_dir_cold_and_hot_cache_hit() {
        let base = std::env::temp_dir().join(format!("fastsh-中文平铺测试-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        for idx in 0..80 {
            let content = if idx == 42 {
                "alpha\n目标关键令牌_42\nomega\n"
            } else {
                "alpha\nbeta\ngamma\n"
            };
            fs::write(base.join(format!("文档_{idx:03}.txt")), content).unwrap();
        }
        let cwd = base.to_string_lossy().to_string();

        // 首次冷态构建缓存，二次热态命中内存 LRU（不因 `\.` 错位而 100% miss）
        let r1 = run_command("rg 目标关键令牌_42", Some(&cwd), None).await.unwrap();
        assert_eq!(r1.exit_code, 0, "stderr={}", r1.stderr);
        assert!(r1.stdout.contains("文档_042.txt:2:目标关键令牌_42"), "{}", r1.stdout);

        let hits_before = workspace_cache::global().stats_summary().3;
        let r2 = run_command("rg 目标关键令牌_42", Some(&cwd), None).await.unwrap();
        let hits_after = workspace_cache::global().stats_summary().3;
        assert_eq!(r2.exit_code, 0);
        assert_eq!(r2.stdout, r1.stdout);
        assert!(
            hits_after > hits_before + 50,
            "expected hot LRU hits across cached files, before={hits_before} after={hits_after}"
        );

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn fd_dot_pattern_never_leaks_cwd_and_supports_search_path() {
        let base = std::env::temp_dir().join(format!("fastsh-fd-dot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(base.join("proj/sub")).unwrap();
        fs::create_dir_all(base.join("other")).unwrap();
        fs::write(base.join("proj/a.txt"), "x\n").unwrap();
        fs::write(base.join("proj/sub/b.txt"), "x\n").unwrap();
        fs::write(base.join("other/c.txt"), "x\n").unwrap();
        fs::write(base.join("outside.txt"), "x\n").unwrap();

        let cwd = base.to_string_lossy().to_string();

        // 核心回归：`.` 作为 pattern 传入 `fd -t f . proj`，绝不能把 CWD 下的 outside.txt 混入结果
        let dot_res = run_command("fd -t f . proj", Some(&cwd), None).await.unwrap();
        assert_eq!(dot_res.exit_code, 0, "stderr: {}", dot_res.stderr);
        let lines: Vec<&str> = dot_res.stdout.lines().collect();
        assert_eq!(lines.len(), 2, "stdout: {}", dot_res.stdout);
        assert!(dot_res.stdout.contains("proj/a.txt"), "{}", dot_res.stdout);
        assert!(dot_res.stdout.contains("proj/sub/b.txt"), "{}", dot_res.stdout);
        assert!(!dot_res.stdout.contains("outside.txt"), "{}", dot_res.stdout);

        // `--` 后严格按 `<pattern> [paths...]` 语义解析
        let dd_res = run_command("fd -t f -- . proj", Some(&cwd), None).await.unwrap();
        assert_eq!(dd_res.exit_code, 0);
        assert_eq!(dd_res.stdout, dot_res.stdout);

        // 显式 `--search-path` / `--path` 支持多目录无歧义枚举
        let sp_res = run_command("fd -t f --search-path proj --path other", Some(&cwd), None)
            .await
            .unwrap();
        assert_eq!(sp_res.exit_code, 0, "stderr: {}", sp_res.stderr);
        assert_eq!(sp_res.stdout.lines().count(), 3, "{}", sp_res.stdout);
        assert!(!sp_res.stdout.contains("outside.txt"), "{}", sp_res.stdout);

        // 补充 grep --help / ls --help 自描述回归
        let grep_help = run_command("grep --help", Some(&cwd), None).await.unwrap();
        assert_eq!(grep_help.exit_code, 0);
        assert!(grep_help.stdout.contains("fastsh built-in grep"));
        let ls_help = run_command("ls --help", Some(&cwd), None).await.unwrap();
        assert_eq!(ls_help.exit_code, 0);
        assert!(ls_help.stdout.contains("fastsh built-in ls"));

        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn root_fence_allows_reading_own_spill_file_but_blocks_writes_and_other_temp_files() {
        let base = std::env::temp_dir().join(format!("fastsh-root-spill-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let big_content: String = (1..=60)
            .map(|i| format!("line-{i:02}: ALPHA_SPILL_MARKER_{i}\n"))
            .collect();
        fs::write(base.join("big.txt"), &big_content).unwrap();

        // 在 %TEMP% 中放一个非 fastsh 登记的外部伪造文件，确保沙箱绝不放行
        let forged = std::env::temp_dir().join(format!("fastsh-out-forged-{}.txt", std::process::id()));
        fs::write(&forged, "FORGED_SECRET\n").unwrap();

        // 通过 `save_overflow_file` 模拟超限输出落盘（与 `format_capped_run_measured` 相同路径）
        let spill_path = output::save_overflow_file(&big_content).unwrap();
        let spill_s = spill_path.to_string_lossy().replace('\\', "/");
        let forged_s = forged.to_string_lossy().replace('\\', "/");
        let cwd = base.to_string_lossy().to_string();

        // 1. `--root` 下可以用 `slice` 与 `rg` 只读回查本进程生成的 spill 文件
        let sliced = run_command_with_root(
            &format!("slice \"{spill_s}:1-3\""),
            Some(&cwd),
            None,
            Some(&base),
        )
        .await
        .unwrap();
        assert_eq!(sliced.exit_code, 0, "stderr: {}", sliced.stderr);
        assert!(sliced.stdout.contains("ALPHA_SPILL_MARKER_1"), "{}", sliced.stdout);
        assert!(sliced.stdout.contains("ALPHA_SPILL_MARKER_3"), "{}", sliced.stdout);

        let searched = run_command_with_root(
            &format!("rg ALPHA_SPILL_MARKER_42 \"{spill_s}\""),
            Some(&cwd),
            None,
            Some(&base),
        )
        .await
        .unwrap();
        assert_eq!(searched.exit_code, 0, "stderr: {}", searched.stderr);
        assert!(searched.stdout.contains("ALPHA_SPILL_MARKER_42"), "{}", searched.stdout);

        // 2. 仍严格拦截对 spill 文件的删除/写入，防止沙箱写逃逸
        let rm_spill = run_command_with_root(
            &format!("rm \"{spill_s}\""),
            Some(&cwd),
            None,
            Some(&base),
        )
        .await
        .unwrap();
        assert_ne!(rm_spill.exit_code, 0);
        assert!(rm_spill.stderr.contains("[blocked by --root"), "{}", rm_spill.stderr);
        assert!(spill_path.is_file());

        // 3. 仍严格拦截读取 `%TEMP%` 内未由本进程登记的同名模式文件
        let read_forged = run_command_with_root(
            &format!("slice \"{forged_s}:1-2\""),
            Some(&cwd),
            None,
            Some(&base),
        )
        .await
        .unwrap();
        assert_ne!(read_forged.exit_code, 0);
        assert!(
            read_forged.stderr.contains("[blocked by --root"),
            "{}",
            read_forged.stderr
        );

        let _ = fs::remove_file(&spill_path);
        let _ = fs::remove_file(&forged);
        workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }
}


