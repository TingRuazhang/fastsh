use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::digest::{self, JumpHint};
use crate::shell::{BatchJob, BatchOutput, RunOutput, SourceRef};
use crate::web;

pub const DEFAULT_RUN_MAX_OUTPUT_BYTES: usize = 16_384;
/// Antigravity 宿主单次内联上限约 10 KB，默认预算收紧为 8.8 KB 以避免频繁落盘触发二次读取。
pub const DEFAULT_ANTIGRAVITY_RUN_MAX_OUTPUT_BYTES: usize = 8_800;
pub const DEFAULT_BATCH_MAX_OUTPUT_BYTES: usize = 8_800;
const MAX_CMD_HEADER_CHARS: usize = 72;
const COMPACT_CMD_HEADER_CHARS: usize = 28;
const MAX_REGISTERED_SPILL_FILES: usize = 128;

static OVERFLOW_SEQ: AtomicU64 = AtomicU64::new(1);
/// 记录当前 `fastsh` 进程亲手生成的超限溢流（spill）文件规范路径，
/// 供 `--root` 沙箱模式安全放行只读回查（如 `slice` / `rg` / `cat`），
/// 同时严格禁止写入、删除或读取 `%TEMP%` 内的任意其他文件。
static REGISTERED_SPILL_FILES: OnceLock<Mutex<VecDeque<PathBuf>>> = OnceLock::new();

fn spill_registry() -> &'static Mutex<VecDeque<PathBuf>> {
    REGISTERED_SPILL_FILES.get_or_init(|| Mutex::new(VecDeque::new()))
}

fn same_path_ci(a: &Path, b: &Path) -> bool {
    a.to_string_lossy()
        .replace('/', "\\")
        .eq_ignore_ascii_case(&b.to_string_lossy().replace('/', "\\"))
}

/// 登记一个由当前 `fastsh` 进程创建的 spill 溢流文件，允许在 `--root` 沙箱下只读回查。
pub(crate) fn register_spill_file(path: &Path) {
    let canon = crate::shell::canonicalize_clean(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(mut reg) = spill_registry().lock() {
        if !reg.iter().any(|existing| same_path_ci(existing, &canon)) {
            if reg.len() >= MAX_REGISTERED_SPILL_FILES {
                reg.pop_front();
            }
            reg.push_back(canon);
        }
    }
}

/// 检查给定规范路径是否属于当前 `fastsh` 进程亲手登记的 spill 溢流文件。
pub(crate) fn is_registered_spill_file(canon_path: &Path) -> bool {
    let Ok(reg) = spill_registry().lock() else {
        return false;
    };
    reg.iter().any(|allowed| same_path_ci(allowed, canon_path))
}

pub fn configured_max_output_bytes(default_bytes: usize) -> usize {
    std::env::var("FASTSH_MAX_OUTPUT_BYTES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(default_bytes)
}

/// 按宿主客户端特性与环境变量覆写规则，计算单条命令的默认输出字节上限。
///
/// 当用户显式设置 `FASTSH_MAX_OUTPUT_BYTES` 时以环境变量为准；否则针对
/// `antigravity` 客户端自动采用 8.8 KB 预算，避开宿主 10 KB 内联落盘阈值。
pub(crate) fn default_run_max_output_bytes_with_env(
    client: &str,
    env_override: Option<&str>,
) -> usize {
    if let Some(parsed) = env_override.and_then(|v| v.trim().parse::<usize>().ok()) {
        return parsed;
    }
    if client.eq_ignore_ascii_case("antigravity") {
        DEFAULT_ANTIGRAVITY_RUN_MAX_OUTPUT_BYTES
    } else {
        DEFAULT_RUN_MAX_OUTPUT_BYTES
    }
}

/// 返回指定 MCP 客户端在单条命令或会话读取中应使用的默认最大输出字节数。
pub fn default_run_max_output_bytes_for_client(client: &str) -> usize {
    let env_val = std::env::var("FASTSH_MAX_OUTPUT_BYTES").ok();
    default_run_max_output_bytes_with_env(client, env_val.as_deref())
}

pub fn save_overflow_file(text: &str) -> Result<PathBuf, std::io::Error> {
    let ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    let seq = OVERFLOW_SEQ.fetch_add(1, Ordering::Relaxed);
    let save_path = std::env::temp_dir().join(format!("fastsh-out-{ms}-{seq}.txt"));
    std::fs::write(&save_path, text.as_bytes())?;
    register_spill_file(&save_path);
    Ok(save_path)
}

/// Length of an escape at the start of this slice. Incomplete sequences retain
/// the same plain-text recovery as full output, always at a UTF-8 boundary.
fn ansi_sequence_len(bytes: &[u8]) -> usize {
    let Some(&next) = bytes.get(1) else { return 1 };
    match next {
        b'[' => {
            // CSI parameters and intermediates precede a single ASCII final byte.
            let mut j = 2;
            while j < bytes.len() && (0x20..=0x3f).contains(&bytes[j]) {
                j += 1;
            }
            j + usize::from(bytes.get(j).is_some_and(|b| (0x40..=0x7e).contains(b)))
        }
        b']' => {
            // OSC hyperlinks terminate at BEL or ESC-backslash. A malformed
            // sequence must not swallow the next line of the log.
            let mut j = 2;
            while j < bytes.len() && bytes[j] != b'\n' {
                if bytes[j] == 0x07 { return j + 1; }
                if bytes[j] == 0x1b && bytes.get(j + 1) == Some(&b'\\') { return j + 2; }
                j += 1;
            }
            2
        }
        0x20..=0x2f => {
            // Other ECMA-48 sequences can contain multiple intermediates.
            let mut j = 2;
            while j < bytes.len() && (0x20..=0x2f).contains(&bytes[j]) {
                j += 1;
            }
            j + usize::from(bytes.get(j).is_some_and(|b| (0x30..=0x7e).contains(b)))
        }
        0x30..=0x7e => 2,
        _ => 1,
    }
}

/// Yield borrowed visible runs so a preview can skip an entire hyperlink and
/// copy only its visible label, even when the URL exceeds the preview budget.
fn ansi_text_segments(mut text: &str) -> impl Iterator<Item = &str> {
    std::iter::from_fn(move || {
        while !text.is_empty() {
            let next = memchr::memchr(0x1b, text.as_bytes()).unwrap_or(text.len());
            if next > 0 {
                let (visible, rest) = text.split_at(next);
                text = rest;
                return Some(visible);
            }
            text = &text[ansi_sequence_len(text.as_bytes())..];
        }
        None
    })
}

/// Strips ANSI/VT CSI and OSC escape sequences while preserving plain UTF-8 text.
pub fn strip_ansi(input: &str) -> String {
    ansi_text_segments(input).collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum SignalLevel {
    None,
    Warning,
    Error,
}

fn contains_keyword_outside_zero_count(lower: &str, kw: &str) -> bool {
    let bytes = lower.as_bytes();
    let mut start = 0usize;
    while let Some(rel) = lower[start..].find(kw) {
        let pos = start + rel;
        let after = pos + kw.len();

        // Ignore `<standalone '0'> <kw>` (e.g. "0 failed", "0 errors") while keeping "10 failed".
        let mut preceded_by_zero = false;
        let mut p = pos;
        while p > 0 && (bytes[p - 1] == b' ' || bytes[p - 1] == b'\t') {
            p -= 1;
        }
        if p > 0 && bytes[p - 1] == b'0' {
            let before_zero_is_boundary = p < 2 || !bytes[p - 2].is_ascii_alphanumeric();
            if before_zero_is_boundary {
                preceded_by_zero = true;
            }
        }

        // Ignore `<kw>[s][:|=] <standalone '0'>` (e.g. "Errors: 0", "failed: 0").
        let mut followed_by_zero = false;
        let mut q = after;
        if q < bytes.len() && bytes[q] == b's' {
            q += 1;
        }
        if q < bytes.len() && (bytes[q] == b':' || bytes[q] == b'=') {
            q += 1;
            while q < bytes.len() && (bytes[q] == b' ' || bytes[q] == b'\t') {
                q += 1;
            }
            if q < bytes.len() && bytes[q] == b'0' {
                let after_zero_is_boundary =
                    q + 1 >= bytes.len() || !bytes[q + 1].is_ascii_alphanumeric();
                if after_zero_is_boundary {
                    followed_by_zero = true;
                }
            }
        }

        if !preceded_by_zero && !followed_by_zero {
            return true;
        }
        start = pos + 1;
    }
    false
}

fn contains_cjk_error_outside_zero(trimmed: &str, kw: &str) -> bool {
    let mut start = 0usize;
    while let Some(rel) = trimmed[start..].find(kw) {
        let pos = start + rel;
        let before = trimmed[..pos].trim_end();
        let zero_prefixed = before
            .strip_suffix('0')
            .is_some_and(|rest| rest.chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric()))
            || before
                .strip_suffix("0个")
                .is_some_and(|rest| {
                    rest.chars().next_back().is_none_or(|c| !c.is_ascii_alphanumeric())
                })
            || before.ends_with('无')
            || before.ends_with("没有");
        if !zero_prefixed {
            return true;
        }
        start = pos + kw.len();
    }
    false
}

fn is_build_chatter_shape(trimmed: &str, lower: &str) -> bool {
    let prefix_match = trimmed.starts_with("Compiling ")
        || trimmed.starts_with("Downloading ")
        || trimmed.starts_with("Downloaded ")
        || trimmed.starts_with("Updating ")
        || trimmed.starts_with("Blocking waiting for file lock")
        || trimmed.starts_with("Locking ")
        || trimmed.starts_with("Fresh ")
        || trimmed.starts_with("Checking ")
        || trimmed.starts_with("Documenting ")
        || trimmed.starts_with("Scraping ")
        || trimmed.starts_with("Packaging ")
        || trimmed.starts_with("Archiving ")
        || trimmed.starts_with("Verifying ")
        || (trimmed.starts_with("make[")
            && (trimmed.contains("Entering directory") || trimmed.contains("Leaving directory")))
        || is_cmake_or_ninja_progress(trimmed)
        || is_c_compiler_command_line(trimmed)
        || is_frontend_build_chatter(trimmed);
    prefix_match
        && !lower.contains("error:")
        && !lower.contains("error[")
        && !contains_keyword_outside_zero_count(lower, "failed")
        && !lower.contains("fatal")
        && !lower.contains("panic")
        && !lower.contains("warning:")
}

fn is_passing_test_shape(trimmed: &str, lower: &str) -> bool {
    let pass_shape = (trimmed.starts_with("test ") && trimmed.ends_with("... ok"))
        || trimmed.starts_with("PASS ")
        || trimmed.starts_with("PASSED ")
        || trimmed.ends_with(" PASSED")
        || (trimmed.contains(" PASSED [") && trimmed.ends_with("%]"))
        || trimmed.starts_with("--- PASS")
        || (trimmed.starts_with("ok  ") && trimmed.contains('\t'))
        || trimmed.starts_with("✓ ");
    pass_shape
        && !contains_keyword_outside_zero_count(lower, "failed")
        && !lower.contains("panic")
        && !lower.contains("error:")
        && !lower.contains("traceback")
        && !lower.contains("assertion")
}

pub(crate) fn classify_signal_line(trimmed: &str) -> SignalLevel {
    if trimmed.is_empty() {
        return SignalLevel::None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if is_build_chatter_shape(trimmed, &lower) || is_passing_test_shape(trimmed, &lower) {
        return SignalLevel::None;
    }

    let starts_hard = lower.starts_with("error")
        || lower.starts_with("fatal")
        || lower.starts_with("panic")
        || lower.starts_with("fail");
    let explicit_warning_prefix = !starts_hard
        && !lower.contains("fatal error")
        && !lower.contains(": error:")
        && !lower.contains("error[")
        && (lower.starts_with("warning:")
            || lower.starts_with("warning[")
            || lower.starts_with("warn:")
            || lower.starts_with("warn ")
            || lower.starts_with("[warn")
            || lower.contains(": warning:")
            || lower.contains(": warning ")
            || lower.contains("] warn")
            || trimmed.starts_with("警告")
            || trimmed.starts_with("[警告"));
    if explicit_warning_prefix {
        return SignalLevel::Warning;
    }

    let has_exit_err = (lower.contains(" exit ")
        || lower.contains("exit code")
        || lower.contains("exit status"))
        && !lower.contains("exit code 0")
        && !lower.contains("exit code: 0")
        && !lower.contains("exit status 0")
        && !lower.contains("exit status: 0");

    let is_hard = contains_keyword_outside_zero_count(&lower, "error")
        || contains_keyword_outside_zero_count(&lower, "failed")
        || contains_keyword_outside_zero_count(&lower, "failure")
        || lower.contains("panic")
        || lower.contains("traceback")
        || lower.contains("assertion")
        || lower.contains("exception")
        || lower.contains("fatal")
        || lower.contains("caused by:")
        || lower.contains("segfault")
        || lower.contains("segmentation fault")
        || lower.contains("core dumped")
        || lower.contains("stack overflow")
        || lower.contains("out of memory")
        || lower.contains("unhandled")
        || lower.contains("aborted")
        || lower.contains("abort trap")
        || lower.contains("undefined reference")
        || lower.contains("unresolved external")
        || lower.contains("cannot find")
        || lower.contains("no such file")
        || lower.contains("permission denied")
        || lower.contains("command not found")
        || lower.starts_with("fail ")
        || lower.starts_with("fail:")
        || lower.starts_with("err:")
        || lower.starts_with("err ")
        || lower.starts_with("[err]")
        || trimmed.starts_with("E   ")
        || has_exit_err
        || contains_cjk_error_outside_zero(trimmed, "错误")
        || trimmed.contains("异常")
        || contains_cjk_error_outside_zero(trimmed, "失败")
        || trimmed.contains("致命")
        || trimmed.contains("报错")
        || trimmed.contains("崩溃")
        || contains_cjk_error_outside_zero(trimmed, "エラー")
        || contains_cjk_error_outside_zero(trimmed, "失敗")
        || trimmed.contains("例外")
        || trimmed.contains("致命的");
    if is_hard {
        return SignalLevel::Error;
    }

    if lower.contains("warning:")
        || lower.contains("[warn]")
        || lower.contains("warn:")
        || trimmed.contains("警告:")
        || trimmed.contains("警告：")
    {
        return SignalLevel::Warning;
    }

    SignalLevel::None
}

pub(crate) fn is_hard_error_line(trimmed: &str) -> bool {
    classify_signal_line(trimmed) == SignalLevel::Error
}

pub(crate) fn is_structured_error_line(trimmed: &str) -> bool {
    if !is_hard_error_line(trimmed) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with("error:")
        || lower.starts_with("error[")
        || lower.starts_with("fatal:")
        || lower.starts_with("fatal error")
        || lower.starts_with("traceback (most recent call last)")
        || lower.starts_with("thread '")
        || lower.starts_with("failed ")
        || lower.starts_with("failed:")
        || lower.starts_with("panic:")
        || lower.starts_with("panicked at")
        || lower.starts_with("caused by:")
        || lower.starts_with("[error]")
        || lower.starts_with("[err]")
        || lower.starts_with("[fatal]")
        || lower.starts_with("err:")
        || lower.starts_with("exception:")
        || lower.starts_with("unhandled")
        || trimmed.starts_with("E   ")
        || trimmed.starts_with("错误:")
        || trimmed.starts_with("错误：")
        || trimmed.starts_with("异常:")
        || trimmed.starts_with("异常：")
        || trimmed.starts_with("致命")
        || trimmed.starts_with("报错")
        || trimmed.starts_with("エラー:")
        || trimmed.starts_with("失敗:")
        || trimmed.starts_with("例外:")
        || lower.contains(" [error]")
        || lower.contains(" [fatal]")
        || lower.contains(" error ")
        || lower.contains(": error:")
        || lower.contains(": error ")
        || lower.contains(": fatal error")
        || lower.contains("]: error")
}

/// 判断单行是否为 CMake（`[ 42%] ...`）或 Ninja（`[12/80] ...`）编译进度行。
fn is_cmake_or_ninja_progress(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix('[') else {
        return false;
    };
    let Some((inner, after)) = rest.split_once(']') else {
        return false;
    };
    let inner = inner.trim();
    let valid_counter = if let Some(pct) = inner.strip_suffix('%') {
        !pct.is_empty() && pct.bytes().all(|b| b.is_ascii_digit())
    } else if let Some((cur, total)) = inner.split_once('/') {
        !cur.is_empty()
            && !total.is_empty()
            && cur.bytes().all(|b| b.is_ascii_digit())
            && total.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    };
    valid_counter && after.starts_with(' ')
}

/// 判断单行是否为嵌入式或桌面 C/C++ 编译器的纯命令回显行（不含告警与报错）。
fn is_c_compiler_command_line(trimmed: &str) -> bool {
    const COMPILERS: &[&str] = &[
        "arm-none-eabi-gcc ",
        "arm-none-eabi-g++ ",
        "gcc ",
        "g++ ",
        "clang ",
        "clang++ ",
        "cc ",
        "c++ ",
    ];
    COMPILERS.iter().any(|p| trimmed.starts_with(p)) && trimmed.contains(" -c ")
}

/// 判断单行是否为前端打包工具（Vite / Rollup / npm / pnpm）的高频刷屏进度行。
fn is_frontend_build_chatter(trimmed: &str) -> bool {
    trimmed.starts_with("transforming (")
        || trimmed.starts_with("rendering chunks (")
        || trimmed.starts_with("computing gzip size")
        || trimmed.starts_with("npm http fetch ")
        || trimmed.starts_with("Progress: resolved ")
        || (trimmed.starts_with("dist/") && trimmed.contains(" kB") && trimmed.contains("gzip:"))
}

pub(crate) fn is_build_chatter(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    is_build_chatter_shape(trimmed, &lower)
}

pub(crate) fn is_passing_test_line(trimmed: &str) -> bool {
    let lower = trimmed.to_ascii_lowercase();
    is_passing_test_shape(trimmed, &lower)
}

/// Deterministic CLI noise compressor: folds verbose build/test chatter and exact duplicates
/// while preserving 100% of failure/error/panic diagnostics.
pub fn fold_compact(input: &str) -> String {
    let raw_lines: Vec<&str> = input.lines().collect();
    if raw_lines.is_empty() {
        return String::new();
    }

    let mut out: Vec<String> = Vec::with_capacity(raw_lines.len());
    let mut i = 0;
    while i < raw_lines.len() {
        let trimmed = raw_lines[i].trim();

        if is_build_chatter(trimmed) {
            let start = i;
            while i < raw_lines.len() && is_build_chatter(raw_lines[i].trim()) {
                i += 1;
            }
            let count = i - start;
            if count > 4 {
                out.push(format!("[folded {count} build/compile progress lines]"));
            } else {
                for l in &raw_lines[start..i] {
                    out.push((*l).to_string());
                }
            }
            continue;
        }

        if is_passing_test_line(trimmed) {
            let start = i;
            while i < raw_lines.len() && is_passing_test_line(raw_lines[i].trim()) {
                i += 1;
            }
            let count = i - start;
            if count > 5 {
                out.push(format!("[folded {count} passing test lines]"));
            } else {
                for l in &raw_lines[start..i] {
                    out.push((*l).to_string());
                }
            }
            continue;
        }

        let line = raw_lines[i];
        let mut rep = 1usize;
        while i + rep < raw_lines.len() && raw_lines[i + rep] == line {
            rep += 1;
        }
        out.push(line.to_string());
        if rep > 2 {
            out.push(format!("... [repeated {} more times]", rep - 1));
        } else if rep == 2 {
            out.push(line.to_string());
        }
        i += rep;
    }

    let mut joined = out.join("\n");
    if input.ends_with('\n') && !joined.is_empty() {
        joined.push('\n');
    }
    joined
}

pub fn truncate_cmd_header(cmd: &str, max_chars: usize) -> String {
    let single_line: String = cmd.split_whitespace().collect::<Vec<_>>().join(" ");
    let count = single_line.chars().count();
    if count <= max_chars || max_chars < 4 {
        return single_line;
    }
    let prefix: String = single_line.chars().take(max_chars - 1).collect();
    format!("{prefix}…")
}

pub(crate) fn floor_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx > 0 && !s.is_char_boundary(idx) {
        idx -= 1;
    }
    idx
}

pub(crate) fn ceil_char_boundary(s: &str, mut idx: usize) -> usize {
    idx = idx.min(s.len());
    while idx < s.len() && !s.is_char_boundary(idx) {
        idx += 1;
    }
    idx
}

/// Strictly truncates UTF-8 `text` keeping head and tail so the returned string is NEVER longer
/// than `max_bytes` (when `max_bytes > 0`).
pub(crate) fn truncate_head_tail_strict(text: &str, max_bytes: usize, note: &str) -> String {
    if max_bytes == 0 || text.len() <= max_bytes {
        return text.to_string();
    }

    let total = text.len();
    let probe_marker = format!(
        "\n\n... [output capped: {total} bytes total, {total} bytes omitted; {note}] ...\n\n"
    );
    if max_bytes > probe_marker.len() + 32 {
        let body_budget = max_bytes - probe_marker.len();
        let head_target = body_budget / 2;
        let tail_target = body_budget - head_target;

        let mut head_end = floor_char_boundary(text, head_target);
        if let Some(nl) = text[..head_end].rfind('\n') {
            if nl > head_end / 3 {
                head_end = nl + 1;
            }
        }

        let raw_tail_start = total.saturating_sub(tail_target);
        let mut tail_start = ceil_char_boundary(text, raw_tail_start.max(head_end));
        if let Some(nl) = text[tail_start..].find('\n') {
            if tail_start + nl + 1 < total {
                tail_start += nl + 1;
            }
        }

        let head = text[..head_end].trim_end_matches('\n');
        let tail = text[tail_start..].trim_start_matches('\n');
        let omitted = total.saturating_sub(head.len() + tail.len());
        let candidate = if tail.is_empty() {
            format!("{head}\n\n... [output capped: {total} bytes total, {omitted} bytes omitted; {note}] ...")
        } else {
            format!("{head}\n\n... [output capped: {total} bytes total, {omitted} bytes omitted; {note}] ...\n\n{tail}")
        };
        if candidate.len() <= max_bytes {
            return candidate;
        }
    }

    let compact_marker = if note.is_empty() {
        format!("\n... [capped: {total}B] ...\n")
    } else {
        format!("\n... [capped: {total}B; {note}] ...\n")
    };
    if max_bytes > compact_marker.len() + 8 {
        let keep = max_bytes - compact_marker.len();
        let head_end = floor_char_boundary(text, keep);
        let candidate = format!("{}{}", &text[..head_end], compact_marker);
        if candidate.len() <= max_bytes {
            return candidate;
        }
    }

    let short = format!("[capped: {total}B; {note}]");
    if short.len() <= max_bytes {
        return short;
    }
    let minimal = format!("[capped: {total}B]");
    if minimal.len() <= max_bytes {
        return minimal;
    }
    text[..floor_char_boundary(text, max_bytes)].to_string()
}

pub fn cap_mcp_output(text: String, max_bytes: usize) -> String {
    let cleaned = strip_ansi(&text);
    if max_bytes == 0 || cleaned.len() <= max_bytes {
        return cleaned;
    }
    let saved_note = match save_overflow_file(&cleaned) {
        Ok(p) => format!(
            "full output saved to: {} — inspect with rg/head/slice",
            p.display()
        ),
        Err(e) => format!("failed to save full output: {e}"),
    };
    truncate_head_tail_strict(&cleaned, max_bytes, &saved_note)
}

fn prepare_run_body(out: &RunOutput, compact: bool) -> String {
    let mut body = String::new();
    if !out.stdout.is_empty() {
        body.push_str(&out.stdout);
        if !body.ends_with('\n') {
            body.push('\n');
        }
    }
    if !out.stderr.is_empty() {
        if !body.is_empty() {
            body.push_str("[stderr]\n");
        }
        body.push_str(&out.stderr);
        if !body.ends_with('\n') {
            body.push('\n');
        }
    }
    let clean = strip_ansi(&body);
    if compact {
        fold_compact(&clean)
    } else {
        clean
    }
}

pub struct FormattedOutput {
    pub text: String,
    pub raw_bytes: usize,
    pub sent_bytes: usize,
    pub spilled: bool,
}

#[cfg(test)]
pub fn format_capped_run(out: &RunOutput, max_bytes: usize, compact: bool) -> String {
    format_capped_run_measured(out, max_bytes, compact).text
}

pub fn format_capped_run_measured(out: &RunOutput, max_bytes: usize, compact: bool) -> FormattedOutput {
    let body = prepare_run_body(out, compact);
    let footer = out.timing_footer();
    let sep_len = usize::from(!body.is_empty() && !body.ends_with('\n'));
    let raw_bytes = body.len() + sep_len + footer.len();

    let un_capped = || -> String {
        if body.is_empty() {
            footer.clone()
        } else if body.ends_with('\n') {
            format!("{body}{footer}")
        } else {
            format!("{body}\n{footer}")
        }
    };

    if max_bytes == 0 || raw_bytes <= max_bytes {
        let text = un_capped();
        let sent_bytes = text.len();
        return FormattedOutput {
            text,
            raw_bytes,
            sent_bytes,
            spilled: false,
        };
    }

    let body_budget = max_bytes.saturating_sub(footer.len() + 1);
    let is_web_source = out.source_ref.is_some();
    if body_budget >= 32 {
        let capped = digest_for_run(out, &body, body_budget);
        let assembled = if capped.is_empty() {
            footer.clone()
        } else if capped.ends_with('\n') {
            format!("{capped}{footer}")
        } else {
            format!("{capped}\n{footer}")
        };
        if assembled.len() <= max_bytes {
            let sent_bytes = assembled.len();
            return FormattedOutput {
                text: assembled,
                raw_bytes,
                sent_bytes,
                spilled: !is_web_source,
            };
        }
    }
    let full = un_capped();
    let text = truncate_head_tail_strict(&full, max_bytes, "");
    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes,
        sent_bytes,
        spilled: !is_web_source,
    }
}

fn digest_local_output(
    body: &str,
    exit_failed: bool,
    has_both_streams: bool,
    budget: usize,
    line_offset: usize,
    hint: &JumpHint,
) -> String {
    if budget == 0 {
        return String::new();
    }
    let kind_hint = if exit_failed { Some("log") } else { None };
    let rendered = if has_both_streams && budget >= 240 {
        if let Some(pos) = body.rfind("\n[stderr]\n") {
            let marker = "\n[stderr]\n";
            let stdout_part = &body[..pos + 1];
            let stderr_part = &body[pos + marker.len()..];
            let stderr_line_offset =
                line_offset + stdout_part.bytes().filter(|&b| b == b'\n').count() + 1;
            let stderr_budget = (budget / 2)
                .min(stderr_part.len() + 24)
                .max(120)
                .min(budget.saturating_sub(80));
            let stderr_rendered = if stderr_part.len() <= stderr_budget {
                stderr_part.trim_end_matches('\n').to_string()
            } else {
                digest::smart_digest(
                    stderr_part,
                    stderr_budget,
                    Some("log"),
                    stderr_line_offset,
                    &JumpHint::None,
                )
            };
            let stdout_budget = budget.saturating_sub(stderr_rendered.len() + marker.len() + 2);
            if stdout_budget >= 64 {
                let stdout_rendered =
                    digest::smart_digest(stdout_part, stdout_budget, kind_hint, line_offset, hint);
                format!(
                    "{}{}{}",
                    stdout_rendered.trim_end_matches('\n'),
                    marker,
                    stderr_rendered
                )
            } else {
                format!("[stderr]\n{stderr_rendered}")
            }
        } else {
            digest::smart_digest(body, budget, kind_hint, line_offset, hint)
        }
    } else {
        digest::smart_digest(body, budget, kind_hint, line_offset, hint)
    };
    if rendered.len() > budget {
        truncate_head_tail_strict(&rendered, budget, "")
    } else {
        rendered
    }
}

fn digest_for_run(out: &RunOutput, body: &str, body_budget: usize) -> String {
    if body_budget == 0 {
        return String::new();
    }
    let rendered = if let Some(ref src) = out.source_ref {
        let hint = JumpHint::Web {
            url: src.url.clone(),
            compact_only: body_budget < 1_500,
        };
        if let Some(ref q) = src.query {
            if let Some(full) = web::read_cached_display_body(
                &src.url,
                false,
                src.keep_links,
                src.cache_path.as_deref(),
            ) {
                digest::extract_query_chunks(
                    &full,
                    q,
                    body_budget,
                    Some(&src.kind),
                    0,
                    &hint,
                )
            } else {
                digest::smart_digest(body, body_budget, Some(&src.kind), 0, &hint)
            }
        } else {
            digest::smart_digest(body, body_budget, Some(&src.kind), 0, &hint)
        }
    } else {
        let cleaned = strip_ansi(body);
        let hint = match save_overflow_file(&cleaned) {
            Ok(p) => JumpHint::SpillFile {
                path: p.display().to_string(),
                is_batch: false,
            },
            Err(_) => JumpHint::None,
        };
        let exit_failed = out.exit_code != 0 || out.timed_out;
        let has_both_streams = !out.stdout.is_empty() && !out.stderr.is_empty();
        digest_local_output(&cleaned, exit_failed, has_both_streams, body_budget, 0, &hint)
    };
    if rendered.len() > body_budget {
        truncate_head_tail_strict(&rendered, body_budget, "")
    } else {
        rendered
    }
}

// Keep the execution streams for dependencies and metrics. These response views are
// applied after the scheduler finishes and still obey the shared batch byte budget.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, serde::Deserialize, rmcp::schemars::JsonSchema)]
#[schemars(crate = "rmcp::schemars")]
#[serde(rename_all = "snake_case")]
pub enum JobOutput {
    #[default]
    Full,
    Summary,
    OnError,
}

/// Collect at most 160 visible bytes. Lines containing only whitespace and
/// terminal controls are skipped when choosing the final message in a stream.
fn summary_line_preview(line: &str) -> Option<String> {
    const LIMIT: usize = 160;
    let mut preview = String::new();
    let mut truncated = false;
    let mut has_text = false;
    for part in ansi_text_segments(line) {
        has_text |= !part.trim().is_empty();
        if !truncated {
            let end = floor_char_boundary(part, LIMIT - preview.len());
            preview.push_str(&part[..end]);
            truncated = end < part.len();
        }
        if truncated && has_text {
            preview.push('…');
            break;
        }
    }
    has_text.then_some(preview)
}

/// Summarize stdout and stderr independently. Byte counts describe the original
/// captured streams; selecting a preview never changes data seen by later jobs.
fn summarize_job(run: &RunOutput) -> String {
    let mut summary = format!("[ok · {} B stdout, {} B stderr]\n", run.stdout.len(), run.stderr.len());
    for (label, stream) in [("stdout", &run.stdout), ("stderr", &run.stderr)] {
        if let Some(preview) = stream.lines().rev().find_map(summary_line_preview) {
            summary.push_str(&format!("{label}: {preview}\n"));
        }
    }
    summary
}

/// Formats `run_batch` output while enforcing an optional total byte budget across all jobs
/// with proportional per-job fairness (short jobs stay 100% verbatim).
#[cfg(test)]
pub fn format_budgeted_batch(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: bool,
) -> String {
    format_budgeted_batch_measured(batch, jobs, total_budget, compact, &[]).text
}

pub fn format_budgeted_batch_measured(
    batch: &BatchOutput,
    jobs: &[BatchJob],
    total_budget: usize,
    compact: bool,
    modes: &[JobOutput],
) -> FormattedOutput {
    let mut headers = Vec::with_capacity(jobs.len());
    let mut bodies = Vec::with_capacity(jobs.len());
    let mut footers = Vec::with_capacity(jobs.len());
    let mut src_refs: Vec<Option<&SourceRef>> = Vec::with_capacity(jobs.len());
    let mut exit_failed_flags: Vec<bool> = Vec::with_capacity(jobs.len());
    let mut has_both_streams_flags: Vec<bool> = Vec::with_capacity(jobs.len());

    let mut builtin_count = 0usize;
    let mut external_count = 0usize;
    let mut error_count = 0usize;
    let mut skipped_count = 0usize;

    let build_headers = |limit: usize| -> Vec<String> {
        jobs.iter()
            .enumerate()
            .map(|(i, job)| {
                let short_cmd = truncate_cmd_header(&job.cmd, limit);
                match &job.id {
                    Some(id) => format!("=== [{} · {id}] {short_cmd} ===\n", i + 1),
                    None => format!("=== [{}] {short_cmd} ===\n", i + 1),
                }
            })
            .collect()
    };
    headers.extend(build_headers(MAX_CMD_HEADER_CHARS));

    for (index, res) in batch.results.iter().enumerate() {
        match res {
            Ok(run) => {
                if run.used_external {
                    external_count += 1;
                } else {
                    builtin_count += 1;
                }
                let failed = run.exit_code != 0 || run.timed_out;
                if failed {
                    error_count += 1;
                }
                exit_failed_flags.push(failed);
                // Select a view only after execution. For a failed or timed-out job the
                // usual formatter retains both streams and the exit status, even in on_error.
                let mode = if failed {
                    JobOutput::Full
                } else {
                    modes.get(index).copied().unwrap_or_default()
                };
                let body = match mode {
                    JobOutput::Full => prepare_run_body(run, compact),
                    JobOutput::Summary => summarize_job(run),
                    JobOutput::OnError => "[ok]\n".to_owned(),
                };
                let full = mode == JobOutput::Full;
                has_both_streams_flags.push(full && !run.stdout.is_empty() && !run.stderr.is_empty());
                bodies.push(body);
                footers.push(run.timing_footer());
                // A compacted web result must not re-expand a successful summary from cache.
                src_refs.push(if full { run.source_ref.as_ref() } else { None });
            }
            Err(err) => {
                // A dependency skip never ran and has its own footer counter.
                if crate::shell::is_skipped_job(err) {
                    skipped_count += 1;
                } else {
                    error_count += 1;
                }
                exit_failed_flags.push(true);
                has_both_streams_flags.push(false);
                bodies.push(format!("{err}\n"));
                footers.push("[0ms · error]".to_string());
                src_refs.push(None);
            }
        }
    }

    let total = batch.results.len();
    let mut footer_parts = vec![
        format!("{}ms", batch.total_elapsed_ms),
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
    let batch_footer = format!("\n\n[{}]", footer_parts.join(" · "));

    let raw_len: usize = headers.iter().map(|h| h.len()).sum::<usize>()
        + bodies.iter().map(|b| b.len()).sum::<usize>()
        + footers.iter().map(|f| f.len() + 1).sum::<usize>()
        + jobs.len().saturating_sub(1) * 2
        + batch_footer.len();

    let assemble_with = |hdrs: &[String], cur_bodies: &[String], extra_note: Option<&str>| -> String {
        let mut out = String::new();
        for i in 0..jobs.len() {
            if i > 0 {
                out.push_str("\n\n");
            }
            out.push_str(&hdrs[i]);
            let b = &cur_bodies[i];
            if !b.is_empty() {
                out.push_str(b);
                if !b.ends_with('\n') {
                    out.push('\n');
                }
            }
            out.push_str(&footers[i]);
        }
        out.push_str(&batch_footer);
        if let Some(note) = extra_note {
            out.push('\n');
            out.push_str(note);
        }
        out
    };

    if total_budget == 0 || raw_len <= total_budget {
        let text = assemble_with(&headers, &bodies, None);
        let len = text.len();
        return FormattedOutput {
            text,
            raw_bytes: len,
            sent_bytes: len,
            spilled: false,
        };
    }

    // Build complete raw output once AND record exact 0-based line offset for each job body
    let mut raw_full = String::with_capacity(raw_len);
    let mut job_line_offsets = Vec::with_capacity(jobs.len());
    let mut cur_lines = 0usize;
    for i in 0..jobs.len() {
        if i > 0 {
            raw_full.push_str("\n\n");
            cur_lines += 2;
        }
        raw_full.push_str(&headers[i]);
        cur_lines += headers[i].bytes().filter(|&c| c == b'\n').count();
        job_line_offsets.push(cur_lines);
        let b = &bodies[i];
        if !b.is_empty() {
            raw_full.push_str(b);
            cur_lines += b.bytes().filter(|&c| c == b'\n').count();
            if !b.ends_with('\n') {
                raw_full.push('\n');
                cur_lines += 1;
            }
        }
        raw_full.push_str(&footers[i]);
        cur_lines += footers[i].bytes().filter(|&c| c == b'\n').count();
    }
    raw_full.push_str(&batch_footer);

    let raw_full_bytes = raw_full.len();
    let spill_path = save_overflow_file(&raw_full);
    let (spill_path_str, spill_note) = match &spill_path {
        Ok(p) => {
            let s = p.display().to_string();
            (Some(s.clone()), format!("full batch saved to: {s}"))
        }
        Err(e) => (None, format!("failed to save batch: {e}")),
    };
    let footer_hint =
        format!("[batch output capped at {total_budget}B from {raw_len}B — {spill_note}]");

    let calc_fixed_overhead = |hdrs: &[String]| -> usize {
        hdrs.iter().map(|h| h.len()).sum::<usize>()
            + footers.iter().map(|f| f.len() + 1).sum::<usize>()
            + jobs.len().saturating_sub(1) * 2
            + batch_footer.len()
            + footer_hint.len()
            + 8
    };

    let mut fixed_overhead = calc_fixed_overhead(&headers);
    if fixed_overhead.saturating_mul(2) > total_budget && jobs.len() >= 8 {
        headers = build_headers(COMPACT_CMD_HEADER_CHARS);
        fixed_overhead = calc_fixed_overhead(&headers);
    }

    let body_budget = total_budget.saturating_sub(fixed_overhead);

    // Two-pass water-filling allocation so short outputs never lose bytes to one huge job
    let mut alloc = vec![None::<usize>; jobs.len()];
    let mut rem_budget = body_budget;
    let mut remaining = jobs.len();

    loop {
        if remaining == 0 {
            break;
        }
        let fair_share = rem_budget / remaining;
        let mut changed = false;
        for i in 0..jobs.len() {
            if alloc[i].is_none() && bodies[i].len() <= fair_share {
                alloc[i] = Some(bodies[i].len());
                rem_budget = rem_budget.saturating_sub(bodies[i].len());
                remaining -= 1;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let capped_bodies: Vec<String> = match rem_budget.checked_div(remaining) {
        None => bodies,
        Some(share) => bodies
            .into_iter()
            .enumerate()
            .map(|(i, b)| {
                if alloc[i].is_some() || b.len() <= share {
                    b
                } else if share == 0 {
                    String::new()
                } else if let Some(src) = src_refs[i] {
                    let hint = JumpHint::Web {
                        url: src.url.clone(),
                        compact_only: share < 1_500,
                    };
                    let d = if let Some(ref q) = src.query {
                        if let Some(full) = web::read_cached_display_body(
                            &src.url,
                            false,
                            src.keep_links,
                            src.cache_path.as_deref(),
                        ) {
                            digest::extract_query_chunks(
                                &full,
                                q,
                                share,
                                Some(&src.kind),
                                0,
                                &hint,
                            )
                        } else {
                            digest::smart_digest(&b, share, Some(&src.kind), 0, &hint)
                        }
                    } else {
                        digest::smart_digest(&b, share, Some(&src.kind), 0, &hint)
                    };
                    if d.len() > share {
                        truncate_head_tail_strict(&d, share, "")
                    } else {
                        d
                    }
                } else {
                    let hint = match &spill_path_str {
                        Some(p) => JumpHint::SpillFile {
                            path: p.clone(),
                            is_batch: true,
                        },
                        None => JumpHint::None,
                    };
                    let d = digest_local_output(
                        &b,
                        exit_failed_flags[i],
                        has_both_streams_flags[i],
                        share,
                        job_line_offsets[i],
                        &hint,
                    );
                    if d.len() > share {
                        truncate_head_tail_strict(&d, share, "")
                    } else {
                        d
                    }
                }
            })
            .collect(),
    };

    let assembled = assemble_with(&headers, &capped_bodies, Some(&footer_hint));
    if assembled.len() <= total_budget {
        let sent_bytes = assembled.len();
        return FormattedOutput {
            text: assembled,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
        };
    }

    // Tight budget fallback: preserve short jobs (alloc[i].is_some()) and only shrink oversized bodies
    let compacted_bodies: Vec<String> = capped_bodies
        .iter()
        .enumerate()
        .map(|(i, b)| {
            if alloc[i].is_some() && b.len() <= 256 {
                b.clone()
            } else if b.len() > 128 {
                truncate_head_tail_strict(b, 128, "")
            } else {
                b.clone()
            }
        })
        .collect();
    let retry = assemble_with(&headers, &compacted_bodies, Some(&footer_hint));
    if retry.len() <= total_budget {
        let sent_bytes = retry.len();
        return FormattedOutput {
            text: retry,
            raw_bytes: raw_full_bytes,
            sent_bytes,
            spilled: true,
        };
    }
    let text = truncate_head_tail_strict(&assembled, total_budget, &spill_note);
    let sent_bytes = text.len();
    FormattedOutput {
        text,
        raw_bytes: raw_full_bytes,
        sent_bytes,
        spilled: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_run(stdout: &str) -> RunOutput {
        RunOutput {
            stdout: stdout.to_string(),
            stderr: String::new(),
            exit_code: 0,
            elapsed_ms: 5,
            elapsed_us: 5000,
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

    #[test]
    fn batch_success_modes_preserve_failures_timeouts_and_skips() {
        let make_job = |cmd: &str| BatchJob {
            id: None, cmd: cmd.into(), cwd: None, timeout_ms: None,
            after: Vec::new(), after_any: Vec::new(),
        };
        let jobs = ["one", "two", "three", "four", "five", "six"].map(make_job);
        let mut summarized = mk_run(&format!("discarded first line\n{}", "界".repeat(80)));
        summarized.stderr = "discarded first warning\nlast warning\n".into();
        let mut failed = mk_run("failed stdout");
        failed.stderr = "failure details".into();
        failed.exit_code = 7;
        let mut timeout = mk_run("timeout details");
        timeout.timed_out = true;
        let batch = BatchOutput {
            results: vec![Ok(mk_run("hidden intermediate")), Ok(summarized), Ok(failed), Ok(timeout),
                          Err("skipped: dependency failed".into()), Ok(mk_run("final answer"))],
            total_elapsed_ms: 5,
        };
        let modes = [JobOutput::OnError, JobOutput::Summary, JobOutput::OnError,
                     JobOutput::Summary, JobOutput::OnError, JobOutput::Full];
        let full = format_budgeted_batch(&batch, &jobs, 0, false);
        assert_eq!(full, format_budgeted_batch_measured(&batch, &jobs, 0, false,
                                                         &[JobOutput::Full; 6]).text);

        // Visible success projections still pass through the same total response budget.
        // With a normal budget, failures, timeout and skip reasons must survive verbatim.
        let out = format_budgeted_batch_measured(&batch, &jobs, 8800, false, &modes);
        assert!(!out.spilled);
        for expected in ["[ok]", "界…", "stderr: last warning", "failed stdout", "failure details",
                         "exit 7", "timeout details", "timed out", "skipped: dependency failed", "final answer",
                         "2 failed · 1 skipped"] {
            assert!(out.text.contains(expected), "{expected}: {}", out.text);
        }
        for hidden in ["hidden intermediate", "discarded first line", "discarded first warning"] {
            assert!(!out.text.contains(hidden));
        }
        let capped = format_budgeted_batch_measured(&batch, &jobs, 110, false, &modes);
        assert!(capped.sent_bytes <= 110);
    }

    #[test]
    fn summaries_choose_visible_text_before_applying_byte_limits() {
        // A URL longer than the preview budget still contributes zero visible bytes.
        let url = "a".repeat(300);
        let mut run = mk_run(&format!("\x1b]8;;https://example.invalid/{url}\x1b\\report\x1b]8;;\x1b\\\n\x1b[0m\n"));
        run.stderr = "warning\n\x1b[0m  \n".into();
        let summary = summarize_job(&run);
        assert!(summary.contains("\nstdout: report\nstderr: warning\n"), "{summary}");
        assert_eq!(summary_line_preview("\x1b[0m  \x1b[31m"), None);
        assert_eq!(summary_line_preview(&format!("{}\x1b[0m界x", "a".repeat(159))),
                   Some(format!("{}…", "a".repeat(159))));
    }

    #[test]
    fn strip_ansi_removes_colors_and_osc() {
        let raw = "\x1b[31merror\x1b[0m: plain \x1b]0;title\x07text\n";
        assert_eq!(strip_ansi(raw), "error: plain text\n");
    }

    #[test]
    fn fold_compact_collapses_chatter_but_keeps_errors() {
        let mut lines = Vec::new();
        for i in 0..10 {
            lines.push(format!("   Compiling crate_{i} v0.1.0"));
        }
        lines.push("error[E0308]: mismatched types".to_string());
        for _ in 0..8 {
            lines.push("test mod::ok_test ... ok".to_string());
        }
        let folded = fold_compact(&lines.join("\n"));
        assert!(folded.contains("folded 10 build/compile"));
        assert!(folded.contains("error[E0308]: mismatched types"));
        assert!(folded.contains("folded 8 passing test lines"));
    }

    #[test]
    fn fold_compact_pytest_passes_but_keeps_all_failures() {
        let mut lines = Vec::new();
        for i in 0..400 {
            lines.push(format!("PASSED tests/test_mod{}.py::test_case_{i}", i % 40));
        }
        lines.push("FAILED tests/test_mod0.py::test_case_0 - AssertionError: expected 200, got 500".to_string());
        for i in 400..800 {
            lines.push(format!("tests/test_mod{}.py::test_case_{i} PASSED [ 50%]", i % 40));
        }
        let folded = fold_compact(&lines.join("\n"));
        assert_eq!(
            folded.matches("folded 400 passing test lines").count(),
            2,
            "{folded}"
        );
        assert!(folded.contains("FAILED tests/test_mod0.py::test_case_0"), "{folded}");
        assert!(folded.len() < 800, "pytest log should fold to a few lines, got {}", folded.len());
    }

    #[test]
    fn budgeted_batch_preserves_short_jobs_and_caps_total() {
        let jobs = vec![
            BatchJob { id: None, cmd: "short_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "huge_one".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
            BatchJob { id: None, cmd: "short_two".into(), cwd: None, timeout_ms: None, after: vec![], after_any: vec![] },
        ];
        let huge = (0..1000).map(|i| format!("HUGE_LINE_{i:04}_ABCDEFGHIJKLMNOPQRSTUVWXYZ\n")).collect::<String>();
        let batch = BatchOutput {
            results: vec![
                Ok(mk_run("EXACT_SHORT_1\n")),
                Ok(mk_run(&huge)),
                Ok(mk_run("EXACT_SHORT_2\n")),
            ],
            total_elapsed_ms: 12,
        };

        let out = format_budgeted_batch(&batch, &jobs, 4096, false);
        assert!(out.len() <= 4096, "got {}", out.len());
        assert!(out.contains("EXACT_SHORT_1"));
        assert!(out.contains("EXACT_SHORT_2"));
        assert!(out.contains("full batch saved to:"));

        // Clean up spill file
        if let Some(start) = out.find("full batch saved to: ") {
            let rest = &out[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn strict_caps_never_exceed_budget() {
        let big = "αβγδεζηθικλμνξοπρστυφχψω\n".repeat(400);
        let run = mk_run(&big);
        let cleanup_spill = |s: &str| {
            if let Some(start) = s.find("full output saved to: ") {
                let rest = &s[start + "full output saved to: ".len()..];
                if let Some(end) = rest.find(" — ") {
                    let _ = std::fs::remove_file(rest[..end].trim());
                }
            }
        };
        for cap in [200usize, 512, 1024, 4096] {
            let formatted = format_capped_run(&run, cap, false);
            cleanup_spill(&formatted);
            assert!(formatted.len() <= cap, "run cap {cap} exceeded: {}", formatted.len());
            let capped_only = cap_mcp_output(big.clone(), cap);
            cleanup_spill(&capped_only);
            assert!(capped_only.len() <= cap, "mcp cap {cap} exceeded: {}", capped_only.len());
        }
    }

    #[test]
    fn format_capped_run_with_source_ref_avoids_duplicate_spill_file() {
        let mut big_md = String::from("# Web Guide\n\n");
        for i in 0..80 {
            big_md.push_str(&format!(
                "## Topic {i}\nDetailed explanation of subsystem {i} with concrete examples and APIs.\n\n"
            ));
        }
        assert!(big_md.len() > 5_000);
        let mut run = mk_run(&big_md);
        run.source_ref = Some(SourceRef {
            url: "https://docs.example.test/guide".into(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        let formatted = format_capped_run(&run, 2_200, false);
        assert!(formatted.len() <= 2_200, "got {}B", formatted.len());
        assert!(formatted.contains("https://docs.example.test/guide"));
        assert!(!formatted.contains("full output saved to:"));
    }

    #[test]
    fn mixed_17_job_batch_at_8800_keeps_short_verbatim_compacts_urls_and_maps_spill_lines() {
        let mut jobs = Vec::new();
        let mut results = Vec::new();

        // 12 short jobs
        for i in 0..12 {
            let cmd = format!("echo short_{i:02}");
            let body = format!("SHORT_OK_{i:02}\n");
            jobs.push(BatchJob {
                id: Some(format!("s{i:02}")),
                cmd,
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            });
            results.push(Ok(mk_run(&body)));
        }

        // Job 13 (idx 12): huge local build log
        let mut build_log = String::new();
        for i in 0..90 {
            build_log.push_str(&format!("   Compiling crate_{i:02} v0.1.0\n"));
        }
        build_log.push_str("error[E0308]: mismatched types in core/src/lib.rs:42\n");
        jobs.push(BatchJob {
            id: Some("bld".into()),
            cmd: "cargo build".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(mk_run(&build_log)));

        // Job 14 (idx 13): huge local Markdown doc
        let mut local_md = String::from("# Local Spec\n\nIntro summary line.\n\n");
        for i in 0..36 {
            local_md.push_str(&format!("## Section {i:02}\nBody paragraph {i} describing config options and benchmarks in detail.\nLine extra A{i}.\nLine extra B{i}.\n\n"));
        }
        jobs.push(BatchJob {
            id: Some("md".into()),
            cmd: "cat spec.md".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(mk_run(&local_md)));

        // Job 15 (idx 14): huge local Rust source
        let mut local_rs = String::from("pub mod core_engine {\n");
        for i in 0..140 {
            local_rs.push_str(&format!(
                "    pub fn handler_{i:03}(x: usize) -> usize {{\n        x + {i}\n    }}\n"
            ));
        }
        local_rs.push_str("}\n");
        jobs.push(BatchJob {
            id: Some("rs".into()),
            cmd: "cat src/engine.rs".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(mk_run(&local_rs)));

        // Job 16 (idx 15): huge web doc (non-query) with 140+ char URL
        let long_url_a = format!(
            "https://docs.very-long-domain.example.test/api/v2/reference/{}",
            "segment_alpha_".repeat(8)
        );
        assert!(long_url_a.len() > 140);
        let mut web_a = String::from("# Remote API Reference\n\n");
        for i in 0..32 {
            web_a.push_str(&format!("## Endpoint {i}\nReturns JSON payload {i} for orchestration.\n\n"));
        }
        let mut run_web_a = mk_run(&web_a);
        run_web_a.source_ref = Some(SourceRef {
            url: long_url_a.clone(),
            cache_path: None,
            kind: "md".into(),
            query: None,
            keep_links: false,
            filtered: false,
        });
        jobs.push(BatchJob {
            id: Some("wa".into()),
            cmd: format!("fetch {long_url_a}"),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(run_web_a));

        // Job 17 (idx 16): huge web doc with query + cached .txt file (rendered once at exact batch share)
        let long_url_b = format!(
            "https://wiki.very-long-domain.example.test/articles/system/{}",
            "watcher_notes_".repeat(8)
        );
        assert!(long_url_b.len() > 140);
        let full_cached_b = "# System Notes\n\nFiller intro.\n\n## File Watcher\nUses ReadDirectoryChangesW overlapped IO and queue_events cleanly.\n\n## Footer\nEnd notes.\n".to_string()
            + &"More unrelated filler text paragraph here.\n\n".repeat(60);
        let tmp_txt = std::env::temp_dir().join(format!("fastsh-batch-query-{}.txt", std::process::id()));
        std::fs::write(&tmp_txt, &full_cached_b).unwrap();
        let mut run_web_b = mk_run(&"x".repeat(4000));
        run_web_b.source_ref = Some(SourceRef {
            url: long_url_b.clone(),
            cache_path: Some(tmp_txt.clone()),
            kind: "md".into(),
            query: Some("ReadDirectoryChangesW watcher".into()),
            keep_links: false,
            filtered: true,
        });
        jobs.push(BatchJob {
            id: Some("wb".into()),
            cmd: format!("fetch {long_url_b} --query watcher"),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        results.push(Ok(run_web_b));

        let batch = BatchOutput {
            results,
            total_elapsed_ms: 42,
        };
        let rendered = format_budgeted_batch(&batch, &jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, false);
        assert!(
            rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            "exceeded 8800B: got {}B",
            rendered.len()
        );
        for i in 0..12 {
            assert!(
                rendered.contains(&format!("SHORT_OK_{i:02}")),
                "short job {i} was lost!"
            );
        }
        assert!(rendered.contains("error[E0308]"));
        // Web digest cards must stay compact and NOT repeat long URLs inside the body
        assert!(!rendered.contains(&long_url_a));
        assert!(!rendered.contains(&long_url_b));
        assert!(rendered.contains("ReadDirectoryChangesW"));

        // Verify spill file L<s-e> offsets match exact lines in saved batch spill file
        let marker = "full batch saved to: ";
        let s_pos = rendered.find(marker).expect("missing batch spill marker") + marker.len();
        let e_pos = rendered[s_pos..].find(']').unwrap() + s_pos;
        let spill_path = PathBuf::from(rendered[s_pos..e_pos].trim());
        let spill_text = std::fs::read_to_string(&spill_path).unwrap();
        let spill_lines: Vec<&str> = spill_text.lines().collect();

        // Extract job [14 · md] section from rendered output and verify every L<s-e> marker!
        let j14_start = rendered.find("=== [14").unwrap();
        let j15_start = rendered.find("=== [15").unwrap();
        let j14_slice = &rendered[j14_start..j15_start];
        let mut checked = 0usize;
        for line in j14_slice.lines() {
            if let Some(rest) = line.strip_prefix('L') {
                if let Some((range, heading)) = rest.split_once(' ') {
                    if let Some((s_str, _)) = range.split_once('-') {
                        if let Ok(line_no) = s_str.parse::<usize>() {
                            let hd = heading.split(" — ").next().unwrap_or(heading).trim();
                            let hd_clean = hd.split(" [").next().unwrap_or(hd).trim();
                            if hd_clean.starts_with('#') {
                                assert_eq!(
                                    spill_lines[line_no - 1].trim(),
                                    hd_clean,
                                    "spill L{line_no} mismatch for {hd_clean}"
                                );
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(checked >= 1, "expected at least 1 L<s-e> heading check in j14:\n{j14_slice}");

        let _ = std::fs::remove_file(&spill_path);
        let _ = std::fs::remove_file(&tmp_txt);
    }

    #[test]
    fn strip_ansi_preserves_utf8_and_strips_iso2022_and_zero_share_batch_caps() {
        assert_eq!(strip_ansi("\x1b(Bhello\x1bé world\x1b[31m!"), "helloé world!");

        let long = "line\n".repeat(400);
        let jobs: Vec<BatchJob> = (0..10)
            .map(|i| BatchJob {
                id: Some(format!("j{i}")),
                cmd: format!("echo {i}"),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            })
            .collect();
        let batch = BatchOutput {
            results: (0..10).map(|_| Ok(mk_run(&long))).collect(),
            total_elapsed_ms: 10,
        };
        // Very tight budget where remaining share can hit 0: must never emit full untruncated bodies.
        let rendered = format_budgeted_batch(&batch, &jobs, 160, false);
        assert!(rendered.len() <= 160, "rendered len {}", rendered.len());
        if let Some(start) = rendered.find("full batch saved to: ") {
            let rest = &rendered[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn stderr_error_survives_huge_stdout_and_passing_error_names_fold() {
        // 1. Huge stdout + failing stderr capped at 2000B preserves stderr FatalError
        let big_stdout = (0..600)
            .map(|i| format!("stdout progress record number {i:04} padding payload text\n"))
            .collect::<String>();
        assert!(big_stdout.len() > 25_000);
        let mut run = mk_run(&big_stdout);
        run.stderr = "FatalError: disk full at writer.rs:99\n".to_string();
        run.exit_code = 1;

        let formatted = format_capped_run(&run, 2000, false);
        assert!(formatted.len() <= 2000, "got {}B", formatted.len());
        assert!(
            formatted.contains("FatalError: disk full at writer.rs:99"),
            "stderr error was dropped:\n{formatted}"
        );
        if let Some(start) = formatted.find("full output saved to: ") {
            let rest = &formatted[start + "full output saved to: ".len()..];
            if let Some(end) = rest.find(" — ") {
                let _ = std::fs::remove_file(rest[..end].trim());
            }
        }

        // 2. Compiling thiserror & passing tests with `_errors` in name fold cleanly
        let mut lines = vec!["   Compiling thiserror v2.0.0".to_string()];
        for i in 0..9 {
            lines.push(format!("   Compiling crate_{i} v0.1.0"));
        }
        lines.push("test output::tests::keeps_errors ... ok".to_string());
        for i in 0..9 {
            lines.push(format!("test output::tests::ok_{i} ... ok"));
        }
        let folded = fold_compact(&lines.join("\n"));
        assert!(folded.contains("folded 10 build/compile progress lines"), "{folded}");
        assert!(folded.contains("folded 10 passing test lines"), "{folded}");

        // 3. SignalLevel unit checks
        assert_eq!(classify_signal_line("test result: ok. 10 passed; 0 failed"), SignalLevel::None);
        assert_eq!(
            classify_signal_line("test result: FAILED. 9 passed; 1 failed"),
            SignalLevel::Error
        );
        assert_eq!(classify_signal_line("10 failed"), SignalLevel::Error);
        assert_eq!(
            classify_signal_line("warning: unused variable: error_count"),
            SignalLevel::Warning
        );
        assert_eq!(classify_signal_line("Errors: 0"), SignalLevel::None);

        // 4. Multi-job batch forcing Zoom 2 (<1200B) share preserves failing job's error[E0599]
        let mut batch_jobs = Vec::new();
        let mut batch_results = Vec::new();
        for i in 0..7 {
            batch_jobs.push(BatchJob {
                id: Some(format!("j{i}")),
                cmd: format!("echo big_{i}"),
                cwd: None,
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            });
            let big = (0..120)
                .map(|k| format!("job {i} regular output line {k:03} filler content\n"))
                .collect::<String>();
            batch_results.push(Ok(mk_run(&big)));
        }
        let mut fail_log = String::new();
        for i in 0..30 {
            fail_log.push_str(&format!("warning: field `f{i}` is never read\n"));
        }
        fail_log.push_str("error[E0599]: no method named `bogus` found\n");
        let mut fail_run = mk_run(&fail_log);
        fail_run.exit_code = 1;
        batch_jobs.push(BatchJob {
            id: Some("fail".into()),
            cmd: "cargo check".into(),
            cwd: None,
            timeout_ms: None,
            after: vec![],
            after_any: vec![],
        });
        batch_results.push(Ok(fail_run));

        let batch = BatchOutput {
            results: batch_results,
            total_elapsed_ms: 25,
        };
        let rendered = format_budgeted_batch(&batch, &batch_jobs, DEFAULT_BATCH_MAX_OUTPUT_BYTES, false);
        assert!(
            rendered.len() <= DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            "exceeded 8800B: {}B",
            rendered.len()
        );
        assert!(rendered.contains("error[E0599]"), "batch dropped error[E0599]:\n{rendered}");
        if let Some(start) = rendered.find("full batch saved to: ") {
            let rest = &rendered[start + "full batch saved to: ".len()..];
            let end = rest.find(']').unwrap_or(rest.len());
            let _ = std::fs::remove_file(rest[..end].trim());
        }
    }

    #[test]
    fn client_default_run_budget_adapts_for_antigravity_and_respects_env_override() {
        assert_eq!(
            default_run_max_output_bytes_with_env("antigravity", None),
            DEFAULT_ANTIGRAVITY_RUN_MAX_OUTPUT_BYTES
        );
        assert_eq!(
            default_run_max_output_bytes_with_env("claude-code", None),
            DEFAULT_RUN_MAX_OUTPUT_BYTES
        );
        // 显式环境变量覆盖必须优先于客户端默认预算（包括传 0 关闭限制）
        assert_eq!(
            default_run_max_output_bytes_with_env("antigravity", Some("24576")),
            24_576
        );
        assert_eq!(
            default_run_max_output_bytes_with_env("antigravity", Some("0")),
            0
        );
        // 非法环境变量值回退到客户端默认预算
        assert_eq!(
            default_run_max_output_bytes_with_env("antigravity", Some("not-a-num")),
            DEFAULT_ANTIGRAVITY_RUN_MAX_OUTPUT_BYTES
        );
    }

    #[test]
    fn fold_compact_collapses_gcc_cmake_and_vite_chatter_while_keeping_errors() {
        let log = "\
[ 10%] Building C object Core/Src/main.c.obj
[ 20%] Building C object Core/Src/modbus.c.obj
[ 30%] Building C object Core/Src/crc.c.obj
arm-none-eabi-gcc -mcpu=cortex-m4 -O2 -c Core/Src/adc.c -o build/adc.o
arm-none-eabi-gcc -mcpu=cortex-m4 -O2 -c Core/Src/tim.c -o build/tim.o
[ 60%] Linking C executable firmware.elf
error[E0308]: mismatched types
 --> crates/bwcm-core/src/lib.rs:42:12
note: expected `u16`, found `i32`
dist/assets/index-1.js   12.34 kB │ gzip: 4.10 kB
dist/assets/index-2.js   22.10 kB │ gzip: 7.20 kB
dist/assets/index-3.js   18.50 kB │ gzip: 5.80 kB
dist/assets/index-4.js   11.00 kB │ gzip: 3.40 kB
dist/assets/index-5.js   19.20 kB │ gzip: 6.10 kB
dist/assets/index-6.js   14.80 kB │ gzip: 4.90 kB
";
        let folded = fold_compact(log);
        assert!(folded.contains("[folded 6 build/compile progress lines]"), "folded:\n{folded}");
        assert!(folded.contains("error[E0308]: mismatched types"), "folded:\n{folded}");
        assert!(folded.contains("--> crates/bwcm-core/src/lib.rs:42:12"), "folded:\n{folded}");
        assert!(folded.contains("note: expected `u16`, found `i32`"), "folded:\n{folded}");
        assert!(folded.matches("[folded 6 build/compile progress lines]").count() == 2, "folded:\n{folded}");
    }
}
