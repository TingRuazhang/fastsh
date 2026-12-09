use std::borrow::Cow;
use std::collections::HashMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, BufWriter, Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;

use deno_task_shell::{
    ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter,
};
use encoding_rs::{CoderResult, DecoderResult, Encoder, EncoderResult, Encoding, UTF_16BE, UTF_16LE, UTF_8};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_searcher::Encoding as GrepEncoding;

use crate::shell::{arg_strings, ExecCtx, PathAccess};
use crate::workspace_cache;

/// Adapters bridging `deno_task_shell` pipe handles (which expose inherent `read`/`write_all`)
/// to `std::io::Read` / `std::io::Write` for true streaming without buffering.
pub(crate) struct PipeReaderAdapter(pub(crate) ShellPipeReader);

impl Read for PipeReaderAdapter {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

struct PipeWriterAdapter<'a>(&'a mut ShellPipeWriter);

impl Write for PipeWriterAdapter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write_all(buf)?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// 将 Windows 代码页编号映射为 `encoding_rs` 解码器，用于自动还原非 UTF-8 控制台子进程输出。
fn encoding_for_windows_code_page(cp: u32) -> Option<&'static Encoding> {
    match cp {
        // 65001 本身就是 UTF-8，无需兜底转码
        0 | 65001 => None,
        936 | 54936 => Some(encoding_rs::GB18030),
        950 => Some(encoding_rs::BIG5),
        932 => Some(encoding_rs::SHIFT_JIS),
        949 => Some(encoding_rs::EUC_KR),
        874 => Some(encoding_rs::WINDOWS_874),
        1250 => Some(encoding_rs::WINDOWS_1250),
        1251 => Some(encoding_rs::WINDOWS_1251),
        1252 | 850 | 437 => Some(encoding_rs::WINDOWS_1252),
        1253 => Some(encoding_rs::WINDOWS_1253),
        1254 => Some(encoding_rs::WINDOWS_1254),
        1255 => Some(encoding_rs::WINDOWS_1255),
        1256 => Some(encoding_rs::WINDOWS_1256),
        1257 => Some(encoding_rs::WINDOWS_1257),
        1258 => Some(encoding_rs::WINDOWS_1258),
        20866 => Some(encoding_rs::KOI8_R),
        21866 => Some(encoding_rs::KOI8_U),
        _ => None,
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetOEMCP() -> u32;
    fn GetACP() -> u32;
}

/// Read the machine's legacy OEM code page. A UTF-8 process manifest changes
/// what GetOEMCP reports for this executable, even when its pipe-connected
/// children still use the machine default. This lookup needs no console handle.
#[cfg(windows)]
fn machine_oem_code_page() -> Option<u32> {
    use windows_sys::core::s;
    use windows_sys::Win32::Foundation::ERROR_SUCCESS;
    use windows_sys::Win32::System::Registry::{RegGetValueA, HKEY_LOCAL_MACHINE, RRF_RT_REG_SZ};

    // OEMCP is a decimal REG_SZ. Its digits are identical in ANSI and UTF-8;
    // RegGetValueA guarantees a terminating NUL on success.
    let mut digits = [0u8; 12];
    let mut size = digits.len() as u32;
    let status = unsafe {
        RegGetValueA(
            HKEY_LOCAL_MACHINE,
            s!("SYSTEM\\CurrentControlSet\\Control\\Nls\\CodePage"),
            s!("OEMCP"),
            RRF_RT_REG_SZ,
            std::ptr::null_mut(),
            digits.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if status != ERROR_SUCCESS {
        return None;
    }
    std::ffi::CStr::from_bytes_until_nul(&digits).ok()?.to_str().ok()?.parse().ok()
}

/// A native OEM page is authoritative when available. If the process sees
/// UTF-8, consult the machine setting to distinguish a UTF-8 machine from
/// a UTF-8 manifest. Retain the ANSI fallback for unavailable OEM decoders.
#[cfg(windows)]
fn default_console_encoding(
    process_oem: u32,
    process_ansi: u32,
    read_machine_oem: impl FnOnce() -> Option<u32>,
) -> Option<&'static Encoding> {
    let oem = if process_oem == 65001 {
        read_machine_oem().unwrap_or(process_oem)
    } else {
        process_oem
    };
    encoding_for_windows_code_page(oem).or_else(|| encoding_for_windows_code_page(process_ansi))
}

/// 获取本机 Windows 控制台的默认非 UTF-8 兜底编码（进程级缓存）。
///
/// 优先尊重 `FASTSH_CONSOLE_ENCODING` 环境变量覆盖（支持 `none`/`utf-8` 关闭自动转码）；
/// 否则使用系统 OEM 代码页；UTF-8 进程读取机器的 OEMCP 以识别旧程序写入管道的字节。
fn system_console_fallback_encoding() -> Option<&'static Encoding> {
    if let Ok(raw) = std::env::var("FASTSH_CONSOLE_ENCODING") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return match resolve_encoding_mode(trimmed) {
                Ok(EncodingMode::None) => None,
                Ok(EncodingMode::Explicit(enc)) if enc == UTF_8 => None,
                Ok(EncodingMode::Explicit(enc)) => Some(enc),
                _ => None,
            };
        }
    }
    static CACHED_SYS_CP: OnceLock<Option<&'static Encoding>> = OnceLock::new();
    *CACHED_SYS_CP.get_or_init(|| {
        #[cfg(windows)]
        {
            // These parameterless Win32 APIs inspect this process's effective code pages.
            default_console_encoding(unsafe { GetOEMCP() }, unsafe { GetACP() }, machine_oem_code_page)
        }
        #[cfg(not(windows))]
        {
            None
        }
    })
}

/// 判断字节片段是否大概率为非文本二进制流（前 8 KB 含 NUL 且非 UTF-16 BOM），避免破坏二进制管道输出。
fn looks_like_binary_stream(bytes: &[u8]) -> bool {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return false;
    }
    let probe_len = bytes.len().min(8192);
    memchr::memchr(0, &bytes[..probe_len]).is_some()
}

/// 使用指定的兜底编码解码控制台子进程字节流，保证合法 UTF-8 零拷贝且混合编码逐行无损还原。
pub(crate) fn decode_console_bytes_with_fallback<'a>(
    bytes: &'a [u8],
    fallback: Option<&'static Encoding>,
) -> Cow<'a, str> {
    // 1. 快路径：纯 ASCII 或合法 UTF-8（含 python/node/git/chcp 65001）零拷贝直接返回
    if let Ok(s) = std::str::from_utf8(bytes) {
        return Cow::Borrowed(s);
    }
    // 2. UTF-16 BOM 支持
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let (decoded, _) = UTF_16LE.decode_without_bom_handling(rest);
        return Cow::Owned(decoded.into_owned());
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let (decoded, _) = UTF_16BE.decode_without_bom_handling(rest);
        return Cow::Owned(decoded.into_owned());
    }
    // 3. 无兜底编码或疑似二进制流时退回标准有损 UTF-8 解码，避免误改二进制内容
    let Some(enc) = fallback else {
        return String::from_utf8_lossy(bytes);
    };
    if looks_like_binary_stream(bytes) {
        return String::from_utf8_lossy(bytes);
    }

    // 4. 逐行容错解码：允许同一输出中混排 UTF-8 行与本地代码页（如 CP936/GBK）行而不互相破坏
    let mut out = String::with_capacity(bytes.len() + 16);
    for line in bytes.split_inclusive(|&b| b == b'\n') {
        if let Ok(valid_utf8) = std::str::from_utf8(line) {
            out.push_str(valid_utf8);
        } else {
            let (decoded, _, _) = enc.decode(line);
            out.push_str(&decoded);
        }
    }
    Cow::Owned(out)
}

/// 解码外部控制台进程输出为 UTF-8 字符串，在中文等非 UTF-8 Windows 代码页下自动避免乱码。
pub(crate) fn decode_console_bytes(bytes: &[u8]) -> Cow<'_, str> {
    decode_console_bytes_with_fallback(bytes, system_console_fallback_encoding())
}

/// 若外部进程输出的文本流为非 UTF-8 本地代码页，将其转为 UTF-8 字节后写入管道；
/// 合法 UTF-8 与二进制流保持零拷贝原样透传。
pub(crate) fn transcode_console_bytes_if_text(bytes: &[u8]) -> Cow<'_, [u8]> {
    if std::str::from_utf8(bytes).is_ok() || looks_like_binary_stream(bytes) {
        return Cow::Borrowed(bytes);
    }
    match decode_console_bytes(bytes) {
        Cow::Borrowed(s) => Cow::Borrowed(s.as_bytes()),
        Cow::Owned(s) => Cow::Owned(s.into_bytes()),
    }
}

/// Bounded prefix size used to sniff UTF-8 vs fallback encodings without reading whole files.
pub(crate) const FALLBACK_PROBE_BYTES: usize = 64 * 1024;
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

static ICONV_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Explicit encoding mode requested by `-E/--encoding` or defaulted to automatic handling.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum EncodingMode {
    /// Default UTF-8 search with BOM sniffing and optional `FASTSH_FALLBACK_ENCODING`.
    Auto,
    /// Disable BOM sniffing and fallback transcoding (`-E none`).
    None,
    /// Force transcoding (or strict UTF-8 without fallback) using a concrete encoding.
    Explicit(&'static Encoding),
}

impl EncodingMode {
    pub(crate) fn bom_sniffing(self) -> bool {
        matches!(self, Self::Auto) || matches!(self, Self::Explicit(enc) if enc == UTF_8)
    }
}

/// Resolves an `-E/--encoding` label (WHATWG labels plus common Windows code-page aliases).
///
/// Rejects `"replacement"` / `"iso-2022-kr"` replacement encodings to match `grep-searcher`.
pub(crate) fn resolve_encoding_mode(label: &str) -> Result<EncodingMode, String> {
    let norm = label.trim().to_ascii_lowercase();
    if norm.is_empty() || norm == "auto" {
        return Ok(EncodingMode::Auto);
    }
    if norm == "none" {
        return Ok(EncodingMode::None);
    }
    let mapped = match norm.as_str() {
        "cp932" | "ms932" | "windows-31j" | "sjis" | "shift_jis" | "shift-jis" => {
            Some(encoding_rs::SHIFT_JIS)
        }
        "cp936" | "ms936" | "gbk" | "gb2312" => Some(encoding_rs::GBK),
        "gb18030" => Some(encoding_rs::GB18030),
        "cp949" | "ms949" | "euc-kr" | "euckr" => Some(encoding_rs::EUC_KR),
        "cp950" | "ms950" | "big5" => Some(encoding_rs::BIG5),
        "euc-jp" | "eucjp" => Some(encoding_rs::EUC_JP),
        "cp1252" | "latin1" | "iso-8859-1" => Some(encoding_rs::WINDOWS_1252),
        "utf8" | "utf-8" => Some(UTF_8),
        "utf16le" | "utf-16le" => Some(UTF_16LE),
        "utf16be" | "utf-16be" => Some(UTF_16BE),
        other => Encoding::for_label_no_replacement(other.as_bytes()),
    };
    mapped
        .map(EncodingMode::Explicit)
        .ok_or_else(|| format!("unsupported encoding '{label}'"))
}

/// Resolves a concrete encoding for `iconv -f`/`-t` (rejects `"auto"` and `"none"`).
pub(crate) fn resolve_concrete_encoding(label: &str) -> Result<&'static Encoding, String> {
    match resolve_encoding_mode(label)? {
        EncodingMode::Explicit(enc) => Ok(enc),
        EncodingMode::Auto | EncodingMode::None => Err(format!("unsupported encoding '{label}'")),
    }
}

/// Converts a concrete `encoding_rs` encoding into a `grep_searcher::Encoding`.
///
/// Returns `None` for UTF-8 because `grep_searcher` searches UTF-8 natively without transcoding.
pub(crate) fn to_grep_encoding(enc: &'static Encoding) -> Option<GrepEncoding> {
    if enc == UTF_8 {
        None
    } else {
        GrepEncoding::new(enc.name()).ok()
    }
}

/// Reads optional opt-in fallback encoding from a shell env map or process env fallback.
///
/// Checking `env` first lets inline shell assignments (`FASTSH_FALLBACK_ENCODING=cp932 rg ...`)
/// work inside `deno_task_shell`, while `""`/`"none"`/`"auto"` disables an inherited fallback.
pub(crate) fn fallback_encoding_from_env_map(
    env: Option<&HashMap<OsString, OsString>>,
) -> Option<&'static Encoding> {
    let raw = if let Some(map) = env {
        if let Some(val) = find_env_var_ci(map, "FASTSH_FALLBACK_ENCODING") {
            val
        } else {
            std::env::var("FASTSH_FALLBACK_ENCODING").ok()?
        }
    } else {
        std::env::var("FASTSH_FALLBACK_ENCODING").ok()?
    };
    match resolve_encoding_mode(&raw) {
        Ok(EncodingMode::Explicit(enc)) if enc != UTF_8 => Some(enc),
        _ => None,
    }
}

fn find_env_var_ci(map: &HashMap<OsString, OsString>, target: &str) -> Option<String> {
    if let Some(v) = map.get(std::ffi::OsStr::new(target)) {
        return Some(v.to_string_lossy().into_owned());
    }
    map.iter()
        .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case(target)))
        .map(|(_, v)| v.to_string_lossy().into_owned())
}

fn has_bom(bytes: &[u8]) -> Option<usize> {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        Some(2)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        Some(3)
    } else {
        None
    }
}

fn is_valid_utf8_prefix(bytes: &[u8], complete: bool) -> bool {
    match std::str::from_utf8(bytes) {
        Ok(_) => true,
        Err(e) => !complete && e.error_len().is_none(),
    }
}

fn is_utf16_encoding(enc: &'static Encoding) -> bool {
    enc == UTF_16LE || enc == UTF_16BE
}

/// Returns `true` when `probe` is non-UTF-8 (and non-BOM) text decodable cleanly with `fallback`.
///
/// Only the bounded prefix (`<= FALLBACK_PROBE_BYTES`) needs inspection:
/// - Files starting with a UTF-8/UTF-16 BOM return `false` so `grep-searcher` handles them natively.
/// - Valid UTF-8 prefixes (including truncated multi-byte sequences when `!complete`) return `false`.
/// - Binary files with NUL bytes (for ASCII-compatible fallbacks, or decoded NULs for UTF-16)
///   and inputs with invalid sequences under `fallback` return `false`.
pub(crate) fn probe_needs_fallback(
    probe: &[u8],
    complete: bool,
    fallback: &'static Encoding,
    text_mode: bool,
) -> bool {
    if probe.is_empty() || fallback == UTF_8 || has_bom(probe).is_some() {
        return false;
    }
    if is_valid_utf8_prefix(probe, complete) {
        return false;
    }
    let utf16 = is_utf16_encoding(fallback);
    if !text_mode && !utf16 && memchr::memchr(0, probe).is_some() {
        return false;
    }

    let mut decoder = fallback.new_decoder_without_bom_handling();
    let mut src = probe;
    let mut scratch = String::with_capacity(probe.len().min(8192));
    loop {
        scratch.clear();
        let (res, read) = decoder.decode_to_string_without_replacement(src, &mut scratch, complete);
        if !text_mode && utf16 && memchr::memchr(0, scratch.as_bytes()).is_some() {
            return false;
        }
        src = &src[read..];
        match res {
            DecoderResult::InputEmpty => return true,
            DecoderResult::OutputFull => continue,
            DecoderResult::Malformed(_, _) => return false,
        }
    }
}

fn read_up_to<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<usize> {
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

/// Probes the first `FALLBACK_PROBE_BYTES` of `path` to decide whether fallback transcoding applies.
pub(crate) fn file_needs_fallback(
    path: &Path,
    fallback: &'static Encoding,
    text_mode: bool,
) -> bool {
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let mut buf = vec![0u8; FALLBACK_PROBE_BYTES + 1];
    let Ok(n) = read_up_to(&mut file, &mut buf) else {
        return false;
    };
    let complete = n <= FALLBACK_PROBE_BYTES;
    let probe = &buf[..n.min(FALLBACK_PROBE_BYTES)];
    probe_needs_fallback(probe, complete, fallback, text_mode)
}

struct LinePlan {
    active_enc: Option<&'static Encoding>,
    bom_skip: usize,
    skip_binary: bool,
}

fn plan_line_decoding(
    probe: &[u8],
    complete: bool,
    mode: EncodingMode,
    fallback: Option<&'static Encoding>,
    text_mode: bool,
) -> LinePlan {
    match mode {
        EncodingMode::None => LinePlan {
            active_enc: None,
            bom_skip: 0,
            skip_binary: !text_mode && memchr::memchr(0, probe).is_some(),
        },
        EncodingMode::Explicit(enc) => {
            let bom_skip = if (enc == UTF_16LE && probe.starts_with(&[0xFF, 0xFE]))
                || (enc == UTF_16BE && probe.starts_with(&[0xFE, 0xFF]))
            {
                2
            } else if enc == UTF_8 && probe.starts_with(&[0xEF, 0xBB, 0xBF]) {
                3
            } else {
                0
            };
            let body_probe = &probe[bom_skip..];
            if enc == UTF_8 {
                LinePlan {
                    active_enc: None,
                    bom_skip,
                    skip_binary: !text_mode && memchr::memchr(0, body_probe).is_some(),
                }
            } else {
                let skip_binary =
                    !text_mode && !is_utf16_encoding(enc) && memchr::memchr(0, body_probe).is_some();
                LinePlan {
                    active_enc: Some(enc),
                    bom_skip,
                    skip_binary,
                }
            }
        }
        EncodingMode::Auto => {
            if probe.starts_with(&[0xFF, 0xFE]) {
                return LinePlan {
                    active_enc: Some(UTF_16LE),
                    bom_skip: 2,
                    skip_binary: false,
                };
            }
            if probe.starts_with(&[0xFE, 0xFF]) {
                return LinePlan {
                    active_enc: Some(UTF_16BE),
                    bom_skip: 2,
                    skip_binary: false,
                };
            }
            if probe.starts_with(&[0xEF, 0xBB, 0xBF]) {
                return LinePlan {
                    active_enc: None,
                    bom_skip: 3,
                    skip_binary: !text_mode && memchr::memchr(0, &probe[3..]).is_some(),
                };
            }
            if let Some(fb) = fallback {
                if probe_needs_fallback(probe, complete, fb, text_mode) {
                    return LinePlan {
                        active_enc: Some(fb),
                        bom_skip: 0,
                        skip_binary: false,
                    };
                }
            }
            LinePlan {
                active_enc: None,
                bom_skip: 0,
                skip_binary: !text_mode && memchr::memchr(0, probe).is_some(),
            }
        }
    }
}

fn emit_chunk_lines<F>(chunk: &[u8], line_buf: &mut Vec<u8>, on_line: &mut F)
where
    F: FnMut(&[u8]),
{
    let mut start = 0;
    while let Some(pos) = memchr::memchr(b'\n', &chunk[start..]) {
        let end = start + pos;
        let seg = &chunk[start..end];
        if line_buf.is_empty() {
            if !seg.is_empty() {
                on_line(seg);
            }
        } else {
            line_buf.extend_from_slice(seg);
            if !line_buf.is_empty() {
                on_line(line_buf);
            }
            line_buf.clear();
        }
        start = end + 1;
    }
    if start < chunk.len() {
        line_buf.extend_from_slice(&chunk[start..]);
    }
}

/// Streams raw lines as UTF-8 bytes from an in-memory slice (zero allocation on plain UTF-8).
pub(crate) fn for_each_decoded_slice_line<F>(
    slice: &[u8],
    mode: EncodingMode,
    fallback: Option<&'static Encoding>,
    text_mode: bool,
    mut on_line: F,
) where
    F: FnMut(&[u8]),
{
    if slice.is_empty() {
        return;
    }
    let probe = &slice[..slice.len().min(FALLBACK_PROBE_BYTES)];
    let plan = plan_line_decoding(probe, slice.len() <= FALLBACK_PROBE_BYTES, mode, fallback, text_mode);
    if plan.skip_binary {
        return;
    }
    let body = &slice[plan.bom_skip..];
    let Some(enc) = plan.active_enc else {
        for line in body.split(|&b| b == b'\n') {
            if !line.is_empty() {
                on_line(line);
            }
        }
        return;
    };

    let mut decoder = enc.new_decoder_without_bom_handling();
    let mut decoded = String::with_capacity(STREAM_CHUNK_BYTES);
    let mut line_buf = Vec::new();
    let mut checked_utf16_bin = text_mode || !is_utf16_encoding(enc);
    for (idx, chunk) in body.chunks(STREAM_CHUNK_BYTES).enumerate() {
        let is_last = (idx + 1) * STREAM_CHUNK_BYTES >= body.len();
        if !feed_decoded_chunk(
            &mut decoder,
            chunk,
            is_last,
            &mut decoded,
            &mut checked_utf16_bin,
            &mut line_buf,
            &mut on_line,
        ) {
            return;
        }
    }
    if !line_buf.is_empty() {
        on_line(&line_buf);
    }
}

/// Streams raw lines as UTF-8 bytes from any `Read` source in bounded 64 KiB chunks.
pub(crate) fn for_each_decoded_line<R: Read, F>(
    mut reader: R,
    mode: EncodingMode,
    fallback: Option<&'static Encoding>,
    text_mode: bool,
    mut on_line: F,
) -> io::Result<()>
where
    F: FnMut(&[u8]),
{
    let mut probe_buf = vec![0u8; FALLBACK_PROBE_BYTES + 1];
    let n = read_up_to(&mut reader, &mut probe_buf)?;
    if n == 0 {
        return Ok(());
    }
    let complete = n <= FALLBACK_PROBE_BYTES;
    let probe = &probe_buf[..n.min(FALLBACK_PROBE_BYTES)];
    let plan = plan_line_decoding(probe, complete, mode, fallback, text_mode);
    if plan.skip_binary {
        return Ok(());
    }

    let first_chunk = &probe_buf[plan.bom_skip..n];
    let mut line_buf = Vec::new();

    if let Some(enc) = plan.active_enc {
        let mut decoder = enc.new_decoder_without_bom_handling();
        let mut decoded = String::with_capacity(STREAM_CHUNK_BYTES);
        let mut checked_utf16_bin = text_mode || !is_utf16_encoding(enc);
        if complete {
            if !feed_decoded_chunk(
                &mut decoder,
                first_chunk,
                true,
                &mut decoded,
                &mut checked_utf16_bin,
                &mut line_buf,
                &mut on_line,
            ) {
                return Ok(());
            }
        } else {
            if !feed_decoded_chunk(
                &mut decoder,
                first_chunk,
                false,
                &mut decoded,
                &mut checked_utf16_bin,
                &mut line_buf,
                &mut on_line,
            ) {
                return Ok(());
            }
            let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                let m = read_up_to(&mut reader, &mut chunk)?;
                let is_last = m < STREAM_CHUNK_BYTES;
                if !feed_decoded_chunk(
                    &mut decoder,
                    &chunk[..m],
                    is_last,
                    &mut decoded,
                    &mut checked_utf16_bin,
                    &mut line_buf,
                    &mut on_line,
                ) {
                    return Ok(());
                }
                if is_last {
                    break;
                }
            }
        }
    } else {
        emit_chunk_lines(first_chunk, &mut line_buf, &mut on_line);
        if !complete {
            let mut chunk = vec![0u8; STREAM_CHUNK_BYTES];
            loop {
                let m = read_up_to(&mut reader, &mut chunk)?;
                if m == 0 {
                    break;
                }
                emit_chunk_lines(&chunk[..m], &mut line_buf, &mut on_line);
                if m < STREAM_CHUNK_BYTES {
                    break;
                }
            }
        }
    }

    if !line_buf.is_empty() {
        on_line(&line_buf);
    }
    Ok(())
}

fn feed_decoded_chunk<F>(
    decoder: &mut encoding_rs::Decoder,
    chunk: &[u8],
    last: bool,
    decoded: &mut String,
    checked_utf16_bin: &mut bool,
    line_buf: &mut Vec<u8>,
    on_line: &mut F,
) -> bool
where
    F: FnMut(&[u8]),
{
    let mut src = chunk;
    loop {
        decoded.clear();
        let (res, read, _) = decoder.decode_to_string(src, decoded, last);
        if !*checked_utf16_bin && !decoded.is_empty() {
            *checked_utf16_bin = true;
            if memchr::memchr(0, decoded.as_bytes()).is_some() {
                return false;
            }
        }
        if !decoded.is_empty() {
            emit_chunk_lines(decoded.as_bytes(), line_buf, on_line);
        }
        src = &src[read..];
        match res {
            CoderResult::InputEmpty => return true,
            CoderResult::OutputFull => continue,
        }
    }
}

fn encode_utf8_chunk<W: Write>(
    text: &str,
    to: &'static Encoding,
    encoder: Option<&mut Encoder>,
    discard_unmappable: bool,
    last: bool,
    out_buf: &mut Vec<u8>,
    writer: &mut W,
) -> Result<(), String> {
    if to == UTF_8 {
        if !text.is_empty() {
            writer
                .write_all(text.as_bytes())
                .map_err(|e| format!("iconv: write error: {e}"))?;
        }
        return Ok(());
    }
    if to == UTF_16LE || to == UTF_16BE {
        if !text.is_empty() {
            out_buf.clear();
            let be = to == UTF_16BE;
            for unit in text.encode_utf16() {
                let pair = if be { unit.to_be_bytes() } else { unit.to_le_bytes() };
                out_buf.extend_from_slice(&pair);
            }
            writer
                .write_all(out_buf)
                .map_err(|e| format!("iconv: write error: {e}"))?;
        }
        return Ok(());
    }

    let Some(enc) = encoder else {
        return Ok(());
    };
    if out_buf.len() < 4096 {
        out_buf.resize(4096, 0);
    }
    let mut src = text;
    loop {
        let (res, read, written) =
            enc.encode_from_utf8_without_replacement(src, out_buf.as_mut_slice(), last);
        if written > 0 {
            writer
                .write_all(&out_buf[..written])
                .map_err(|e| format!("iconv: write error: {e}"))?;
        }
        src = &src[read..];
        match res {
            EncoderResult::InputEmpty => return Ok(()),
            EncoderResult::OutputFull => continue,
            EncoderResult::Unmappable(ch) => {
                if !discard_unmappable {
                    return Err(format!(
                        "iconv: cannot convert character '{ch}' (U+{:04X}) to {} (use -c to skip)",
                        ch as u32,
                        to.name()
                    ));
                }
            }
        }
    }
}

/// Streams bytes from `reader` through `from -> to` transcoding directly into `writer` in 64 KiB chunks.
///
/// Strips UTF-16LE/UTF-16BE BOMs cleanly while keeping UTF-8 BOM handling consistent across all flags.
pub(crate) fn transcode_reader<R: Read, W: Write>(
    mut reader: R,
    mut writer: W,
    from: &'static Encoding,
    to: &'static Encoding,
    discard_unmappable: bool,
) -> Result<(), String> {
    let mut decoder = from.new_decoder_without_bom_handling();
    let mut encoder = (to != UTF_8 && to != UTF_16LE && to != UTF_16BE).then(|| to.new_encoder());
    let mut read_buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut decoded = String::with_capacity(STREAM_CHUNK_BYTES);
    let mut out_buf = Vec::with_capacity(8192);

    let needs_utf16_bom_check = is_utf16_encoding(from);
    let mut bom_buf = [0u8; 2];
    let mut bom_len = 0usize;
    let mut bom_resolved = !needs_utf16_bom_check;

    let mut decode_piece = |piece: &[u8], is_last: bool| -> Result<(), String> {
        let mut src = piece;
        loop {
            decoded.clear();
            let (res, read) =
                decoder.decode_to_string_without_replacement(src, &mut decoded, is_last);
            if !decoded.is_empty() {
                encode_utf8_chunk(
                    &decoded,
                    to,
                    encoder.as_mut(),
                    discard_unmappable,
                    false,
                    &mut out_buf,
                    &mut writer,
                )?;
            }
            src = &src[read..];
            match res {
                DecoderResult::InputEmpty => break,
                DecoderResult::OutputFull => continue,
                DecoderResult::Malformed(_, _) => {
                    if !discard_unmappable {
                        return Err(format!(
                            "iconv: invalid byte sequence for {} (use -c to skip)",
                            from.name()
                        ));
                    }
                }
            }
        }
        if is_last {
            encode_utf8_chunk(
                "",
                to,
                encoder.as_mut(),
                discard_unmappable,
                true,
                &mut out_buf,
                &mut writer,
            )?;
        }
        Ok(())
    };

    loop {
        let n = loop {
            match reader.read(&mut read_buf) {
                Ok(n) => break n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("iconv: read error: {e}")),
            }
        };

        if n == 0 {
            if !bom_resolved && bom_len > 0 {
                let prefix = &bom_buf[..bom_len];
                decode_piece(prefix, true)?;
            } else {
                decode_piece(&[], true)?;
            }
            break;
        }

        let mut slice = &read_buf[..n];
        if !bom_resolved {
            let take = (2 - bom_len).min(slice.len());
            bom_buf[bom_len..bom_len + take].copy_from_slice(&slice[..take]);
            bom_len += take;
            slice = &slice[take..];
            if bom_len == 2 {
                bom_resolved = true;
                let matches_bom = (from == UTF_16LE && bom_buf == [0xFF, 0xFE])
                    || (from == UTF_16BE && bom_buf == [0xFE, 0xFF]);
                if !matches_bom {
                    decode_piece(&bom_buf, false)?;
                }
            } else {
                continue;
            }
        }

        if !slice.is_empty() {
            decode_piece(slice, false)?;
        }
    }

    Ok(())
}

/// Converts raw bytes in memory via the streaming transcoder (used by unit tests).
#[cfg(test)]
pub(crate) fn convert_bytes(
    bytes: &[u8],
    from: &'static Encoding,
    to: &'static Encoding,
    discard_unmappable: bool,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(bytes.len());
    transcode_reader(io::Cursor::new(bytes), &mut out, from, to, discard_unmappable)?;
    Ok(out)
}

fn create_atomic_temp(path: &Path) -> io::Result<(std::path::PathBuf, BufWriter<File>)> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let seq = ICONV_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.iconv.tmp.{}.{seq}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or("out"),
        std::process::id()
    );
    let tmp_path = path.with_file_name(tmp_name);
    let file = File::create(&tmp_path)?;
    Ok((tmp_path, BufWriter::with_capacity(STREAM_CHUNK_BYTES, file)))
}

fn finalize_atomic_replace(tmp_path: &Path, dst_path: &Path) -> io::Result<()> {
    if fs::rename(tmp_path, dst_path).is_err() {
        let _ = fs::remove_file(dst_path);
        if let Err(e) = fs::rename(tmp_path, dst_path) {
            let _ = fs::remove_file(tmp_path);
            return Err(e);
        }
    }
    Ok(())
}

#[derive(Clone)]
pub struct IconvCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for IconvCommand {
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
                run_iconv_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

pub(crate) fn run_iconv_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let mut from_label = String::from("utf-8");
    let mut to_label = String::from("utf-8");
    let mut discard_unmappable = false;
    let mut list_mode = false;
    let mut output_path: Option<String> = None;
    let mut files: Vec<String> = Vec::new();
    let mut after_dashdash = false;

    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if !after_dashdash && a == "--" {
            after_dashdash = true;
            i += 1;
            continue;
        }
        if !after_dashdash && a.starts_with('-') && a.len() > 1 {
            match a.as_str() {
                "-f" | "--from-code" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        let _ = stderr.write_line("iconv: -f requires an encoding name");
                        return 2;
                    };
                    from_label = v.clone();
                }
                "-t" | "--to-code" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        let _ = stderr.write_line("iconv: -t requires an encoding name");
                        return 2;
                    };
                    to_label = v.clone();
                }
                "-o" | "--output" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        let _ = stderr.write_line("iconv: -o requires a file path");
                        return 2;
                    };
                    output_path = Some(v.clone());
                }
                "-c" => discard_unmappable = true,
                "-l" | "--list" => list_mode = true,
                s if s.starts_with("--from-code=") => from_label = s[12..].to_string(),
                s if s.starts_with("--to-code=") => to_label = s[10..].to_string(),
                s if s.starts_with("--output=") => output_path = Some(s[9..].to_string()),
                s if s.starts_with("-f") && s.len() > 2 => from_label = s[2..].to_string(),
                s if s.starts_with("-t") && s.len() > 2 => to_label = s[2..].to_string(),
                s if s.starts_with("-o") && s.len() > 2 => output_path = Some(s[2..].to_string()),
                other => {
                    let _ = stderr.write_line(&format!("iconv: unsupported flag '{other}'"));
                    return 2;
                }
            }
            i += 1;
            continue;
        }
        files.push(a.clone());
        i += 1;
    }

    if list_mode {
        let supported = "utf-8\nutf-16le\nutf-16be\nshift_jis (cp932, ms932, sjis)\neuc-jp\ngbk (cp936, gb2312)\ngb18030\nbig5 (cp950)\neuc-kr (cp949)\nwindows-1252 (cp1252, latin1 via WHATWG)\n";
        let _ = stdout.write_all(supported.as_bytes());
        return 0;
    }

    let from_enc = match resolve_concrete_encoding(&from_label) {
        Ok(enc) => enc,
        Err(e) => {
            let _ = stderr.write_line(&format!("iconv: {e}"));
            return 1;
        }
    };
    let to_enc = match resolve_concrete_encoding(&to_label) {
        Ok(enc) => enc,
        Err(e) => {
            let _ = stderr.write_line(&format!("iconv: {e}"));
            return 1;
        }
    };

    let out_resolved = if let Some(ref out_arg) = output_path {
        match ctx.resolve_path(cwd, out_arg, PathAccess::Write) {
            Ok(p) => Some(p),
            Err(e) => {
                let _ = stderr.write_line(&format!("iconv: {e}"));
                return 1;
            }
        }
    } else {
        None
    };

    let run_inputs = |writer: &mut dyn Write| -> Result<(), String> {
        if files.is_empty() {
            let mut rdr = PipeReaderAdapter(stdin.clone());
            return transcode_reader(&mut rdr, &mut *writer, from_enc, to_enc, discard_unmappable);
        }
        for f in &files {
            if f == "-" {
                let mut rdr = PipeReaderAdapter(stdin.clone());
                transcode_reader(&mut rdr, &mut *writer, from_enc, to_enc, discard_unmappable)?;
            } else {
                let resolved = ctx.resolve_path(cwd, f, PathAccess::Read)?;
                let file = File::open(&resolved).map_err(|e| format!("iconv: {f}: {e}"))?;
                transcode_reader(file, &mut *writer, from_enc, to_enc, discard_unmappable)?;
            }
        }
        Ok(())
    };

    if let Some(out_path) = out_resolved {
        let out_arg = output_path.as_deref().unwrap_or("");
        let (tmp_path, mut tmp_writer) = match create_atomic_temp(&out_path) {
            Ok(pair) => pair,
            Err(e) => {
                let _ = stderr.write_line(&format!("iconv: {out_arg}: {e}"));
                return 1;
            }
        };
        let res = run_inputs(&mut tmp_writer).and_then(|()| {
            tmp_writer
                .flush()
                .map_err(|e| format!("iconv: {out_arg}: {e}"))
        });
        drop(tmp_writer);
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp_path);
            let _ = stderr.write_line(&e);
            return 1;
        }
        if let Err(e) = finalize_atomic_replace(&tmp_path, &out_path) {
            let _ = stderr.write_line(&format!("iconv: {out_arg}: {e}"));
            return 1;
        }
        workspace_cache::global().invalidate_file_mutation(&out_path, true);
        0
    } else {
        let mut buffered = BufWriter::with_capacity(STREAM_CHUNK_BYTES, PipeWriterAdapter(stdout));
        if let Err(e) = run_inputs(&mut buffered) {
            let _ = buffered.flush();
            let _ = stderr.write_line(&e);
            return 1;
        }
        if let Err(e) = buffered.flush() {
            let _ = stderr.write_line(&format!("iconv: write error: {e}"));
            return 1;
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_encoding_handles_common_aliases_and_rejects_unknown() {
        assert_eq!(resolve_encoding_mode("auto").unwrap(), EncodingMode::Auto);
        assert_eq!(resolve_encoding_mode("none").unwrap(), EncodingMode::None);
        assert_eq!(
            resolve_encoding_mode("cp932").unwrap(),
            EncodingMode::Explicit(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            resolve_encoding_mode("Shift_JIS").unwrap(),
            EncodingMode::Explicit(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            resolve_encoding_mode("sjis").unwrap(),
            EncodingMode::Explicit(encoding_rs::SHIFT_JIS)
        );
        assert_eq!(
            resolve_encoding_mode("gbk").unwrap(),
            EncodingMode::Explicit(encoding_rs::GBK)
        );
        assert_eq!(
            resolve_encoding_mode("cp936").unwrap(),
            EncodingMode::Explicit(encoding_rs::GBK)
        );
        assert_eq!(
            resolve_encoding_mode("utf-16le").unwrap(),
            EncodingMode::Explicit(UTF_16LE)
        );
        assert!(resolve_encoding_mode("not-a-real-charset").is_err());
        assert!(resolve_concrete_encoding("auto").is_err());
        assert!(resolve_concrete_encoding("none").is_err());
    }

    #[test]
    fn resolve_encoding_rejects_replacement_label() {
        assert!(resolve_encoding_mode("replacement").is_err());
        assert!(resolve_encoding_mode("iso-2022-kr").is_err());
        assert!(resolve_concrete_encoding("replacement").is_err());
        assert_eq!(to_grep_encoding(UTF_8), None);
        assert!(to_grep_encoding(encoding_rs::SHIFT_JIS).is_some());
    }

    #[test]
    fn convert_bytes_roundtrips_cp932_and_utf16le() {
        let sample = "こんにちは世界\n確定申告テスト\n";
        let sjis =
            convert_bytes(sample.as_bytes(), UTF_8, encoding_rs::SHIFT_JIS, false).unwrap();
        assert!(std::str::from_utf8(&sjis).is_err());
        let back = convert_bytes(&sjis, encoding_rs::SHIFT_JIS, UTF_8, false).unwrap();
        assert_eq!(String::from_utf8(back).unwrap(), sample);

        let u16le = convert_bytes(sample.as_bytes(), UTF_8, UTF_16LE, false).unwrap();
        let back_u16 = convert_bytes(&u16le, UTF_16LE, UTF_8, false).unwrap();
        assert_eq!(String::from_utf8(back_u16).unwrap(), sample);
    }

    #[test]
    fn convert_bytes_respects_discard_unmappable_and_invalid_input() {
        let with_emoji = "日本語🎉OK";
        assert!(convert_bytes(with_emoji.as_bytes(), UTF_8, encoding_rs::SHIFT_JIS, false).is_err());
        let sjis =
            convert_bytes(with_emoji.as_bytes(), UTF_8, encoding_rs::SHIFT_JIS, true).unwrap();
        let back = convert_bytes(&sjis, encoding_rs::SHIFT_JIS, UTF_8, false).unwrap();
        assert_eq!(String::from_utf8(back).unwrap(), "日本語OK");

        // Invalid UTF-8 input is rejected strictly and skipped with -c
        let bad_utf8 = b"hello\xFFworld";
        assert!(convert_bytes(bad_utf8, UTF_8, UTF_8, false).is_err());
        let cleaned = convert_bytes(bad_utf8, UTF_8, UTF_8, true).unwrap();
        assert_eq!(String::from_utf8(cleaned).unwrap(), "helloworld");
    }

    #[test]
    fn probe_needs_fallback_handles_utf8_binary_and_utf16_bom() {
        let utf8 = "通常のUTF-8テキスト".as_bytes();
        assert!(!probe_needs_fallback(utf8, true, encoding_rs::SHIFT_JIS, false));

        let sjis = convert_bytes("確定申告".as_bytes(), UTF_8, encoding_rs::SHIFT_JIS, false).unwrap();
        assert!(probe_needs_fallback(&sjis, true, encoding_rs::SHIFT_JIS, false));

        // Binary with NUL is skipped in fallback mode
        let mut bin = vec![0x89, 0x50, 0x4E, 0x47, 0x00];
        bin.extend_from_slice(&sjis);
        assert!(!probe_needs_fallback(&bin, true, encoding_rs::SHIFT_JIS, false));

        // Non-NUL invalid Shift_JIS bytes (0xFD, 0xFE, 0xFF) are not decoded into garbage
        let garbage = [0xFD, 0xFE, 0xFF, 0x80];
        assert!(!probe_needs_fallback(&garbage, true, encoding_rs::SHIFT_JIS, false));

        // UTF-16LE with BOM is handled natively by SearcherBuilder::bom_sniffing(true)
        let mut bom_u16 = vec![0xFF, 0xFE];
        bom_u16.extend_from_slice(&convert_bytes("テスト".as_bytes(), UTF_8, UTF_16LE, false).unwrap());
        assert!(!probe_needs_fallback(&bom_u16, true, UTF_16LE, false));

        // Unified line decoder handles UTF-16LE BOM in both Auto and Explicit modes
        let mut lines = Vec::new();
        for_each_decoded_slice_line(&bom_u16, EncodingMode::Auto, None, false, |l| {
            lines.push(String::from_utf8_lossy(l).into_owned())
        });
        assert_eq!(lines, vec!["テスト"]);
    }

    #[test]
    fn probe_needs_fallback_handles_truncated_utf8_and_cp932_boundaries() {
        // 4-byte UTF-8 emoji '😀' = F0 9F 98 80, truncated after 3 bytes at 64 KiB boundary (`complete = false`).
        // Notice 0xF0 is also invalid in Shift_JIS (> 0xEF), testing both boundary and EOF handling.
        let mut trunc_utf8 = b"ascii ".to_vec();
        trunc_utf8.extend_from_slice(&[0xF0, 0x9F, 0x98]);
        assert!(!probe_needs_fallback(&trunc_utf8, false, encoding_rs::SHIFT_JIS, false));
        assert!(!probe_needs_fallback(&trunc_utf8, true, encoding_rs::SHIFT_JIS, false));

        // CP932 char '確' = 8A 6D, truncated after lead byte 0x8A when `!complete`
        let sjis = convert_bytes("確定申告".as_bytes(), UTF_8, encoding_rs::SHIFT_JIS, false).unwrap();
        let truncated_sjis = &sjis[..sjis.len() - 1];
        assert!(probe_needs_fallback(
            truncated_sjis,
            false,
            encoding_rs::SHIFT_JIS,
            false
        ));
        // At EOF (`complete = true`), truncated SJIS is malformed so probe rejects it.
        assert!(!probe_needs_fallback(
            truncated_sjis,
            true,
            encoding_rs::SHIFT_JIS,
            false
        ));
    }

    #[test]
    fn iconv_utf8_bom_consistent_and_in_place_safe() {
        // UTF-8 BOM is preserved consistently whether -c is false or true
        let mut bom_utf8 = vec![0xEF, 0xBB, 0xBF];
        bom_utf8.extend_from_slice(b"hello\n");
        let strict = convert_bytes(&bom_utf8, UTF_8, UTF_8, false).unwrap();
        let discard = convert_bytes(&bom_utf8, UTF_8, UTF_8, true).unwrap();
        assert_eq!(strict, bom_utf8);
        assert_eq!(discard, bom_utf8);

        // UTF-16LE BOM is stripped even across tiny 1-byte reads
        struct OneByteReader<'a>(&'a [u8]);
        impl Read for OneByteReader<'_> {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                if self.0.is_empty() || buf.is_empty() {
                    return Ok(0);
                }
                buf[0] = self.0[0];
                self.0 = &self.0[1..];
                Ok(1)
            }
        }
        let mut u16_bom = vec![0xFF, 0xFE];
        u16_bom.extend_from_slice(&convert_bytes("テスト".as_bytes(), UTF_8, UTF_16LE, false).unwrap());
        let mut out = Vec::new();
        transcode_reader(OneByteReader(&u16_bom), &mut out, UTF_16LE, UTF_8, false).unwrap();
        assert_eq!(String::from_utf8(out).unwrap(), "テスト");
    }

    #[cfg(windows)]
    #[test]
    fn console_encoding_distinguishes_process_utf8_from_machine_utf8() {
        // Simulate the same UTF-8-manifest binary on mainland Chinese, Japanese,
        // and system-wide UTF-8 installations without changing machine settings.
        assert_eq!(default_console_encoding(65001, 65001, || Some(936)), Some(encoding_rs::GB18030));
        assert_eq!(default_console_encoding(65001, 65001, || Some(932)), Some(encoding_rs::SHIFT_JIS));
        assert_eq!(default_console_encoding(65001, 65001, || Some(65001)), None);
        assert_eq!(default_console_encoding(65001, 65001, || None), None);
        assert_eq!(default_console_encoding(65001, 1251, || None), Some(encoding_rs::WINDOWS_1251));
        assert_eq!(default_console_encoding(950, 1252, || panic!("unnecessary lookup")), Some(encoding_rs::BIG5));
    }

    #[test]
    fn console_bytes_decode_gbk_utf8_mixed_and_binary_safely() {
        // 复现中文 Windows CP936/GBK 字节证据：B0 E6 B1 BE B2 E2 CA D4 = "版本测试"
        let gbk_bytes: &[u8] = &[0xB0, 0xE6, 0xB1, 0xBE, 0xB2, 0xE2, 0xCA, 0xD4];
        let decoded = decode_console_bytes_with_fallback(gbk_bytes, Some(encoding_rs::GB18030));
        assert_eq!(decoded, "版本测试");
        assert!(!decoded.contains('\u{FFFD}'));

        // 合法 UTF-8 走零拷贝快路径
        let utf8_bytes = "版本测试 UTF-8\n".as_bytes();
        let fast = decode_console_bytes_with_fallback(utf8_bytes, Some(encoding_rs::GB18030));
        assert!(matches!(fast, Cow::Borrowed("版本测试 UTF-8\n")));

        // 同一输出中混排 UTF-8 行与 GBK 行均应完整还原
        let mut mixed = Vec::new();
        mixed.extend_from_slice("第一行UTF8\n".as_bytes());
        mixed.extend_from_slice(gbk_bytes);
        mixed.push(b'\n');
        let mixed_out = decode_console_bytes_with_fallback(&mixed, Some(encoding_rs::GB18030));
        assert_eq!(mixed_out, "第一行UTF8\n版本测试\n");

        // 含 NUL 的二进制流不误转码
        let bin: &[u8] = &[0x89, b'P', b'N', b'G', 0x00, 0xB0, 0xE6];
        assert!(looks_like_binary_stream(bin));
        assert!(matches!(transcode_console_bytes_if_text(bin), Cow::Borrowed(_)));
    }
}
