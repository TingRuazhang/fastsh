use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
#[cfg(windows)]
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::install;
use crate::metrics::{self, TimeWindow};
use crate::output;
use crate::shell::{self, BatchJob};

const UI_HTML_TEMPLATE: &str = include_str!("ui.html");
const FAVICON_SVG: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#0D0F12"/><path d="M18 4L8 18h7l-1 10 10-14h-7l1-10z" fill="#10B981"/></svg>"##;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 64 * 1024;
const MAX_CONCURRENT_CONNS: usize = 32;
const MAX_LOCALE_FILES: usize = 32;
const MAX_LOCALE_SCAN_ENTRIES: usize = 128;
const MAX_LOCALE_DIR_ENTRIES: usize = 512;
const MAX_LOCALE_FILE_BYTES: u64 = 128 * 1024;
const MAX_LOCALE_NAME_CHARS: usize = 40;
const MAX_LOCALE_TAG_CHARS: usize = 32;
const MAX_LOCALE_STRING_CHARS: usize = 1024;
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

static TOKEN_SEQ: AtomicU64 = AtomicU64::new(1);

pub struct UiServerHandle {
    pub addr: SocketAddr,
    #[allow(dead_code)]
    pub token: String,
    pub last_activity_ms: Arc<AtomicU64>,
    pub goodbye_ms: Arc<AtomicU64>,
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl UiServerHandle {
    pub fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(200));
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for UiServerHandle {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

fn generate_csrf_token() -> String {
    let mix = |seed: u64| -> u64 {
        let mut h = RandomState::new().build_hasher();
        h.write_u64(seed);
        h.write_u32(std::process::id());
        h.write_u64(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos() as u64,
        );
        h.write_u64(TOKEN_SEQ.fetch_add(1, Ordering::Relaxed));
        h.finish()
    };
    format!("{:016x}{:016x}", mix(0x9e37_79b9_7f4a_7c15), mix(0xbf58_476d_1ce4_e5b9))
}

struct UiServerState {
    bound_port: u16,
    csrf_token: String,
    locales_dir: PathBuf,
    ledger_path: PathBuf,
    stop: Arc<AtomicBool>,
    last_activity_ms: Arc<AtomicU64>,
    goodbye_ms: Arc<AtomicU64>,
}

#[derive(Debug, Clone, serde::Serialize)]
struct CustomLocalePack {
    code: String,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    locale: Option<String>,
    strings: HashMap<String, String>,
}

fn default_locales_dir() -> PathBuf {
    if let Ok(p) = std::env::var("FASTSH_LOCALES_DIR") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return PathBuf::from(trimmed);
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("fastsh").join("locales");
        }
    }
    std::env::temp_dir().join("fastsh").join("locales")
}

fn is_valid_lang_code(stem: &str) -> bool {
    let bytes = stem.as_bytes();
    if bytes.len() < 2 || bytes.len() > 16 {
        return false;
    }
    if !bytes[0].is_ascii_alphabetic() {
        return false;
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || *b == b'-' || *b == b'_')
    {
        return false;
    }
    let low = stem.to_ascii_lowercase();
    !matches!(
        low.as_str(),
        "__proto__" | "constructor" | "prototype" | "tostring" | "valueof" | "hasownproperty"
    )
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn load_custom_locales_from_dir(dir: &Path) -> Vec<CustomLocalePack> {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        return Vec::new();
    };
    if !dir_meta.file_type().is_dir() || is_reparse_point(&dir_meta) {
        return Vec::new();
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        return Vec::new();
    };

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.take(MAX_LOCALE_DIR_ENTRIES).flatten() {
        let path = entry.path();
        let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else {
            continue;
        };
        if !is_valid_lang_code(stem) {
            continue;
        }
        entries.push((stem.to_ascii_lowercase(), path));
    }
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut seen_codes = HashSet::new();
    let mut packs = Vec::new();

    for (code, path) in entries.into_iter().take(MAX_LOCALE_SCAN_ENTRIES) {
        if packs.len() >= MAX_LOCALE_FILES {
            break;
        }
        if !seen_codes.insert(code.clone()) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.file_type().is_file() || is_reparse_point(&meta) {
            continue;
        }
        let Ok(file) = fs::File::open(&path) else {
            continue;
        };
        let mut raw = Vec::new();
        if file
            .take(MAX_LOCALE_FILE_BYTES + 1)
            .read_to_end(&mut raw)
            .is_err()
        {
            continue;
        }
        if raw.len() as u64 > MAX_LOCALE_FILE_BYTES {
            continue;
        }
        let json_bytes = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
        let Ok(val) = serde_json::from_slice::<serde_json::Value>(json_bytes) else {
            continue;
        };
        let Some(obj) = val.as_object() else {
            continue;
        };
        let Some(strings_obj) = obj.get("strings").and_then(|v| v.as_object()) else {
            continue;
        };
        let mut strings = HashMap::new();
        for (k, v) in strings_obj {
            if matches!(k.as_str(), "__proto__" | "constructor" | "prototype") {
                continue;
            }
            if let Some(s) = v.as_str() {
                if s.chars().count() <= MAX_LOCALE_STRING_CHARS {
                    strings.insert(k.clone(), s.to_string());
                }
            }
        }
        if strings.is_empty() {
            continue;
        }
        let name = obj
            .get("name")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(MAX_LOCALE_NAME_CHARS).collect::<String>())
            .unwrap_or_else(|| code.to_ascii_uppercase());
        let locale = obj
            .get("locale")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.chars().take(MAX_LOCALE_TAG_CHARS).collect::<String>());
        packs.push(CustomLocalePack {
            code,
            name,
            locale,
            strings,
        });
    }

    packs
}

fn escape_json_for_inline_script(raw_json: &str) -> String {
    let mut out = String::with_capacity(raw_json.len());
    for ch in raw_json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

fn render_ui_html(token: &str, locales_dir: &Path) -> String {
    let packs = load_custom_locales_from_dir(locales_dir);
    let raw_json = serde_json::to_string(&packs).unwrap_or_else(|_| "[]".to_string());
    let safe_json = escape_json_for_inline_script(&raw_json);
    UI_HTML_TEMPLATE
        .replace("__FASTSH_CSRF_TOKEN__", token)
        .replace("__FASTSH_CUSTOM_LOCALES__", &safe_json)
}

pub fn start_ui_server_background(
    port: u16,
    metrics_override: Option<PathBuf>,
) -> anyhow::Result<UiServerHandle> {
    let listener = TcpListener::bind(("127.0.0.1", port))?;
    let addr = listener.local_addr()?;
    let token = generate_csrf_token();
    let locales_dir = default_locales_dir();
    let ledger_path = metrics_override.unwrap_or_else(metrics::metrics_path);
    let stop = Arc::new(AtomicBool::new(false));
    let last_activity_ms = Arc::new(AtomicU64::new(0));
    let goodbye_ms = Arc::new(AtomicU64::new(0));

    let state = Arc::new(UiServerState {
        bound_port: addr.port(),
        csrf_token: token.clone(),
        locales_dir,
        ledger_path,
        stop: stop.clone(),
        last_activity_ms: last_activity_ms.clone(),
        goodbye_ms: goodbye_ms.clone(),
    });

    let join = thread::spawn(move || {
        serve_loop(listener, state);
    });

    Ok(UiServerHandle {
        addr,
        token,
        last_activity_ms,
        goodbye_ms,
        stop,
        join: Some(join),
    })
}

fn find_chromium_app_browser() -> Option<PathBuf> {
    let mut candidates: Vec<PathBuf> = Vec::new();
    for env_key in ["ProgramFiles(x86)", "ProgramFiles"] {
        if let Ok(base) = std::env::var(env_key) {
            candidates.push(PathBuf::from(&base).join("Microsoft").join("Edge").join("Application").join("msedge.exe"));
            candidates.push(PathBuf::from(&base).join("Google").join("Chrome").join("Application").join("chrome.exe"));
        }
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        candidates.push(PathBuf::from(local).join("Google").join("Chrome").join("Application").join("chrome.exe"));
    }
    for p in candidates {
        if p.is_file() {
            return Some(p);
        }
    }
    which::which("msedge").ok().or_else(|| which::which("chrome").ok())
}

pub(crate) fn app_profile_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("fastsh").join("ui-profile");
        }
    }
    std::env::temp_dir().join("fastsh-ui-profile")
}

fn launch_ui_window(url: &str, force_browser: bool) -> Option<Child> {
    if !force_browser {
        if let Some(browser_exe) = find_chromium_app_browser() {
            let profile = app_profile_dir();
            let _ = std::fs::create_dir_all(&profile);
            let app_arg = format!("--app={url}");
            let profile_arg = format!("--user-data-dir={}", profile.display());
            if let Ok(child) = Command::new(browser_exe)
                .args([
                    app_arg.as_str(),
                    profile_arg.as_str(),
                    "--window-size=860,580",
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--disable-features=Translate",
                ])
                .spawn()
            {
                return Some(child);
            }
        }
    }
    let mut cmd = Command::new("cmd");
    cmd.args(["/C", "start", "", url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let _ = cmd.spawn();
    None
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn GetConsoleProcessList(lpdw_process_list: *mut u32, dw_process_count: u32) -> u32;
    fn GetConsoleWindow() -> *mut core::ffi::c_void;
}

#[cfg(windows)]
#[link(name = "user32")]
extern "system" {
    fn ShowWindow(h_wnd: *mut core::ffi::c_void, n_cmd_show: i32) -> i32;
}

#[cfg(windows)]
pub fn launched_by_explorer_double_click() -> bool {
    if std::env::var_os("FASTSH_NO_DOUBLE_CLICK_UI").is_some() {
        return false;
    }
    let mut pids = [0u32; 4];
    let count = unsafe { GetConsoleProcessList(pids.as_mut_ptr(), pids.len() as u32) };
    count == 1
}

#[cfg(not(windows))]
pub fn launched_by_explorer_double_click() -> bool {
    false
}

#[cfg(windows)]
pub fn hide_console_window() {
    unsafe {
        let hwnd = GetConsoleWindow();
        if !hwnd.is_null() {
            ShowWindow(hwnd, 0);
        }
    }
}

#[cfg(not(windows))]
pub fn hide_console_window() {}

#[cfg(windows)]
pub fn spawn_detached_ui() -> std::io::Result<()> {
    use std::os::windows::process::CommandExt;
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

    let exe = std::env::current_exe()?;
    Command::new(exe)
        .arg("ui")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
        .spawn()?;
    Ok(())
}

#[cfg(not(windows))]
pub fn spawn_detached_ui() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "detached ui launch is windows-only",
    ))
}

pub fn run_ui_server(
    port: u16,
    no_open: bool,
    browser: bool,
    metrics_override: Option<PathBuf>,
) -> anyhow::Result<()> {
    let mut handle = start_ui_server_background(port, metrics_override)?;
    let url = format!("http://127.0.0.1:{}/", handle.addr.port());
    println!("fastsh ui listening on {url} (Ctrl+C or close window to exit)");
    let app_child = if no_open {
        None
    } else {
        launch_ui_window(&url, browser)
    };
    if let Some(mut child) = app_child {
        let addr = handle.addr;
        let stop = handle.stop.clone();
        let activity = handle.last_activity_ms.clone();
        let goodbye = handle.goodbye_ms.clone();
        let started_ms = metrics::now_unix_ms();
        thread::spawn(move || {
            let mut child_exit_ms: Option<u64> = None;
            loop {
                thread::sleep(Duration::from_secs(1));
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                let now = metrics::now_unix_ms();
                let last = activity.load(Ordering::Relaxed);
                let gb = goodbye.load(Ordering::Relaxed);
                if gb > 0 && now.saturating_sub(gb) >= 3_000 && last <= gb {
                    stop.store(true, Ordering::SeqCst);
                    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
                    break;
                }
                if child_exit_ms.is_none() && matches!(child.try_wait(), Ok(Some(_)) | Err(_)) {
                    child_exit_ms = Some(now);
                }
                if child_exit_ms.is_none() {
                    continue;
                }
                let idle_exit = if last == 0 {
                    now.saturating_sub(started_ms) > 60_000
                } else {
                    now.saturating_sub(last) > 180_000
                };
                if idle_exit {
                    stop.store(true, Ordering::SeqCst);
                    let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
                    break;
                }
            }
        });
    }
    if let Some(j) = handle.join.take() {
        let _ = j.join();
    }
    Ok(())
}

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn serve_loop(listener: TcpListener, state: Arc<UiServerState>) {
    let active = Arc::new(AtomicUsize::new(0));
    for stream_res in listener.incoming() {
        if state.stop.load(Ordering::SeqCst) {
            break;
        }
        let Ok(mut stream) = stream_res else {
            continue;
        };
        if state.stop.load(Ordering::SeqCst) {
            break;
        }
        let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        if active.load(Ordering::SeqCst) < MAX_CONCURRENT_CONNS {
            active.fetch_add(1, Ordering::SeqCst);
            let active_c = active.clone();
            let state_c = state.clone();
            thread::spawn(move || {
                let _guard = ActiveConnGuard(active_c);
                handle_connection(&mut stream, &state_c);
            });
        } else {
            handle_connection(&mut stream, &state);
        }
        if state.stop.load(Ordering::SeqCst) {
            break;
        }
    }
}

struct ParsedRequest {
    method: String,
    target: String,
    headers: HashMap<String, String>,
}

fn read_http_request(stream: &mut TcpStream) -> Result<ParsedRequest, &'static str> {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let header_end;
    loop {
        let n = stream.read(&mut tmp).map_err(|_| "read timeout or error")?;
        if n == 0 {
            return Err("empty request");
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            header_end = pos;
            break;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err("headers too large");
        }
    }

    let hdr_bytes = &buf[..header_end];
    let hdr_str = std::str::from_utf8(hdr_bytes).map_err(|_| "invalid utf-8 headers")?;
    let mut lines = hdr_str.split("\r\n");
    let req_line = lines.next().ok_or("missing request line")?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next().ok_or("missing method")?.to_ascii_uppercase();
    let target = parts.next().ok_or("missing target")?.to_string();

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > MAX_BODY_BYTES {
        return Err("body too large");
    }

    let body_already = buf.len().saturating_sub(header_end + 4);
    let mut remaining = content_len.saturating_sub(body_already);
    while remaining > 0 {
        let to_read = remaining.min(tmp.len());
        let n = stream.read(&mut tmp[..to_read]).map_err(|_| "body read failed")?;
        if n == 0 {
            return Err("unexpected EOF in body");
        }
        remaining -= n;
    }

    Ok(ParsedRequest {
        method,
        target,
        headers,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn is_valid_loopback_host(host_hdr: Option<&str>, expected_port: u16) -> bool {
    let Some(raw) = host_hdr else {
        return false;
    };
    let h = raw.trim().to_ascii_lowercase();
    let with_port_ip = format!("127.0.0.1:{expected_port}");
    let with_port_name = format!("localhost:{expected_port}");
    h == with_port_ip || h == with_port_name || h == "127.0.0.1" || h == "localhost"
}

fn handle_connection(stream: &mut TcpStream, state: &UiServerState) {
    let req = match read_http_request(stream) {
        Ok(r) => r,
        Err(msg) => {
            write_response(stream, 400, "Bad Request", "text/plain; charset=utf-8", msg.as_bytes());
            return;
        }
    };

    if !is_valid_loopback_host(
        req.headers.get("host").map(String::as_str),
        state.bound_port,
    ) {
        write_response(
            stream,
            403,
            "Forbidden",
            "application/json",
            br#"{"error":"forbidden host"}"#,
        );
        return;
    }

    let (path, query_str) = req
        .target
        .split_once('?')
        .map_or((req.target.as_str(), ""), |(p, q)| (p, q));

    if req.method == "POST" {
        let supplied = req.headers.get("x-fastsh-token").map(String::as_str);
        if supplied != Some(state.csrf_token.as_str()) {
            write_response(
                stream,
                403,
                "Forbidden",
                "application/json",
                br#"{"error":"missing or invalid X-Fastsh-Token"}"#,
            );
            return;
        }
    }

    match (req.method.as_str(), path) {
        ("GET", "/") => {
            state
                .last_activity_ms
                .store(metrics::now_unix_ms(), Ordering::Relaxed);
            state.goodbye_ms.store(0, Ordering::Relaxed);
            let html = render_ui_html(&state.csrf_token, &state.locales_dir);
            write_response(
                stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                html.as_bytes(),
            );
        }
        ("GET", "/favicon.svg") => {
            write_response(
                stream,
                200,
                "OK",
                "image/svg+xml",
                FAVICON_SVG.as_bytes(),
            );
        }
        ("GET", "/api/snapshot") => {
            state
                .last_activity_ms
                .store(metrics::now_unix_ms(), Ordering::Relaxed);
            state.goodbye_ms.store(0, Ordering::Relaxed);
            let params = parse_query(query_str);
            let window = TimeWindow::parse(params.get("window").map(String::as_str).unwrap_or("24h"));
            let client = params.get("client").map(String::as_str);
            let project = params.get("project").map(String::as_str);
            let events = metrics::read_events_from_path(&state.ledger_path);
            let agents = install::inspect_agent_status();
            let snap = metrics::aggregate(
                &events,
                window,
                client,
                project,
                agents,
                metrics::now_unix_ms(),
            );
            match serde_json::to_vec(&snap) {
                Ok(json) => write_response(stream, 200, "OK", "application/json", &json),
                Err(e) => {
                    let msg = format!("{{\"error\":\"{}\"}}", e);
                    write_response(stream, 500, "Internal Server Error", "application/json", msg.as_bytes());
                }
            }
        }
        ("POST", "/api/reset") => {
            state
                .last_activity_ms
                .store(metrics::now_unix_ms(), Ordering::Relaxed);
            state.goodbye_ms.store(0, Ordering::Relaxed);
            match metrics::reset_metrics_at_path(&state.ledger_path) {
                Ok(()) => write_response(stream, 200, "OK", "application/json", br#"{"ok":true}"#),
                Err(e) => {
                    let body = serde_json::json!({ "ok": false, "error": e }).to_string();
                    write_response(stream, 500, "Internal Server Error", "application/json", body.as_bytes());
                }
            }
        }
        ("POST", "/api/selftest") => {
            state
                .last_activity_ms
                .store(metrics::now_unix_ms(), Ordering::Relaxed);
            state.goodbye_ms.store(0, Ordering::Relaxed);
            match run_selftest_events(&state.ledger_path) {
                Ok(count) => {
                    let body = serde_json::json!({ "ok": true, "events_added": count }).to_string();
                    write_response(stream, 200, "OK", "application/json", body.as_bytes());
                }
                Err(e) => {
                    let body = serde_json::json!({ "ok": false, "error": e }).to_string();
                    write_response(stream, 500, "Internal Server Error", "application/json", body.as_bytes());
                }
            }
        }
        ("POST", "/api/goodbye") => {
            state
                .goodbye_ms
                .store(metrics::now_unix_ms(), Ordering::Relaxed);
            write_response(stream, 200, "OK", "application/json", br#"{"ok":true}"#);
        }
        ("POST", "/api/stop") => {
            state.stop.store(true, Ordering::SeqCst);
            write_response(stream, 200, "OK", "application/json", br#"{"stopped":true}"#);
            let addr = SocketAddr::from(([127, 0, 0, 1], state.bound_port));
            let _ = TcpStream::connect_timeout(&addr, Duration::from_millis(200));
        }
        _ => {
            write_response(
                stream,
                404,
                "Not Found",
                "application/json",
                br#"{"error":"not found"}"#,
            );
        }
    }
}

fn run_selftest_events(ledger_path: &Path) -> Result<usize, String> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime error: {e}"))?;

    let cwd_owned = std::env::current_dir()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let cwd_opt = cwd_owned.as_deref();

    let (ev1, ev2) = rt.block_on(async {
        let single_cmd = "echo fastsh self-test ok";
        let run_out = shell::run_command(single_cmd, cwd_opt, None)
            .await
            .map_err(|e| e.to_string())?;
        let fmt1 = output::format_capped_run_measured(
            &run_out,
            output::DEFAULT_RUN_MAX_OUTPUT_BYTES,
            false,
        );
        let ev1 = metrics::build_run_event("cli", "cli", single_cmd, cwd_opt, &run_out, &fmt1);

        let jobs = vec![
            BatchJob {
                id: Some("a".into()),
                cmd: "echo batch_1".into(),
                cwd: cwd_owned.clone(),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: Some("b".into()),
                cmd: "echo batch_2".into(),
                cwd: cwd_owned.clone(),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: Some("c".into()),
                cmd: "printf 'l1\\nl2\\nl3\\n' | wc -l".into(),
                cwd: cwd_owned.clone(),
                timeout_ms: None,
                after: vec![],
                after_any: vec![],
            },
            BatchJob {
                id: Some("d".into()),
                cmd: "pwd".into(),
                cwd: cwd_owned.clone(),
                timeout_ms: None,
                after: vec!["c".into()],
                after_any: vec![],
            },
        ];
        let batch_out = shell::run_batch(jobs.clone(), None).await;
        let fmt2 = output::format_budgeted_batch_measured(
            &batch_out,
            &jobs,
            output::DEFAULT_BATCH_MAX_OUTPUT_BYTES,
            false,
            &[],
        );
        let ev2 = metrics::build_batch_event("cli", "batch", &jobs, &batch_out, &fmt2);
        Ok::<_, String>((ev1, ev2))
    })?;

    metrics::record_event_to_path(ledger_path, &ev1);
    metrics::record_event_to_path(ledger_path, &ev2);
    Ok(2)
}

fn write_response(
    stream: &mut TcpStream,
    status_code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
) {
    let head = format!(
        "HTTP/1.1 {status_code} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn parse_query(q: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in q.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        map.insert(percent_decode(k), percent_decode(v));
    }
    map
}

fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = u8::from_str_radix(
                std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or(""),
                16,
            ) {
                out.push(hex);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn send_raw_http(addr: SocketAddr, req: &str) -> (u16, String) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut resp = Vec::new();
        let _ = s.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp).into_owned();
        let code = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        let body = text
            .split_once("\r\n\r\n")
            .map(|(_, b)| b.to_string())
            .unwrap_or_default();
        (code, body)
    }

    #[test]
    fn http_rejects_non_loopback_host_and_missing_csrf_token_on_post() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-sec-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();

        // Evil DNS rebinding Host must be 403
        let (code_evil, _) = send_raw_http(
            srv.addr,
            "GET /api/snapshot HTTP/1.1\r\nHost: evil.attacker.com\r\n\r\n",
        );
        assert_eq!(code_evil, 403);

        // POST without X-Fastsh-Token must be 403
        let (code_no_tok, _) = send_raw_http(
            srv.addr,
            &format!("POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_no_tok, 403);

        // Wrong CSRF token must be 403
        let (code_bad_tok, _) = send_raw_http(
            srv.addr,
            &format!("POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fastsh-Token: wrong\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_bad_tok, 403);

        // Root HTML omits wildcard CORS & embeds the CSRF token
        let (code_html, html_body) = send_raw_http(
            srv.addr,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert_eq!(code_html, 200);
        assert!(html_body.contains(&srv.token));
        assert!(!html_body.contains("__FASTSH_CSRF_TOKEN__"));

        srv.stop_and_join();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn snapshot_endpoint_returns_valid_json_and_zero_nans_when_empty() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-empty-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();

        let (code, body) = send_raw_http(
            srv.addr,
            &format!("GET /api/snapshot?window=24h HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert_eq!(code, 200);
        assert!(!body.contains("NaN"));
        let val: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(val["total_ledger_events"], 0);
        assert_eq!(val["buckets"].as_array().unwrap().len(), 24);

        srv.stop_and_join();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn reset_endpoint_requires_token_and_clears_temp_ledger() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-reset-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);

        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();
        let tok = srv.token.clone();

        // Trigger selftest to populate 2 real events in temp ledger
        let (code_st, body_st) = send_raw_http(
            srv.addr,
            &format!("POST /api/selftest HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fastsh-Token: {tok}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_st, 200, "selftest failed: {body_st}");
        assert_eq!(metrics::read_events_from_path(&tmp).len(), 2);

        // Snapshot shows 2 events + >= 3 avoided turns from 4-job batch
        let (code_s1, body_s1) = send_raw_http(
            srv.addr,
            &format!("GET /api/snapshot?window=24h HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert_eq!(code_s1, 200);
        let v1: serde_json::Value = serde_json::from_str(&body_s1).unwrap();
        assert_eq!(v1["total_ledger_events"], 2);
        assert!(v1["totals"]["turns_avoided"].as_u64().unwrap() >= 3);

        // Authorized POST /api/reset clears temp ledger
        let (code_rst, _) = send_raw_http(
            srv.addr,
            &format!("POST /api/reset HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fastsh-Token: {tok}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_rst, 200);
        assert_eq!(metrics::read_events_from_path(&tmp).len(), 0);

        // Authorized POST /api/stop exits cleanly
        let (code_stop, _) = send_raw_http(
            srv.addr,
            &format!("POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fastsh-Token: {tok}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_stop, 200);

        srv.stop_and_join();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn activity_timestamp_updates_on_snapshot_and_profile_dir_is_scoped() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-act-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();

        assert_eq!(srv.last_activity_ms.load(Ordering::Relaxed), 0);
        let (code, _) = send_raw_http(
            srv.addr,
            &format!("GET /api/snapshot?window=24h HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert_eq!(code, 200);
        assert!(srv.last_activity_ms.load(Ordering::Relaxed) > 0);

        let prof = app_profile_dir();
        assert!(prof.ends_with("ui-profile") || prof.ends_with("fastsh-ui-profile"));

        srv.stop_and_join();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn idle_preconnect_socket_does_not_block_concurrent_snapshot() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-preconn-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();

        // Keep an idle TCP socket open (mimics Edge/Chromium speculative preconnect).
        let _idle_sock = TcpStream::connect(srv.addr).unwrap();

        let started = std::time::Instant::now();
        let (code, body) = send_raw_http(
            srv.addr,
            &format!("GET /api/snapshot?window=24h HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert_eq!(code, 200);
        assert!(started.elapsed() < Duration::from_millis(1000));
        assert!(body.contains("\"total_ledger_events\""));

        srv.stop_and_join();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn goodbye_endpoint_requires_token_and_is_cleared_by_reload() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-bye-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();
        let tok = srv.token.clone();

        let (code_no_tok, _) = send_raw_http(
            srv.addr,
            &format!("POST /api/goodbye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_no_tok, 403);
        assert_eq!(srv.goodbye_ms.load(Ordering::Relaxed), 0);

        let (code_ok, _) = send_raw_http(
            srv.addr,
            &format!("POST /api/goodbye HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fastsh-Token: {tok}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code_ok, 200);
        assert!(srv.goodbye_ms.load(Ordering::Relaxed) > 0);

        let (code_reload, _) = send_raw_http(
            srv.addr,
            &format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n"),
        );
        assert_eq!(code_reload, 200);
        assert_eq!(srv.goodbye_ms.load(Ordering::Relaxed), 0);

        srv.stop_and_join();
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn stop_endpoint_wakes_accept_loop_and_exits_promptly() {
        let tmp = std::env::temp_dir().join(format!("fastsh-ui-stop-{}.jsonl", std::process::id()));
        let _ = fs::remove_file(&tmp);
        let mut srv = start_ui_server_background(0, Some(tmp.clone())).unwrap();
        let port = srv.addr.port();
        let tok = srv.token.clone();

        let (code, body) = send_raw_http(
            srv.addr,
            &format!("POST /api/stop HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Fastsh-Token: {tok}\r\nContent-Length: 0\r\n\r\n"),
        );
        assert_eq!(code, 200);
        assert!(body.contains("stopped"));

        let t0 = std::time::Instant::now();
        let j = srv.join.take().expect("server join handle");
        j.join().unwrap();
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "server join stalled after /api/stop ({:?})",
            t0.elapsed()
        );
        let _ = fs::remove_file(&tmp);
    }

    #[test]
    fn ui_html_exposes_language_selector_and_english_fallback_i18n() {
        assert!(UI_HTML_TEMPLATE.contains("id=\"langSel\""));
        assert!(UI_HTML_TEMPLATE.contains("const I18N = Object.assign(Object.create(null), {"));
        assert!(UI_HTML_TEMPLATE.contains("function tr(key, vars)"));
        assert!(UI_HTML_TEMPLATE.contains("I18N.en"));
        assert!(UI_HTML_TEMPLATE.contains("fastsh_lang"));
        assert!(UI_HTML_TEMPLATE.contains("__FASTSH_CUSTOM_LOCALES__"));
    }

    #[test]
    fn custom_locales_loader_enforces_limits_schema_and_script_escaping() {
        let dir = std::env::temp_dir().join(format!("fastsh-locales-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // Valid custom locale + prototype/non-string/script-breakout edge cases
        fs::write(
            dir.join("ko.json"),
            r#"{"name":"한국어","locale":"ko-KR","strings":{"hdr.share":"공유","__proto__":"bad","bad_num":123,"hero.timeSaved":"</script><img src=x>"}}"#,
        )
        .unwrap();
        // Regional code preserved as lowercase stem
        fs::write(
            dir.join("zh-TW.json"),
            r#"{"name":"繁體中文","locale":"zh-TW","strings":{"hdr.share":"分享"}}"#,
        )
        .unwrap();
        // UTF-8 BOM-prefixed JSON (common from Notepad / PowerShell 5.1) loads cleanly
        fs::write(
            dir.join("de.json"),
            "\u{FEFF}{\"name\":\"Deutsch\",\"locale\":\"de-DE\",\"strings\":{\"hdr.share\":\"Teilen\"}}",
        )
        .unwrap();
        // Reserved JS keys and invalid filename stems, malformed JSON, flat JSON, and oversized file are skipped
        fs::write(dir.join("constructor.json"), r#"{"name":"Bad","strings":{"hdr.share":"x"}}"#).unwrap();
        fs::write(dir.join("prototype.json"), r#"{"name":"Bad","strings":{"hdr.share":"x"}}"#).unwrap();
        fs::write(dir.join("a.json"), r#"{"name":"Short","strings":{"hdr.share":"x"}}"#).unwrap();
        fs::write(dir.join("bad name.json"), r#"{"name":"Bad","strings":{"hdr.share":"x"}}"#).unwrap();
        fs::write(dir.join("broken.json"), "{not valid json").unwrap();
        fs::write(dir.join("flat.json"), r#"{"hdr.share":"flat"}"#).unwrap();
        let huge = format!(r#"{{"name":"Huge","strings":{{"hdr.share":"{}"}}}}"#, "a".repeat(140 * 1024));
        fs::write(dir.join("huge.json"), huge).unwrap();

        let packs = load_custom_locales_from_dir(&dir);
        assert_eq!(packs.len(), 3);
        assert_eq!(packs[0].code, "de");
        assert_eq!(packs[0].strings.get("hdr.share").map(String::as_str), Some("Teilen"));
        assert_eq!(packs[1].code, "ko");
        assert_eq!(packs[1].name, "한국어");
        assert_eq!(packs[1].locale.as_deref(), Some("ko-KR"));
        assert!(!packs[1].strings.contains_key("__proto__"));
        assert!(!packs[1].strings.contains_key("bad_num"));
        assert_eq!(packs[2].code, "zh-tw");

        let rendered = render_ui_html("tok123", &dir);
        assert!(!rendered.contains("__FASTSH_CUSTOM_LOCALES__"));
        assert!(!rendered.contains("</script><img"));
        assert!(rendered.contains("\\u003c/script\\u003e"));
        assert!(!rendered.contains(&dir.to_string_lossy().into_owned()));

        let _ = fs::remove_dir_all(&dir);
    }
}
