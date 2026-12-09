use std::collections::{HashMap, HashSet};
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use futures::future::join_all;
use htmd::node::Node;
use htmd::element_handler::{ElementHandler, HandlerResult, Handlers};
use htmd::{Element, HtmlToMarkdown};
use reqwest::header::{HeaderMap, HeaderValue, ACCEPT, ETAG, IF_NONE_MATCH, LOCATION};
use reqwest::{Client, Method, NoProxy, Proxy, StatusCode, Url};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::digest::{self, DocKind, JumpHint};
use crate::output;
use crate::shell::SourceRef;

#[allow(dead_code)]
pub const DEFAULT_FETCH_MAX_CHARS: usize = 24_000;
const MAX_TEXT_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_BINARY_SAVE_BYTES: usize = 50 * 1024 * 1024;
const CACHE_TTL_SECS: u64 = 3600;
const DEFAULT_CONNECT_TIMEOUT_MS: u64 = 3_000;
const DEFAULT_TOTAL_TIMEOUT_MS: u64 = 8_000;
const MAX_MEM_CACHE_ENTRIES: usize = 64;
const MAX_CLIENT_POOL_ENTRIES: usize = 8;
const DEFAULT_LOCAL_NO_PROXY: &str = "localhost,127.0.0.1,::1";

#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
struct ProxySpec {
    no_proxy_forced: bool,
    explicit_proxy: Option<String>,
    http_proxy: Option<String>,
    https_proxy: Option<String>,
    all_proxy: Option<String>,
    no_proxy: Option<String>,
    /// 可选自定义 PEM CA 证书包路径（来自 `FASTSH_CA_BUNDLE`/`SSL_CERT_FILE`/`REQUESTS_CA_BUNDLE`）。
    ca_bundle: Option<String>,
}

impl ProxySpec {
    fn has_active_proxy(&self) -> bool {
        !self.no_proxy_forced
            && (self.explicit_proxy.is_some()
                || self.http_proxy.is_some()
                || self.https_proxy.is_some()
                || self.all_proxy.is_some())
    }

    fn summary_for_error(&self) -> Option<String> {
        if self.no_proxy_forced {
            return None;
        }
        self.explicit_proxy
            .as_deref()
            .or(self.https_proxy.as_deref())
            .or(self.http_proxy.as_deref())
            .or(self.all_proxy.as_deref())
            .map(redact_proxy_url)
    }
}

fn normalize_proxy_url(raw: &str) -> Option<String> {
    let t = raw.trim();
    if t.is_empty() {
        return None;
    }
    if t.contains("://") {
        Some(t.to_string())
    } else {
        Some(format!("http://{t}"))
    }
}

/// 在报错日志中隐藏代理 URL 可能携带的用户名口令，避免凭据泄露。
fn redact_proxy_url(raw: &str) -> String {
    if let Ok(mut u) = Url::parse(raw) {
        if !u.username().is_empty() || u.password().is_some() {
            let _ = u.set_username("***");
            let _ = u.set_password(None);
            return u.to_string();
        }
    }
    raw.to_string()
}

fn lookup_env_value(env: Option<&HashMap<OsString, OsString>>, keys: &[&str]) -> Option<String> {
    if let Some(map) = env {
        for wanted in keys {
            if let Some((_, v)) = map
                .iter()
                .find(|(k, _)| k.to_str().is_some_and(|s| s.eq_ignore_ascii_case(wanted)))
            {
                let s = v.to_string_lossy().trim().to_string();
                return Some(s);
            }
        }
    }
    for wanted in keys {
        if let Ok(v) = std::env::var(wanted) {
            return Some(v.trim().to_string());
        }
    }
    None
}

fn lookup_nonempty_env(env: Option<&HashMap<OsString, OsString>>, keys: &[&str]) -> Option<String> {
    lookup_env_value(env, keys).filter(|v| !v.is_empty())
}

/// 将 Windows 注册表分号分隔的 `ProxyOverride` 转为 `reqwest::NoProxy` 规则。
fn normalize_win_proxy_override(raw: &str) -> String {
    let mut parts: Vec<String> = Vec::new();
    for item in raw.split([';', ',']) {
        let t = item.trim();
        if t.is_empty() {
            continue;
        }
        if t.eq_ignore_ascii_case("<local>") {
            parts.push(DEFAULT_LOCAL_NO_PROXY.to_string());
        } else if let Some(rest) = t.strip_prefix("*.") {
            parts.push(format!(".{rest}"));
        } else if let Some(rest) = t.strip_prefix('*') {
            if !rest.is_empty() {
                parts.push(rest.to_string());
            }
        } else {
            parts.push(t.to_string());
        }
    }
    parts.push(DEFAULT_LOCAL_NO_PROXY.to_string());
    parts.join(",")
}

/// 解析 Windows 注册表 `ProxyServer`（支持单地址 `127.0.0.1:7897` 与分协议 `http=...;https=...`）。
fn parse_win_proxy_server(raw: &str) -> (Option<String>, Option<String>, Option<String>) {
    let t = raw.trim();
    if t.is_empty() {
        return (None, None, None);
    }
    if t.contains('=') {
        let mut http = None;
        let mut https = None;
        for seg in t.split(';') {
            if let Some((proto, addr)) = seg.trim().split_once('=') {
                match proto.trim().to_ascii_lowercase().as_str() {
                    "http" => http = normalize_proxy_url(addr),
                    "https" => https = normalize_proxy_url(addr),
                    _ => {}
                }
            }
        }
        (http, https, None)
    } else {
        (None, None, normalize_proxy_url(t))
    }
}

#[cfg(windows)]
fn read_windows_system_proxy() -> (Option<String>, Option<String>) {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;

    type Hkey = *mut core::ffi::c_void;
    const HKEY_CURRENT_USER: Hkey = 0x8000_0001usize as Hkey;
    const KEY_READ: u32 = 0x0002_0019;
    const REG_DWORD: u32 = 4;
    const REG_SZ: u32 = 1;
    const REG_EXPAND_SZ: u32 = 2;

    #[link(name = "advapi32")]
    extern "system" {
        fn RegOpenKeyExW(
            h_key: Hkey,
            lp_sub_key: *const u16,
            ul_options: u32,
            sam_desired: u32,
            phk_result: *mut Hkey,
        ) -> i32;
        fn RegQueryValueExW(
            h_key: Hkey,
            lp_value_name: *const u16,
            lp_reserved: *mut u32,
            lp_type: *mut u32,
            lp_data: *mut u8,
            lpcb_data: *mut u32,
        ) -> i32;
        fn RegCloseKey(h_key: Hkey) -> i32;
    }

    let to_wide = |s: &str| -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    };

    let subkey = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Internet Settings");
    let mut hkey: Hkey = std::ptr::null_mut();
    if unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, KEY_READ, &mut hkey) } != 0
        || hkey.is_null()
    {
        return (None, None);
    }

    let enable_name = to_wide("ProxyEnable");
    let mut val_type: u32 = 0;
    let mut enable_val: u32 = 0;
    let mut data_len: u32 = std::mem::size_of::<u32>() as u32;
    let enabled = unsafe {
        RegQueryValueExW(
            hkey,
            enable_name.as_ptr(),
            std::ptr::null_mut(),
            &mut val_type,
            (&mut enable_val as *mut u32) as *mut u8,
            &mut data_len,
        )
    } == 0
        && val_type == REG_DWORD
        && enable_val != 0;

    if !enabled {
        unsafe { RegCloseKey(hkey) };
        return (None, None);
    }

    let query_sz = |name: &str| -> Option<String> {
        let wname = to_wide(name);
        let mut t: u32 = 0;
        let mut bytes_needed: u32 = 0;
        let st = unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut t,
                std::ptr::null_mut(),
                &mut bytes_needed,
            )
        };
        if st != 0
            || (t != REG_SZ && t != REG_EXPAND_SZ)
            || bytes_needed == 0
            || bytes_needed > 64 * 1024
        {
            return None;
        }
        let mut buf = vec![0u8; bytes_needed as usize];
        let mut len = bytes_needed;
        if unsafe {
            RegQueryValueExW(
                hkey,
                wname.as_ptr(),
                std::ptr::null_mut(),
                &mut t,
                buf.as_mut_ptr(),
                &mut len,
            )
        } != 0
        {
            return None;
        }
        let usable = (len as usize).min(buf.len());
        let u16s: Vec<u16> = buf[..usable]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        let trimmed_len = u16s.iter().position(|&c| c == 0).unwrap_or(u16s.len());
        let s = String::from_utf16_lossy(&u16s[..trimmed_len])
            .trim()
            .to_string();
        if s.is_empty() { None } else { Some(s) }
    };

    let server = query_sz("ProxyServer");
    let override_str = query_sz("ProxyOverride");
    unsafe { RegCloseKey(hkey) };
    (server, override_str)
}

#[cfg(not(windows))]
fn read_windows_system_proxy() -> (Option<String>, Option<String>) {
    (None, None)
}

/// 按确定优先级解析当前请求生效的代理配置与可选自定义 CA 路径：
/// `--no-proxy` > `--proxy` > `FASTSH_PROXY` > `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
/// （同时兼容行内 shell 变量与进程环境变量）> Windows 注册表实时系统代理。
fn resolve_proxy_spec(
    cli_proxy: Option<&str>,
    no_proxy_forced: bool,
    env: Option<&HashMap<OsString, OsString>>,
) -> ProxySpec {
    let ca_bundle = lookup_nonempty_env(
        env,
        &["FASTSH_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"],
    );
    if no_proxy_forced {
        return ProxySpec {
            no_proxy_forced: true,
            ca_bundle,
            ..Default::default()
        };
    }
    let no_proxy_env = lookup_nonempty_env(env, &["NO_PROXY", "no_proxy"]);

    if let Some(p) = cli_proxy.and_then(normalize_proxy_url) {
        return ProxySpec {
            no_proxy_forced: false,
            explicit_proxy: Some(p),
            no_proxy: no_proxy_env.or_else(|| Some(DEFAULT_LOCAL_NO_PROXY.to_string())),
            ca_bundle,
            ..Default::default()
        };
    }

    if let Some(p) =
        lookup_nonempty_env(env, &["FASTSH_PROXY", "fastsh_proxy"]).and_then(|v| normalize_proxy_url(&v))
    {
        return ProxySpec {
            no_proxy_forced: false,
            explicit_proxy: Some(p),
            no_proxy: no_proxy_env.or_else(|| Some(DEFAULT_LOCAL_NO_PROXY.to_string())),
            ca_bundle,
            ..Default::default()
        };
    }

    let http_proxy =
        lookup_nonempty_env(env, &["HTTP_PROXY", "http_proxy"]).and_then(|v| normalize_proxy_url(&v));
    let https_proxy =
        lookup_nonempty_env(env, &["HTTPS_PROXY", "https_proxy"]).and_then(|v| normalize_proxy_url(&v));
    let all_proxy =
        lookup_nonempty_env(env, &["ALL_PROXY", "all_proxy"]).and_then(|v| normalize_proxy_url(&v));

    if http_proxy.is_some() || https_proxy.is_some() || all_proxy.is_some() {
        return ProxySpec {
            no_proxy_forced: false,
            explicit_proxy: None,
            http_proxy,
            https_proxy,
            all_proxy,
            no_proxy: no_proxy_env.or_else(|| Some(DEFAULT_LOCAL_NO_PROXY.to_string())),
            ca_bundle,
        };
    }

    let (win_server, win_override) = read_windows_system_proxy();
    if let Some(srv) = win_server {
        let (http, https, all) = parse_win_proxy_server(&srv);
        if http.is_some() || https.is_some() || all.is_some() {
            let np = match (no_proxy_env, win_override) {
                (Some(e), _) => Some(e),
                (None, Some(ov)) => Some(normalize_win_proxy_override(&ov)),
                (None, None) => Some(DEFAULT_LOCAL_NO_PROXY.to_string()),
            };
            return ProxySpec {
                no_proxy_forced: false,
                explicit_proxy: None,
                http_proxy: http,
                https_proxy: https,
                all_proxy: all,
                no_proxy: np,
                ca_bundle,
            };
        }
    }

    ProxySpec {
        ca_bundle,
        ..Default::default()
    }
}

/// 构造完全用户态的 `rustls::ClientConfig`（使用 `ring` 与内置 Mozilla `webpki-roots`）。
///
/// 为什么不依赖 Windows `SChannel`（`native-tls`）或 `rustls-platform-verifier`：
/// 在 Windows 受限令牌 / ACL 沙箱（如 DSH 沙箱）中，调用系统 `SChannel` 的
/// `AcquireCredentialsHandleW` 会立即以 `SEC_E_NO_CREDENTIALS` 失败，表现为代理
/// `CONNECT 200` 建连后发出 0 字节即断开连接；系统证书校验 API 同样可能受沙箱限制。
/// 采用纯用户态 `rustls` + 内存内嵌 `webpki-roots` 彻底消除对系统安全子系统的依赖，
/// 同时允许通过 `FASTSH_CA_BUNDLE` / `SSL_CERT_FILE` / `REQUESTS_CA_BUNDLE` 追加企业自定义 CA。
fn build_rustls_client_config(ca_bundle: Option<&str>) -> Result<rustls::ClientConfig, String> {
    // Windows +crt-static 场景下显式选用纯轻量 `ring` 后端，避免 `aws-lc-rs` 对 CMake/NASM 与动态 CRT 的依赖；
    // rustls 0.23.48 将 `ring::default_provider` 标记为 deprecated 仅因不含后量子密钥交换算法。
    #[allow(deprecated)]
    let ring_provider = rustls::crypto::ring::default_provider();
    let _ = ring_provider.clone().install_default();
    let provider = Arc::new(ring_provider);

    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

    if let Some(bundle_path) = ca_bundle {
        // 自定义 CA 加载失败时静默降级，确保公网 HTTPS 不被无效环境变量阻断
        if let Ok(pem_bytes) = fs::read(bundle_path) {
            let extra_certs: Vec<CertificateDer<'static>> =
                CertificateDer::pem_slice_iter(&pem_bytes)
                    .filter_map(Result::ok)
                    .collect();
            if !extra_certs.is_empty() {
                let _ = root_store.add_parsable_certificates(extra_certs);
            }
        }
    }

    let mut tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("failed to configure TLS protocol versions: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    // 显式保留 HTTP/2 与 HTTP/1.1 ALPN；reqwest 内部对代理自身 TLS 隧道会自动剥离 ALPN
    tls_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(tls_cfg)
}

/// 展开 `std::error::Error::source()` 嵌套错误原因链，便于定位代理握手或 TLS 失败根因。
fn format_error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    for _ in 0..8 {
        let Some(e) = cur else {
            break;
        };
        let msg = e.to_string().trim().to_string();
        if !msg.is_empty() && !parts.iter().any(|prev| prev == &msg || prev.contains(&msg)) {
            parts.push(msg);
        }
        cur = e.source();
    }
    if parts.is_empty() {
        "unknown error".to_string()
    } else {
        parts.join(": ")
    }
}

fn build_http_client(spec: &ProxySpec) -> Result<Client, String> {
    let mut headers = HeaderMap::new();
    headers.insert(
        ACCEPT,
        HeaderValue::from_static(
            "text/markdown, text/plain;q=0.9, text/html;q=0.8, application/json;q=0.7, */*;q=0.5",
        ),
    );
    let tls_cfg = build_rustls_client_config(spec.ca_bundle.as_deref())?;
    // 先禁用 reqwest 静态启动期代理快照，改由 ProxySpec 显式挂载实时生效的代理配置与纯用户态 TLS
    let mut builder = Client::builder()
        .no_proxy()
        .tls_backend_preconfigured(tls_cfg)
        .connect_timeout(Duration::from_millis(DEFAULT_CONNECT_TIMEOUT_MS))
        .timeout(Duration::from_millis(DEFAULT_TOTAL_TIMEOUT_MS))
        .http2_adaptive_window(true)
        .pool_max_idle_per_host(16)
        .redirect(reqwest::redirect::Policy::none())
        .user_agent(concat!(
            "fastsh/",
            env!("CARGO_PKG_VERSION"),
            " (Windows NT 10.0; Win64; x64)"
        ))
        .default_headers(headers);

    if !spec.no_proxy_forced {
        let no_proxy_opt = spec.no_proxy.as_deref().and_then(NoProxy::from_string);
        let attach_no_proxy = |p: Proxy| -> Proxy {
            match &no_proxy_opt {
                Some(np) => p.no_proxy(Some(np.clone())),
                None => p,
            }
        };
        if let Some(ref p) = spec.explicit_proxy {
            let proxy = Proxy::all(p)
                .map_err(|e| format!("invalid proxy '{}': {e}", redact_proxy_url(p)))?;
            builder = builder.proxy(attach_no_proxy(proxy));
        } else {
            if let Some(ref p) = spec.http_proxy {
                let proxy = Proxy::http(p)
                    .map_err(|e| format!("invalid HTTP_PROXY '{}': {e}", redact_proxy_url(p)))?;
                builder = builder.proxy(attach_no_proxy(proxy));
            }
            if let Some(ref p) = spec.https_proxy {
                let proxy = Proxy::https(p)
                    .map_err(|e| format!("invalid HTTPS_PROXY '{}': {e}", redact_proxy_url(p)))?;
                builder = builder.proxy(attach_no_proxy(proxy));
            }
            if let Some(ref p) = spec.all_proxy {
                let proxy = Proxy::all(p)
                    .map_err(|e| format!("invalid ALL_PROXY '{}': {e}", redact_proxy_url(p)))?;
                builder = builder.proxy(attach_no_proxy(proxy));
            }
        }
    }

    builder
        .build()
        .map_err(|e| format!("failed to build HTTP client: {e}"))
}

#[derive(Clone)]
struct MemCacheEntry {
    ts: u64,
    original_bytes: usize,
    kind: String,
    final_url: String,
    x_markdown_tokens: Option<String>,
    is_link_hub: bool,
    cache_path: PathBuf,
    body: String,
}

struct WebRuntime {
    clients: Mutex<HashMap<ProxySpec, Client>>,
    cache_dir: PathBuf,
    mem_cache: Mutex<HashMap<String, MemCacheEntry>>,
}

impl WebRuntime {
    fn client_for(&self, spec: &ProxySpec) -> Result<Client, String> {
        if let Ok(guard) = self.clients.lock() {
            if let Some(existing) = guard.get(spec) {
                return Ok(existing.clone());
            }
        }
        let built = build_http_client(spec)?;
        if let Ok(mut guard) = self.clients.lock() {
            if guard.len() >= MAX_CLIENT_POOL_ENTRIES {
                guard.clear();
            }
            guard.insert(spec.clone(), built.clone());
        }
        Ok(built)
    }
}

static WEB_RUNTIME: OnceLock<Result<WebRuntime, String>> = OnceLock::new();

static CACHE_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

fn web_runtime() -> Result<&'static WebRuntime, String> {
    WEB_RUNTIME
        .get_or_init(|| {
            let cache_dir = default_cache_dir();
            Ok(WebRuntime {
                clients: Mutex::new(HashMap::new()),
                cache_dir,
                mem_cache: Mutex::new(HashMap::new()),
            })
        })
        .as_ref()
        .map_err(|e| e.clone())
}

fn default_cache_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        if !local.trim().is_empty() {
            return PathBuf::from(local).join("fastsh").join("cache").join("web");
        }
    }
    std::env::temp_dir().join("fastsh-web-cache")
}

/// Pure-Rust 128-bit FNV-1a hex digest for compact cache keys without extra crates.
fn cache_key(url: &str, raw: bool) -> String {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0xaf63_bd4c_8601_b7df;
    let mode_byte = if raw { 1u8 } else { 0u8 };
    for &b in std::iter::once(&mode_byte).chain(url.as_bytes()) {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(0x0000_0100_0000_01b3);
        h2 = h2.wrapping_mul(0x0000_0100_0000_01b3);
        h2 ^= b as u64;
    }
    format!("{h1:016x}{h2:016x}")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[derive(Serialize, Deserialize)]
struct CacheMeta {
    url: String,
    #[serde(default)]
    final_url: String,
    status: u16,
    original_bytes: usize,
    cleaned_bytes: usize,
    kind: String,
    cached_at_secs: u64,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    x_markdown_tokens: Option<String>,
    #[serde(default)]
    is_link_hub: bool,
}

#[derive(Clone)]
struct CachedRecord {
    body: String,
    original_bytes: usize,
    kind: String,
    final_url: String,
    etag: Option<String>,
    x_markdown_tokens: Option<String>,
    is_link_hub: bool,
    cache_path: PathBuf,
}

enum CacheLookup {
    Fresh(CachedRecord),
    Expired(CachedRecord),
    Miss,
}

fn insert_mem_cache(rt: &WebRuntime, key: String, entry: MemCacheEntry) {
    if let Ok(mut mem) = rt.mem_cache.lock() {
        if mem.len() >= MAX_MEM_CACHE_ENTRIES && !mem.contains_key(&key) {
            mem.clear();
        }
        mem.insert(key, entry);
    }
}

fn read_cache_status(rt: &WebRuntime, url: &str, raw: bool) -> CacheLookup {
    let key = cache_key(url, raw);
    let now = now_unix_secs();
    if let Ok(mem) = rt.mem_cache.lock() {
        if let Some(hit) = mem.get(&key) {
            if now.saturating_sub(hit.ts) < CACHE_TTL_SECS {
                return CacheLookup::Fresh(CachedRecord {
                    body: hit.body.clone(),
                    original_bytes: hit.original_bytes,
                    kind: hit.kind.clone(),
                    final_url: hit.final_url.clone(),
                    etag: None,
                    x_markdown_tokens: hit.x_markdown_tokens.clone(),
                    is_link_hub: hit.is_link_hub,
                    cache_path: hit.cache_path.clone(),
                });
            }
        }
    }

    // Best-effort cleanup of legacy `.cache` files
    let legacy_path = rt.cache_dir.join(format!("{key}.cache"));
    if legacy_path.exists() {
        let _ = fs::remove_file(&legacy_path);
    }

    let meta_path = rt.cache_dir.join(format!("{key}.meta.json"));
    let body_path = rt.cache_dir.join(format!("{key}.txt"));
    let Ok(meta_str) = fs::read_to_string(&meta_path) else {
        return CacheLookup::Miss;
    };
    let Ok(meta) = serde_json::from_str::<CacheMeta>(&meta_str) else {
        return CacheLookup::Miss;
    };
    let Ok(body) = fs::read_to_string(&body_path) else {
        return CacheLookup::Miss;
    };
    if meta.url != url || meta.cleaned_bytes != body.len() {
        return CacheLookup::Miss;
    }

    let final_url = if meta.final_url.is_empty() {
        meta.url.clone()
    } else {
        meta.final_url
    };
    let orig_b = meta.original_bytes.max(body.len());
    let rec = CachedRecord {
        body: body.clone(),
        original_bytes: orig_b,
        kind: meta.kind.clone(),
        final_url: final_url.clone(),
        etag: meta.etag,
        x_markdown_tokens: meta.x_markdown_tokens.clone(),
        is_link_hub: meta.is_link_hub,
        cache_path: body_path.clone(),
    };
    if now.saturating_sub(meta.cached_at_secs) < CACHE_TTL_SECS {
        insert_mem_cache(
            rt,
            key,
            MemCacheEntry {
                ts: meta.cached_at_secs,
                original_bytes: orig_b,
                kind: meta.kind,
                final_url,
                x_markdown_tokens: meta.x_markdown_tokens,
                is_link_hub: meta.is_link_hub,
                cache_path: body_path,
                body,
            },
        );
        CacheLookup::Fresh(rec)
    } else {
        CacheLookup::Expired(rec)
    }
}

fn read_cached_body_by_path(url: &str, raw: bool, cache_path: Option<&Path>) -> Option<String> {
    if let Ok(rt) = web_runtime() {
        let key = cache_key(url, raw);
        if let Ok(mem) = rt.mem_cache.lock() {
            if let Some(hit) = mem.get(&key) {
                return Some(hit.body.clone());
            }
        }
    }
    cache_path.and_then(|p| fs::read_to_string(p).ok())
}

pub(crate) fn read_cached_display_body(
    url: &str,
    raw: bool,
    keep_links: bool,
    cache_path: Option<&Path>,
) -> Option<String> {
    let body = read_cached_body_by_path(url, raw, cache_path)?;
    if raw || keep_links {
        return Some(body);
    }
    let base = Url::parse(url).ok();
    let hub = is_link_hub(url, &body);
    Some(strip_doc_links_for_display(&body, base.as_ref(), hub, keep_links))
}

fn ensure_parent_dir(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    Ok(())
}

fn temp_sibling_path(path: &Path, fallback_tag: &str) -> PathBuf {
    let seq = CACHE_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(
        "{}.tmp.{}.{seq}",
        path.file_name().and_then(|n| n.to_str()).unwrap_or(fallback_tag),
        std::process::id()
    );
    path.with_file_name(tmp_name)
}

fn replace_file_from_temp(tmp_path: &Path, path: &Path) -> Result<(), std::io::Error> {
    if fs::rename(tmp_path, path).is_err() {
        let _ = fs::remove_file(path);
        if let Err(e) = fs::rename(tmp_path, path) {
            let _ = fs::remove_file(tmp_path);
            return Err(e);
        }
    }
    Ok(())
}

fn atomic_write_file(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let tmp_path = temp_sibling_path(path, "cache");
    let write_res = File::create(&tmp_path).and_then(|mut f| {
        f.write_all(bytes)?;
        f.flush()
    });
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    replace_file_from_temp(&tmp_path, path)
}

#[allow(clippy::too_many_arguments)]
fn write_cache(
    rt: &WebRuntime,
    url: &str,
    final_url: &str,
    raw: bool,
    status: u16,
    original_bytes: usize,
    kind: &str,
    etag: Option<String>,
    x_markdown_tokens: Option<String>,
    is_link_hub: bool,
    body: &str,
) -> PathBuf {
    let key = cache_key(url, raw);
    let now = now_unix_secs();
    let body_path = rt.cache_dir.join(format!("{key}.txt"));
    let meta_path = rt.cache_dir.join(format!("{key}.meta.json"));
    let legacy_path = rt.cache_dir.join(format!("{key}.cache"));

    insert_mem_cache(
        rt,
        key,
        MemCacheEntry {
            ts: now,
            original_bytes,
            kind: kind.to_string(),
            final_url: final_url.to_string(),
            x_markdown_tokens: x_markdown_tokens.clone(),
            is_link_hub,
            cache_path: body_path.clone(),
            body: body.to_string(),
        },
    );

    if fs::create_dir_all(&rt.cache_dir).is_err() {
        return body_path;
    }
    let meta = CacheMeta {
        url: url.to_string(),
        final_url: final_url.to_string(),
        status,
        original_bytes,
        cleaned_bytes: body.len(),
        kind: kind.to_string(),
        cached_at_secs: now,
        etag,
        x_markdown_tokens,
        is_link_hub,
    };
    if let Ok(meta_json) = serde_json::to_string(&meta) {
        if atomic_write_file(&body_path, body.as_bytes()).is_ok() {
            let _ = atomic_write_file(&meta_path, meta_json.as_bytes());
        }
    }
    if legacy_path.exists() {
        let _ = fs::remove_file(&legacy_path);
    }
    body_path
}

#[derive(Debug, Clone, Default)]
pub struct FetchOptions {
    pub url: String,
    pub raw: bool,
    pub fresh: bool,
    pub keep_links: bool,
    pub max_chars: usize,
    pub lines: Option<(usize, usize)>,
    pub find: Option<String>,
    pub section: Option<String>,
    pub query: Option<String>,
    pub timeout_ms: Option<u64>,
    pub out_file: Option<PathBuf>,
    pub proxy: Option<String>,
    pub no_proxy: bool,
}

#[derive(Debug, Clone)]
pub struct FetchResult {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub web_tag: String,
    pub elapsed_ms: u128,
    pub source_ref: Option<SourceRef>,
    pub original_bytes: usize,
    pub from_cache: bool,
}

fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (oct[0] == 100 && (oct[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
                || (oct[0] == 192 && oct[1] == 0 && oct[2] == 2) // TEST-NET-1
                || (oct[0] == 198 && (oct[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
                || (oct[0] == 198 && oct[1] == 51 && oct[2] == 100)
                || (oct[0] == 203 && oct[1] == 0 && oct[2] == 113)
        }
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_private_or_loopback_ip(IpAddr::V4(mapped));
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (seg[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

fn is_disallowed_hostname(host: &str) -> bool {
    let low = host.trim_end_matches('.').to_ascii_lowercase();
    low.is_empty()
        || low == "localhost"
        || low.ends_with(".localhost")
        || low.ends_with(".local")
        || low.ends_with(".internal")
        || low == "metadata"
}

#[cfg(test)]
pub(crate) async fn validate_url_ssrf(url_str: &str, allow_local: bool) -> Result<Url, String> {
    validate_url_ssrf_with_proxy(url_str, allow_local, false).await
}

/// 校验目标 URL 是否触发 SSRF 防护。
///
/// 无论是否启用代理，始终严格拦截字面量回环/私网主机名与私网 IP；
/// 当启用了显式出网代理时（DNS 由代理端完成），跳过本地 `lookup_host` 校验，
/// 防止企业无直连 DNS 或 Clash Fake-IP（`198.18.0.0/15`）误杀合法公网请求。
async fn validate_url_ssrf_with_proxy(
    url_str: &str,
    allow_local: bool,
    via_proxy: bool,
) -> Result<Url, String> {
    let parsed = Url::parse(url_str)
        .map_err(|_| format!("fetch: invalid URL '{url_str}' (expected http:// or https://)"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(format!(
            "fetch: invalid URL scheme '{}' (expected http:// or https://)",
            parsed.scheme()
        ));
    }
    if allow_local {
        return Ok(parsed);
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| format!("fetch: missing host in URL '{url_str}'"))?;
    if is_disallowed_hostname(host_str) {
        return Err(format!(
            "[blocked by SSRF guard: private/loopback host '{host_str}' is not allowed]"
        ));
    }
    let clean_ip_host = host_str.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_ip_host.parse::<IpAddr>() {
        if is_private_or_loopback_ip(ip) {
            return Err(format!(
                "[blocked by SSRF guard: private/loopback IP '{ip}' is not allowed]"
            ));
        }
        return Ok(parsed);
    }
    if via_proxy {
        return Ok(parsed);
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(addrs) = tokio::net::lookup_host((host_str, port)).await {
        for addr in addrs {
            if is_private_or_loopback_ip(addr.ip()) {
                return Err(format!(
                    "[blocked by SSRF guard: host '{host_str}' resolves to private/loopback IP '{}']",
                    addr.ip()
                ));
            }
        }
    }
    Ok(parsed)
}

fn fail_fetch(start: Instant, err: String, exit_code: i32, web_tag: &str) -> FetchResult {
    FetchResult {
        stdout: String::new(),
        stderr: if err.ends_with('\n') || err.is_empty() { err } else { format!("{err}\n") },
        exit_code,
        web_tag: web_tag.to_string(),
        elapsed_ms: start.elapsed().as_millis(),
        source_ref: None,
        original_bytes: 0,
        from_cache: false,
    }
}

fn build_source_ref(
    opts: &FetchOptions,
    cache_path: PathBuf,
    kind: &str,
) -> Option<SourceRef> {
    if opts.out_file.is_some() {
        return None;
    }
    let filtered = opts.section.is_some()
        || opts.find.is_some()
        || opts.lines.is_some()
        || opts.max_chars > 0;
    Some(SourceRef {
        url: opts.url.clone(),
        cache_path: Some(cache_path),
        kind: kind.to_string(),
        query: opts.query.clone(),
        keep_links: opts.keep_links,
        filtered,
    })
}

fn arxiv_pdf_hint(url: &Url, mime: &str) -> String {
    if mime != "application/pdf" {
        return String::new();
    }
    let host = url.host_str().unwrap_or("");
    if host.eq_ignore_ascii_case("arxiv.org") || host.eq_ignore_ascii_case("www.arxiv.org") {
        if let Some(rest) = url.path().strip_prefix("/pdf/") {
            let id = rest.trim_end_matches(".pdf").trim_matches('/');
            if !id.is_empty() {
                return format!(" — tip: try `fetch https://arxiv.org/html/{id}` for clean text");
            }
        }
    }
    String::new()
}

#[allow(dead_code)]
pub async fn fetch_url(opts: FetchOptions) -> FetchResult {
    fetch_url_internal(opts, true, true, None).await
}

/// 携带当前 shell 环境变量执行 `fetch`，支持行内 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`FASTSH_PROXY` 与 `--proxy`。
pub async fn fetch_url_with_env(
    opts: FetchOptions,
    env: &HashMap<OsString, OsString>,
) -> FetchResult {
    fetch_url_internal(opts, true, true, Some(env)).await
}

async fn fetch_url_internal(
    opts: FetchOptions,
    allow_local_initial: bool,
    allow_long_url_in_hints: bool,
    env: Option<&HashMap<OsString, OsString>>,
) -> FetchResult {
    let start = Instant::now();
    let rt = match web_runtime() {
        Ok(r) => r,
        Err(e) => return fail_fetch(start, format!("fetch: {e}"), 1, "web · error"),
    };

    if !opts.url.starts_with("http://") && !opts.url.starts_with("https://") {
        return fail_fetch(
            start,
            format!("fetch: invalid URL '{}' (expected http:// or https://)", opts.url),
            2,
            "web · invalid url",
        );
    }

    let proxy_spec = resolve_proxy_spec(opts.proxy.as_deref(), opts.no_proxy, env);
    let via_proxy = proxy_spec.has_active_proxy();
    if let Err(msg) = validate_url_ssrf_with_proxy(&opts.url, allow_local_initial, via_proxy).await {
        return fail_fetch(start, msg, 2, "web · blocked");
    }

    let client = match rt.client_for(&proxy_spec) {
        Ok(c) => c,
        Err(e) => return fail_fetch(start, format!("fetch: {e}"), 2, "web · proxy error"),
    };

    // Fast path: in-memory + local TTL disk cache (< 1 ms)
    let mut expired_cached: Option<CachedRecord> = None;
    if !opts.fresh && opts.out_file.is_none() {
        match read_cache_status(rt, &opts.url, opts.raw) {
            CacheLookup::Fresh(rec) => {
                let is_md = !opts.raw && rec.kind == "md";
                let src_ref = build_source_ref(&opts, rec.cache_path.clone(), &rec.kind);
                let mut tag = "web · cached".to_string();
                if let Some(ref tok) = rec.x_markdown_tokens {
                    tag.push_str(&format!(" · {tok} tok"));
                }
                let orig_b = rec.original_bytes.max(rec.body.len());
                return match format_fetched_body_checked(
                    rec.body,
                    &opts,
                    is_md,
                    &rec.final_url,
                    rec.is_link_hub,
                    allow_long_url_in_hints,
                ) {
                    Ok(body) => FetchResult {
                        stdout: ensure_trailing_newline(body),
                        stderr: String::new(),
                        exit_code: 0,
                        web_tag: tag,
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: src_ref,
                        original_bytes: orig_b,
                        from_cache: true,
                    },
                    Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
                };
            }
            CacheLookup::Expired(rec) => {
                expired_cached = Some(rec);
            }
            CacheLookup::Miss => {}
        }
    }

    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(DEFAULT_TOTAL_TIMEOUT_MS).max(100));
    let deadline = Instant::now() + timeout;
    let initial_url = match Url::parse(&opts.url) {
        Ok(u) => u,
        Err(e) => {
            return fail_fetch(
                start,
                format!("fetch: invalid URL '{}': {e}", opts.url),
                2,
                "web · invalid url",
            );
        }
    };
    let mut cur_url = initial_url.clone();
    let mut hops = 0usize;
    let mut resp = loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            return fail_fetch(
                start,
                format!("fetch: {}: timed out after {}ms", opts.url, timeout.as_millis()),
                124,
                "web · timed out",
            );
        }
        let mut req = client.request(Method::GET, cur_url.clone()).timeout(rem);
        if opts.raw {
            req = req.header(ACCEPT, "text/html,application/xhtml+xml,*/*;q=0.8");
        }
        if hops == 0 {
            if let Some(ref rec) = expired_cached {
                if let Some(ref etag) = rec.etag {
                    req = req.header(IF_NONE_MATCH, etag.as_str());
                }
            }
        }
        let r = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                let proxy_note = proxy_spec
                    .summary_for_error()
                    .map(|p| format!(" (via proxy {p})"))
                    .unwrap_or_default();
                let detail = format_error_chain(&e);
                let reason = if e.is_timeout() {
                    format!("timed out after {}ms{proxy_note}", timeout.as_millis())
                } else if e.is_connect() {
                    format!("connection failed{proxy_note}: {detail}")
                } else {
                    format!("{detail}{proxy_note}")
                };
                return fail_fetch(
                    start,
                    format!("fetch: {}: {reason}", opts.url),
                    if e.is_timeout() { 124 } else { 1 },
                    if e.is_timeout() { "web · timed out" } else { "web · error" },
                );
            }
        };
        if r.status().is_redirection() && r.status() != StatusCode::NOT_MODIFIED {
            hops += 1;
            if hops > 5 {
                return fail_fetch(
                    start,
                    format!("fetch: {}: too many redirects (>5)", opts.url),
                    1,
                    "web · redirect error",
                );
            }
            let Some(loc) = r.headers().get(LOCATION).and_then(|v| v.to_str().ok()) else {
                break r;
            };
            let next_url = match cur_url.join(loc) {
                Ok(u) => u,
                Err(e) => {
                    return fail_fetch(
                        start,
                        format!("fetch: invalid redirect '{loc}': {e}"),
                        1,
                        "web · redirect error",
                    );
                }
            };
            let same_origin = next_url.origin() == initial_url.origin();
            if !(allow_local_initial && same_origin) {
                if let Err(msg) =
                    validate_url_ssrf_with_proxy(next_url.as_str(), false, via_proxy).await
                {
                    return fail_fetch(start, msg, 2, "web · blocked");
                }
            }
            cur_url = next_url;
            continue;
        }
        break r;
    };

    let status = resp.status();
    let resp_etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let resp_md_tokens = resp
        .headers()
        .get("x-markdown-tokens")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    if status == StatusCode::NOT_MODIFIED {
        if let Some(rec) = expired_cached {
            let final_etag = resp_etag.or(rec.etag);
            let tokens = resp_md_tokens.or(rec.x_markdown_tokens);
            let orig_b = rec.original_bytes.max(rec.body.len());
            let cache_path = write_cache(
                rt,
                &opts.url,
                &rec.final_url,
                opts.raw,
                200,
                orig_b,
                &rec.kind,
                final_etag,
                tokens.clone(),
                rec.is_link_hub,
                &rec.body,
            );
            let is_md = !opts.raw && rec.kind == "md";
            let src_ref = build_source_ref(&opts, cache_path, &rec.kind);
            let mut web_tag = "web · 304 cached".to_string();
            if let Some(ref tok) = tokens {
                web_tag.push_str(&format!(" · {tok} tok"));
            }
            return match format_fetched_body_checked(
                rec.body,
                &opts,
                is_md,
                &rec.final_url,
                rec.is_link_hub,
                allow_long_url_in_hints,
            ) {
                Ok(out_body) => FetchResult {
                    stdout: ensure_trailing_newline(out_body),
                    stderr: String::new(),
                    exit_code: 0,
                    web_tag,
                    elapsed_ms: start.elapsed().as_millis(),
                    source_ref: src_ref,
                    original_bytes: orig_b,
                    from_cache: true,
                },
                Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
            };
        }
    }
    if is_block_status(status) {
        return FetchResult {
            stdout: format!(
                "[blocked: HTTP {} / JS-rendered or bot-protected — use a real browser]\n",
                status.as_u16()
            ),
            stderr: String::new(),
            exit_code: 2,
            web_tag: "web · blocked".to_string(),
            elapsed_ms: start.elapsed().as_millis(),
            source_ref: None,
            original_bytes: 0,
            from_cache: false,
        };
    }

    if !status.is_success() {
        return fail_fetch(
            start,
            format!("fetch: HTTP {} for {}", status.as_u16(), opts.url),
            1,
            &format!("web · HTTP {}", status.as_u16()),
        );
    }

    let mime = resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.split(';').next().unwrap_or("").trim().to_ascii_lowercase())
        .unwrap_or_else(|| "application/octet-stream".to_string());

    if is_binary_mime(&mime) {
        if let Some(out_path) = opts.out_file {
            if let Err(e) = ensure_parent_dir(&out_path) {
                return fail_fetch(
                    start,
                    format!("fetch: failed to create parent for '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
            let tmp_path = temp_sibling_path(&out_path, "fetch");
            let mut file = match File::create(&tmp_path) {
                Ok(f) => f,
                Err(e) => {
                    return fail_fetch(
                        start,
                        format!("fetch: failed to create '{}': {e}", out_path.display()),
                        1,
                        "web · error",
                    );
                }
            };
            let mut total_written = 0usize;
            loop {
                match resp.chunk().await {
                    Ok(Some(chunk)) => {
                        if total_written + chunk.len() > MAX_BINARY_SAVE_BYTES {
                            drop(file);
                            let _ = fs::remove_file(&tmp_path);
                            return fail_fetch(
                                start,
                                format!("fetch: binary download exceeded {} limit", format_bytes(MAX_BINARY_SAVE_BYTES)),
                                1,
                                "web · too large",
                            );
                        }
                        if let Err(e) = file.write_all(&chunk) {
                            drop(file);
                            let _ = fs::remove_file(&tmp_path);
                            return fail_fetch(start, format!("fetch: write error: {e}"), 1, "web · error");
                        }
                        total_written += chunk.len();
                    }
                    Ok(None) => break,
                    Err(e) => {
                        drop(file);
                        let _ = fs::remove_file(&tmp_path);
                        return fail_fetch(start, format!("fetch: stream error: {e}"), 1, "web · error");
                    }
                }
            }
            if let Err(e) = file.flush() {
                drop(file);
                let _ = fs::remove_file(&tmp_path);
                return fail_fetch(start, format!("fetch: flush error: {e}"), 1, "web · error");
            }
            drop(file);
            if let Err(e) = replace_file_from_temp(&tmp_path, &out_path) {
                return fail_fetch(
                    start,
                    format!("fetch: failed to finalize '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
            let sz = format_bytes(total_written);
            return FetchResult {
                stdout: format!("[saved: {mime}, {sz} -> {}]\n", out_path.display()),
                stderr: String::new(),
                exit_code: 0,
                web_tag: format!("web · saved {sz}"),
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: None,
                original_bytes: total_written,
                from_cache: false,
            };
        }

        let size_str = resp
            .content_length()
            .map(|n| format_bytes(n as usize))
            .unwrap_or_else(|| "unknown size".to_string());
        let tip = arxiv_pdf_hint(&cur_url, &mime);
        return FetchResult {
            stdout: format!("[binary: {mime}, {size_str} — pass -o <path> to save{tip}]\n"),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · binary {size_str}"),
            elapsed_ms: start.elapsed().as_millis(),
            source_ref: None,
            original_bytes: 0,
            from_cache: false,
        };
    }

    // Stream text/HTML body up to 2 MiB
    let mut raw_bytes = Vec::new();
    let mut truncated_stream = false;
    loop {
        match resp.chunk().await {
            Ok(Some(chunk)) => {
                let remaining = MAX_TEXT_BODY_BYTES.saturating_sub(raw_bytes.len());
                if remaining == 0 {
                    truncated_stream = true;
                    break;
                }
                if chunk.len() > remaining {
                    raw_bytes.extend_from_slice(&chunk[..remaining]);
                    truncated_stream = true;
                    break;
                }
                raw_bytes.extend_from_slice(&chunk);
            }
            Ok(None) => break,
            Err(e) => {
                return fail_fetch(
                    start,
                    format!("fetch: stream error for {}: {e}", opts.url),
                    1,
                    "web · error",
                );
            }
        }
    }

    let original_bytes = raw_bytes.len();
    // Catch mislabeled binary responses via NUL byte scan in the first 8 KB.
    if !opts.raw && memchr::memchr(0, &raw_bytes[..raw_bytes.len().min(8192)]).is_some() {
        if let Some(ref out_path) = opts.out_file {
            if let Err(e) = ensure_parent_dir(out_path) {
                return fail_fetch(
                    start,
                    format!("fetch: failed to create parent for '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
            if let Err(e) = atomic_write_file(out_path, &raw_bytes) {
                return fail_fetch(
                    start,
                    format!("fetch: failed to write '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
            let sz = format_bytes(original_bytes);
            return FetchResult {
                stdout: format!("[saved: {mime}, {sz} -> {}]\n", out_path.display()),
                stderr: String::new(),
                exit_code: 0,
                web_tag: format!("web · saved {sz}"),
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: None,
                original_bytes,
                from_cache: false,
            };
        }
        let sz = format_bytes(original_bytes);
        let tip = arxiv_pdf_hint(&cur_url, &mime);
        return FetchResult {
            stdout: format!("[binary: {mime}, {size_str} — pass -o <path> to save{tip}]\n", size_str = sz),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · binary {sz}"),
            elapsed_ms: start.elapsed().as_millis(),
            source_ref: None,
            original_bytes,
            from_cache: false,
        };
    }

    let raw_text = String::from_utf8_lossy(&raw_bytes).into_owned();
    let is_html = is_html_mime(&mime) || looks_like_html(&raw_text);
    let is_json = mime == "application/json" || mime.ends_with("+json");
    let final_url_str = cur_url.as_str().to_string();

    if is_html && !opts.raw {
        let html_for_distill = raw_text.clone();
        let distilled = tokio::task::spawn_blocking(move || distill_html_rich(&html_for_distill))
            .await
            .unwrap_or_else(|e| Err(format!("distill task failed: {e}")));

        match distilled {
            Ok(rich) => {
                let body_no_title = strip_leading_title_chars(&rich.md);
                let md = rich.md;
                let mut kind_tag = "md";

                if rich.used_json_ld {
                    kind_tag = "json-ld";
                } else if body_no_title < 80
                    && (looks_like_js_or_bot_wall(status, &raw_text, &md) || rich.has_spa_markers)
                {
                    let mut summary = String::new();
                    if !rich.title.is_empty() {
                        summary.push_str(&format!("# {}\n", rich.title));
                    }
                    if !rich.meta_desc.is_empty() {
                        summary.push_str(&format!("{}\n", rich.meta_desc));
                    }
                    summary.push_str(&format!(
                        "[blocked: HTTP {} / JS-rendered SPA or bot-protected — use a real browser]\n",
                        status.as_u16()
                    ));
                    return FetchResult {
                        stdout: summary,
                        stderr: String::new(),
                        exit_code: 2,
                        web_tag: "web · blocked".to_string(),
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: None,
                        original_bytes,
                        from_cache: false,
                    };
                } else if looks_like_js_or_bot_wall(status, &raw_text, &md) {
                    return FetchResult {
                        stdout: format!(
                            "[blocked: HTTP {} / JS-rendered or bot-protected — use a real browser]\n",
                            status.as_u16()
                        ),
                        stderr: String::new(),
                        exit_code: 2,
                        web_tag: "web · blocked".to_string(),
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: None,
                        original_bytes,
                        from_cache: false,
                    };
                }

                let mut canonical_md = canonicalize_md_links(&md, &cur_url);
                if truncated_stream {
                    canonical_md.push_str("\n\n[stream capped at 2MB]");
                }
                let hub = is_link_hub(&final_url_str, &canonical_md);

                if let Some(ref out_path) = opts.out_file {
                    if let Err(e) = ensure_parent_dir(out_path) {
                        return fail_fetch(
                            start,
                            format!("fetch: failed to create parent for '{}': {e}", out_path.display()),
                            1,
                            "web · error",
                        );
                    }
                    if let Err(e) = atomic_write_file(out_path, canonical_md.as_bytes()) {
                        return fail_fetch(
                            start,
                            format!("fetch: failed to write '{}': {e}", out_path.display()),
                            1,
                            "web · error",
                        );
                    }
                }

                let cache_path = write_cache(
                    rt,
                    &opts.url,
                    &final_url_str,
                    false,
                    status.as_u16(),
                    original_bytes,
                    "md",
                    resp_etag.clone(),
                    resp_md_tokens.clone(),
                    hub,
                    &canonical_md,
                );

                let mut web_tag = format!(
                    "web · {} -> {} {kind_tag}",
                    format_bytes(original_bytes),
                    format_bytes(canonical_md.len())
                );
                if let Some(ref tok) = resp_md_tokens {
                    web_tag.push_str(&format!(" · {tok} tok"));
                }
                let src_ref = build_source_ref(&opts, cache_path, "md");
                match format_fetched_body_checked(
                    canonical_md,
                    &opts,
                    true,
                    &final_url_str,
                    hub,
                    allow_long_url_in_hints,
                ) {
                    Ok(out_body) => FetchResult {
                        stdout: ensure_trailing_newline(out_body),
                        stderr: String::new(),
                        exit_code: 0,
                        web_tag,
                        elapsed_ms: start.elapsed().as_millis(),
                        source_ref: src_ref,
                        original_bytes,
                        from_cache: false,
                    },
                    Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
                }
            }
            Err(e) => fail_fetch(start, format!("fetch: HTML conversion error: {e}"), 1, "web · error"),
        }
    } else {
        if !opts.raw && !is_json && looks_like_js_or_bot_wall(status, &raw_text, &raw_text) {
            return FetchResult {
                stdout: format!(
                    "[blocked: HTTP {} / JS-rendered or bot-protected — use a real browser]\n",
                    status.as_u16()
                ),
                stderr: String::new(),
                exit_code: 2,
                web_tag: "web · blocked".to_string(),
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: None,
                original_bytes,
                from_cache: false,
            };
        }

        let kind = passthrough_kind(&mime, opts.raw);
        let is_md = !opts.raw && kind == "md";
        let mut text = if is_md {
            canonicalize_md_links(&raw_text, &cur_url)
        } else {
            raw_text
        };
        if truncated_stream {
            text.push_str("\n\n[stream capped at 2MB]");
        }
        let hub = is_md && is_link_hub(&final_url_str, &text);

        if let Some(ref out_path) = opts.out_file {
            if let Err(e) = ensure_parent_dir(out_path) {
                return fail_fetch(
                    start,
                    format!("fetch: failed to create parent for '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
            if let Err(e) = atomic_write_file(out_path, text.as_bytes()) {
                return fail_fetch(
                    start,
                    format!("fetch: failed to write '{}': {e}", out_path.display()),
                    1,
                    "web · error",
                );
            }
        }

        let cache_path = write_cache(
            rt,
            &opts.url,
            &final_url_str,
            opts.raw,
            status.as_u16(),
            original_bytes,
            kind,
            resp_etag,
            resp_md_tokens.clone(),
            hub,
            &text,
        );

        let mut web_tag = format!("web · {} {}", format_bytes(text.len()), kind);
        if let Some(ref tok) = resp_md_tokens {
            web_tag.push_str(&format!(" · {tok} tok"));
        }
        let src_ref = build_source_ref(&opts, cache_path, kind);
        match format_fetched_body_checked(
            text,
            &opts,
            is_md,
            &final_url_str,
            hub,
            allow_long_url_in_hints,
        ) {
            Ok(out_body) => FetchResult {
                stdout: ensure_trailing_newline(out_body),
                stderr: String::new(),
                exit_code: 0,
                web_tag,
                elapsed_ms: start.elapsed().as_millis(),
                source_ref: src_ref,
                original_bytes,
                from_cache: false,
            },
            Err((code, msg)) => fail_fetch(start, msg, code, "web · filter error"),
        }
    }
}

fn is_block_status(status: StatusCode) -> bool {
    matches!(
        status.as_u16(),
        401 | 403 | 429 | 503
    )
}

fn is_binary_mime(mime: &str) -> bool {
    mime.starts_with("image/")
        || mime.starts_with("video/")
        || mime.starts_with("audio/")
        || mime.starts_with("font/")
        || matches!(
            mime,
            "application/pdf"
                | "application/octet-stream"
                | "application/zip"
                | "application/gzip"
                | "application/x-gzip"
                | "application/x-tar"
                | "application/x-7z-compressed"
                | "application/x-bzip2"
                | "application/x-xz"
                | "application/java-archive"
                | "application/vnd.ms-excel"
                | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                | "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                | "application/wasm"
        )
}

fn is_html_mime(mime: &str) -> bool {
    matches!(mime, "text/html" | "application/xhtml+xml")
}

fn looks_like_html(text: &str) -> bool {
    let trimmed = text.trim_start();
    let head: String = trimmed.chars().take(64).collect();
    let lower = head.to_ascii_lowercase();
    lower.starts_with("<!doctype html") || lower.starts_with("<html")
}

fn passthrough_kind(mime: &str, raw: bool) -> &'static str {
    if raw {
        return "raw";
    }
    if mime == "text/markdown" || mime == "text/x-markdown" {
        "md"
    } else if mime == "application/json" || mime.ends_with("+json") {
        "json"
    } else if mime == "application/xml" || mime == "text/xml" || mime.ends_with("+xml") {
        "xml"
    } else {
        "text"
    }
}

struct DistilledHtml {
    md: String,
    title: String,
    meta_desc: String,
    used_json_ld: bool,
    has_spa_markers: bool,
}

struct SkipHiddenAndChromeHandler;

impl ElementHandler for SkipHiddenAndChromeHandler {
    fn handle(&self, handlers: &dyn Handlers, element: &Element) -> Option<HandlerResult> {
        let is_hidden = element.node.attr("hidden").is_some()
            || element
                .node
                .attr("aria-hidden")
                .is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if is_hidden {
            return None;
        }
        if let Some(role) = element.node.attr("role") {
            let low = role.trim().to_ascii_lowercase();
            if matches!(
                low.as_str(),
                "navigation" | "banner" | "contentinfo" | "complementary" | "dialog" | "alertdialog"
            ) {
                return None;
            }
        }
        handlers.fallback(element)
    }
}

fn node_text_preview(node: &Node<'_>) -> String {
    let mut out = String::new();
    let mut child = node.first_child();
    while let Some(c) = child {
        if let Some(t) = c.text() {
            out.push_str(&t);
        } else {
            out.push_str(&node_text_preview(&c));
        }
        if out.len() > 512 {
            break;
        }
        child = c.next_sibling();
    }
    out
}

fn extract_json_ld_fields(val: &Value, headline: &mut Option<String>, article: &mut Option<String>, desc: &mut Option<String>) {
    match val {
        Value::Object(map) => {
            if headline.is_none() {
                if let Some(h) = map.get("headline").or_else(|| map.get("name")).and_then(|v| v.as_str()) {
                    let c = collapse_whitespace_single_line(h);
                    if !c.is_empty() {
                        *headline = Some(c);
                    }
                }
            }
            if let Some(ab) = map.get("articleBody").and_then(|v| v.as_str()) {
                let c = ab.trim();
                if article.as_ref().is_none_or(|prev| c.len() > prev.len()) {
                    *article = Some(c.to_string());
                }
            }
            if desc.is_none() {
                if let Some(d) = map.get("description").and_then(|v| v.as_str()) {
                    let c = collapse_whitespace_single_line(d);
                    if !c.is_empty() {
                        *desc = Some(c);
                    }
                }
            }
            for v in map.values() {
                if matches!(v, Value::Object(_) | Value::Array(_)) {
                    extract_json_ld_fields(v, headline, article, desc);
                }
            }
        }
        Value::Array(arr) => {
            for v in arr {
                extract_json_ld_fields(v, headline, article, desc);
            }
        }
        _ => {}
    }
}

struct DomScan<'a> {
    title: String,
    meta_desc: String,
    json_ld_article: Option<String>,
    json_ld_headline: Option<String>,
    main_tag: Option<Node<'a>>,
    role_main: Option<Node<'a>>,
    content_id: Option<Node<'a>>,
    first_article: Option<Node<'a>>,
    substantial_articles: usize,
    body_tag: Option<Node<'a>>,
    has_spa_root_id: bool,
    script_count: usize,
}

fn scan_dom<'a>(node: &Node<'a>, acc: &mut DomScan<'a>) {
    if let Some(tag) = node.tag_name() {
        match tag {
            "title" if acc.title.is_empty() => {
                acc.title = collapse_whitespace_single_line(&node_text_preview(node));
            }
            "meta" => {
                let name = node.attr("name").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                let prop = node.attr("property").map(|s| s.to_ascii_lowercase()).unwrap_or_default();
                if (name == "description" || prop == "og:description") && acc.meta_desc.is_empty() {
                    if let Some(c) = node.attr("content") {
                        acc.meta_desc = collapse_whitespace_single_line(&c);
                    }
                }
            }
            "script" => {
                acc.script_count += 1;
                if node.attr("type").is_some_and(|t| t.eq_ignore_ascii_case("application/ld+json")) {
                    let mut raw = String::new();
                    let mut ch = node.first_child();
                    while let Some(n) = ch {
                        if let Some(t) = n.text() {
                            raw.push_str(&t);
                        }
                        ch = n.next_sibling();
                    }
                    if let Ok(val) = serde_json::from_str::<Value>(raw.trim()) {
                        let mut ld_desc = None;
                        extract_json_ld_fields(&val, &mut acc.json_ld_headline, &mut acc.json_ld_article, &mut ld_desc);
                        if acc.meta_desc.is_empty() {
                            if let Some(d) = ld_desc {
                                acc.meta_desc = d;
                            }
                        }
                    }
                }
            }
            "main" if acc.main_tag.is_none() => acc.main_tag = Some(node.clone()),
            "body" if acc.body_tag.is_none() => acc.body_tag = Some(node.clone()),
            "article" if node_text_preview(node).trim().len() >= 40 => {
                acc.substantial_articles += 1;
                if acc.first_article.is_none() {
                    acc.first_article = Some(node.clone());
                }
            }
            _ => {}
        }
        if acc.role_main.is_none() && node.attr("role").is_some_and(|r| r.eq_ignore_ascii_case("main")) {
            acc.role_main = Some(node.clone());
        }
        if let Some(id_attr) = node.attr("id") {
            let low = id_attr.to_ascii_lowercase();
            if matches!(low.as_str(), "root" | "__next" | "app") {
                acc.has_spa_root_id = true;
            }
            if acc.content_id.is_none()
                && matches!(low.as_str(), "content" | "main-content" | "main" | "mw-content-text")
            {
                acc.content_id = Some(node.clone());
            }
        }
    }

    let mut child = node.first_child();
    while let Some(c) = child {
        scan_dom(&c, acc);
        child = c.next_sibling();
    }
}

fn strip_leading_title_chars(md: &str) -> usize {
    let mut lines = md.lines();
    let first = lines.next().unwrap_or("");
    let body = if first.starts_with("# ") {
        lines.collect::<Vec<_>>().join("\n")
    } else {
        md.to_string()
    };
    body.trim().chars().count()
}

/// Converts HTML to clean, compact Markdown, filtering ARIA/hidden chrome and multi-`<article>` threads cleanly.
fn distill_html_rich(html: &str) -> Result<DistilledHtml, String> {
    let converter = HtmlToMarkdown::builder()
        .skip_tags(vec![
            "script", "style", "nav", "header", "footer", "aside", "svg", "noscript", "iframe",
            "template",
        ])
        .add_handler(
            vec![
                "div", "section", "ul", "ol", "span", "p", "form", "dialog", "table", "a", "button",
            ],
            SkipHiddenAndChromeHandler,
        )
        .build();

    let parsed = converter
        .html_to_tree(html)
        .map_err(|e| format!("html parse error: {e}"))?;
    let root = parsed.root();
    let mut scan = DomScan {
        title: String::new(),
        meta_desc: String::new(),
        json_ld_article: None,
        json_ld_headline: None,
        main_tag: None,
        role_main: None,
        content_id: None,
        first_article: None,
        substantial_articles: 0,
        body_tag: None,
        has_spa_root_id: false,
        script_count: 0,
    };
    scan_dom(&root, &mut scan);

    let mut md = String::new();
    if let Some(ref main_node) = scan.main_tag {
        md = converter.convert(main_node).unwrap_or_default();
    }
    if md.trim().len() < 80 {
        if let Some(ref role_main) = scan.role_main {
            let rm_md = converter.convert(role_main).unwrap_or_default();
            if rm_md.trim().len() > md.trim().len() {
                md = rm_md;
            }
        }
    }
    if md.trim().len() < 80 {
        if let Some(ref cid_node) = scan.content_id {
            let cid_md = converter.convert(cid_node).unwrap_or_default();
            if cid_md.trim().len() > md.trim().len() {
                md = cid_md;
            }
        }
    }
    // Only zoom to single <article> if this is NOT a multi-article list/thread (comments 2..N)!
    if md.trim().len() < 80 && scan.substantial_articles <= 1 {
        if let Some(ref article_node) = scan.first_article {
            let art_md = converter.convert(article_node).unwrap_or_default();
            if art_md.trim().len() > md.trim().len() {
                md = art_md;
            }
        }
    }
    if md.trim().len() < 80 {
        if let Some(ref body_node) = scan.body_tag {
            let body_md = converter.convert(body_node).unwrap_or_default();
            if body_md.trim().len() > md.trim().len() {
                md = body_md;
            }
        }
    }
    if md.trim().is_empty() {
        md = converter.convert(&parsed).unwrap_or_default();
    }

    let mut compact = compact_markdown(&md);
    if !scan.title.is_empty() && !compact.starts_with("# ") {
        if compact.is_empty() {
            compact = format!("# {}", scan.title);
        } else {
            compact = format!("# {}\n\n{compact}", scan.title);
        }
    }
    let has_spa_markers = scan.has_spa_root_id || scan.script_count >= 2;
    let mut used_json_ld = false;
    if strip_leading_title_chars(&compact) < 80 && has_spa_markers {
        if let Some(ref article_body) = scan.json_ld_article {
            if article_body.chars().count() >= 200 {
                let hdr = scan
                    .json_ld_headline
                    .as_deref()
                    .or(if scan.title.is_empty() { None } else { Some(scan.title.as_str()) });
                compact = match hdr {
                    Some(h) => format!("# {h}\n\n{article_body}"),
                    None => article_body.clone(),
                };
                used_json_ld = true;
            }
        }
    }
    Ok(DistilledHtml {
        md: compact,
        title: scan.title,
        meta_desc: scan.meta_desc,
        used_json_ld,
        has_spa_markers,
    })
}

#[cfg(test)]
pub fn distill_html(html: &str) -> Result<String, String> {
    Ok(distill_html_rich(html)?.md)
}

fn collapse_whitespace_single_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn compact_markdown(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut blank_run = 0usize;
    for raw_line in input.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() {
            blank_run += 1;
            if blank_run <= 1 && !out.is_empty() {
                out.push('\n');
            }
        } else {
            blank_run = 0;
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line);
        }
    }
    out.trim().to_string()
}

pub fn looks_like_js_or_bot_wall(status: StatusCode, raw_html: &str, cleaned: &str) -> bool {
    if is_block_status(status) {
        return true;
    }
    if cleaned.trim().chars().count() >= 250 {
        return false;
    }
    let hay = format!(
        "{}\n{}",
        raw_html.to_ascii_lowercase(),
        cleaned.to_ascii_lowercase()
    );
    const MARKERS: &[&str] = &[
        "just a moment",
        "enable javascript",
        "checking your browser",
        "cf-browser-verification",
        "cf-challenge",
        "captcha",
        "access denied",
        "attention required",
        "please turn javascript on",
        "you need to enable javascript",
        "verify you are human",
        "ddos-guard",
        "incapsula",
    ];
    MARKERS.iter().any(|m| hay.contains(m))
}

fn rewrite_md_links_line(
    line: &str,
    rewrite: &mut impl FnMut(&str, &str) -> String,
) -> String {
    let bytes = line.as_bytes();
    let mut out = String::with_capacity(line.len());
    let mut i = 0;
    let mut in_tick = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let run = bytes[i..].iter().take_while(|&&b| b == b'`').count();
            out.push_str(&line[i..i + run]);
            if in_tick == 0 {
                in_tick = run;
            } else if in_tick == run {
                in_tick = 0;
            }
            i += run;
            continue;
        }
        if in_tick == 0 && bytes[i] == b'[' && (i == 0 || bytes[i - 1] != b'!') {
            let mut depth = 1usize;
            let mut inner_tick = 0usize;
            let mut j = i + 1;
            while j < bytes.len() && depth > 0 {
                if bytes[j] == b'`' {
                    let run = bytes[j..].iter().take_while(|&&b| b == b'`').count();
                    if inner_tick == 0 {
                        inner_tick = run;
                    } else if inner_tick == run {
                        inner_tick = 0;
                    }
                    j += run;
                    continue;
                }
                if inner_tick == 0 {
                    if bytes[j] == b'[' {
                        depth += 1;
                    } else if bytes[j] == b']' {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                }
                j += 1;
            }
            if inner_tick == 0 && depth == 0 && j + 1 < bytes.len() && bytes[j + 1] == b'(' {
                let mut k = j + 2;
                let mut p_depth = 1usize;
                while k < bytes.len() && p_depth > 0 {
                    if bytes[k] == b'(' {
                        p_depth += 1;
                    } else if bytes[k] == b')' {
                        p_depth -= 1;
                        if p_depth == 0 {
                            break;
                        }
                    }
                    k += 1;
                }
                if p_depth == 0 {
                    let label = &line[i + 1..j];
                    let target = line[j + 2..k].trim();
                    let url_only = target.split_whitespace().next().unwrap_or("");
                    out.push_str(&rewrite(label, url_only));
                    i = k + 1;
                    continue;
                }
            }
        }
        let ch = line[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn rewrite_links_in_md(md: &str, mut rewrite: impl FnMut(&str, &str) -> String) -> String {
    let mut out = String::with_capacity(md.len());
    let mut ft = digest::FenceTracker::default();
    for segment in md.split_inclusive('\n') {
        let (line, has_nl) = if let Some(s) = segment.strip_suffix('\n') {
            (s, true)
        } else {
            (segment, false)
        };
        if ft.feed_line(line) {
            out.push_str(line);
        } else {
            out.push_str(&rewrite_md_links_line(line, &mut rewrite));
        }
        if has_nl {
            out.push('\n');
        }
    }
    out
}

fn canonicalize_md_links(md: &str, base_url: &Url) -> String {
    rewrite_links_in_md(md, |label, url_only| {
        let clean_label = label.replace(['\r', '\n'], " ");
        if url_only.is_empty()
            || url_only.starts_with('#')
            || url_only.starts_with("http://")
            || url_only.starts_with("https://")
            || url_only.starts_with("mailto:")
            || url_only.starts_with("javascript:")
        {
            format!("[{clean_label}]({url_only})")
        } else if let Ok(joined) = base_url.join(url_only) {
            format!("[{clean_label}]({})", joined.as_str())
        } else {
            format!("[{clean_label}]({url_only})")
        }
    })
}

fn is_link_hub(url: &str, md: &str) -> bool {
    let low_url = url.to_ascii_lowercase();
    let path_part = low_url.split('?').next().unwrap_or(&low_url);
    if path_part.ends_with("/llms.txt")
        || path_part.ends_with("/llms-full.txt")
        || path_part.ends_with("/sitemap.xml")
        || path_part.ends_with("/index.md")
    {
        return true;
    }

    let mut non_empty_lines = 0usize;
    let mut hub_link_lines = 0usize;
    let mut link_count = 0usize;
    let mut ft = digest::FenceTracker::default();
    for raw in md.lines() {
        let line = raw.trim();
        if ft.feed_line(raw) || line.is_empty() {
            continue;
        }
        non_empty_lines += 1;
        if line.starts_with('#') {
            continue;
        }
        let numbered_item = {
            let digits = line.bytes().take_while(|b| b.is_ascii_digit()).count();
            digits > 0 && line[digits..].starts_with(". [")
        };
        let is_hub_item_shape = line.starts_with("- [")
            || line.starts_with("* [")
            || line.starts_with("+ [")
            || line.starts_with('|')
            || line.starts_with('[')
            || numbered_item;
        if is_hub_item_shape {
            let non_frag_links = line
                .match_indices("](")
                .filter(|(idx, _)| !line[idx + 2..].trim_start().starts_with('#'))
                .count();
            if non_frag_links > 0 {
                hub_link_lines += 1;
                link_count += non_frag_links;
            }
        }
    }
    non_empty_lines > 0 && link_count >= 8 && (hub_link_lines * 100 / non_empty_lines >= 45)
}

#[cfg(test)]
pub fn strip_relative_doc_links(md: &str) -> String {
    rewrite_links_in_md(md, |label, url_only| {
        if url_only.starts_with("http://") || url_only.starts_with("https://") {
            format!("[{label}]({url_only})")
        } else {
            label.to_string()
        }
    })
}

fn is_bare_anchor_label(label: &str) -> bool {
    matches!(label.trim(), "§" | "¶" | "#" | "🔗")
}

fn hosts_same_site(u: &Url, base: &Url) -> bool {
    if u.origin() == base.origin() {
        return true;
    }
    match (u.host_str(), base.host_str()) {
        (Some(uh), Some(bh)) => {
            let ua = uh.trim_start_matches("www.").to_ascii_lowercase();
            let ba = bh.trim_start_matches("www.").to_ascii_lowercase();
            !ua.is_empty() && ua == ba
        }
        _ => false,
    }
}

fn is_bulky_action_url(u: &str) -> bool {
    u.contains("play.rust-lang.org") || (u.len() > 160 && u.bytes().filter(|&b| b == b'%').count() >= 5)
}

fn strip_doc_links_for_display(
    md: &str,
    base_url: Option<&Url>,
    link_hub: bool,
    keep_links: bool,
) -> String {
    rewrite_links_in_md(md, |label, url_only| {
        if keep_links {
            return format!("[{label}]({url_only})");
        }
        if is_bare_anchor_label(label) {
            return String::new();
        }
        if url_only.starts_with("http://") || url_only.starts_with("https://") {
            if link_hub {
                return format!("[{label}]({url_only})");
            }
            if is_bulky_action_url(url_only) {
                return label.to_string();
            }
            if let Some(base) = base_url {
                if let Ok(u) = Url::parse(url_only) {
                    if hosts_same_site(&u, base) {
                        return label.to_string();
                    }
                }
            }
            format!("[{label}]({url_only})")
        } else if link_hub && !url_only.is_empty() && !url_only.starts_with('#') {
            format!("[{label}]({url_only})")
        } else {
            label.to_string()
        }
    })
}

fn extract_section_md(md: &str, query: &str) -> Option<String> {
    let q_low = query.to_ascii_lowercase();
    let chunks = digest::parse_chunks(md, DocKind::Markdown);
    let idx = chunks.iter().position(|c| {
        !c.heading.is_empty()
            && c.level > 0
            && c.heading.to_ascii_lowercase().contains(&q_low)
    })?;
    let start_level = chunks[idx].level;
    let byte_start = chunks[idx].byte_start;
    let mut byte_end = md.len();
    for next in chunks.iter().skip(idx + 1) {
        if next.level > 0 && next.level <= start_level {
            byte_end = next.byte_start;
            break;
        }
    }
    Some(md[byte_start..byte_end].trim_end().to_string())
}

fn format_fetched_body_checked(
    mut md: String,
    opts: &FetchOptions,
    is_markdown: bool,
    final_url: &str,
    link_hub: bool,
    allow_long_url: bool,
) -> Result<String, (i32, String)> {
    let base_parsed = Url::parse(final_url).ok();
    if is_markdown && !opts.raw {
        md = strip_doc_links_for_display(&md, base_parsed.as_ref(), link_hub, opts.keep_links);
    }
    let mut section_line_offset = 0usize;
    if let Some(ref sec) = opts.section {
        if is_markdown {
            if let Some(extracted) = extract_section_md(&md, sec) {
                let before_bytes = md.find(&extracted).unwrap_or(0);
                section_line_offset = md[..before_bytes].lines().count();
                md = extracted;
            } else {
                return Err((1, format!("fetch: section '{sec}' not found")));
            }
        } else {
            return Err((1, "fetch: --section requires Markdown/HTML content (got non-Markdown)".to_string()));
        }
    }
    if let Some(ref q) = opts.query {
        let jump = JumpHint::Web {
            url: opts.url.clone(),
            compact_only: !allow_long_url,
        };
        let budget = if opts.max_chars > 0 { opts.max_chars } else { 12_000 };
        md = digest::extract_query_chunks(
            &md,
            q,
            budget,
            if is_markdown { Some("md") } else { None },
            section_line_offset,
            &jump,
        );
    }
    if let Some(ref pat) = opts.find {
        md = digest::extract_find_with_breadcrumbs(&md, pat, section_line_offset)?;
    }
    if let Some((start_l, end_l)) = opts.lines {
        if start_l > 0 && end_l >= start_l {
            let all_lines: Vec<&str> = md.lines().collect();
            let total_lines = all_lines.len();
            let s_idx = start_l.saturating_sub(1);
            if s_idx >= total_lines {
                md = format!("[lines {start_l}-{end_l} out of range (document has {total_lines} lines)]");
            } else {
                let e_idx = end_l.min(total_lines);
                let mut sliced = all_lines[s_idx..e_idx].join("\n");
                if start_l > 1 || e_idx < total_lines {
                    sliced.push_str(&format!(
                        "\n\n[showing lines {start_l}-{e_idx} of {total_lines} — pass --lines 0 for all]"
                    ));
                }
                md = sliced;
            }
        }
    }
    if opts.query.is_none() {
        Ok(apply_max_chars(md, opts.max_chars))
    } else {
        Ok(md)
    }
}

#[cfg(test)]
pub fn format_fetched_body(md: String, opts: &FetchOptions) -> String {
    match format_fetched_body_checked(md, opts, !opts.raw, &opts.url, false, true) {
        Ok(s) => s,
        Err((_, msg)) => format!("[{msg}]"),
    }
}

/// 按字符数上限截断文本并附带清晰截断提示。
///
/// 为什么把换行回退窗口限制在 `min(cut_byte / 5, 200)`：
/// 固定向前搜索 200 字节在 `--max-chars 40` 等较小预算下会大幅回退（例如只剩 25 字符），
/// 导致展示长度与用户传入上限脱节；限制回退比例 ≤ 20% 并在实际展示字符数与上限不同时
/// 显式标注 `(limit N)`，既兼顾整行美观又保证数值语义透明。
pub fn apply_max_chars(text: String, max_chars: usize) -> String {
    if max_chars == 0 {
        return text;
    }
    let total_chars = text.chars().count();
    if total_chars <= max_chars {
        return text;
    }
    let cut_byte = text
        .char_indices()
        .nth(max_chars)
        .map(|(idx, _)| idx)
        .unwrap_or(text.len());
    let max_snap_back = (cut_byte / 5).min(200);
    let search_start = output::ceil_char_boundary(&text, cut_byte.saturating_sub(max_snap_back)).min(cut_byte);
    let snap = text[search_start..cut_byte]
        .rfind('\n')
        .map(|rel| search_start + rel)
        .filter(|&pos| pos > 0)
        .unwrap_or(cut_byte);
    let shown = text[..snap].trim_end();
    let shown_chars = shown.chars().count();
    if shown_chars == max_chars {
        format!(
            "{shown}\n\n[truncated at {shown_chars} / {total_chars} chars — pass --max-chars 0 for full output]"
        )
    } else {
        format!(
            "{shown}\n\n[truncated at {shown_chars} / {total_chars} chars (limit {max_chars}) — pass --max-chars 0 for full output]"
        )
    }
}

fn ensure_trailing_newline(mut s: String) -> String {
    if !s.is_empty() && !s.ends_with('\n') {
        s.push('\n');
    }
    s
}

pub fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes}B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1}KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.1}MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

// ============================================================================
// Provider-agnostic `websearch` + parallel `--fetch N`
// ============================================================================

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchProvider {
    Brave(String),
    Tavily(String),
    Exa(String),
    Searxng(String),
}

impl SearchProvider {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Brave(_) => "brave",
            Self::Tavily(_) => "tavily",
            Self::Exa(_) => "exa",
            Self::Searxng(_) => "searxng",
        }
    }
}

pub fn detect_search_provider_with_env(env: &HashMap<OsString, OsString>) -> Option<SearchProvider> {
    for (var, ctor) in [
        ("BRAVE_API_KEY", SearchProvider::Brave as fn(String) -> SearchProvider),
        ("TAVILY_API_KEY", SearchProvider::Tavily as fn(String) -> SearchProvider),
        ("EXA_API_KEY", SearchProvider::Exa as fn(String) -> SearchProvider),
        ("SEARXNG_URL", SearchProvider::Searxng as fn(String) -> SearchProvider),
    ] {
        let from_shell = env
            .iter()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(var))
            .map(|(_, v)| v.to_string_lossy().into_owned());
        let val_opt = from_shell.or_else(|| std::env::var(var).ok());
        if let Some(val) = val_opt {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                return Some(ctor(trimmed.to_string()));
            }
        }
    }
    None
}

pub fn detect_search_provider() -> Option<SearchProvider> {
    detect_search_provider_with_env(&HashMap::new())
}

pub fn search_provider_status() -> String {
    match detect_search_provider() {
        Some(p) => format!("ready ({})", p.name()),
        None => "none configured (set BRAVE_API_KEY, TAVILY_API_KEY, EXA_API_KEY, or SEARXNG_URL)"
            .to_string(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SearchHit {
    pub title: String,
    pub url: String,
    pub snippet: String,
}

#[derive(Debug, Clone)]
pub struct SearchOptions {
    pub query: String,
    pub limit: usize,
    pub fetch_count: usize,
    pub max_chars: Option<usize>,
    pub fresh: bool,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
pub struct SearchOutcome {
    pub stdout: String,
    pub stderr: String,
    pub exit_code: i32,
    pub web_tag: String,
    pub original_bytes: usize,
    pub fetched_pages: usize,
    pub cached_hits: usize,
}

#[allow(dead_code)]
pub async fn run_websearch(opts: SearchOptions) -> SearchOutcome {
    run_websearch_with_env(opts, &HashMap::new()).await
}

pub(crate) fn websearch_per_page_budget(n_fetch: usize, override_max_chars: Option<usize>) -> usize {
    override_max_chars.unwrap_or_else(|| (12_000 / n_fetch.max(1)).clamp(800, 4_000))
}

pub async fn run_websearch_with_env(
    opts: SearchOptions,
    env: &HashMap<OsString, OsString>,
) -> SearchOutcome {
    let Some(provider) = detect_search_provider_with_env(env) else {
        return SearchOutcome {
            stdout: String::new(),
            stderr: "websearch: no search provider configured — set BRAVE_API_KEY, TAVILY_API_KEY, EXA_API_KEY, or SEARXNG_URL\n".to_string(),
            exit_code: 1,
            web_tag: "web · unconfigured".to_string(),
            original_bytes: 0,
            fetched_pages: 0,
            cached_hits: 0,
        };
    };

    let rt = match web_runtime() {
        Ok(r) => r,
        Err(e) => {
            return SearchOutcome {
                stdout: String::new(),
                stderr: format!("websearch: {e}\n"),
                exit_code: 1,
                web_tag: "web · error".to_string(),
                original_bytes: 0,
                fetched_pages: 0,
                cached_hits: 0,
            };
        }
    };

    let limit = opts.limit.clamp(1, 20);
    let timeout = Duration::from_millis(opts.timeout_ms.unwrap_or(DEFAULT_TOTAL_TIMEOUT_MS).max(200));
    let proxy_spec = resolve_proxy_spec(None, false, Some(env));
    let client = match rt.client_for(&proxy_spec) {
        Ok(c) => c,
        Err(e) => {
            return SearchOutcome {
                stdout: String::new(),
                stderr: format!("websearch: {e}\n"),
                exit_code: 2,
                web_tag: "web · proxy error".to_string(),
                original_bytes: 0,
                fetched_pages: 0,
                cached_hits: 0,
            };
        }
    };

    let hits = match query_provider(&client, &provider, &opts.query, limit, timeout).await {
        Ok(h) => h,
        Err(e) => {
            return SearchOutcome {
                stdout: String::new(),
                stderr: format!("websearch ({}): {e}\n", provider.name()),
                exit_code: 1,
                web_tag: format!("web · {} error", provider.name()),
                original_bytes: 0,
                fetched_pages: 0,
                cached_hits: 0,
            };
        }
    };

    if hits.is_empty() {
        return SearchOutcome {
            stdout: format!("No results for '{}'\n", opts.query),
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · {} · 0 results", provider.name()),
            original_bytes: 0,
            fetched_pages: 0,
            cached_hits: 0,
        };
    }

    if opts.fetch_count == 0 {
        let mut out = String::new();
        for (idx, hit) in hits.iter().enumerate() {
            let title = collapse_whitespace_single_line(&hit.title);
            let snip = collapse_whitespace_single_line(&hit.snippet);
            out.push_str(&format!("{}. {} | {} | {}\n", idx + 1, title, hit.url, snip));
        }
        return SearchOutcome {
            stdout: out,
            stderr: String::new(),
            exit_code: 0,
            web_tag: format!("web · {} · {} results", provider.name(), hits.len()),
            original_bytes: 0,
            fetched_pages: 0,
            cached_hits: 0,
        };
    }

    let n_fetch = opts.fetch_count.min(hits.len()).min(12);
    let per_page_budget = websearch_per_page_budget(n_fetch, opts.max_chars);
    let futs = hits.iter().take(n_fetch).map(|hit| {
        fetch_url_internal(
            FetchOptions {
                url: hit.url.clone(),
                raw: false,
                fresh: opts.fresh,
                keep_links: false,
                max_chars: per_page_budget,
                lines: None,
                find: None,
                section: None,
                query: Some(opts.query.clone()),
                timeout_ms: opts.timeout_ms,
                out_file: None,
                proxy: None,
                no_proxy: false,
            },
            false,
            false,
            Some(env),
        )
    });
    let fetched = join_all(futs).await;

    let mut ok_count = 0usize;
    let mut cached_hits = 0usize;
    let mut total_original_bytes = 0usize;
    let mut out = String::new();
    for (idx, (hit, res)) in hits.iter().take(n_fetch).zip(fetched).enumerate() {
        if idx > 0 {
            out.push_str("\n---\n\n");
        }
        let title = collapse_whitespace_single_line(&hit.title);
        out.push_str(&format!("## [{}] {}\n", idx + 1, title));
        out.push_str(&format!("URL: {}\n", hit.url));
        out.push_str(&format!("Source: [{}ms · {}]\n\n", res.elapsed_ms, res.web_tag));
        total_original_bytes += res.original_bytes;
        if res.from_cache {
            cached_hits += 1;
        }
        if res.exit_code == 0 {
            ok_count += 1;
            out.push_str(res.stdout.trim_end());
            out.push('\n');
        } else if !res.stdout.trim().is_empty() {
            out.push_str(res.stdout.trim());
            out.push('\n');
        } else if !res.stderr.trim().is_empty() {
            out.push_str(&format!("[skipped: {}]\n", res.stderr.trim()));
        } else {
            out.push_str(&format!("[skipped: exit {}]\n", res.exit_code));
        }
    }

    SearchOutcome {
        stdout: out,
        stderr: if ok_count == 0 {
            format!("websearch: all {n_fetch} page fetches failed or were blocked\n")
        } else {
            String::new()
        },
        exit_code: if ok_count == 0 { 1 } else { 0 },
        web_tag: format!(
            "web · {} · fetched {ok_count}/{n_fetch} pages",
            provider.name()
        ),
        original_bytes: total_original_bytes,
        fetched_pages: ok_count,
        cached_hits,
    }
}

async fn query_provider(
    client: &Client,
    provider: &SearchProvider,
    query: &str,
    limit: usize,
    timeout: Duration,
) -> Result<Vec<SearchHit>, String> {
    let resp = match provider {
        SearchProvider::Brave(key) => client
            .get("https://api.search.brave.com/res/v1/web/search")
            .query(&[("q", query), ("count", &limit.to_string())])
            .header("X-Subscription-Token", key)
            .header(ACCEPT, "application/json")
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format_error_chain(&e))?,
        SearchProvider::Tavily(key) => client
            .post("https://api.tavily.com/search")
            .json(&serde_json::json!({
                "api_key": key,
                "query": query,
                "max_results": limit,
                "search_depth": "basic"
            }))
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format_error_chain(&e))?,
        SearchProvider::Exa(key) => client
            .post("https://api.exa.ai/search")
            .header("x-api-key", key)
            .json(&serde_json::json!({
                "query": query,
                "numResults": limit,
                "contents": { "highlights": { "numSentences": 2 } }
            }))
            .timeout(timeout)
            .send()
            .await
            .map_err(|e| format_error_chain(&e))?,
        SearchProvider::Searxng(base) => {
            let url = format!("{}/search", base.trim_end_matches('/'));
            client
                .get(url)
                .query(&[("q", query), ("format", "json")])
                .header(ACCEPT, "application/json")
                .timeout(timeout)
                .send()
                .await
                .map_err(|e| format_error_chain(&e))?
        }
    };

    if !resp.status().is_success() {
        return Err(format!("HTTP {}", resp.status().as_u16()));
    }
    let mut resp = resp;
    let mut raw_json = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read error: {e}"))? {
        if raw_json.len() + chunk.len() > MAX_TEXT_BODY_BYTES {
            return Err("search provider response exceeded 2MB cap".to_string());
        }
        raw_json.extend_from_slice(&chunk);
    }
    let val: Value = serde_json::from_slice(&raw_json).map_err(|e| format!("invalid JSON: {e}"))?;
    Ok(parse_provider_results(provider, &val, limit))
}

pub fn parse_provider_results(provider: &SearchProvider, val: &Value, limit: usize) -> Vec<SearchHit> {
    let arr = match provider {
        SearchProvider::Brave(_) => val
            .get("web")
            .and_then(|w| w.get("results"))
            .and_then(|r| r.as_array()),
        SearchProvider::Tavily(_) | SearchProvider::Exa(_) | SearchProvider::Searxng(_) => {
            val.get("results").and_then(|r| r.as_array())
        }
    };
    let Some(items) = arr else {
        return Vec::new();
    };
    let mut seen_urls = HashSet::new();
    items
        .iter()
        .filter_map(|item| {
            let url = item.get("url")?.as_str()?.trim().to_string();
            if url.is_empty() || !seen_urls.insert(url.clone()) {
                return None;
            }
            let title = item
                .get("title")
                .and_then(|v| v.as_str())
                .unwrap_or(&url)
                .to_string();
            let snippet = match provider {
                SearchProvider::Brave(_) => item
                    .get("description")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                SearchProvider::Tavily(_) | SearchProvider::Searxng(_) => item
                    .get("content")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string(),
                SearchProvider::Exa(_) => item
                    .get("highlights")
                    .and_then(|v| v.as_array())
                    .map(|hs| {
                        hs.iter()
                            .filter_map(|x| x.as_str())
                            .collect::<Vec<_>>()
                            .join(" ")
                    })
                    .or_else(|| {
                        item.get("text")
                            .and_then(|v| v.as_str())
                            .map(|s| s.chars().take(240).collect())
                    })
                    .unwrap_or_default(),
            };
            Some(SearchHit {
                title,
                url,
                snippet,
            })
        })
        .take(limit)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distill_html_extracts_main_and_strips_chrome() {
        let html = r#"
        <!doctype html>
        <html>
          <head><title>Rust OnceLock Docs</title><style>.x{color:red}</style></head>
          <body>
            <nav><a href="/">Home</a><a href="/docs">Docs</a></nav>
            <main>
              <h1>OnceLock</h1>
              <p>A synchronization primitive which can be written to only once.</p>
              <p>More details here so it clears the minimum main content length cleanly.</p>
            </main>
            <footer>Copyright 2026</footer>
            <script>console.log("noise")</script>
          </body>
        </html>
        "#;
        let md = distill_html(html).unwrap();
        assert!(md.starts_with("# OnceLock"));
        assert!(md.contains("synchronization primitive"));
        assert!(!md.contains("Home"));
        assert!(!md.contains("Copyright 2026"));
        assert!(!md.contains("console.log"));
        assert!(!md.contains("color:red"));

        let no_h1 = r#"<html><head><title>Title Fallback</title></head><body><main><p>Body paragraph with enough characters to clear the 80 char threshold cleanly.</p></main></body></html>"#;
        let md2 = distill_html(no_h1).unwrap();
        assert!(md2.starts_with("# Title Fallback"));
    }

    #[test]
    fn block_classifier_catches_403_and_js_challenge() {
        assert!(looks_like_js_or_bot_wall(StatusCode::FORBIDDEN, "denied", "denied"));
        assert!(looks_like_js_or_bot_wall(
            StatusCode::OK,
            "<html><body>Just a moment... Checking your browser</body></html>",
            "Just a moment... Checking your browser"
        ));
        assert!(!looks_like_js_or_bot_wall(
            StatusCode::OK,
            "<html><body><p>Normal short page</p></body></html>",
            &"a".repeat(300)
        ));
    }

    #[test]
    fn max_chars_truncates_cleanly_with_notice() {
        let s = "line one\nline two\nline three\nline four".to_string();
        let cut = apply_max_chars(s, 18);
        assert!(cut.starts_with("line one\nline two"));
        assert!(cut.contains("truncated at"));
        assert!(cut.contains("--max-chars 0"));
    }

    #[test]
    fn strip_links_and_targeted_filters_work() {
        let sample = "# Arc\n\nUses [Mutex](struct.Mutex.html \"struct std::sync::Mutex\") and [Rust](https://www.rust-lang.org \"home\").\n\n## Examples\nLine A\nget_or_init here\nLine B\n\n## Footer\nEnd";
        let opts = FetchOptions {
            url: "https://x.test".into(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: 24_000,
            lines: None,
            find: None,
            section: Some("Examples".into()),
            query: None,
            timeout_ms: None,
            out_file: None,
            proxy: None,
            no_proxy: false,
        };
        let stripped = strip_relative_doc_links(sample);
        assert!(stripped.contains("Uses Mutex and [Rust](https://www.rust-lang.org)."));
        let sec = format_fetched_body(sample.into(), &opts);
        assert!(sec.contains("## Examples"));
        assert!(sec.contains("get_or_init"));
        assert!(!sec.contains("## Footer"));

        let mut fopts = opts.clone();
        fopts.section = None;
        fopts.find = Some("get_or_init".into());
        let found = format_fetched_body(sample.into(), &fopts);
        assert!(found.contains("get_or_init"));
        assert!(!found.contains("Mutex"));
    }

    #[test]
    fn parses_all_four_search_providers() {
        let brave = serde_json::json!({
            "web": { "results": [{"title": "B1", "url": "https://b.test", "description": "desc b"}] }
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Brave("k".into()), &brave, 5),
            vec![SearchHit { title: "B1".into(), url: "https://b.test".into(), snippet: "desc b".into() }]
        );

        let tavily = serde_json::json!({
            "results": [{"title": "T1", "url": "https://t.test", "content": "desc t"}]
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Tavily("k".into()), &tavily, 5),
            vec![SearchHit { title: "T1".into(), url: "https://t.test".into(), snippet: "desc t".into() }]
        );

        let exa = serde_json::json!({
            "results": [{"title": "E1", "url": "https://e.test", "highlights": ["hl1", "hl2"]}]
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Exa("k".into()), &exa, 5),
            vec![SearchHit { title: "E1".into(), url: "https://e.test".into(), snippet: "hl1 hl2".into() }]
        );

        let searx = serde_json::json!({
            "results": [{"title": "S1", "url": "https://s.test", "content": "desc s"}]
        });
        assert_eq!(
            parse_provider_results(&SearchProvider::Searxng("http://x".into()), &searx, 5),
            vec![SearchHit { title: "S1".into(), url: "https://s.test".into(), snippet: "desc s".into() }]
        );
    }

    #[test]
    fn max_chars_and_markdown_filters_respect_utf8_and_code_fences() {
        let multi = "αβγδεζηθικ\n".repeat(4);
        let capped = apply_max_chars(multi, 10);
        assert!(capped.is_char_boundary(capped.len()));
        assert!(capped.contains("truncated at"));

        let md = "# Title\n\n```md\n# FakeHeading\n[keep](local.html)\n```\n\nInline `[stay](here.md)` and [drop](rel.md \"tip\").\n\n## Real Section\nBody line\n";
        let stripped = strip_relative_doc_links(md);
        assert!(stripped.contains("[keep](local.html)"));
        assert!(stripped.contains("`[stay](here.md)`"));
        assert!(stripped.contains("and drop."));

        let sec = extract_section_md(md, "Real Section").unwrap();
        assert!(sec.contains("Body line"));
        assert!(extract_section_md(md, "FakeHeading").is_none());
    }

    #[tokio::test]
    async fn ssrf_guard_blocks_private_targets_on_redirect_and_allows_direct_loopback() {
        assert!(validate_url_ssrf("http://127.0.0.1:8080/health", true).await.is_ok());
        assert!(validate_url_ssrf("http://127.0.0.1:8080/health", false).await.is_err());
        assert!(validate_url_ssrf("http://169.254.169.254/latest/meta-data/", false).await.is_err());
        assert!(validate_url_ssrf("http://10.0.0.1/", false).await.is_err());
        assert!(validate_url_ssrf("http://localhost:3000/", false).await.is_err());
        assert!(validate_url_ssrf("http://[::1]:8080/", false).await.is_err());
    }

    #[test]
    fn link_hubs_and_line_invariant_preserve_links_and_newlines() {
        let llms_txt = "# Docs Hub\n\n- [Guide](guides/intro.md \"Intro\")\n- [CLI](cli.md)\n- [SDK](sdk.md)\n";
        assert!(is_link_hub("https://docs.example.test/llms.txt", llms_txt));
        let base = Url::parse("https://docs.example.test/llms.txt").unwrap();
        let canonical = canonicalize_md_links(llms_txt, &base);
        let display_hub = strip_doc_links_for_display(&canonical, Some(&base), true, false);
        assert!(display_hub.contains("https://docs.example.test/guides/intro.md"));
        assert_eq!(canonical.lines().count(), display_hub.lines().count());
        assert_eq!(
            canonical.bytes().filter(|&b| b == b'\n').count(),
            display_hub.bytes().filter(|&b| b == b'\n').count()
        );

        let normal = "# Spec\n\nUses [Foo\nBar](rel.md \"tip\").\nNext line.\n";
        let normal_canon = canonicalize_md_links(normal, &base);
        let normal_disp = strip_doc_links_for_display(&normal_canon, Some(&base), false, false);
        let rel_stripped = strip_relative_doc_links(normal);
        assert_eq!(
            normal.bytes().filter(|&b| b == b'\n').count(),
            normal_canon.bytes().filter(|&b| b == b'\n').count()
        );
        assert_eq!(
            normal_canon.bytes().filter(|&b| b == b'\n').count(),
            normal_disp.bytes().filter(|&b| b == b'\n').count()
        );
        assert_eq!(
            normal.bytes().filter(|&b| b == b'\n').count(),
            rel_stripped.bytes().filter(|&b| b == b'\n').count()
        );
    }

    #[test]
    fn multi_article_thread_preserves_all_comments_and_closing_fix() {
        let mut html = String::from("<html><head><title>Issue Thread #42</title></head><body><div id=\"comments\">");
        for i in 1..=40 {
            if i == 20 {
                html.push_str("<article><p>Comment 20 code reproducer:</p><pre><code>fn repro() { panic!(\"boom\"); }</code></pre></article>");
            } else if i == 40 {
                html.push_str("<article><p>Comment 40 FIX: upgrade crate v2.3.1 resolves the hang completely.</p></article>");
            } else {
                html.push_str(&format!("<article><p>Comment {i}: verifying behavior across workers with enough words to exceed 80 chars comfortably.</p></article>"));
            }
        }
        html.push_str("</div></body></html>");
        let dist = distill_html_rich(&html).unwrap();
        assert!(dist.md.contains("Comment 1:"));
        assert!(dist.md.contains("Comment 20"));
        assert!(dist.md.contains("Comment 40 FIX"));

        let digested = digest::smart_digest(&dist.md, 1_600, Some("md"), 0, &JumpHint::None);
        assert!(digested.len() <= 1_600);
        assert!(digested.contains("Comment 1:"));
        assert!(digested.contains("repro()"));
        assert!(digested.contains("Comment 40 FIX"));
    }

    #[test]
    fn spa_json_ld_and_meta_extract_article_without_chrome() {
        let html = r#"<!doctype html>
        <html>
          <head>
            <title>SPA News</title>
            <meta name="description" content="Fallback summary from meta tag." />
            <script type="application/ld+json">
              {"@context":"https://schema.org","headline":"JSON-LD Story Headline","articleBody":"Complete story body stored in structured LD JSON so client-rendered SPAs still surrender readable facts cleanly. Adding sufficient narrative detail across multiple sentences to exceed two hundred characters comfortably and represent real journalism metadata."}
            </script>
          </head>
          <body>
            <div hidden>Hidden banner</div>
            <div aria-hidden="true">Screenreader hidden junk</div>
            <div role="dialog">Accept all cookies now</div>
            <div id="__next"></div>
            <script>window.__DATA__={};</script>
          </body>
        </html>"#;
        let dist = distill_html_rich(html).unwrap();
        assert!(dist.used_json_ld);
        assert!(dist.md.contains("JSON-LD Story Headline"));
        assert!(dist.md.contains("Complete story body"));
        assert_eq!(dist.meta_desc, "Fallback summary from meta tag.");
        assert!(!dist.md.contains("Hidden banner"));
        assert!(!dist.md.contains("Accept all cookies"));
    }

    #[test]
    fn arxiv_pdf_hint_and_split_cache_roundtrip_work() {
        let u1 = Url::parse("https://arxiv.org/pdf/2401.12345.pdf").unwrap();
        let u2 = Url::parse("https://arxiv.org/pdf/2401.12345").unwrap();
        let u3 = Url::parse("https://example.com/file.pdf").unwrap();
        assert!(arxiv_pdf_hint(&u1, "application/pdf").contains("arxiv.org/html/2401.12345"));
        assert!(arxiv_pdf_hint(&u2, "application/pdf").contains("arxiv.org/html/2401.12345"));
        assert!(arxiv_pdf_hint(&u3, "application/pdf").is_empty());
        assert!(arxiv_pdf_hint(&u1, "text/html").is_empty());

        let tmp = std::env::temp_dir().join(format!("fastsh-web-split-cache-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        let rt = WebRuntime {
            clients: Mutex::new(HashMap::new()),
            cache_dir: tmp.clone(),
            mem_cache: Mutex::new(HashMap::new()),
        };
        let url = "https://split-cache.test/doc";
        let key = cache_key(url, false);
        let legacy = tmp.join(format!("{key}.cache"));
        fs::write(&legacy, b"legacy_junk").unwrap();
        let body_text = "# Doc\nLine 2\nLine 3\n";
        let body_path = write_cache(
            &rt,
            url,
            url,
            false,
            200,
            512,
            "md",
            Some("\"v1\"".into()),
            Some("420".into()),
            false,
            body_text,
        );
        assert!(body_path.ends_with(format!("{key}.txt")));
        assert!(tmp.join(format!("{key}.meta.json")).exists());
        assert!(!legacy.exists(), "legacy .cache must be cleaned up");
        assert_eq!(fs::read_to_string(&body_path).unwrap(), body_text);

        // Clear memory cache to prove disk split-cache read works
        rt.mem_cache.lock().unwrap().clear();
        match read_cache_status(&rt, url, false) {
            CacheLookup::Fresh(rec) => {
                assert_eq!(rec.body, body_text);
                assert_eq!(rec.x_markdown_tokens.as_deref(), Some("420"));
                assert_eq!(rec.cache_path, body_path);
            }
            _ => panic!("expected Fresh hit from split cache"),
        }
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn websearch_per_page_budget_scales_with_fetch_count() {
        assert_eq!(websearch_per_page_budget(1, None), 4_000);
        assert_eq!(websearch_per_page_budget(3, None), 4_000);
        assert_eq!(websearch_per_page_budget(5, None), 2_400);
        assert_eq!(websearch_per_page_budget(20, None), 800);
        assert_eq!(websearch_per_page_budget(5, Some(1500)), 1_500);
    }

    #[test]
    fn rustdoc_not_link_hub_and_strips_backtick_links_while_cache_keeps_canonical() {
        let rustdoc = concat!(
            "# Struct [`String`](struct.String.html) [§](#top)\n\n",
            "See [`Vec`](../vec/struct.Vec.html) and [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110).\n\n",
            "## [Implementations](#implementations) [§](#implementations)\n\n",
            "### impl [`String`](struct.String.html)\n\n",
            "#### [`pub fn push_str`](struct.String.html#method.push_str) [§](#method.push_str)\n\n",
            "Appends [`&str`](../primitive.str.html) and [Run](https://play.rust-lang.org/?version=stable&code=%5D%0Afn+main%28%29+%7B%7D).\n\n",
            "Prose lines explaining UTF-8 allocation behavior without hub list styling.\n",
            "More narrative text so link_lines remains well below the hub threshold.\n",
        );
        let base_url = "https://doc.rust-lang.org/std/string/struct.String.html";
        let base = Url::parse(base_url).unwrap();
        assert!(!is_link_hub(base_url, rustdoc));

        let html_dir_list = (0..12)
            .map(|i| format!("- [Module Item {i}](mod_{i}/index.html)"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(is_link_hub("https://docs.example.test/api/", &html_dir_list));

        let canonical = canonicalize_md_links(rustdoc, &base);
        assert!(canonical.contains("[`Vec`](https://doc.rust-lang.org/std/vec/struct.Vec.html)"));
        assert!(canonical.contains("[`String`](https://doc.rust-lang.org/std/string/struct.String.html)"));

        let display = strip_doc_links_for_display(&canonical, Some(&base), false, false);
        assert!(display.contains("See `Vec` and [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110)."), "got:\n{display}");
        assert!(display.contains("### impl `String`"), "got:\n{display}");
        assert!(display.contains("Appends `&str` and Run."), "got:\n{display}");
        assert!(!display.contains("https://doc.rust-lang.org/"), "same-origin link not stripped:\n{display}");
        assert!(!display.contains("play.rust-lang.org"), "playground URL not stripped:\n{display}");
        assert!(!display.contains('§'), "bare anchor glyph not dropped:\n{display}");
        assert_eq!(
            canonical.bytes().filter(|&b| b == b'\n').count(),
            display.bytes().filter(|&b| b == b'\n').count()
        );

        let kept = strip_doc_links_for_display(&canonical, Some(&base), false, true);
        assert!(kept.contains("https://doc.rust-lang.org/std/vec/struct.Vec.html"));
        assert!(kept.contains("play.rust-lang.org"));
    }

    #[tokio::test]
    async fn out_bare_parent_304_with_location_and_binary_atomic_cleanup() {
        ensure_parent_dir(Path::new("bare_filename.md")).unwrap();

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = [0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                if path == "/doc304" {
                    let resp = format!(
                        "HTTP/1.1 304 Not Modified\r\nLocation: http://{}/wrong-redirect\r\nETag: \"v2\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        addr
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                } else if path == "/binfail" {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 50000\r\nConnection: close\r\n\r\npartial_bytes")
                        .await;
                    // Drop socket before Content-Length completes to trigger stream error
                } else {
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/markdown\r\nContent-Length: 16\r\nConnection: close\r\n\r\n# Redirect Wrong")
                        .await;
                }
            }
        });

        let rt = web_runtime().unwrap();
        let url_304 = format!("http://{addr}/doc304");
        let cached_txt = write_cache(
            rt,
            &url_304,
            &url_304,
            false,
            200,
            64,
            "md",
            Some("\"v1\"".into()),
            None,
            false,
            "# Cached Original Body\n",
        );
        // Backdate cached_at_secs to 1 so conditional If-None-Match triggers 304
        rt.mem_cache.lock().unwrap().clear();
        let meta_path = cached_txt.with_file_name(format!(
            "{}.meta.json",
            cached_txt.file_stem().unwrap().to_str().unwrap()
        ));
        let mut meta_v: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&meta_path).unwrap()).unwrap();
        meta_v["cached_at_secs"] = serde_json::json!(1u64);
        fs::write(&meta_path, serde_json::to_string(&meta_v).unwrap()).unwrap();

        let res_304 = fetch_url(FetchOptions {
            url: url_304.clone(),
            raw: false,
            fresh: false,
            keep_links: false,
            max_chars: 0,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(5_000),
            out_file: None,
            proxy: None,
            no_proxy: false,
        })
        .await;
        assert_eq!(res_304.exit_code, 0, "stderr: {}", res_304.stderr);
        assert!(
            res_304.stdout.contains("Cached Original Body"),
            "304 followed Location instead of serving cache: {}",
            res_304.stdout
        );

        let bin_dir = std::env::temp_dir().join(format!("fastsh_web_bin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&bin_dir);
        fs::create_dir_all(&bin_dir).unwrap();
        let bin_out = bin_dir.join("artifact.bin");
        let res_bin = fetch_url(FetchOptions {
            url: format!("http://{addr}/binfail"),
            raw: false,
            fresh: true,
            keep_links: false,
            max_chars: 0,
            lines: None,
            find: None,
            section: None,
            query: None,
            timeout_ms: Some(5_000),
            out_file: Some(bin_out.clone()),
            proxy: None,
            no_proxy: false,
        })
        .await;
        assert_ne!(res_bin.exit_code, 0);
        assert!(!bin_out.exists(), "partial binary output must not be committed on error");
        let leftover: Vec<_> = fs::read_dir(&bin_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .collect();
        assert!(leftover.is_empty(), "leftover temp files in {:?}", leftover);

        srv.abort();
        let _ = fs::remove_file(&cached_txt);
        let _ = fs::remove_file(&meta_path);
        let _ = fs::remove_dir_all(&bin_dir);
    }

    #[tokio::test]
    async fn fetch_honors_inline_http_proxy_fastsh_proxy_and_cli_proxy() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        // 启动本地最小 HTTP 正向代理，验证请求确实经过代理并正确传递目标 URL
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let proxy_srv = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0u8; 2048];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let first_line = String::from_utf8_lossy(&req_buf[..n])
                    .lines()
                    .next()
                    .unwrap_or("")
                    .to_string();
                let body = format!("# Proxied OK\n\nReceived: {first_line}\n");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let proxy_url = format!("http://{proxy_addr}");

        // 1. 行内 HTTP_PROXY 生效（即便进程启动环境未设置代理）
        let mut env1 = HashMap::new();
        env1.insert(OsString::from("HTTP_PROXY"), OsString::from(&proxy_url));
        let r1 = fetch_url_with_env(
            FetchOptions {
                url: "http://proxy-check.example/one".into(),
                fresh: true,
                timeout_ms: Some(4_000),
                ..Default::default()
            },
            &env1,
        )
        .await;
        assert_eq!(r1.exit_code, 0, "r1 stderr={}", r1.stderr);
        assert!(r1.stdout.contains("Proxied OK"), "r1 stdout={}", r1.stdout);
        assert!(
            r1.stdout.contains("http://proxy-check.example/one"),
            "r1 stdout={}",
            r1.stdout
        );

        // 2. FASTSH_PROXY（允许省略 http:// 前缀）优先于无效 HTTP_PROXY
        let mut env2 = HashMap::new();
        env2.insert(OsString::from("HTTP_PROXY"), OsString::from("http://127.0.0.1:1"));
        env2.insert(OsString::from("FASTSH_PROXY"), OsString::from(proxy_addr.to_string()));
        let r2 = fetch_url_with_env(
            FetchOptions {
                url: "http://proxy-check.example/two".into(),
                fresh: true,
                timeout_ms: Some(4_000),
                ..Default::default()
            },
            &env2,
        )
        .await;
        assert_eq!(r2.exit_code, 0, "r2 stderr={}", r2.stderr);
        assert!(r2.stdout.contains("http://proxy-check.example/two"), "r2 stdout={}", r2.stdout);

        // 3. 命令行 `--proxy` 最高优先级
        let r3 = fetch_url_with_env(
            FetchOptions {
                url: "http://proxy-check.example/three".into(),
                fresh: true,
                timeout_ms: Some(4_000),
                proxy: Some(proxy_url.clone()),
                ..Default::default()
            },
            &HashMap::new(),
        )
        .await;
        assert_eq!(r3.exit_code, 0, "r3 stderr={}", r3.stderr);
        assert!(r3.stdout.contains("http://proxy-check.example/three"), "r3 stdout={}", r3.stdout);

        // 4. 代理模式下仍严格拦截字面量私网 IP/主机名，同时脱敏代理口令
        assert!(validate_url_ssrf_with_proxy("http://169.254.169.254/latest", false, true)
            .await
            .is_err());
        assert!(validate_url_ssrf_with_proxy("http://localhost:8080/admin", false, true)
            .await
            .is_err());
        assert_eq!(
            redact_proxy_url("http://alice:secret123@127.0.0.1:7897"),
            "http://***@127.0.0.1:7897/"
        );

        // 5. Windows ProxyServer 分协议解析与 ProxyOverride 归一化
        let (h, hs, all) = parse_win_proxy_server("http=127.0.0.1:7897;https=127.0.0.1:7898");
        assert_eq!(h.as_deref(), Some("http://127.0.0.1:7897"));
        assert_eq!(hs.as_deref(), Some("http://127.0.0.1:7898"));
        assert_eq!(all, None);
        let ov = normalize_win_proxy_override("*.corp.local;<local>;*example.org");
        assert!(ov.contains(".corp.local") && ov.contains("127.0.0.1") && ov.contains("example.org"));

        proxy_srv.abort();
        // 清理测试写入的内存与磁盘缓存，避免污染本机用户的 web 缓存目录
        if let Ok(rt) = web_runtime() {
            for u in [
                "http://proxy-check.example/one",
                "http://proxy-check.example/two",
                "http://proxy-check.example/three",
            ] {
                remove_test_cache_entry(rt, u, false);
            }
        }
    }

    fn remove_test_cache_entry(rt: &WebRuntime, url: &str, raw: bool) {
        let key = cache_key(url, raw);
        if let Ok(mut mem) = rt.mem_cache.lock() {
            mem.remove(&key);
        }
        let _ = fs::remove_file(rt.cache_dir.join(format!("{key}.txt")));
        let _ = fs::remove_file(rt.cache_dir.join(format!("{key}.meta.json")));
    }

    #[tokio::test]
    async fn https_over_http_connect_proxy_sends_rustls_client_hello() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        // 模拟 HTTP CONNECT 代理：收到 CONNECT 后回 200，再抓包断言紧随其后的首帧是有效 TLS ClientHello 且带 SNI
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<(String, Vec<u8>)>();
        let srv = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let mut req_buf = vec![0u8; 2048];
            let n = sock.read(&mut req_buf).await.unwrap_or(0);
            let connect_req = String::from_utf8_lossy(&req_buf[..n]).to_string();
            let _ = sock
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await;
            let mut tls_buf = vec![0u8; 2048];
            let m = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut tls_buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            tls_buf.truncate(m);
            let _ = tx.send((connect_req, tls_buf));
        });

        let res = fetch_url_with_env(
            FetchOptions {
                url: "https://tls-probe.example/path".into(),
                fresh: true,
                timeout_ms: Some(3_000),
                proxy: Some(format!("http://{proxy_addr}")),
                ..Default::default()
            },
            &HashMap::new(),
        )
        .await;
        // 探针在读到 ClientHello 后直接断开，客户端应返回明确嵌套错误原因而非静默成功
        assert_ne!(res.exit_code, 0);
        let (connect_req, tls_bytes) = rx.await.expect("probe server must receive tunnel traffic");
        assert!(
            connect_req.starts_with("CONNECT tls-probe.example:443 HTTP/1.1"),
            "unexpected CONNECT request: {connect_req}"
        );
        assert!(
            tls_bytes.len() >= 5 && tls_bytes[0] == 0x16 && tls_bytes[1] == 0x03,
            "expected TLS ClientHello after CONNECT 200, got {} bytes: {:?}",
            tls_bytes.len(),
            &tls_bytes[..tls_bytes.len().min(16)]
        );
        assert!(
            tls_bytes
                .windows(b"tls-probe.example".len())
                .any(|w| w == b"tls-probe.example"),
            "TLS ClientHello missing expected SNI hostname"
        );
        srv.abort();
    }

    #[tokio::test]
    async fn https_over_socks5h_proxy_sends_socks5_handshake_and_rustls_client_hello() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;
        use tokio::sync::oneshot;

        // 模拟最小 SOCKS5 代理，验证开启 `socks` feature 后 socks5h 走真实 SOCKS5 协议并紧接发出 rustls ClientHello
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();
        let (tx, rx) = oneshot::channel::<(Vec<u8>, Vec<u8>, Vec<u8>)>();
        let srv = tokio::spawn(async move {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            // 1. 读取 SOCKS5 认证方法协商：VER=5, NMETHODS, METHODS...
            let mut greet = vec![0u8; 64];
            let n1 = sock.read(&mut greet).await.unwrap_or(0);
            greet.truncate(n1);
            // 回复：无需认证 (0x05, 0x00)
            let _ = sock.write_all(&[0x05, 0x00]).await;

            // 2. 读取 SOCKS5 CONNECT 请求：VER=5, CMD=1, RSV=0, ATYP=3 (域名), LEN, HOST, PORT(443)
            let mut req = vec![0u8; 256];
            let n2 = sock.read(&mut req).await.unwrap_or(0);
            req.truncate(n2);
            // 回复：连接成功（绑定地址 0.0.0.0:0）
            let _ = sock
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;

            // 3. 读取客户端发出的 TLS ClientHello
            let mut tls_buf = vec![0u8; 2048];
            let n3 = tokio::time::timeout(Duration::from_secs(3), sock.read(&mut tls_buf))
                .await
                .ok()
                .and_then(|r| r.ok())
                .unwrap_or(0);
            tls_buf.truncate(n3);
            let _ = tx.send((greet, req, tls_buf));
        });

        let res = fetch_url_with_env(
            FetchOptions {
                url: "https://socks-probe.example/".into(),
                fresh: true,
                timeout_ms: Some(3_000),
                proxy: Some(format!("socks5h://{proxy_addr}")),
                ..Default::default()
            },
            &HashMap::new(),
        )
        .await;
        assert_ne!(res.exit_code, 0);
        let (greet, req, tls_bytes) = rx.await.expect("socks5 probe must receive handshake");
        assert!(
            greet.len() >= 3 && greet[0] == 0x05,
            "expected SOCKS5 greeting [0x05, ...], got {:?}",
            greet
        );
        assert!(
            req.len() >= 7 && req[0] == 0x05 && req[1] == 0x01 && req[3] == 0x03,
            "expected SOCKS5h domain CONNECT (ATYP=0x03), got {:?}",
            req
        );
        assert!(
            req.windows(b"socks-probe.example".len())
                .any(|w| w == b"socks-probe.example"),
            "SOCKS5h CONNECT missing target domain"
        );
        assert!(
            tls_bytes.len() >= 5 && tls_bytes[0] == 0x16 && tls_bytes[1] == 0x03,
            "expected TLS ClientHello after SOCKS5 CONNECT, got {} bytes",
            tls_bytes.len()
        );
        assert!(
            tls_bytes
                .windows(b"socks-probe.example".len())
                .any(|w| w == b"socks-probe.example"),
            "TLS ClientHello over SOCKS5 missing expected SNI hostname"
        );
        srv.abort();
    }

    #[test]
    fn max_chars_small_limit_does_not_over_snap_and_reports_limit() {
        let sample = "# Example Domain\n\nThis domain is for use in documentation examples without needing permission.".to_string();
        let cut = apply_max_chars(sample, 40);
        // 第 17/18 字节处有换行，但距 40 太远（>20%），不应大砍回 16 字符
        assert!(
            cut.contains("truncated at 40 / "),
            "small --max-chars should stay aligned to 40, got:\n{cut}"
        );

        let near_nl = "line one\nline two\nline three\nline four".to_string();
        let snapped = apply_max_chars(near_nl, 18);
        assert!(snapped.starts_with("line one\nline two"));
        assert!(
            snapped.contains("truncated at 17 / 38 chars (limit 18)"),
            "snapped truncation should report both actual chars and limit, got:\n{snapped}"
        );
    }

    #[test]
    fn error_chain_includes_inner_causes() {
        #[derive(Debug)]
        struct Outer(std::io::Error);
        impl std::fmt::Display for Outer {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "outer wrapper")
            }
        }
        impl std::error::Error for Outer {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }
        let err = Outer(std::io::Error::new(
            std::io::ErrorKind::ConnectionReset,
            "tls peer closed connection",
        ));
        let msg = format_error_chain(&err);
        assert!(msg.contains("outer wrapper"), "got: {msg}");
        assert!(msg.contains("tls peer closed connection"), "got: {msg}");
    }
}
