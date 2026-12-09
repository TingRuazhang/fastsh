use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, OnceLock};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use crate::runner_win::OwnedHandle;
use parking_lot::{Mutex, RwLock};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_IO_PENDING, INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadDirectoryChangesW, FILE_ACTION_MODIFIED, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
    FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Threading::{
    CreateEventW, ResetEvent, SetEvent, WaitForMultipleObjects, INFINITE,
};

const DEFAULT_CACHE_CONTENT_MB: usize = 64;
const MIN_CACHE_CONTENT_MB: usize = 4;
const MAX_CACHE_CONTENT_MB: usize = 2048;
pub(crate) const MAX_SINGLE_CACHED_FILE_BYTES: usize = 512 * 1024;
const DEFAULT_CACHED_TREE_ENTRIES: usize = 50_000;
const MIN_CACHED_TREE_ENTRIES: usize = 1_000;
const MAX_CACHED_TREE_ENTRIES: usize = 1_000_000;
const MAX_WATCHED_ROOTS: usize = 8;

/// 解析环境变量 `FASTSH_CACHE_MB` 指定的内存内容缓存上限（字节），并钳位到安全范围。
///
/// 默认 64 MB；大内存开发机可配置更高值（最高 2048 MB）以降低多大型仓库切换时的缓存淘汰。
fn parse_cache_content_bytes(env_val: Option<&str>) -> usize {
    let mb = env_val
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.clamp(MIN_CACHE_CONTENT_MB, MAX_CACHE_CONTENT_MB))
        .unwrap_or(DEFAULT_CACHE_CONTENT_MB);
    mb * 1024 * 1024
}

/// 解析环境变量 `FASTSH_CACHE_MAX_ENTRIES` 指定的单目录树最大缓存文件条目数。
fn parse_max_tree_entries(env_val: Option<&str>) -> usize {
    env_val
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.clamp(MIN_CACHED_TREE_ENTRIES, MAX_CACHED_TREE_ENTRIES))
        .unwrap_or(DEFAULT_CACHED_TREE_ENTRIES)
}

#[derive(Clone, Debug)]
pub struct CachedFileEntry {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub file_name: String,
    pub ext_lower: String,
    pub is_dir: bool,
    pub is_file: bool,
    pub is_symlink: bool,
}

#[allow(dead_code)]
pub struct TreeRecord {
    pub root: PathBuf,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
    pub entries: Arc<Vec<CachedFileEntry>>,
    pub skipped_ignored: usize,
    pub dirty: Arc<AtomicBool>,
    pub watcher_epoch: u64,
    pub built_at: Instant,
}

#[derive(Hash, PartialEq, Eq, Clone)]
pub struct TreeKey {
    pub root: PathBuf,
    pub hidden: bool,
    pub no_ignore: bool,
    pub max_depth: Option<usize>,
}

struct FileContentEntry {
    size: u64,
    mtime_ns: u128,
    gen_num: u64,
    bytes: Arc<Vec<u8>>,
}

struct ContentLru {
    map: HashMap<String, FileContentEntry>,
    order: VecDeque<(String, u64)>,
    next_gen: u64,
    total_bytes: usize,
    max_bytes: usize,
}

#[allow(dead_code)]
impl ContentLru {
    fn new(max_bytes: usize) -> Self {
        Self {
            map: HashMap::new(),
            order: VecDeque::new(),
            next_gen: 0,
            total_bytes: 0,
            max_bytes,
        }
    }

    fn compact_if_needed(&mut self) {
        if self.order.len() > self.map.len().saturating_mul(2).saturating_add(1024) {
            let map = &self.map;
            self.order
                .retain(|(k, g)| map.get(k).map(|e| e.gen_num == *g).unwrap_or(false));
        }
    }

    fn insert(&mut self, key: String, size: u64, mtime_ns: u128, bytes: Arc<Vec<u8>>) {
        let blen = bytes.len();
        if blen > MAX_SINGLE_CACHED_FILE_BYTES || blen > self.max_bytes {
            return;
        }
        if let Some(old) = self.map.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.bytes.len());
        }
        while self.total_bytes + blen > self.max_bytes {
            let Some((evict_key, evict_gen)) = self.order.pop_front() else {
                break;
            };
            if self
                .map
                .get(&evict_key)
                .map(|e| e.gen_num == evict_gen)
                .unwrap_or(false)
            {
                if let Some(removed) = self.map.remove(&evict_key) {
                    self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
                }
            }
        }
        self.next_gen = self.next_gen.wrapping_add(1);
        let gen_num = self.next_gen;
        self.total_bytes += blen;
        self.order.push_back((key.clone(), gen_num));
        self.map.insert(
            key,
            FileContentEntry {
                size,
                mtime_ns,
                gen_num,
                bytes,
            },
        );
        self.compact_if_needed();
    }

    fn get_if_matching(&self, key: &str, size: u64, mtime_ns: u128) -> Option<Arc<Vec<u8>>> {
        let hit = self.map.get(key)?;
        if hit.size == size && hit.mtime_ns == mtime_ns {
            Some(hit.bytes.clone())
        } else {
            None
        }
    }

    fn get_unchecked(&self, key: &str) -> Option<Arc<Vec<u8>>> {
        self.map.get(key).map(|e| e.bytes.clone())
    }

    fn remove(&mut self, key: &str) {
        if let Some(removed) = self.map.remove(key) {
            self.total_bytes = self.total_bytes.saturating_sub(removed.bytes.len());
        }
        self.compact_if_needed();
    }

    fn remove_under(&mut self, prefix: &str) {
        let slash_prefix = format!("{}\\", prefix.trim_end_matches('\\'));
        let to_remove: Vec<String> = self
            .map
            .keys()
            .filter(|k| k.as_str() == prefix || k.starts_with(&slash_prefix))
            .cloned()
            .collect();
        for k in to_remove {
            self.remove(&k);
        }
    }

    fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
        self.total_bytes = 0;
    }
}

pub struct DirWatcher {
    active: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    pub(crate) tree_epoch: Arc<AtomicU64>,
    pub(crate) content_epoch: Arc<AtomicU64>,
    stop_event: Option<Arc<OwnedHandle>>,
}

impl DirWatcher {
    fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        if let Some(evt) = &self.stop_event {
            if evt.is_valid() {
                unsafe {
                    SetEvent(evt.raw());
                }
            }
        }
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        self.stop();
    }
}

pub struct WorkspaceCache {
    enabled: AtomicBool,
    trees: Mutex<HashMap<TreeKey, Arc<TreeRecord>>>,
    watchers: Mutex<VecDeque<(PathBuf, Arc<DirWatcher>)>>,
    contents: RwLock<ContentLru>,
    max_content_bytes: usize,
    max_tree_entries: usize,
    hits: AtomicU64,
    misses: AtomicU64,
}

static WORKSPACE_CACHE: OnceLock<WorkspaceCache> = OnceLock::new();

pub fn global() -> &'static WorkspaceCache {
    WORKSPACE_CACHE.get_or_init(|| {
        let disabled = std::env::var("FASTSH_NO_CACHE")
            .ok()
            .map(|v| matches!(v.trim(), "1" | "true" | "TRUE" | "yes"))
            .unwrap_or(false);
        let max_content_bytes =
            parse_cache_content_bytes(std::env::var("FASTSH_CACHE_MB").ok().as_deref());
        let max_tree_entries = parse_max_tree_entries(
            std::env::var("FASTSH_CACHE_MAX_ENTRIES").ok().as_deref(),
        );
        WorkspaceCache {
            enabled: AtomicBool::new(!disabled),
            trees: Mutex::new(HashMap::new()),
            watchers: Mutex::new(VecDeque::new()),
            contents: RwLock::new(ContentLru::new(max_content_bytes)),
            max_content_bytes,
            max_tree_entries,
            hits: AtomicU64::new(0),
            misses: AtomicU64::new(0),
        }
    })
}

thread_local! { static LRU_KEY_SCRATCH: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) }; }
/// 将路径规范化为大小写不敏感、统一反斜杠且消除冗余 `.` 分段的缓存键。
///
/// 避免目录遍历产出的 `C:\dir\.\file` 与 `put_tree` 规范化后的 `C:\dir\file`
/// 因键名不一致导致二次热搜出现 100% LRU 未命中。
fn lru_key_into(p: &Path, buf: &mut String) {
    buf.clear();
    let s = p.to_string_lossy();
    let (prefix, raw) = if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
        ("\\\\", unc)
    } else if let Some(verbatim) = s.strip_prefix(r"\\?\") {
        ("", verbatim)
    } else if let Some(unc) = s.strip_prefix(r"\\").or_else(|| s.strip_prefix("//")) {
        ("\\\\", unc)
    } else {
        ("", s.as_ref())
    };
    buf.push_str(prefix);
    let mut first = true;
    for seg in raw.split(['\\', '/']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if !first {
            buf.push('\\');
        }
        first = false;
        buf.extend(seg.chars().map(|c| c.to_ascii_lowercase()));
    }
    if buf.len() == 2 && buf.as_bytes()[1] == b':' {
        buf.push('\\');
    }
}
fn lru_key(p: &Path) -> String { let mut buf = String::new(); lru_key_into(p, &mut buf); buf }
fn with_lru_key<T>(p: &Path, f: impl FnOnce(&str) -> T) -> T {
    LRU_KEY_SCRATCH.with(|c| { let mut b = c.borrow_mut(); lru_key_into(p, &mut b); f(&b) })
}

fn canonical_key(p: &Path) -> PathBuf {
    let clean = crate::shell::canonicalize_clean(p).unwrap_or_else(|_| p.to_path_buf());
    PathBuf::from(clean.to_string_lossy().replace('/', "\\"))
}

fn paths_ci_prefix(candidate: &Path, root: &Path) -> bool {
    let c = candidate.to_string_lossy().replace('/', "\\").to_ascii_lowercase();
    let r = root
        .to_string_lossy()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase();
    if c == r {
        return true;
    }
    c.starts_with(&format!("{r}\\"))
}

pub(crate) fn metadata_sig(meta: &fs::Metadata) -> (u64, u128) {
    let size = meta.len();
    let mtime_ns = meta
        .modified()
        .ok()
        .and_then(|st| st.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    (size, mtime_ns)
}

impl WorkspaceCache {
    pub fn is_enabled(&self) -> bool {
        self.enabled.load(Ordering::Relaxed)
    }

    #[allow(dead_code)]
    pub fn set_enabled(&self, val: bool) {
        self.enabled.store(val, Ordering::Relaxed);
        if !val {
            self.clear_all();
        }
    }

    #[allow(dead_code)]
    pub fn clear_all(&self) {
        self.trees.lock().clear();
        let mut w = self.watchers.lock();
        while let Some((_, dw)) = w.pop_front() {
            dw.stop();
        }
        self.contents.write().clear();
    }

    #[allow(dead_code)]
    pub fn unwatch_root(&self, root: &Path) {
        let key_root = canonical_key(root);
        self.trees
            .lock()
            .retain(|k, _| !paths_ci_prefix(&k.root, &key_root));
        let mut w = self.watchers.lock();
        let mut kept = VecDeque::new();
        while let Some((p, dw)) = w.pop_front() {
            if paths_ci_prefix(&p, &key_root) || paths_ci_prefix(&key_root, &p) {
                dw.stop();
            } else {
                kept.push_back((p, dw));
            }
        }
        *w = kept;
        self.contents.write().remove_under(&lru_key(&key_root));
    }

    pub fn invalidate_file_mutation(&self, path: &Path, created_or_deleted: bool) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_key(path);
        {
            let mut lru = self.contents.write();
            lru.remove(&lru_key(path));
            lru.remove(&lru_key(&canon));
        }
        let name = canon
            .file_name()
            .and_then(|n| n.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if created_or_deleted || name == ".gitignore" || name == ".ignore" || canon.is_dir() {
            self.invalidate_tree(&canon);
        } else {
            let watchers = self.watchers.lock();
            for (p, dw) in watchers.iter() {
                if paths_ci_prefix(&canon, p) {
                    dw.content_epoch.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
    }

    pub fn invalidate_tree(&self, path: &Path) {
        if !self.is_enabled() {
            return;
        }
        let canon = canonical_key(path);
        {
            let watchers = self.watchers.lock();
            for (p, dw) in watchers.iter() {
                if paths_ci_prefix(&canon, p) || paths_ci_prefix(p, &canon) {
                    dw.tree_epoch.fetch_add(1, Ordering::AcqRel);
                    dw.content_epoch.fetch_add(1, Ordering::AcqRel);
                }
            }
        }
        let trees = self.trees.lock();
        for (k, rec) in trees.iter() {
            if paths_ci_prefix(&canon, &k.root) || paths_ci_prefix(&k.root, &canon) {
                rec.dirty.store(true, Ordering::Release);
            }
        }
        drop(trees);
        let mut lru = self.contents.write();
        lru.remove_under(&lru_key(path));
        lru.remove_under(&lru_key(&canon));
    }

    /// Starts or attaches an active watcher before beginning a tree walk, capturing its epoch.
    pub fn begin_watched_walk(&self, root: &Path) -> Option<(Arc<DirWatcher>, u64)> {
        if !self.is_enabled() {
            return None;
        }
        let canon_root = canonical_key(root);
        if !canon_root.is_dir() {
            return None;
        }
        let dw = self.ensure_watcher(&canon_root);
        if !dw.active.load(Ordering::Acquire) {
            return None;
        }
        let epoch = dw.tree_epoch.load(Ordering::Acquire);
        Some((dw, epoch))
    }

    /// Returns cached tree entries if the directory has an active non-dirty watcher at matching epoch.
    pub fn get_tree(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
    ) -> Option<Arc<TreeRecord>> {
        if !self.is_enabled() {
            return None;
        }
        let key = TreeKey {
            root: canonical_key(root),
            hidden,
            no_ignore,
            max_depth,
        };
        let current_epoch = {
            let watchers = self.watchers.lock();
            watchers
                .iter()
                .find(|(p, _)| *p == key.root)
                .and_then(|(_, w)| {
                    if w.active.load(Ordering::Acquire) {
                        Some(w.tree_epoch.load(Ordering::Acquire))
                    } else {
                        None
                    }
                })
        };

        let Some(watcher_epoch) = current_epoch else {
            self.misses.fetch_add(1, Ordering::Relaxed);
            return None;
        };

        let guard = self.trees.lock();
        if let Some(rec) = guard.get(&key) {
            if !rec.dirty.load(Ordering::Acquire) && rec.watcher_epoch == watcher_epoch {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Some(rec.clone());
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub fn put_tree(
        &self,
        root: &Path,
        hidden: bool,
        no_ignore: bool,
        max_depth: Option<usize>,
        mut entries: Vec<CachedFileEntry>,
        skipped_ignored: usize,
        walk_ticket: Option<(Arc<DirWatcher>, u64)>,
    ) {
        if !self.is_enabled() || entries.len() > self.max_tree_entries {
            return;
        }
        let canon_root = canonical_key(root);
        if !canon_root.is_dir() {
            return;
        }
        let (dw, walk_epoch) = match walk_ticket {
            Some((dw, epoch)) => {
                if !dw.active.load(Ordering::Acquire)
                    || dw.tree_epoch.load(Ordering::Acquire) != epoch
                {
                    return;
                }
                (dw, epoch)
            }
            None => {
                let dw = self.ensure_watcher(&canon_root);
                if !dw.active.load(Ordering::Acquire) {
                    return;
                }
                let ep = dw.tree_epoch.load(Ordering::Acquire);
                (dw, ep)
            }
        };

        for e in &mut entries {
            if !e.rel_path.is_empty() && e.rel_path != "." && !e.rel_path.starts_with("..") {
                e.abs_path = canon_root.join(e.rel_path.replace('/', "\\"));
            }
        }

        if dw.tree_epoch.load(Ordering::Acquire) != walk_epoch {
            return;
        }

        let key = TreeKey {
            root: canon_root.clone(),
            hidden,
            no_ignore,
            max_depth,
        };
        let rec = Arc::new(TreeRecord {
            root: canon_root,
            hidden,
            no_ignore,
            max_depth,
            entries: Arc::new(entries),
            skipped_ignored,
            dirty: Arc::new(AtomicBool::new(false)),
            watcher_epoch: walk_epoch,
            built_at: Instant::now(),
        });
        let mut trees = self.trees.lock();
        if trees.len() >= 24 && !trees.contains_key(&key) {
            trees.clear();
        }
        trees.insert(key, rec);
    }

    fn ensure_watcher(&self, canon_root: &Path) -> Arc<DirWatcher> {
        let mut evicted_roots = Vec::new();
        {
            let mut watchers = self.watchers.lock();
            let mut i = 0;
            while i < watchers.len() {
                if !watchers[i].1.active.load(Ordering::Acquire)
                    || watchers[i].1.stop.load(Ordering::Acquire)
                {
                    if let Some((dead_root, dead_w)) = watchers.remove(i) {
                        dead_w.stop();
                        evicted_roots.push(dead_root);
                    }
                } else {
                    i += 1;
                }
            }
            if let Some((_, existing)) = watchers.iter().find(|(p, _)| p == canon_root) {
                let ret = existing.clone();
                drop(watchers);
                for old_root in evicted_roots {
                    self.trees.lock().retain(|k, _| k.root != old_root);
                    self.contents.write().remove_under(&lru_key(&old_root));
                }
                return ret;
            }

            while watchers.len() >= MAX_WATCHED_ROOTS {
                if let Some((old_root, old_w)) = watchers.pop_front() {
                    old_w.stop();
                    evicted_roots.push(old_root);
                }
            }

            let watcher = spawn_dir_watcher(canon_root.to_path_buf());
            if watcher.active.load(Ordering::Acquire) {
                watchers.push_back((canon_root.to_path_buf(), watcher.clone()));
            }
            drop(watchers);
            for old_root in evicted_roots {
                self.trees.lock().retain(|k, _| k.root != old_root);
                self.contents.write().remove_under(&lru_key(&old_root));
            }
            watcher
        }
    }

    /// Fast O(1) read-lock cache lookup returning `None` on miss (used for cache-only fast path).
    pub fn get_cached_bytes(&self, path: &Path) -> Option<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return None;
        }
        let hit = with_lru_key(path, |k| self.contents.read().get_unchecked(k))?;
        self.hits.fetch_add(1, Ordering::Relaxed);
        Some(hit)
    }

    /// Reads file bytes with metadata validation against the hot LRU cache.
    pub fn read_file_verified(&self, path: &Path) -> std::io::Result<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return fs::read(path).map(Arc::new);
        }
        let canon = canonical_key(path);
        let meta = fs::metadata(&canon)?;
        let (size, mtime_ns) = metadata_sig(&meta);
        if size as usize <= MAX_SINGLE_CACHED_FILE_BYTES {
            if let Some(hit) = with_lru_key(&canon, |k| self.contents.read().get_if_matching(k, size, mtime_ns)) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(hit);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let bytes = Arc::new(fs::read(&canon)?);
        if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES
            && memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_none()
        {
            self.contents
                .write()
                .insert(lru_key(&canon), size, mtime_ns, bytes.clone());
        }
        Ok(bytes)
    }

    /// Fast hot-walk file read when `ReadDirectoryChangesW` guarantees eviction on writes.
    pub fn read_file_for_watched_walk(&self, path: &Path) -> std::io::Result<Arc<Vec<u8>>> {
        if !self.is_enabled() {
            return fs::read(path).map(Arc::new);
        }
        {
            if let Some(hit) = with_lru_key(path, |k| self.contents.read().get_unchecked(k)) {
                self.hits.fetch_add(1, Ordering::Relaxed);
                return Ok(hit);
            }
        }
        self.misses.fetch_add(1, Ordering::Relaxed);
        let file = fs::File::open(path)?;
        let meta = file.metadata()?;
        let (size, mtime_ns) = metadata_sig(&meta);
        let mut raw = Vec::with_capacity(size.min(MAX_SINGLE_CACHED_FILE_BYTES as u64) as usize);
        std::io::Read::read_to_end(&mut std::io::BufReader::new(file), &mut raw)?;
        let bytes = Arc::new(raw);
        if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES
            && memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_none()
        {
            self.contents
                .write()
                .insert(lru_key(path), size, mtime_ns, bytes.clone());
        }
        Ok(bytes)
    }

    /// 批量写入单目录遍历捕获的文件字节，并与 `put_tree` 使用同一规范化根路径对齐 LRU 键。
    ///
    /// 在 Windows 8.3 短路径（如 `C:\Users\RUNNER~1\...`）或符号链接目录下，统一将
    /// `raw_root` 前缀重映射为 `canonical_key(raw_root)`，避免热搜查表键名错位。
    pub fn put_file_bytes_batch_under(
        &self,
        raw_root: &Path,
        items: Vec<(PathBuf, u64, u128, Arc<Vec<u8>>)>,
    ) {
        if !self.is_enabled() || items.is_empty() {
            return;
        }
        let canon_root = canonical_key(raw_root);
        let mut lru = self.contents.write();
        for (p, size, mtime_ns, bytes) in items {
            if bytes.len() <= MAX_SINGLE_CACHED_FILE_BYTES {
                let rel = crate::shell::format_path_display(raw_root, &p);
                let normalized = if !rel.is_empty()
                    && rel != "."
                    && !rel.starts_with("..")
                    && !Path::new(&rel).is_absolute()
                {
                    canon_root.join(rel.replace('/', "\\"))
                } else {
                    p
                };
                lru.insert(lru_key(&normalized), size, mtime_ns, bytes);
            }
        }
    }

    pub fn stats_summary(&self) -> (usize, usize, usize, u64, u64) {
        let tree_count = self.trees.lock().len();
        let entry_count: usize = self.trees.lock().values().map(|r| r.entries.len()).sum();
        let lru_bytes = self.contents.read().total_bytes;
        (
            tree_count,
            entry_count,
            lru_bytes,
            self.hits.load(Ordering::Relaxed),
            self.misses.load(Ordering::Relaxed),
        )
    }

    /// 返回当前生效的内容 LRU 缓存上限（字节），供 `fastsh doctor` 诊断展示。
    pub fn capacity_bytes(&self) -> usize {
        self.max_content_bytes
    }
}

fn spawn_dir_watcher(root: PathBuf) -> Arc<DirWatcher> {
    let active = Arc::new(AtomicBool::new(false));
    let stop = Arc::new(AtomicBool::new(false));
    let tree_epoch = Arc::new(AtomicU64::new(1));
    let content_epoch = Arc::new(AtomicU64::new(1));

    let wide: Vec<u16> = root
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let dir_raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_LIST_DIRECTORY,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null_mut(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
            null_mut(),
        )
    };
    if dir_raw == INVALID_HANDLE_VALUE || dir_raw.is_null() {
        return Arc::new(DirWatcher {
            active,
            stop,
            tree_epoch,
            content_epoch,
            stop_event: None,
        });
    }
    let dir_handle = Arc::new(OwnedHandle(dir_raw));

    let io_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    let stop_raw = unsafe { CreateEventW(null(), 1, 0, null()) };
    if io_raw.is_null() || stop_raw.is_null() {
        if !io_raw.is_null() {
            drop(OwnedHandle(io_raw));
        }
        if !stop_raw.is_null() {
            drop(OwnedHandle(stop_raw));
        }
        return Arc::new(DirWatcher {
            active,
            stop,
            tree_epoch,
            content_epoch,
            stop_event: None,
        });
    }
    let io_event = Arc::new(OwnedHandle(io_raw));
    let stop_event = Arc::new(OwnedHandle(stop_raw));

    let (ready_tx, ready_rx) = mpsc::sync_channel::<bool>(1);

    let active_t = active.clone();
    let stop_t = stop.clone();
    let tree_ep_t = tree_epoch.clone();
    let content_ep_t = content_epoch.clone();
    let dir_t = dir_handle.clone();
    let io_t = io_event.clone();
    let stop_ev_t = stop_event.clone();
    let root_t = root.clone();

    thread::spawn(move || {
        let mut buf = vec![0u32; 16 * 1024]; // 64 KB, 4-byte aligned
        let filter = FILE_NOTIFY_CHANGE_FILE_NAME
            | FILE_NOTIFY_CHANGE_DIR_NAME
            | FILE_NOTIFY_CHANGE_LAST_WRITE
            | FILE_NOTIFY_CHANGE_SIZE;
        let mut armed_sent = false;

        while !stop_t.load(Ordering::Acquire) {
            unsafe {
                ResetEvent(io_t.raw());
            }
            let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
            ov.hEvent = io_t.raw();

            let ok = unsafe {
                ReadDirectoryChangesW(
                    dir_t.raw(),
                    buf.as_mut_ptr() as *mut core::ffi::c_void,
                    (buf.len() * std::mem::size_of::<u32>()) as u32,
                    1,
                    filter,
                    null_mut(),
                    &mut ov,
                    None,
                )
            };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    if !armed_sent {
                        let _ = ready_tx.send(false);
                    }
                    break;
                }
            }
            if !armed_sent {
                armed_sent = true;
                active_t.store(true, Ordering::Release);
                let _ = ready_tx.send(true);
            }

            let handles = [io_t.raw(), stop_ev_t.raw()];
            let wait_res = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait_res != WAIT_OBJECT_0 || stop_t.load(Ordering::Acquire) {
                unsafe {
                    CancelIoEx(dir_t.raw(), &ov);
                    let mut dummy: u32 = 0;
                    GetOverlappedResult(dir_t.raw(), &ov, &mut dummy, 1);
                }
                break;
            }

            let mut returned: u32 = 0;
            let got = unsafe { GetOverlappedResult(dir_t.raw(), &ov, &mut returned, 1) };
            if got == 0 || stop_t.load(Ordering::Acquire) {
                break;
            }
            if returned == 0 {
                tree_ep_t.fetch_add(1, Ordering::AcqRel);
                content_ep_t.fetch_add(1, Ordering::AcqRel);
                global().contents.write().remove_under(&lru_key(&root_t));
                continue;
            }

            let ret_len = (returned as usize).min(buf.len() * std::mem::size_of::<u32>());
            let buf_bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr() as *const u8, ret_len) };

            let mut offset = 0usize;
            let mut structural_change = false;
            loop {
                if offset.saturating_add(12) > ret_len {
                    break;
                }
                let next_entry =
                    u32::from_le_bytes(buf_bytes[offset..offset + 4].try_into().unwrap()) as usize;
                let action =
                    u32::from_le_bytes(buf_bytes[offset + 4..offset + 8].try_into().unwrap());
                let name_len =
                    u32::from_le_bytes(buf_bytes[offset + 8..offset + 12].try_into().unwrap())
                        as usize;
                let name_start = offset + 12;
                let name_end = name_start.saturating_add(name_len);
                if name_end > ret_len {
                    break;
                }
                let mut wide_name = Vec::with_capacity(name_len / 2);
                for chunk in buf_bytes[name_start..name_end].as_chunks::<2>().0 {
                    wide_name.push(u16::from_le_bytes([chunk[0], chunk[1]]));
                }
                let rel = OsString::from_wide(&wide_name);
                let full_changed = root_t.join(&rel);
                let changed_key = lru_key(&full_changed);
                if action == FILE_ACTION_MODIFIED {
                    global().contents.write().remove(&changed_key);
                } else {
                    global().contents.write().remove_under(&changed_key);
                }
                content_ep_t.fetch_add(1, Ordering::AcqRel);

                let rel_lower = rel.to_string_lossy().to_ascii_lowercase();
                if action != FILE_ACTION_MODIFIED
                    || rel_lower.ends_with(".gitignore")
                    || rel_lower.ends_with(".ignore")
                {
                    structural_change = true;
                }

                if next_entry == 0 {
                    break;
                }
                if next_entry < 12 || offset.saturating_add(next_entry) > ret_len {
                    break;
                }
                offset += next_entry;
            }

            if structural_change {
                tree_ep_t.fetch_add(1, Ordering::AcqRel);
            }
        }

        global().contents.write().remove_under(&lru_key(&root_t));
        content_ep_t.fetch_add(1, Ordering::AcqRel);
        tree_ep_t.fetch_add(1, Ordering::AcqRel);
        active_t.store(false, Ordering::Release);
    });

    let _ = ready_rx.recv_timeout(Duration::from_millis(500));

    Arc::new(DirWatcher {
        active,
        stop,
        tree_epoch,
        content_epoch,
        stop_event: Some(stop_event),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_invalidates_synchronously_and_via_watcher() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("sample.txt");
        fs::write(&file, "v1\n").unwrap();

        let cache = global();
        assert!(cache.is_enabled());
        let d1 = cache.read_file_verified(&file).unwrap();
        assert_eq!(&*d1, b"v1\n");

        fs::write(&file, "v2_updated\n").unwrap();
        let d2 = cache.read_file_verified(&file).unwrap();
        assert_eq!(&*d2, b"v2_updated\n");

        cache.unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn lru_key_normalizes_unc_and_lru_evicts_old_entries() {
        assert_eq!(
            lru_key(Path::new(r"\\?\UNC\Server\Share\Repo\File.RS")),
            r"\\server\share\repo\file.rs"
        );
        assert_eq!(
            lru_key(Path::new(r"\\?\F:\Repos\Fastsh\SRC\Main.rs")),
            r"f:\repos\fastsh\src\main.rs"
        );
        assert_eq!(
            lru_key(Path::new(r"C:\tmp\bench\.\file_0000.txt")),
            r"c:\tmp\bench\file_0000.txt"
        );
        assert_eq!(
            lru_key(Path::new(r"D:/A200资料/贝尔触摸屏/./测试.txt")),
            r"d:\a200资料\贝尔触摸屏\测试.txt"
        );

        let mut lru = ContentLru::new(10);
        lru.insert("a".into(), 1, 0, Arc::new(vec![1; 6]));
        lru.insert("b".into(), 1, 0, Arc::new(vec![2; 6]));
        // 'a' should be evicted because max_bytes is 10
        assert!(lru.get_if_matching("a", 1, 0).is_none());
        assert!(lru.get_if_matching("b", 1, 0).is_some());
    }

    #[test]
    fn stale_walk_epoch_rejects_outdated_tree_snapshot() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_epoch_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let f = base.join("a.txt");
        fs::write(&f, "hello\n").unwrap();

        let cache = global();
        let ticket = cache.begin_watched_walk(&base).unwrap();
        // Bump tree_epoch via synchronous tree mutation before stale walk commits
        cache.invalidate_tree(&base);
        cache.put_tree(
            &base,
            false,
            false,
            None,
            vec![CachedFileEntry {
                abs_path: f.clone(),
                rel_path: "a.txt".into(),
                file_name: "a.txt".into(),
                ext_lower: "txt".into(),
                is_dir: false,
                is_file: true,
                is_symlink: false,
            }],
            0,
            Some(ticket),
        );
        assert!(cache.get_tree(&base, false, false, None).is_none());

        cache.unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn directory_delete_and_rename_evict_cached_children() {
        let base = std::env::temp_dir().join(format!("fastsh_wcache_dir_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let sub = base.join("nested");
        fs::create_dir_all(&sub).unwrap();
        let child = sub.join("leaf.txt");
        fs::write(&child, "cached_payload\n").unwrap();

        let cache = global();
        let _ = cache.begin_watched_walk(&base);
        let d1 = cache.read_file_verified(&child).unwrap();
        assert_eq!(&*d1, b"cached_payload\n");

        // Remove child directory directly and wait briefly for ReadDirectoryChangesW event
        fs::remove_dir_all(&sub).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            if cache.contents.read().get_unchecked(&lru_key(&child)).is_none() {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            cache.contents.read().get_unchecked(&lru_key(&child)).is_none(),
            "stale child remained in content LRU after directory deletion"
        );

        cache.unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn cache_capacity_env_parsers_clamp_and_fallback_cleanly() {
        assert_eq!(parse_cache_content_bytes(None), 64 * 1024 * 1024);
        assert_eq!(parse_cache_content_bytes(Some("256")), 256 * 1024 * 1024);
        assert_eq!(parse_cache_content_bytes(Some("1")), 4 * 1024 * 1024);
        assert_eq!(parse_cache_content_bytes(Some("99999")), 2048 * 1024 * 1024);
        assert_eq!(parse_cache_content_bytes(Some("0")), 64 * 1024 * 1024);
        assert_eq!(parse_cache_content_bytes(Some("bad")), 64 * 1024 * 1024);

        assert_eq!(parse_max_tree_entries(None), 50_000);
        assert_eq!(parse_max_tree_entries(Some("200000")), 200_000);
        assert_eq!(parse_max_tree_entries(Some("10")), 1_000);
        assert_eq!(parse_max_tree_entries(Some("99999999")), 1_000_000);
    }
}
