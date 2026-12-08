use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::{
    host_matches_header, prefix_matches_path, sort_and_dedup_host_prefixes,
    split_optional_host_and_path, validate_slash_path,
};
use crate::error::ProxyError;

/// Default directory index filename served when a mounted directory is requested.
pub const INDEX_FILE_NAME: &str = "index.html";

const FORBIDDEN_ENCODED_TOKENS: &[&str] = &["%2e", "%2f", "%5c", "%00"];
const BLOCKED_NAME_SUBSTRINGS: &[&str] = &["_pre_", ".bak.", ".bak_"];
const BLOCKED_NAME_SUFFIXES: &[&str] = &[
    ".bak", ".tmp", ".swp", ".swo", ".orig", ".rej", ".old", "~",
];

/// Directory-backed static asset mount mapping a URL prefix (optionally host-scoped)
/// to a local filesystem root directory (`canon_root` is pinned via `fs::canonicalize`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaticDirMount {
    pub host: Option<String>,
    pub url_prefix: String,
    pub fs_dir: PathBuf,
    pub canon_root: Option<PathBuf>,
}

impl StaticDirMount {
    /// Returns true if this mount applies to `host_header`.
    pub fn matches_host(&self, host_header: Option<&str>) -> bool {
        host_matches_header(self.host.as_deref(), host_header)
    }
}

/// Parses a `static_dir [host] <url_prefix>=<fs_dir>` directive into a `StaticDirMount`.
pub fn parse_static_dir_spec(spec: &str) -> Result<StaticDirMount, ProxyError> {
    let (raw_lhs, raw_dir) = spec
        .split_once('=')
        .ok_or(ProxyError::Config("static_dir must be [host] <prefix>=<dir>"))?;
    let (host, raw_prefix) = split_optional_host_and_path(raw_lhs.trim())?;
    let url_prefix = normalize_mount_prefix(raw_prefix)?;
    let dir_str = raw_dir.trim();
    if dir_str.is_empty() || dir_str.bytes().any(|b| b == 0) {
        return Err(ProxyError::Config("invalid static_dir directory path"));
    }
    let canon_root = try_canonicalize_dir(Path::new(dir_str));
    Ok(StaticDirMount {
        host,
        url_prefix,
        fs_dir: PathBuf::from(dir_str),
        canon_root,
    })
}

/// Normalizes `url_prefix` values, sorts mounts longest-prefix-first (host-scoped before wildcard),
/// rejects duplicate `(host, url_prefix)` pairs, and populates `canon_root` for existing directories.
fn prepare_mount(mount: &mut StaticDirMount) -> Result<(), ProxyError> {
    mount.url_prefix = normalize_mount_prefix(&mount.url_prefix)?;
    if mount.canon_root.is_none() {
        mount.canon_root = try_canonicalize_dir(&mount.fs_dir);
    }
    Ok(())
}

fn mount_host(mount: &StaticDirMount) -> Option<&str> {
    mount.host.as_deref()
}

fn mount_prefix(mount: &StaticDirMount) -> &str {
    mount.url_prefix.as_str()
}

pub fn finalize_mounts(mounts: &mut [StaticDirMount]) -> Result<(), ProxyError> {
    sort_and_dedup_host_prefixes(
        mounts,
        prepare_mount,
        mount_host,
        mount_prefix,
        "duplicate static_dir prefix",
    )
}

/// Strictly canonicalizes every `StaticDirMount` root directory, failing closed if any
/// configured directory is missing or not a directory.
pub fn canonicalize_mounts_strict(mounts: &mut [StaticDirMount]) -> Result<(), ProxyError> {
    for mount in mounts.iter_mut() {
        let meta = fs::metadata(&mount.fs_dir)
            .map_err(|_| ProxyError::Config("static_dir directory does not exist"))?;
        if !meta.is_dir() {
            return Err(ProxyError::Config("static_dir path is not a directory"));
        }
        let canon = fs::canonicalize(&mount.fs_dir)
            .map_err(|_| ProxyError::Config("failed to canonicalize static_dir directory"))?;
        if !canon.is_dir() {
            return Err(ProxyError::Config(
                "canonical static_dir path is not a directory",
            ));
        }
        mount.canon_root = Some(canon);
    }
    Ok(())
}

/// Finds the longest-prefix `StaticDirMount` matching `host_header` and `target` (ignoring `?query`).
pub fn match_mount<'a>(
    mounts: &'a [StaticDirMount],
    host_header: Option<&str>,
    target: &str,
) -> Option<&'a StaticDirMount> {
    let path_end = target.find('?').unwrap_or(target.len());
    let req_path = &target[..path_end];
    for mount in mounts {
        if !mount.matches_host(host_header) {
            continue;
        }
        if req_path.starts_with('/') && prefix_matches_path(&mount.url_prefix, req_path) {
            return Some(mount);
        }
    }
    None
}

/// Resolves an HTTP request target under `mount` with fail-closed traversal, hidden-dotfile,
/// backup/temp-suffix, directory-listing, and `canonicalize().starts_with(canon_root)` guards.
pub fn resolve_static_dir_file(
    mount: &StaticDirMount,
    target: &str,
) -> Result<PathBuf, ProxyError> {
    let path_end = target.find('?').unwrap_or(target.len());
    let req_path = &target[..path_end];
    if has_forbidden_raw_bytes(req_path) || contains_ascii_ci_token(req_path, FORBIDDEN_ENCODED_TOKENS)
    {
        return Err(ProxyError::Forbidden);
    }
    if req_path.contains("..") {
        return Err(ProxyError::Forbidden);
    }

    let rel = extract_relative_path(&mount.url_prefix, req_path).ok_or(ProxyError::NotFound)?;
    let had_trailing_slash = rel.ends_with('/');
    let trimmed_rel = rel.strip_suffix('/').unwrap_or(rel);

    let canon_root = mount.canon_root.as_deref().ok_or(ProxyError::NotFound)?;
    let mut cand = canon_root.to_path_buf();
    if !trimmed_rel.is_empty() {
        for seg in trimmed_rel.split('/') {
            if seg.is_empty() || seg == "." || seg == ".." || is_blocked_name(seg) {
                return Err(ProxyError::Forbidden);
            }
            cand.push(seg);
        }
    }

    let canon = fs::canonicalize(&cand).map_err(|_| ProxyError::NotFound)?;
    if !canon.starts_with(canon_root) {
        return Err(ProxyError::Forbidden);
    }
    let meta = fs::metadata(&canon).map_err(|_| ProxyError::NotFound)?;

    if meta.is_dir() {
        let index_cand = canon.join(INDEX_FILE_NAME);
        let index_canon = fs::canonicalize(&index_cand).map_err(|_| ProxyError::NotFound)?;
        if !index_canon.starts_with(canon_root) || has_blocked_relative_component(&index_canon, canon_root) {
            return Err(ProxyError::Forbidden);
        }
        let index_meta = fs::metadata(&index_canon).map_err(|_| ProxyError::NotFound)?;
        if !index_meta.is_file() {
            return Err(ProxyError::Forbidden);
        }
        return Ok(index_canon);
    }

    if !meta.is_file() {
        return Err(ProxyError::Forbidden);
    }
    if had_trailing_slash {
        return Err(ProxyError::NotFound);
    }
    if has_blocked_relative_component(&canon, canon_root) {
        return Err(ProxyError::Forbidden);
    }
    Ok(canon)
}

/// Returns true when `name` is a hidden dotfile/dotdir or a backup/temporary filename.
pub fn is_blocked_name(name: &str) -> bool {
    if name.is_empty() || name.starts_with('.') {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    if BLOCKED_NAME_SUBSTRINGS
        .iter()
        .any(|sub| lower.contains(sub))
    {
        return true;
    }
    BLOCKED_NAME_SUFFIXES.iter().any(|suf| lower.ends_with(suf))
}

fn normalize_mount_prefix(raw: &str) -> Result<String, ProxyError> {
    let valid = validate_slash_path(
        raw,
        true,
        "static_dir prefix must start with '/'",
        "static_dir prefix contains invalid characters",
    )?;
    if valid.contains("..") || contains_ascii_ci_token(valid, FORBIDDEN_ENCODED_TOKENS) {
        return Err(ProxyError::Config(
            "static_dir prefix contains forbidden path tokens",
        ));
    }
    let trimmed = valid.trim_end_matches('/');
    Ok(if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    })
}

fn try_canonicalize_dir(dir: &Path) -> Option<PathBuf> {
    let canon = fs::canonicalize(dir).ok()?;
    if canon.is_dir() {
        Some(canon)
    } else {
        None
    }
}

fn extract_relative_path<'a>(prefix: &str, req_path: &'a str) -> Option<&'a str> {
    if prefix == "/" {
        return req_path.strip_prefix('/');
    }
    let tail = req_path.strip_prefix(prefix)?;
    if tail.is_empty() {
        Some("")
    } else {
        tail.strip_prefix('/')
    }
}

fn has_forbidden_raw_bytes(path: &str) -> bool {
    path.bytes()
        .any(|b| b == 0 || b < 0x20 || b == 0x7f || b == b'\\')
}

fn contains_ascii_ci_token(haystack: &str, tokens: &[&str]) -> bool {
    let bytes = haystack.as_bytes();
    for tok in tokens {
        let tbytes = tok.as_bytes();
        if bytes.len() < tbytes.len() {
            continue;
        }
        if bytes
            .windows(tbytes.len())
            .any(|w| w.eq_ignore_ascii_case(tbytes))
        {
            return true;
        }
    }
    false
}

fn has_blocked_relative_component(canon: &Path, canon_root: &Path) -> bool {
    let Ok(rel) = canon.strip_prefix(canon_root) else {
        return true;
    };
    for comp in rel.components() {
        match comp {
            Component::Normal(os) => {
                let Some(name) = os.to_str() else {
                    return true;
                };
                if is_blocked_name(name) {
                    return true;
                }
            }
            _ => return true,
        }
    }
    false
}
