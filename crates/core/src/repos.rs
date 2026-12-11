//! GitHub repos on disk and what each one can do: scan results grouped by what they touch.
//! "Accessing" here means what the repo's own files would run, steer or reach if you open/install it,
//! judged from the committed files (same scan as `git clone`), not from live process monitoring.

use crate::watch::{find_repos, Cfg};
use crate::{log_entry_in, real_git, safe_args, scan, top, verdict, Entry, Finding, Sev};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub sev: Sev,
    pub why: String,
    pub path: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Group {
    pub title: String,
    pub items: Vec<Item>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RepoInfo {
    pub path: String,
    pub name: String,
    pub github: String, // owner/repo
    #[serde(default)]
    pub head: String, // commit scanned; unchanged HEAD = reuse the result
    pub verdict: String,
    pub top: Option<Sev>,
    pub groups: Vec<Group>,
    pub error: Option<String>,
    pub ts: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Snapshot {
    pub roots: Vec<String>,
    pub repos: Vec<RepoInfo>,
    #[serde(default)]
    pub hidden: usize, // your own repos, skipped (see owners.txt)
    pub ts: u64,
}

const GROUPS: [&str; 5] = ["Runs automatically", "AI agent access", "Network and credentials", "Clone-time tricks", "Other"];

/// Which bucket a finding belongs to, from its description.
pub fn category(why: &str) -> &'static str {
    let w = why.to_lowercase();
    let has = |ks: &[&str]| ks.iter().any(|k| w.contains(k));
    if has(&["claude", "mcp", "ai-agent", "prompt-injection", "hidden/bidi"]) {
        GROUPS[1]
    } else if has(&["credential", "webhook", "piped to shell", "reverse-shell", "powershell", "eval of decoded", "base64"]) {
        GROUPS[2]
    } else if has(&["vs code", "direnv", "devcontainer", "script runs on install", "install command", "git-hook", "auto-imported", "package-manager config", "executable", "binary"]) {
        GROUPS[0]
    } else if has(&["symlink", "traversal", "case-colliding", "submodule", "backslash"]) {
        GROUPS[3]
    } else {
        GROUPS[4]
    }
}

fn group(findings: Vec<Finding>) -> Vec<Group> {
    GROUPS
        .iter()
        .filter_map(|title| {
            let mut items: Vec<Item> = findings
                .iter()
                .filter(|f| category(&f.why) == *title)
                .map(|f| Item { sev: f.sev, why: f.why.clone(), path: f.path.clone() })
                .collect();
            items.sort_by(|a, b| b.sev.cmp(&a.sev).then(a.path.cmp(&b.path)));
            (!items.is_empty()).then(|| Group { title: title.to_string(), items })
        })
        .collect()
}

static GITHUB: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"github\.com[:/]+([^/\s]+)/([^/\s]+?)(?:\.git)?/?$").unwrap());

pub fn github_slug(url: &str) -> Option<String> {
    GITHUB.captures(url.trim()).map(|c| format!("{}/{}", &c[1], &c[2]))
}

fn remote_url(path: &str) -> Option<String> {
    let o = Command::new(real_git()).args(safe_args()).args(["-C", path, "config", "--get", "remote.origin.url"]).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

fn head_of(path: &str) -> String {
    Command::new(real_git())
        .args(safe_args())
        .args(["-C", path, "rev-parse", "HEAD"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

fn build(path: &str, slug: &str, head: String, result: Result<Vec<Finding>, String>) -> RepoInfo {
    let name = Path::new(path).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let (found, error) = match result {
        Ok(f) => (f, None),
        Err(e) => (vec![], Some(e)),
    };
    let t = top(&found);
    RepoInfo {
        path: path.into(),
        name,
        github: slug.into(),
        head,
        verdict: if error.is_some() { "not scanned".into() } else { verdict(t).into() },
        top: t,
        groups: group(found),
        error,
        ts: crate::now(),
    }
}

fn inspect(path: &str, slug: &str, head: String) -> RepoInfo {
    let url = if cfg!(windows) { format!("file:///{}", path.replace('\\', "/")) } else { format!("file://{path}") };
    build(path, slug, head, scan(&url))
}

/// Scan any repo URL before cloning it (the window's Scan button). Nothing is stored or checked out.
pub fn scan_url(url: &str) -> RepoInfo {
    let url = url.trim();
    if url.is_empty() || url.starts_with('-') {
        return build(url, url, String::new(), Err("enter a repository URL, e.g. https://github.com/owner/repo".into()));
    }
    build(url, url, String::new(), scan(url))
}

fn scan_or_reuse(prev: &[RepoInfo], path: &str, slug: &str) -> RepoInfo {
    let head = head_of(path);
    match prev.iter().find(|r| r.path == path && !head.is_empty() && r.head == head && r.error.is_none()) {
        Some(r) => RepoInfo { github: slug.into(), ..r.clone() },
        None => inspect(path, slug, head),
    }
}

/// GitHub accounts whose repos are "yours" and skipped: `<data>/owners.txt`, one login per line.
fn owners(data: &Path) -> Vec<String> {
    std::fs::read_to_string(data.join("owners.txt"))
        .unwrap_or_default()
        .lines()
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

/// Serializes refreshes (window click + background poll) so each change is alerted exactly once.
static REFRESH: Mutex<()> = Mutex::new(());

/// Alerts for repos whose commit changed and whose new commit adds HIGH/CRIT findings that weren't there before.
/// A repo with no earlier scan at a known commit is a baseline, never an alert.
fn changes(prev: &[RepoInfo], now: &[RepoInfo]) -> Vec<Entry> {
    let mut out = vec![];
    for r in now {
        let Some(p) = prev.iter().find(|p| p.path == r.path) else { continue };
        if p.head.is_empty() || p.head == r.head || p.error.is_some() || r.error.is_some() {
            continue;
        }
        let old: HashSet<(&str, &str)> = p.groups.iter().flat_map(|g| &g.items).map(|i| (i.why.as_str(), i.path.as_str())).collect();
        let new: Vec<&Item> = r
            .groups
            .iter()
            .flat_map(|g| &g.items)
            .filter(|i| i.sev >= Sev::High && !old.contains(&(i.why.as_str(), i.path.as_str())))
            .collect();
        if !new.is_empty() {
            out.push(Entry {
                ts: crate::now(),
                url: r.github.clone(),
                verdict: format!("updated: {} new high-risk item(s)", new.len()),
                action: "watch-update".into(),
                top: new.iter().take(3).map(|i| format!("{} ({})", i.why, i.path)).collect(),
            });
        }
    }
    out
}

pub fn cached(data: &Path) -> Snapshot {
    std::fs::read_to_string(data.join("repos.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

/// Find GitHub repos under the watched roots and (re)scan them, 4 at a time. Saves the snapshot.
pub fn refresh(cfg: &Cfg) -> Snapshot {
    let _lock = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
    let prev = cached(&cfg.data).repos;
    let mine = owners(&cfg.data);
    let all: Vec<(String, String)> = find_repos(&cfg.roots)
        .into_iter()
        .filter_map(|p| remote_url(&p).and_then(|u| github_slug(&u)).map(|s| (p, s)))
        .collect();
    let is_mine = |slug: &str| slug.split('/').next().is_some_and(|o| mine.contains(&o.to_lowercase()));
    let hidden = all.iter().filter(|(_, s)| is_mine(s)).count();
    let targets: Vec<(String, String)> = all.into_iter().filter(|(_, s)| !is_mine(s)).collect();
    let per = targets.len().div_ceil(4).max(1);
    let prev = &prev;
    let mut repos: Vec<RepoInfo> = std::thread::scope(|s| {
        let hs: Vec<_> = targets.chunks(per).map(|c| s.spawn(move || c.iter().map(|(p, s)| scan_or_reuse(&prev, p, s)).collect::<Vec<_>>())).collect();
        hs.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    for e in changes(&prev, &repos) {
        log_entry_in(&cfg.data, &e);
    }
    repos.sort_by(|a, b| b.top.cmp(&a.top).then(a.github.to_lowercase().cmp(&b.github.to_lowercase())));
    let snap = Snapshot { roots: cfg.roots.iter().map(|r| r.to_string_lossy().into_owned()).collect(), repos, hidden, ts: crate::now() };
    let _ = std::fs::create_dir_all(&cfg.data);
    let _ = std::fs::write(cfg.data.join("repos.json"), serde_json::to_string(&snap).unwrap());
    snap
}
