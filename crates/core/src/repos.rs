//! GitHub repos on disk and what each one can do: scan results grouped by what they touch.
//! "Accessing" here means what the repo's own files would run, steer or reach if you open/install it,
//! judged from the committed files (same scan as `git clone`), not from live process monitoring.

use crate::watch::{find_repos, Cfg};
use crate::{log_entry_in, real_git, safe_args, scan, top, verdict, Entry, Finding, Sev};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::process::Command;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{LazyLock, Mutex};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub sev: Sev,
    pub why: String,
    pub path: String,
    /// Rule id (the window explains each in plain language), where in the file, and what the line says.
    #[serde(default)]
    pub rule: String,
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub snippet: Option<String>,
    #[serde(default)]
    pub count: u32,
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
    #[serde(default)]
    pub full_ts: u64, // last full (cache-ignoring) scan
    /// Layout/rules version of the stored results; older results are rescanned, not reused.
    #[serde(default)]
    pub schema: u32,
}

/// Bump when rules change what a scan reports, so cached results from older versions are rescanned.
const SCHEMA: u32 = 3;

const GROUPS: [&str; 6] =
    ["Runs automatically", "AI agent access", "Hidden or disguised content", "Network and credentials", "Clone-time tricks", "Other"];

/// Which bucket a rule belongs to.
pub fn category(rule: &str) -> &'static str {
    match rule {
        "vscode-autorun" | "direnv" | "devcontainer" | "npm-install-script" | "setup-py" | "git-hooks" | "python-autoimport" | "binary-script"
        | "binary-installer" | "binary-executable" => GROUPS[0],
        "agent-hooks" | "agent-config" | "agent-skill" | "agent-instructions" | "mcp-config" | "prompt-injection" => GROUPS[1],
        "invisible-tags" | "bidi-controls" | "base64-blob" | "eval-decoded" | "powershell-enc" | "base64-pipe" => GROUPS[2],
        "pipe-to-shell" | "reverse-shell" | "webhook" | "credentials" => GROUPS[3],
        "symlink-escape" | "path-traversal" | "path-backslash" | "case-collision" | "submodule" | "submodule-url" => GROUPS[4],
        _ => GROUPS[5],
    }
}

fn group(findings: Vec<Finding>) -> Vec<Group> {
    GROUPS
        .iter()
        .filter_map(|title| {
            let mut items: Vec<Item> = findings
                .iter()
                .filter(|f| category(&f.rule) == *title)
                .map(|f| Item { sev: f.sev, why: f.why.clone(), path: f.path.clone(), rule: f.rule.clone(), line: f.line, snippet: f.snippet.clone(), count: f.count })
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

fn scan_or_reuse(prev: &[RepoInfo], path: &str, slug: &str, head: String) -> RepoInfo {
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

/// Set by `cancel()`: a running `refresh_with` stops after the repos already in flight and keeps the old results.
static CANCEL: AtomicBool = AtomicBool::new(false);

pub fn cancel() {
    CANCEL.store(true, Ordering::SeqCst);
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

/// Scan progress for a UI: phase 0 = finding repos, 1 = scanning (done/total, current repo).
#[derive(Clone, Debug, Serialize)]
pub struct Progress {
    pub phase: u8,
    pub done: usize,
    pub total: usize,
    pub current: String,
}

/// Find GitHub repos under the watched roots and (re)scan them, 4 at a time. Saves the snapshot.
pub fn refresh(cfg: &Cfg) -> Snapshot {
    refresh_with(cfg, false, &|_| {})
}

/// `full` ignores the per-commit cache and rescans everything. `on` is called as work progresses
/// (from several threads, hence `Sync`).
pub fn refresh_with(cfg: &Cfg, full: bool, on: &(dyn Fn(Progress) + Sync)) -> Snapshot {
    let _lock = REFRESH.lock().unwrap_or_else(|e| e.into_inner());
    let prev_snap = cached(&cfg.data);
    let prev = prev_snap.repos.clone();
    on(Progress { phase: 0, done: 0, total: 0, current: String::new() });
    let mine = owners(&cfg.data);
    let all: Vec<(String, String)> = find_repos(&cfg.roots)
        .into_iter()
        .filter_map(|p| remote_url(&p).and_then(|u| github_slug(&u)).map(|s| (p, s)))
        .collect();
    let is_mine = |slug: &str| slug.split('/').next().is_some_and(|o| mine.contains(&o.to_lowercase()));
    // distinct repos, not clones: the same repo in three folders is one of yours
    let hidden = all.iter().filter(|(_, s)| is_mine(s)).map(|(_, s)| s.to_lowercase()).collect::<HashSet<_>>().len();
    let targets: Vec<(String, String)> = all.into_iter().filter(|(_, s)| !is_mine(s)).collect();
    CANCEL.store(false, Ordering::SeqCst);

    // The same repo cloned in several folders at the same commit is scanned once and the result shared.
    let heads: Vec<String> = targets.iter().map(|(p, _)| head_of(p)).collect();
    let mut first: HashMap<(String, String), usize> = HashMap::new();
    let mut work: Vec<usize> = vec![];
    for (i, (_, slug)) in targets.iter().enumerate() {
        let key = (slug.clone(), heads[i].clone());
        if heads[i].is_empty() || !first.contains_key(&key) {
            first.entry(key).or_insert(i);
            work.push(i);
        }
    }
    let total = work.len();
    let done = AtomicUsize::new(0);
    let per = total.div_ceil(4).max(1);
    let reuse: &[RepoInfo] = if full || prev_snap.schema != SCHEMA { &[] } else { &prev };
    let scanned: HashMap<usize, RepoInfo> = std::thread::scope(|sc| {
        let (done, on, targets, heads) = (&done, on, &targets, &heads);
        let hs: Vec<_> = work
            .chunks(per)
            .map(|c| {
                sc.spawn(move || {
                    let mut out = vec![];
                    for &i in c {
                        if CANCEL.load(Ordering::SeqCst) {
                            break;
                        }
                        let (p, s) = &targets[i];
                        on(Progress { phase: 1, done: done.load(Ordering::Relaxed), total, current: s.clone() });
                        out.push((i, scan_or_reuse(reuse, p, s, heads[i].clone())));
                        done.fetch_add(1, Ordering::Relaxed);
                    }
                    out
                })
            })
            .collect();
        hs.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    if CANCEL.load(Ordering::SeqCst) {
        return prev_snap; // cancelled: keep what we had, record nothing half-done
    }
    let mut repos: Vec<RepoInfo> = vec![];
    for (i, (p, s)) in targets.iter().enumerate() {
        if let Some(r) = scanned.get(&i) {
            repos.push(r.clone());
        } else if let Some(src) = first.get(&(s.clone(), heads[i].clone())).and_then(|j| scanned.get(j)) {
            let name = Path::new(p).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            repos.push(RepoInfo { path: p.clone(), name, ..src.clone() });
        }
    }
    for e in changes(&prev, &repos) {
        log_entry_in(&cfg.data, &e);
    }
    repos.sort_by(|a, b| b.top.cmp(&a.top).then(a.github.to_lowercase().cmp(&b.github.to_lowercase())));
    let now = crate::now();
    let snap = Snapshot {
        roots: cfg.roots.iter().map(|r| r.to_string_lossy().into_owned()).collect(),
        repos,
        hidden,
        ts: now,
        full_ts: if full { now } else { prev_snap.full_ts },
        schema: SCHEMA,
    };
    let _ = std::fs::create_dir_all(&cfg.data);
    let _ = std::fs::write(cfg.data.join("repos.json"), serde_json::to_string(&snap).unwrap());
    snap
}

/// Findings the user has marked reviewed (opaque keys made by the UI), stored in `<data>/reviewed.json`.
pub fn reviewed(data: &Path) -> Vec<String> {
    std::fs::read_to_string(data.join("reviewed.json")).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default()
}

pub fn mark_reviewed(data: &Path, key: &str) {
    mark_reviewed_many(data, &[key]);
}

/// One read and one write for any number of keys ("mark all reviewed" sets a baseline).
pub fn mark_reviewed_many(data: &Path, keys: &[&str]) {
    let mut v = reviewed(data);
    let mut have: HashSet<String> = v.iter().cloned().collect();
    let before = v.len();
    for k in keys {
        if v.len() < 20_000 && have.insert((*k).to_string()) {
            v.push((*k).to_string());
        }
    }
    if v.len() != before {
        let _ = std::fs::create_dir_all(data);
        let _ = std::fs::write(data.join("reviewed.json"), serde_json::to_string(&v).unwrap());
    }
}

/// Dashboard numbers that don't come from scanning.
#[derive(Clone, Debug, Serialize)]
pub struct Overview {
    pub clones_scanned: usize,
    pub clones_blocked: usize,
    pub guard_on: bool,
    pub owners: Vec<String>,
    pub version: &'static str,
    pub data_dir: String,
}

pub fn overview(cfg: &Cfg) -> Overview {
    let hist = crate::read_history(usize::MAX);
    let shim = |e: &Entry| !e.action.starts_with("watch-");
    Overview {
        clones_scanned: hist.iter().filter(|e| shim(e)).count(),
        clones_blocked: hist.iter().filter(|e| e.action == "blocked").count(),
        guard_on: cfg.data.join(if cfg!(windows) { "bin/git.exe" } else { "bin/git" }).exists(),
        owners: owners(&cfg.data),
        version: env!("CARGO_PKG_VERSION"),
        data_dir: cfg.data.to_string_lossy().into_owned(),
    }
}
