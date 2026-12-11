//! Persistence watcher (port of watchd.py): one `tick()` per poll.
//! Alerts when (1) agent/persistence config files change, (2) a NEW git repo appears under the roots
//! and scans HIGH/CRIT. Alerts are appended to history.jsonl as `Entry` (action `watch-file`/`watch-repo`),
//! so the tray app shows and notifies them through its normal path.

use crate::{log_entry_in, now, scan, top, verdict, Entry, Sev, CONTENT_RULES};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub struct Cfg {
    pub home: PathBuf,
    pub roots: Vec<PathBuf>,
    pub data: PathBuf,
}

impl Cfg {
    /// Roots come from `<data>/roots.txt` (one dir per line), else common dev folders under HOME.
    pub fn from_env() -> Cfg {
        let data = crate::data_dir();
        let home = PathBuf::from(std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default());
        let roots: Vec<PathBuf> = match std::fs::read_to_string(data.join("roots.txt")) {
            Ok(t) => t.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#'))
                .map(|l| l.strip_prefix("~/").map_or_else(|| PathBuf::from(l), |rest| home.join(rest)))
                .collect(),
            Err(_) => ["Downloads", "Desktop", "Documents", "Developer", "Projects"].iter().map(|d| home.join(d)).collect(),
        };
        Cfg { home, roots, data }
    }
}

#[derive(Default, Serialize, Deserialize)]
struct State {
    init: bool,
    #[serde(default)]
    roots: Vec<String>,
    repos: Vec<String>,
    files: HashMap<String, String>,
}

const PRUNE: &[&str] = &["node_modules", ".git", ".venv", "venv", "Library", ".Trash", "__pycache__", "site-packages", ".cache", "target"];
const MAX_DEPTH: usize = 3;
const MAX_TEXT: usize = 100_000;

/// (path regex, regex on ADDED text, severity, why)
static WATCH_RULES: LazyLock<Vec<(Regex, Regex, Sev, &'static str)>> = LazyLock::new(|| {
    use Sev::*;
    [
        (r"\.claude/settings|\.cursor/|\.claude\.json", r#""hooks"|"command""#, High, "agent hook / MCP server command added"),
        (r"LaunchAgents/", r".", High, "LaunchAgent added/changed (persistence)"),
        (r"\.gitconfig$", r"fsmonitor|hooksPath|sshCommand", High, "git config entry that can run commands"),
        (r"authorized_keys$", r"ssh-", High, "SSH key authorized"),
        (r"\.claude/(commands|skills)/", r".", Med, "agent skill/command added or changed"),
    ]
    .iter()
    .map(|(p, c, s, w)| (Regex::new(p).unwrap(), Regex::new(c).unwrap(), *s, *w))
    .collect()
});

/// ~/.claude.json churns constantly; only its MCP server config matters.
fn mcp_only(text: &str) -> String {
    let Ok(j) = serde_json::from_str::<serde_json::Value>(text) else { return String::new() };
    let mut servers = vec![j.get("mcpServers").cloned().unwrap_or_default()];
    if let Some(p) = j.get("projects").and_then(|p| p.as_object()) {
        servers.extend(p.values().map(|v| v.get("mcpServers").cloned().unwrap_or_default()));
    }
    serde_json::to_string_pretty(&servers).unwrap_or_default()
}

fn files_in(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).map(|r| r.flatten().map(|e| e.path()).collect()).unwrap_or_default()
}

/// (path, mcp_only?)
fn watched(home: &Path) -> Vec<(PathBuf, bool)> {
    let mut v: Vec<(PathBuf, bool)> = [
        ".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json", ".zshrc", ".zshenv", ".zprofile",
        ".bashrc", ".bash_profile", ".gitconfig", ".ssh/authorized_keys", ".ssh/config",
    ]
    .iter()
    .map(|r| (home.join(r), false))
    .collect();
    v.push((home.join(".claude.json"), true));
    v.extend(files_in(&home.join("Library/LaunchAgents")).into_iter().map(|p| (p, false)));
    v.extend(files_in(&home.join(".claude/commands")).into_iter().filter(|p| p.extension().is_some_and(|e| e == "md")).map(|p| (p, false)));
    v.extend(files_in(&home.join(".claude/skills")).into_iter().map(|d| (d.join("SKILL.md"), false)));
    v
}

fn check_files(cfg: &Cfg, st: &mut State, first: bool) -> Vec<Entry> {
    let mut out = vec![];
    for (path, mcp) in watched(&cfg.home) {
        let Ok(bytes) = std::fs::read(&path) else { continue };
        let raw = String::from_utf8_lossy(&bytes);
        let new: String = if mcp { mcp_only(&raw) } else { raw.into_owned() }.chars().take(MAX_TEXT).collect();
        let key = path.to_string_lossy().replace('\\', "/");
        let old = st.files.insert(key.clone(), new.clone());
        if first || old.as_ref() == Some(&new) {
            continue;
        }
        // ponytail: set-difference of lines; a pure reorder of existing lines is not an "addition"
        let old = old.unwrap_or_default();
        let old_lines: HashSet<&str> = old.lines().collect();
        let added = new.lines().filter(|l| !old_lines.contains(l)).collect::<Vec<_>>().join("\n");
        let mut hits: Vec<(Sev, &str)> =
            WATCH_RULES.iter().filter(|(p, c, ..)| p.is_match(&key) && c.is_match(&added)).map(|(_, _, s, w)| (*s, *w)).collect();
        hits.extend(CONTENT_RULES.iter().filter(|(rx, ..)| rx.is_match(&added)).map(|(_, s, w)| (*s, *w)));
        if let Some((sev, why)) = hits.into_iter().max_by_key(|h| h.0).filter(|h| h.0 >= Sev::Med) {
            out.push(Entry { ts: now(), url: key, verdict: format!("{} {why}", sev.label()), action: "watch-file".into(), top: vec![] });
        }
    }
    out
}

pub fn find_repos(roots: &[PathBuf]) -> Vec<String> {
    let mut found = vec![];
    for root in roots {
        let mut stack = vec![(root.clone(), 0usize)];
        while let Some((dir, depth)) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let entries: Vec<_> = rd.flatten().collect();
            if entries.iter().any(|e| e.file_name() == ".git") {
                found.push(dir.to_string_lossy().into_owned());
                if depth > 0 {
                    continue; // ponytail: repos nested inside a repo are not watched (a root itself may be a repo)
                }
            }
            if depth < MAX_DEPTH {
                for e in entries {
                    let name = e.file_name();
                    if !PRUNE.iter().any(|p| name == *p) && e.file_type().is_ok_and(|t| t.is_dir()) {
                        stack.push((e.path(), depth + 1));
                    }
                }
            }
        }
    }
    found.sort();
    found
}

fn file_url(path: &str) -> String {
    if cfg!(windows) { format!("file:///{}", path.replace('\\', "/")) } else { format!("file://{path}") }
}

fn check_repos(cfg: &Cfg, st: &mut State, first: bool) -> Vec<Entry> {
    let mut out = vec![];
    for path in find_repos(&cfg.roots) {
        if st.repos.contains(&path) {
            continue;
        }
        if first {
            st.repos.push(path); // baseline: existing repos aren't alerted, only ones that appear later
            continue;
        }
        let Ok(found) = scan(&file_url(&path)) else { continue }; // mid-clone/empty: retry next tick
        st.repos.push(path.clone());
        let t = top(&found);
        if t >= Some(Sev::High) {
            let worst = found.iter().filter(|f| Some(f.sev) == t).take(3).map(|f| format!("{} ({})", f.why, f.path)).collect();
            out.push(Entry { ts: now(), url: path, verdict: verdict(t).into(), action: "watch-repo".into(), top: worst });
        }
    }
    out
}

/// Record `path`'s current content as the known-good baseline (so a deliberate change, e.g. our own
/// login item, doesn't alert). Later tampering with it still alerts.
pub fn accept(cfg: &Cfg, path: &Path) {
    let sf = cfg.data.join("watch-state.json");
    let mut st: State = std::fs::read_to_string(&sf).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    if let Ok(b) = std::fs::read(path) {
        let text: String = String::from_utf8_lossy(&b).chars().take(MAX_TEXT).collect();
        st.files.insert(path.to_string_lossy().replace('\\', "/"), text);
        let _ = std::fs::create_dir_all(&cfg.data);
        let _ = std::fs::write(&sf, serde_json::to_string(&st).unwrap());
    }
}

/// One poll. First ever call only records a silent baseline.
pub fn tick(cfg: &Cfg) -> Vec<Entry> {
    let sf = cfg.data.join("watch-state.json");
    let mut st: State = std::fs::read_to_string(&sf).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    let first = !st.init;
    // New/changed roots: repos that were already there aren't "new", baseline them silently.
    let roots: Vec<String> = cfg.roots.iter().map(|r| r.to_string_lossy().into_owned()).collect();
    let roots_changed = roots != st.roots;
    st.roots = roots;
    let mut out = check_files(cfg, &mut st, first);
    out.extend(check_repos(cfg, &mut st, first || roots_changed));
    st.init = true;
    let _ = std::fs::create_dir_all(&cfg.data);
    let _ = std::fs::write(&sf, serde_json::to_string(&st).unwrap());
    for e in &out {
        log_entry_in(&cfg.data, e);
    }
    out
}
