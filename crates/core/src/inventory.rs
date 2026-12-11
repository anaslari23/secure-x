//! Inventory of what's installed (brew, casks, npm -g, pip, cargo, macOS apps) plus what each asks for.
//! `tick()` diffs against the last snapshot and alerts on NEW installs that carry a MED+ note.
//! Notes are heuristics, not verdicts: ad-hoc signing and risky entitlements are common in dev tools.

use crate::{log_entry_in, now, Entry, Sev};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashSet;
use std::path::Path;
use std::process::Command;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Note {
    pub sev: Sev,
    pub msg: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Item {
    pub kind: String, // brew | cask | npm | pip | cargo | app
    pub name: String,
    pub version: String,
    pub notes: Vec<Note>,
}

impl Item {
    pub fn worst(&self) -> Option<Sev> {
        self.notes.iter().map(|n| n.sev).max()
    }
}

fn item(kind: &str, name: &str, version: &str) -> Item {
    Item { kind: kind.into(), name: name.into(), version: version.into(), notes: vec![] }
}

/// (success, stdout, stderr). A launchd-started app has a minimal PATH, so add the usual tool dirs.
fn run_all(cmd: &str, args: &[&str]) -> Option<(bool, String, String)> {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default();
    let mut dirs: Vec<std::path::PathBuf> =
        ["/opt/homebrew/bin", "/opt/homebrew/opt/rustup/bin", "/usr/local/bin"].iter().map(Into::into).collect();
    dirs.push(Path::new(&home).join(".cargo/bin"));
    dirs.extend(std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default()));
    let o = Command::new(cmd).args(args).env("PATH", std::env::join_paths(dirs).ok()?).output().ok()?;
    Some((o.status.success(), String::from_utf8_lossy(&o.stdout).into(), String::from_utf8_lossy(&o.stderr).into()))
}

fn run(cmd: &str, args: &[&str]) -> Option<String> {
    run_all(cmd, args).map(|r| r.1).filter(|s| !s.trim().is_empty())
}

// ---------- package managers ----------

fn brew(out: &mut Vec<Item>) {
    for (kind, flag) in [("brew", "--formula"), ("cask", "--cask")] {
        for line in run("brew", &["list", flag, "--versions"]).unwrap_or_default().lines() {
            let mut w = line.split_whitespace();
            if let (Some(n), Some(v)) = (w.next(), w.last()) {
                out.push(item(kind, n, v));
            }
        }
    }
}

fn npm(out: &mut Vec<Item>) {
    let npm = if cfg!(windows) { "npm.cmd" } else { "npm" };
    let Some(j) = run(npm, &["ls", "-g", "--depth=0", "--json"]).and_then(|t| serde_json::from_str::<Value>(&t).ok()) else { return };
    let root = run(npm, &["root", "-g"]).map(|s| s.trim().to_string()).unwrap_or_default();
    for (name, v) in j["dependencies"].as_object().into_iter().flatten() {
        let mut it = item("npm", name, v["version"].as_str().unwrap_or("?"));
        let pj = std::fs::read_to_string(Path::new(&root).join(name).join("package.json")).ok();
        if let Some(scripts) = pj.and_then(|t| serde_json::from_str::<Value>(&t).ok()).and_then(|p| p.get("scripts").cloned()) {
            for k in ["preinstall", "install", "postinstall"] {
                if scripts.get(k).is_some() {
                    it.notes.push(Note { sev: Sev::Med, msg: format!("has {k} script (ran at install)") });
                }
            }
        }
        out.push(it);
    }
}

fn pip(out: &mut Vec<Item>) {
    let pip = if cfg!(windows) { "pip" } else { "pip3" };
    let Some(Value::Array(a)) = run(pip, &["list", "--format=json"]).and_then(|t| serde_json::from_str(&t).ok()) else { return };
    out.extend(a.iter().map(|p| item("pip", p["name"].as_str().unwrap_or("?"), p["version"].as_str().unwrap_or("?"))));
}

fn cargo(out: &mut Vec<Item>) {
    for line in run("cargo", &["install", "--list"]).unwrap_or_default().lines() {
        if !line.starts_with(' ') {
            let mut w = line.trim_end_matches(':').split_whitespace();
            if let (Some(n), Some(v)) = (w.next(), w.next()) {
                out.push(item("cargo", n, v.trim_start_matches('v')));
            }
        }
    }
}

// ---------- macOS apps ----------

#[cfg(target_os = "macos")]
const RISKY_ENTITLEMENTS: &[(&str, &str)] = &[
    ("com.apple.security.cs.disable-library-validation", "can load unsigned libraries (disable-library-validation)"),
    ("com.apple.security.cs.allow-dyld-environment-variables", "honors DYLD_* env injection"),
    ("com.apple.security.get-task-allow", "debuggable by other processes (get-task-allow)"),
];

#[cfg(target_os = "macos")]
fn usage_names(plist: &Value) -> Vec<String> {
    let mut v: Vec<String> = plist
        .as_object()
        .into_iter()
        .flat_map(|o| o.keys())
        .filter_map(|k| k.strip_prefix("NS")?.strip_suffix("UsageDescription").map(String::from))
        .collect();
    v.sort();
    v
}

#[cfg(target_os = "macos")]
fn analyze_app(p: &Path) -> Item {
    let name = p.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let plist_path = p.join("Contents/Info.plist");
    let plist: Value = run("plutil", &["-convert", "json", "-o", "-", &plist_path.to_string_lossy()])
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    let mut it = item("app", &name, plist["CFBundleShortVersionString"].as_str().unwrap_or("?"));
    let path = p.to_string_lossy();
    let (_, so, se) = run_all("codesign", &["-dv", "--verbose=2", &path]).unwrap_or_default();
    let sig = format!("{so}{se}");
    if sig.contains("Authority=Software Signing") || sig.contains("Authority=Apple Mac OS Application Signing") {
        return it; // Apple's own, or App Store reviewed + sandboxed
    }
    let mut note = |sev, msg: &str| it.notes.push(Note { sev, msg: msg.into() });
    let mut unverified = true;
    if sig.contains("not signed at all") {
        note(Sev::High, "unsigned app");
    } else if sig.contains("Signature=adhoc") {
        note(Sev::Med, "ad-hoc signed (no developer identity)");
    } else if run_all("spctl", &["-a", "-vv", &path]).is_some_and(|(_, o, e)| format!("{o}{e}").contains("rejected")) {
        note(Sev::Med, "Gatekeeper rejects it (signed but not notarized)");
    } else {
        unverified = false;
    }
    let ents = run_all("codesign", &["-d", "--entitlements", ":-", &path]).map(|r| r.1).unwrap_or_default();
    for (key, msg) in RISKY_ENTITLEMENTS {
        if ents.contains(key) {
            note(Sev::Med, msg);
        }
    }
    // Mainstream apps (Electron etc.) ask for lots; that alone is only informational.
    // The signal is an *unverified* app asking for camera/mic/screen.
    let asks = usage_names(&plist);
    if !asks.is_empty() {
        note(Sev::Low, &format!("asks for: {}", asks.join(", ")));
    }
    if unverified && asks.iter().any(|a| ["Camera", "Microphone", "AudioCapture", "ScreenCapture"].contains(&a.as_str())) {
        note(Sev::High, "unverified app requests camera/mic/screen access");
    }
    it
}

#[cfg(target_os = "macos")]
fn apps(out: &mut Vec<Item>) {
    let home = std::env::var_os("HOME").unwrap_or_default();
    let mut paths = vec![];
    for dir in [Path::new("/Applications").to_path_buf(), Path::new(&home).join("Applications")] {
        for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
            if e.path().extension().is_some_and(|x| x == "app") {
                paths.push(e.path());
            }
        }
    }
    // ~3 subprocesses per app: analyze in parallel
    let found: Vec<Item> = std::thread::scope(|s| {
        let hs: Vec<_> = paths.chunks(8).map(|c| s.spawn(move || c.iter().map(|p| analyze_app(p)).collect::<Vec<_>>())).collect();
        hs.into_iter().flat_map(|h| h.join().unwrap_or_default()).collect()
    });
    out.extend(found);
}

// ---------- public API ----------

pub fn collect() -> Vec<Item> {
    let mut v = vec![];
    brew(&mut v);
    npm(&mut v);
    pip(&mut v);
    cargo(&mut v);
    #[cfg(target_os = "macos")]
    apps(&mut v);
    v.sort_by(|a, b| (&a.kind, &a.name).cmp(&(&b.kind, &b.name)));
    v
}

/// Items present in `now` but not in `prev` (by kind+name), as alert entries when MED+.
pub fn new_alerts(prev: &[Item], now_items: &[Item]) -> Vec<Entry> {
    let known: HashSet<(&str, &str)> = prev.iter().map(|i| (i.kind.as_str(), i.name.as_str())).collect();
    now_items
        .iter()
        .filter(|i| !known.contains(&(i.kind.as_str(), i.name.as_str())) && i.worst() >= Some(Sev::Med))
        .map(|i| Entry {
            ts: now(),
            url: format!("{}: {} {}", i.kind, i.name, i.version),
            verdict: format!("new install: {}", i.notes.iter().find(|n| Some(n.sev) == i.worst()).map(|n| n.msg.as_str()).unwrap_or("")),
            action: "watch-install".into(),
            top: i.notes.iter().map(|n| format!("{} {}", n.sev.label(), n.msg)).take(3).collect(),
        })
        .collect()
}

/// Snapshot, diff against the previous snapshot, log alerts. First call is a silent baseline.
pub fn tick(data: &Path) -> Vec<Entry> {
    let items = collect();
    let f = data.join("inventory.json");
    let prev: Option<Vec<Item>> = std::fs::read_to_string(&f).ok().and_then(|t| serde_json::from_str(&t).ok());
    let _ = std::fs::create_dir_all(data);
    let _ = std::fs::write(&f, serde_json::to_string(&items).unwrap());
    let out = prev.map(|p| new_alerts(&p, &items)).unwrap_or_default();
    for e in &out {
        log_entry_in(data, e);
    }
    out
}

pub fn render_html(items: &[Item]) -> String {
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    let mut sorted: Vec<&Item> = items.iter().collect();
    sorted.sort_by_key(|i| (std::cmp::Reverse(i.worst()), i.kind.clone(), i.name.clone()));
    let mut h = String::from(
        "<!doctype html><meta charset=utf-8><title>securex inventory</title><style>body{font:14px system-ui;margin:2em}\
         table{border-collapse:collapse}td,th{padding:4px 10px;border-bottom:1px solid #8884;text-align:left}\
         .HIGH,.CRIT{color:#d33;font-weight:600}.MED{color:#c80}.LOW{color:#888}</style>",
    );
    h += &format!("<h2>securex inventory — {} items</h2><table><tr><th>kind<th>name<th>version<th>notes", items.len());
    for i in sorted {
        let notes: String = i.notes.iter().map(|n| format!("<div class={}>{} {}</div>", n.sev.label(), n.sev.label(), esc(&n.msg))).collect();
        h += &format!("<tr><td>{}<td>{}<td>{}<td>{notes}", i.kind, esc(&i.name), esc(&i.version));
    }
    h
}
