//! securex-core: inspect a git repo WITHOUT checking it out. Port of safeclone.py.
//!
//! The scan does a bare, depth-1, no-checkout fetch into a temp dir and only *reads* blobs as bytes:
//! no worktree, so no hook/filter/submodule ever runs.

use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use rules::{contextual, demote_comment, locate, locate_str, npm_script_sev, special, symlink_finding, CONTENT_RULES, PATH_RULES};
use std::sync::{LazyLock, OnceLock};

pub mod inventory;
pub mod repos;
pub mod rules;
pub mod watch;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Serialize, Deserialize)]
pub enum Sev {
    Low,
    Med,
    High,
    Crit,
}

impl Sev {
    pub fn label(self) -> &'static str {
        match self {
            Sev::Low => "LOW",
            Sev::Med => "MED",
            Sev::High => "HIGH",
            Sev::Crit => "CRIT",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub sev: Sev,
    /// Stable id of the rule that fired; the UI explains each id in plain language.
    #[serde(default)]
    pub rule: String,
    pub why: String,
    pub path: String,
    /// Where in the file the first match is (1-based line) and what the line says.
    #[serde(default)]
    pub line: Option<u32>,
    #[serde(default)]
    pub snippet: Option<String>,
    /// How many times it matches in the file.
    #[serde(default)]
    pub count: u32,
}

fn finding(rule: &str, sev: Sev, why: impl Into<String>, path: &str) -> Finding {
    Finding { sev, rule: rule.into(), why: why.into(), path: path.into(), line: None, snippet: None, count: 1 }
}

impl Finding {
    fn at(mut self, line: Option<u32>, snippet: Option<String>, count: u32) -> Finding {
        self.line = line;
        self.snippet = snippet;
        self.count = count.max(1);
        self
    }
}

const MAX_BLOB: usize = 256 * 1024;

static SKIP_EXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(png|jpe?g|gif|webp|ico|svg|mp[34]|mov|woff2?|ttf|otf|pdf|lock)$").unwrap()
});
static BAD_COMPONENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(\.git|git~\d)([ .:].*)?$").unwrap());
static SUBMODULE_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"url\s*=\s*(\S+)").unwrap());
static BAD_SUBMODULE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(ext::|file:|-|/|\.)").unwrap());
const MAGIC: [&[u8]; 4] = [b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"];

// ---------- locating git, data dir ----------

pub fn data_dir() -> PathBuf {
    let home = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default();
    PathBuf::from(home).join(".secure-x")
}

/// The real git, skipping our own shim dir so scans never recurse into the shim.
pub fn real_git() -> PathBuf {
    static G: OnceLock<PathBuf> = OnceLock::new();
    G.get_or_init(|| {
        if let Some(p) = std::env::var_os("SECUREX_GIT") {
            return p.into();
        }
        let shim_dir = data_dir().join("bin").canonicalize().ok();
        let name = format!("git{}", std::env::consts::EXE_SUFFIX);
        let path = std::env::var_os("PATH").unwrap_or_default();
        std::env::split_paths(&path)
            .map(|d| d.join(&name))
            .find(|c| c.is_file() && c.parent().and_then(|p| p.canonicalize().ok()) != shim_dir)
            .unwrap_or_else(|| "git".into())
    })
    .clone()
}

/// Flags for every git call we make: no ext:: transport, no hooks, no fsmonitor, symlinks as plain files.
pub fn safe_args() -> Vec<String> {
    let hooks = if cfg!(windows) { "NUL" } else { "/dev/null" };
    [
        "protocol.ext.allow=never".to_string(),
        format!("core.hooksPath={hooks}"),
        "core.fsmonitor=false".into(),
        "core.symlinks=false".into(),
        "transfer.fsckObjects=true".into(),
    ]
    .into_iter()
    .flat_map(|c| ["-c".to_string(), c])
    .collect()
}

fn git_in(repo: &Path) -> Command {
    let mut c = Command::new(real_git());
    c.arg("-C").arg(repo).env("GIT_NO_LAZY_FETCH", "1").env("GIT_TERMINAL_PROMPT", "0");
    c
}

// ---------- scan ----------

pub fn scan(url: &str) -> Result<Vec<Finding>, String> {
    let e = |x: std::io::Error| x.to_string();
    let tmp = tempfile::tempdir().map_err(e)?;
    let repo = tmp.path().join("r");
    let out = Command::new(real_git())
        .args(safe_args())
        .args(["clone", "--bare", "--depth=1", "--no-tags"])
        .arg(format!("--filter=blob:limit={MAX_BLOB}"))
        .args(["--", url])
        .arg(&repo)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .output()
        .map_err(e)?;
    if !out.status.success() {
        return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
    }

    let ls = git_in(&repo).args(["ls-tree", "-r", "-z", "HEAD"]).output().map_err(e)?;
    if !ls.status.success() {
        return Err("empty repository or unreadable HEAD: nothing was scanned".into());
    }
    let tree = String::from_utf8_lossy(&ls.stdout);
    let mut entries: Vec<(&str, &str, &str, &str)> = vec![]; // mode, type, oid, path
    for rec in tree.split('\0').filter(|r| !r.is_empty()) {
        let Some((meta, path)) = rec.split_once('\t') else { continue };
        let m: Vec<&str> = meta.split_whitespace().collect();
        if m.len() == 3 {
            entries.push((m[0], m[1], m[2], path));
        }
    }

    // One cat-file process for all blobs. ponytail: whole batch held in RAM; stream if huge text-heavy repos matter.
    let mut want: Vec<&str> = vec![];
    for (_, typ, oid, path) in &entries {
        if *typ == "blob" && !SKIP_EXT.is_match(path) && !want.contains(oid) {
            want.push(oid);
        }
    }
    let mut child = git_in(&repo)
        .args(["cat-file", "--batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(e)?;
    let mut stdin = child.stdin.take().unwrap();
    let input: String = want.iter().map(|o| format!("{o}\n")).collect();
    let writer = std::thread::spawn(move || {
        let _ = stdin.write_all(input.as_bytes());
    });
    let out = child.wait_with_output().map_err(e)?.stdout;
    let _ = writer.join();

    let mut blobs: HashMap<&str, &[u8]> = HashMap::new();
    let mut pos = 0;
    for oid in &want {
        let Some(nl) = out[pos..].iter().position(|&b| b == b'\n') else { break };
        let hdr = String::from_utf8_lossy(&out[pos..pos + nl]).to_string();
        pos += nl + 1;
        let parts: Vec<&str> = hdr.split_whitespace().collect();
        if parts.get(1) == Some(&"missing") || parts.len() < 3 {
            continue;
        }
        let size: usize = parts[2].parse().map_err(|_| "bad cat-file header".to_string())?;
        if pos + size > out.len() {
            break;
        }
        blobs.insert(oid, &out[pos..pos + size]);
        pos += size + 1;
    }

    let mut found: Vec<Finding> = vec![];
    let mut spellings: HashMap<String, BTreeSet<String>> = HashMap::new();
    for (mode, typ, oid, path) in &entries {
        let low = path.to_lowercase();
        let parts: Vec<&str> = path.split('/').collect();
        for i in 0..parts.len() {
            let p = parts[..=i].join("/");
            spellings.entry(p.to_lowercase()).or_default().insert(p);
        }
        for c in &parts {
            if *c == ".." || BAD_COMPONENT.is_match(&c.to_lowercase()) {
                found.push(finding("path-traversal", Sev::Crit, "path traversal / .git lookalike component", path));
            }
        }
        if path.contains('\\') {
            found.push(finding("path-backslash", Sev::High, "backslash in path (Windows traversal)", path));
        }
        if *typ == "commit" {
            found.push(finding("submodule", Sev::Low, "submodule (not fetched by safe clone)", path));
            continue;
        }
        for r in PATH_RULES.iter() {
            if r.rx.is_match(&low) {
                found.push(finding(r.id, contextual(r.id, r.sev, path), r.why, path));
            }
        }
        let Some(data) = blobs.get(oid) else {
            if !SKIP_EXT.is_match(path) {
                found.push(finding("large-file", Sev::Low, format!("large file >{}KB, not inspected", MAX_BLOB / 1024), path));
            }
            continue;
        };
        if *mode == "120000" {
            let tgt = String::from_utf8_lossy(data).to_string();
            if low.ends_with(".gitmodules") {
                found.push(finding("symlink-escape", Sev::Crit, format!("symlink -> {tgt}"), path));
            } else if let Some((sev, rule)) = symlink_finding(path, &tgt) {
                found.push(finding(rule, sev, format!("symlink -> {tgt}"), path));
            }
            continue;
        }
        let (vend, test) = (rules::is_vendored(&low), rules::is_test(&low));
        if MAGIC.iter().any(|m| data.starts_with(m)) {
            found.push(finding("binary-executable", if vend || test { Sev::Low } else { Sev::Med }, "compiled executable binary", path));
        }
        if data[..data.len().min(8000)].contains(&0) {
            continue;
        }
        let text = String::from_utf8_lossy(data);
        let (mut cred, mut webhook) = (false, None);
        for r in CONTENT_RULES.iter() {
            // flag emoji are built from tag characters; look for tag characters that are not part of one
            let hay: std::borrow::Cow<str> =
                if r.id == "invisible-tags" { rules::FLAG_SEQ.replace_all(&text, "") } else { std::borrow::Cow::Borrowed(&*text) };
            if let Some((line, snip, n)) = locate(&hay, &r.rx) {
                cred |= r.id == "credentials";
                if r.id == "webhook" {
                    webhook = Some(found.len());
                }
                let sev = demote_comment(r.id, contextual(r.id, r.sev, path), &snip);
                found.push(finding(r.id, sev, r.why, path).at(Some(line), Some(snip), n));
            }
        }
        // a chat webhook alone is common; a webhook in a file that also reads credential files is the exfil pattern
        if let (true, Some(i)) = (cred, webhook) {
            if found[i].sev == Sev::Med {
                found[i].sev = Sev::High;
                found[i].why = "sends data to a chat webhook and reads credential files".into();
            }
        }
        for sp in special(&low, &text) {
            let (line, snip) = sp.at.and_then(|n| locate_str(&text, n)).map_or((None, None), |(l, s)| (Some(l), Some(s)));
            found.push(finding(sp.id, sp.sev, sp.why, path).at(line, snip, 1));
        }
        match low.rsplit('/').next().unwrap_or("") {
            "package.json" => {
                let v: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
                let scripts = v.get("scripts").and_then(|s| s.as_object());
                for k in ["preinstall", "install", "postinstall", "prepare"] {
                    if let Some(cmd) = scripts.and_then(|s| s.get(k)).and_then(|c| c.as_str()) {
                        let sev = if vend || test || k == "prepare" { Sev::Low } else { npm_script_sev(cmd) };
                        let short: String = cmd.chars().take(60).collect();
                        let (line, snip) = locate_str(&text, &format!("\"{k}\"")).map_or((None, None), |(l, s)| (Some(l), Some(s)));
                        found.push(finding("npm-install-script", sev, format!("npm {k} script runs on install: {short}"), path).at(line, snip, 1));
                    }
                }
            }
            "setup.py" if text.contains("cmdclass") => {
                let (line, snip) = locate_str(&text, "cmdclass").map_or((None, None), |(l, s)| (Some(l), Some(s)));
                found.push(finding("setup-py", if vend || test { Sev::Low } else { Sev::Med }, "setup.py custom install command", path).at(line, snip, 1));
            }
            ".gitmodules" => {
                for c in SUBMODULE_URL.captures_iter(&text) {
                    let u = &c[1];
                    if BAD_SUBMODULE.is_match(u) {
                        found.push(finding("submodule-url", Sev::High, format!("dangerous submodule URL: {u}"), path));
                    } else if u.starts_with("http://") {
                        found.push(finding("submodule-url", Sev::Med, format!("unencrypted submodule URL: {u}"), path));
                    }
                }
            }
            _ => {}
        }
    }
    for names in spellings.values().filter(|n| n.len() > 1) {
        let joined = names.iter().cloned().collect::<Vec<_>>().join(" vs ");
        found.push(finding("case-collision", Sev::High, "case-colliding paths (macOS/Windows checkout attack)", &joined));
    }
    Ok(found)
}

// ---------- reporting + history ----------

pub fn top(found: &[Finding]) -> Option<Sev> {
    found.iter().map(|f| f.sev).max()
}

pub fn verdict(top: Option<Sev>) -> &'static str {
    match top {
        None => "no findings",
        Some(Sev::Low) => "low risk",
        Some(Sev::Med) => "review before opening",
        Some(Sev::High) => "SUSPICIOUS",
        Some(Sev::Crit) => "DANGEROUS",
    }
}

pub fn report(found: &[Finding]) -> String {
    let mut groups: BTreeMap<(std::cmp::Reverse<Sev>, &str), Vec<&str>> = BTreeMap::new();
    for f in found {
        groups.entry((std::cmp::Reverse(f.sev), &f.why)).or_default().push(&f.path);
    }
    let mut s = String::new();
    for ((sev, why), paths) in &groups {
        let more = if paths.len() > 3 { format!(" (+{} more)", paths.len() - 3) } else { String::new() };
        s += &format!("[{:4}] {why}\n         {}{more}\n", sev.0.label(), paths[..paths.len().min(3)].join(", "));
    }
    s + &format!("verdict: {}\n", verdict(top(found)))
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub ts: u64,
    pub url: String,
    pub verdict: String,
    pub action: String, // allowed | blocked | forced | scan-failed
    pub top: Vec<String>,
}

pub fn log_entry(e: &Entry) {
    log_entry_in(&data_dir(), e)
}

pub fn log_entry_in(dir: &Path, e: &Entry) {
    let _ = std::fs::create_dir_all(dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join("history.jsonl")) {
        let _ = writeln!(f, "{}", serde_json::to_string(e).unwrap());
    }
}

pub fn read_history(n: usize) -> Vec<Entry> {
    let text = std::fs::read_to_string(data_dir().join("history.jsonl")).unwrap_or_default();
    let all: Vec<Entry> = text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect();
    all[all.len().saturating_sub(n)..].to_vec()
}

pub fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}
