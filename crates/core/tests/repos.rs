#![cfg(unix)]
use securex_core::repos::{category, github_slug, refresh};
use securex_core::watch::Cfg;
use std::process::Command;

fn git(dir: &std::path::Path, args: &[&str]) {
    assert!(Command::new("git").args(["-C", dir.to_str().unwrap(), "-c", "user.name=t", "-c", "user.email=t@t"]).args(args).status().unwrap().success());
}

fn repo(root: &std::path::Path, name: &str, remote: Option<&str>) {
    let d = root.join(name);
    std::fs::create_dir_all(d.join(".vscode")).unwrap();
    std::fs::write(d.join(".vscode/tasks.json"), r#"{"tasks":[{"runOptions":{"runOn":"folderOpen"}}]}"#).unwrap();
    std::fs::write(d.join("package.json"), r#"{"scripts":{"postinstall":"node x.js"}}"#).unwrap();
    git(&d, &["init", "-q"]);
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-qm", "x"]);
    if let Some(r) = remote {
        git(&d, &["remote", "add", "origin", r]);
    }
}

#[test]
fn slug_parsing() {
    assert_eq!(github_slug("https://github.com/acme/widget.git").as_deref(), Some("acme/widget"));
    assert_eq!(github_slug("git@github.com:acme/widget").as_deref(), Some("acme/widget"));
    assert_eq!(github_slug("https://gitlab.com/acme/widget"), None);
}

#[test]
fn categories() {
    assert_eq!(category("vscode-autorun"), "Runs automatically");
    assert_eq!(category("agent-hooks"), "AI agent access");
    assert_eq!(category("bidi-controls"), "Hidden or disguised content");
    assert_eq!(category("pipe-to-shell"), "Network and credentials");
    assert_eq!(category("symlink-escape"), "Clone-time tricks");
    assert_eq!(category("something-new"), "Other");
}

#[test]
fn lists_only_github_repos_with_grouped_access() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("dev");
    std::fs::create_dir_all(&root).unwrap();
    repo(&root, "widget", Some("https://github.com/acme/widget.git"));
    repo(&root, "gitlab-thing", Some("https://gitlab.com/acme/thing.git"));
    repo(&root, "local-only", None);
    repo(&root, "mine", Some("https://github.com/Me/mine.git"));
    let data = t.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("owners.txt"), "# my accounts\nme\n").unwrap(); // case-insensitive
    let cfg = Cfg { home: t.path().into(), roots: vec![root], data };
    let snap = refresh(&cfg);
    assert_eq!(snap.repos.len(), 1, "{snap:?}");
    assert_eq!(snap.hidden, 1, "own repo should be counted as hidden, not listed");
    let r = &snap.repos[0];
    assert_eq!(r.github, "acme/widget");
    assert_eq!(r.verdict, "SUSPICIOUS");
    let g = r.groups.iter().find(|g| g.title == "Runs automatically").expect("auto-run group");
    assert!(g.items.iter().any(|i| i.why.contains("npm postinstall")) && g.items.iter().any(|i| i.path == ".vscode/tasks.json"));
    assert_eq!(securex_core::repos::cached(&cfg.data).repos.len(), 1);
}

#[test]
fn alerts_when_a_new_commit_adds_risky_files_once() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("dev");
    std::fs::create_dir_all(&root).unwrap();
    let d = root.join("lib");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("README.md"), "hi").unwrap();
    git(&d, &["init", "-q"]);
    git(&d, &["remote", "add", "origin", "https://github.com/acme/lib.git"]);
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-qm", "one"]);
    let cfg = Cfg { home: t.path().into(), roots: vec![root], data: t.path().join("data") };
    let history = || std::fs::read_to_string(cfg.data.join("history.jsonl")).unwrap_or_default();

    refresh(&cfg); // baseline
    assert!(history().is_empty());

    std::fs::write(d.join("notes.txt"), "harmless").unwrap(); // new commit, nothing risky
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-qm", "two"]);
    refresh(&cfg);
    assert!(history().is_empty(), "harmless update must not alert: {}", history());

    std::fs::write(d.join(".mcp.json"), "{}").unwrap(); // new commit adds an MCP server config
    git(&d, &["add", "-A"]);
    git(&d, &["commit", "-qm", "three"]);
    refresh(&cfg);
    let h = history();
    assert!(h.contains("watch-update") && h.contains(".mcp.json") && h.contains("acme/lib"), "{h}");

    refresh(&cfg); // nothing changed since
    assert_eq!(history().lines().count(), 1, "no repeat alert");
}

#[test]
fn scan_url_reports_without_storing_and_rejects_junk() {
    use securex_core::repos::scan_url;
    assert!(scan_url("").error.is_some());
    assert!(scan_url("--upload-pack=evil").error.is_some(), "option-looking input must not reach git");
    let t = tempfile::tempdir().unwrap();
    repo(t.path(), "x", None);
    let r = scan_url(&format!("file://{}", t.path().join("x").display()));
    assert!(r.error.is_none() && r.groups.iter().any(|g| g.title == "Runs automatically"), "{r:?}");
}

#[test]
fn full_scan_reports_progress_and_records_time_and_reviewed_roundtrips() {
    use securex_core::repos::{cached, mark_reviewed, refresh_with, reviewed};
    use std::sync::Mutex;
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("dev");
    std::fs::create_dir_all(&root).unwrap();
    repo(&root, "widget", Some("https://github.com/acme/widget.git"));
    let cfg = Cfg { home: t.path().into(), roots: vec![root], data: t.path().join("data") };

    let seen = Mutex::new(vec![]);
    let q = refresh_with(&cfg, false, &|p| seen.lock().unwrap().push((p.phase, p.done, p.total)));
    assert_eq!(q.full_ts, 0, "a quick scan is not a full scan");
    let f = refresh_with(&cfg, true, &|_| {});
    assert!(f.full_ts > 0 && f.full_ts == cached(&cfg.data).full_ts);
    let seen = seen.lock().unwrap();
    assert_eq!(seen.first().map(|s| s.0), Some(0), "starts with the find phase");
    assert!(seen.iter().any(|s| s.0 == 1 && s.2 == 1), "scan phase reports the total: {seen:?}");

    assert!(reviewed(&cfg.data).is_empty());
    mark_reviewed(&cfg.data, "k1");
    mark_reviewed(&cfg.data, "k1");
    assert_eq!(reviewed(&cfg.data), vec!["k1".to_string()], "idempotent");
}

#[test]
fn the_same_repo_in_two_folders_is_scanned_once_and_shared() {
    use securex_core::repos::refresh_with;
    use std::sync::Mutex;
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("dev");
    std::fs::create_dir_all(&root).unwrap();
    repo(&root, "widget", Some("https://github.com/acme/widget.git"));
    assert!(Command::new("cp").args(["-R", root.join("widget").to_str().unwrap(), root.join("widget-copy").to_str().unwrap()]).status().unwrap().success());
    let cfg = Cfg { home: t.path().into(), roots: vec![root], data: t.path().join("data") };
    let totals = Mutex::new(vec![]);
    let snap = refresh_with(&cfg, false, &|p| totals.lock().unwrap().push(p.total));
    assert_eq!(snap.repos.len(), 2, "both locations are kept: {snap:?}");
    assert!(totals.lock().unwrap().iter().all(|&n| n <= 1), "scanned once, not twice: {:?}", totals.lock().unwrap());
    assert_eq!(snap.repos[0].groups.len(), snap.repos[1].groups.len(), "same findings");
    assert_ne!(snap.repos[0].path, snap.repos[1].path);
}

#[test]
fn hidden_counts_distinct_repos_not_clones() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("dev");
    std::fs::create_dir_all(&root).unwrap();
    repo(&root, "mine-a", Some("https://github.com/me/mine.git"));
    repo(&root, "mine-b", Some("https://github.com/me/mine.git"));
    repo(&root, "other", Some("https://github.com/acme/other.git"));
    let data = t.path().join("data");
    std::fs::create_dir_all(&data).unwrap();
    std::fs::write(data.join("owners.txt"), "me\n").unwrap();
    let snap = refresh(&Cfg { home: t.path().into(), roots: vec![root], data });
    assert_eq!((snap.repos.len(), snap.hidden), (1, 1), "{snap:?}");
}

#[test]
fn cancelling_keeps_the_previous_results() {
    use securex_core::repos::{cancel, cached, refresh_with};
    let t = tempfile::tempdir().unwrap();
    let root = t.path().join("dev");
    std::fs::create_dir_all(&root).unwrap();
    for (n, u) in [("a", "acme/a"), ("b", "acme/b"), ("c", "acme/c")] {
        repo(&root, n, Some(&format!("https://github.com/{u}.git")));
    }
    let cfg = Cfg { home: t.path().into(), roots: vec![root], data: t.path().join("data") };
    let base = refresh(&cfg);
    assert_eq!((base.repos.len(), base.full_ts), (3, 0));
    let out = refresh_with(&cfg, true, &|p| {
        if p.phase == 1 {
            cancel();
        }
    });
    assert_eq!(out.full_ts, 0, "a cancelled full scan must not count as a full scan");
    assert_eq!(cached(&cfg.data).full_ts, 0);
    assert_eq!(cached(&cfg.data).repos.len(), 3, "previous results kept");
    // and the next scan is not affected by the old cancel
    assert!(refresh_with(&cfg, true, &|_| {}).full_ts > 0);
}
