//! `git` shim: put its directory first in PATH. Anything but `git clone` passes straight through.
//! `git clone URL` is scanned first; HIGH/CRIT (or a failed scan) needs a y/N confirm on a terminal,
//! otherwise it is blocked. Set SECUREX_FORCE=1 to skip the gate. The real clone runs hardened.

use securex_core::{data_dir, log_entry, now, real_git, report, safe_args, scan, top, verdict, Entry, Sev};
use std::ffi::OsString;
use std::io::{BufRead, IsTerminal, Write};
use std::process::{exit, Command};

/// Clone options that take a separate value (so the value isn't mistaken for the URL).
const VALUE_OPTS: &[&str] = &[
    "-b", "--branch", "-o", "--origin", "-c", "--config", "--depth", "--reference", "--reference-if-able",
    "--template", "-j", "--jobs", "--filter", "--separate-git-dir", "-u", "--upload-pack", "--server-option",
    "--shallow-since", "--shallow-exclude", "--revision", "--bundle-uri", "--ref-format",
];

fn run_git(args: Vec<OsString>) -> ! {
    let mut cmd = Command::new(real_git());
    cmd.args(args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        let e = cmd.exec();
        eprintln!("securex: cannot run git: {e}");
        exit(127);
    }
    #[cfg(not(unix))]
    exit(cmd.status().map_or(127, |s| s.code().unwrap_or(1)));
}

/// Index of the git subcommand, skipping global options like `-c k=v` and `-C dir`.
fn subcommand_index(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "-c" | "-C" | "--git-dir" | "--work-tree" | "--namespace" => i += 1,
            a if a.starts_with('-') => {}
            _ => return Some(i),
        }
        i += 1;
    }
    None
}

fn clone_url(rest: &[String]) -> Option<&String> {
    let mut i = 0;
    while i < rest.len() {
        let a = rest[i].as_str();
        if VALUE_OPTS.contains(&a) {
            i += 1;
        } else if !a.starts_with('-') {
            return Some(&rest[i]);
        }
        i += 1;
    }
    None
}

fn confirm(msg: &str) -> bool {
    if !std::io::stdin().is_terminal() {
        return false;
    }
    eprint!("{msg} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line).is_ok() && line.trim().eq_ignore_ascii_case("y")
}

fn install() {
    let dir = data_dir().join("bin");
    let dest = dir.join(format!("git{}", std::env::consts::EXE_SUFFIX));
    std::fs::create_dir_all(&dir).and_then(|_| std::fs::copy(std::env::current_exe()?, &dest)).expect("install failed");
    println!("installed {}\nadd to your shell profile (zsh/bash):\n  export PATH=\"{}:$PATH\"", dest.display(), dir.display());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("securex-install") {
        return install();
    }
    let passthrough = |a: &[String]| run_git(a.iter().map(OsString::from).collect());
    let Some(ci) = subcommand_index(&args).filter(|&i| args[i] == "clone") else { passthrough(&args) };
    let Some(url) = clone_url(&args[ci + 1..]).cloned() else { passthrough(&args) };

    eprintln!("securex: scanning {url} before clone...");
    let (found, err) = match scan(&url) {
        Ok(f) => (f, None),
        Err(e) => (vec![], Some(e)),
    };
    let t = top(&found);
    let mut entry = Entry {
        ts: now(),
        url: url.clone(),
        verdict: if err.is_some() { "scan failed".into() } else { verdict(t).into() },
        action: "allowed".into(),
        top: found.iter().filter(|f| Some(f.sev) == t).take(3).map(|f| format!("{} ({})", f.why, f.path)).collect(),
    };
    eprint!("{}", report(&found));
    let risky = err.is_some() || t >= Some(Sev::High);
    if risky {
        if let Some(e) = &err {
            eprintln!("securex: scan failed: {e}");
            entry.action = "scan-failed".into();
        }
        if std::env::var_os("SECUREX_FORCE").is_some() {
            entry.action = "forced".into();
        } else if confirm("securex: clone anyway?") {
            entry.action = "forced".into();
        } else {
            entry.action = "blocked".into();
            log_entry(&entry);
            eprintln!("securex: blocked. Set SECUREX_FORCE=1 to override.");
            exit(2);
        }
    }
    log_entry(&entry);

    // Hardened real clone: submodules off, hooks off, ext:: off, symlinks as plain files.
    let mut out: Vec<OsString> = safe_args().into_iter().map(OsString::from).collect();
    for (i, a) in args.iter().enumerate() {
        let recurse = a == "--recursive" || a.starts_with("--recurse-submodules");
        if recurse {
            eprintln!("securex: dropping {a} (submodules are not scanned)");
        } else {
            out.push(a.into());
        }
        if i == ci {
            out.push("--no-recurse-submodules".into());
        }
    }
    run_git(out)
}
