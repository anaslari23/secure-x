//! Launch at login. macOS: a LaunchAgent. Windows: HKCU\...\Run.
//! `install` copies this binary to ~/.secure-x/bin so rebuilding the repo can't break the login item.
//! Re-run `install` after upgrading. SECUREX_NO_LAUNCHCTL=1 writes files only (used by tests).

use securex_core::data_dir;
#[cfg(any(test, unix))]
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

#[cfg(any(test, target_os = "macos"))]
const LABEL: &str = "dev.secure-x.app";

#[cfg(any(test, target_os = "macos"))]
fn plist_xml(exe: &Path) -> String {
    let exe = exe.to_string_lossy().replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    // KeepAlive only on crash: choosing Quit from the menu (exit 0) must stay quit.
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>{LABEL}</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>--background</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
<key>AssociatedBundleIdentifiers</key><array><string>{LABEL}</string></array>
<key>LimitLoadToSessionType</key><string>Aqua</string>
<key>ProcessType</key><string>Background</string>
</dict></plist>
"#
    )
}

#[cfg(any(test, unix))]
const BEGIN: &str = "# >>> securex >>>";
#[cfg(any(test, unix))]
const END: &str = "# <<< securex <<<";

/// Puts our shim folder FIRST on PATH, wherever it already is. macOS login shells run `path_helper`
/// after `.zshenv`, which pushes our folder behind /usr/bin and Homebrew, so a "skip if already on
/// PATH" check leaves `git` unscanned in a normal Terminal window. Works in zsh and bash.
#[cfg(any(test, unix))]
const BODY: &str = r#"if [ -n "$ZSH_VERSION" ]; then path=("$HOME/.secure-x/bin" ${path:#"$HOME/.secure-x/bin"}); else PATH="$HOME/.secure-x/bin:${PATH//:$HOME\/.secure-x\/bin/}"; export PATH; fi"#;

/// Write the PATH block at the end of the file (so it runs after anything else that edits PATH).
/// Idempotent; an older version of the block is replaced.
#[cfg(any(test, unix))]
fn add_block(text: &str) -> String {
    let text = remove_block(text);
    let nl = if text.is_empty() || text.ends_with('\n') { "" } else { "\n" };
    format!("{text}{nl}{BEGIN}\n{BODY}\n{END}\n")
}

/// Remove the PATH block, leaving everything else untouched.
#[cfg(any(test, unix))]
fn remove_block(text: &str) -> String {
    let (Some(a), Some(b)) = (text.find(BEGIN), text.find(END)) else { return text.to_string() };
    let end = b + END.len();
    let end = if text[end..].starts_with('\n') { end + 1 } else { end };
    format!("{}{}", &text[..a], &text[end..])
}

/// Startup files that get the PATH block. zsh: `.zshenv` (every shell), `.zprofile` (login shells, runs
/// after macOS path_helper) and `.zshrc` (interactive shells). bash files only if you already have them.
#[cfg(unix)]
fn rc_files() -> Vec<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
    let mut v: Vec<PathBuf> = [".zshenv", ".zprofile", ".zshrc"].iter().map(|f| home.join(f)).collect();
    v.extend([".bash_profile", ".bashrc", ".profile"].iter().map(|f| home.join(f)).filter(|p| p.exists()));
    v
}

#[cfg(unix)]
fn install_shim(bundled_exe: &Path) -> Result<(), String> {
    let dir = bundled_exe.parent().unwrap_or(Path::new("."));
    let src = [dir.join("../Resources/git"), dir.join("git")].into_iter().find(|p| p.is_file()).ok_or("shim binary not found next to the app")?;
    let dest = data_dir().join("bin/git");
    std::fs::create_dir_all(dest.parent().unwrap()).map_err(|e| e.to_string())?;
    let _ = std::fs::remove_file(&dest);
    std::fs::copy(&src, &dest).map_err(|e| e.to_string())?;
    let cfg = securex_core::watch::Cfg::from_env();
    for rc in rc_files() {
        let old = std::fs::read_to_string(&rc).unwrap_or_default();
        let new = add_block(&old);
        if new != old {
            std::fs::write(&rc, new).map_err(|e| e.to_string())?;
        }
        securex_core::watch::accept(&cfg, &rc); // our own edit must not trip the watcher
    }
    Ok(())
}

#[cfg(unix)]
fn uninstall_shim() {
    let cfg = securex_core::watch::Cfg::from_env();
    for rc in rc_files() {
        if let Ok(old) = std::fs::read_to_string(&rc) {
            let new = remove_block(&old);
            if new != old {
                if new.trim().is_empty() {
                    let _ = std::fs::remove_file(&rc); // we created it, nothing else was in it
                } else {
                    let _ = std::fs::write(&rc, new);
                }
                securex_core::watch::accept(&cfg, &rc);
            }
        }
    }
    let _ = std::fs::remove_file(data_dir().join("bin/git"));
}

fn installed_exe() -> PathBuf {
    data_dir().join("bin").join(format!("securex-app{}", std::env::consts::EXE_SUFFIX))
}

#[cfg(target_os = "macos")]
fn plist_path() -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join("Library/LaunchAgents").join(format!("{LABEL}.plist"))
}

#[cfg(target_os = "macos")]
fn launchctl(args: &[&str]) -> bool {
    std::env::var_os("SECUREX_NO_LAUNCHCTL").is_some() || Command::new("launchctl").args(args).status().is_ok_and(|s| s.success())
}

pub fn install() -> Result<String, String> {
    let me = std::env::current_exe().map_err(|e| e.to_string())?;
    // Inside a .app bundle: use it in place (keeps the signature valid). Otherwise copy to a stable path.
    let bundled = me.to_string_lossy().contains(".app/Contents/MacOS/");
    let dest = if bundled { me.clone() } else { installed_exe() };
    if !bundled {
        std::fs::create_dir_all(dest.parent().unwrap()).map_err(|e| e.to_string())?;
        if me.canonicalize().ok() != dest.canonicalize().ok() {
            // remove first: overwriting a running binary in place can corrupt its signature cache on macOS
            let _ = std::fs::remove_file(&dest);
            std::fs::copy(&me, &dest).map_err(|e| e.to_string())?;
        }
    }
    #[cfg(target_os = "macos")]
    {
        let p = plist_path();
        let target = format!("gui/{}", uid());
        launchctl(&["bootout", &format!("{target}/{LABEL}")]); // ok if not loaded
        std::fs::write(&p, plist_xml(&dest)).map_err(|e| e.to_string())?;
        // our own login item must not trip the watcher's "new LaunchAgent" alert
        securex_core::watch::accept(&securex_core::watch::Cfg::from_env(), &p);
        if !launchctl(&["bootstrap", &target, &p.to_string_lossy()]) {
            return Err("launchctl bootstrap failed".into());
        }
        install_shim(&me)?;
    }
    #[cfg(target_os = "linux")]
    {
        let dir = PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(".config/autostart");
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let entry = format!("[Desktop Entry]\nType=Application\nName=securex\nExec=\"{}\" --background\nX-GNOME-Autostart-enabled=true\n", dest.display());
        std::fs::write(dir.join("securex.desktop"), entry).map_err(|e| e.to_string())?;
        install_shim(&me)?;
    }
    #[cfg(windows)]
    {
        let ok = Command::new("reg")
            .args(["add", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "securex", "/t", "REG_SZ", "/d"])
            .arg(format!("\"{}\" --background", dest.display()))
            .arg("/f")
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            return Err("reg add failed".into());
        }
    }
    Ok(format!("installed {}; starts at every login.\ngit shim active in NEW shells (zsh): open a new terminal. Override a block with SECUREX_FORCE=1.", dest.display()))
}

pub fn uninstall() -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        launchctl(&["bootout", &format!("gui/{}/{LABEL}", uid())]);
        let _ = std::fs::remove_file(plist_path());
        uninstall_shim();
    }
    #[cfg(target_os = "linux")]
    {
        let home = PathBuf::from(std::env::var_os("HOME").unwrap_or_default());
        let _ = std::fs::remove_file(home.join(".config/autostart/securex.desktop"));
        uninstall_shim();
    }
    #[cfg(windows)]
    let _ = Command::new("reg").args(["delete", r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "securex", "/f"]).status();
    let _ = std::fs::remove_file(installed_exe());
    Ok("removed login item".into())
}

#[cfg(target_os = "macos")]
fn uid() -> String {
    // no libc dependency: `id -u`
    Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_block_is_upgraded_not_duplicated() {
        let old = format!("export A=1\n{BEGIN}\ncase \":$PATH:\" in *\":$HOME/.secure-x/bin:\"*) ;; *) export PATH=\"$HOME/.secure-x/bin:$PATH\" ;; esac\n{END}\nexport B=2\n");
        let new = add_block(&old);
        assert_eq!(new.matches(BEGIN).count(), 1);
        assert!(new.contains("ZSH_VERSION") && !new.contains("case \":$PATH:\""), "{new}");
        assert!(new.trim_end().ends_with(END), "block must be last so it runs after other PATH edits");
        assert!(new.contains("export B=2") && new.contains("export A=1"));
    }

    /// The real bug: with the shim folder already on PATH but behind /usr/bin (what macOS login shells do),
    /// sourcing the block must still put it first, in zsh and in bash.
    #[cfg(unix)]
    #[test]
    fn block_moves_shim_dir_to_the_front_even_if_already_on_path() {
        let home = tempfile::tempdir().unwrap();
        let rc = home.path().join("rc");
        std::fs::write(&rc, add_block("")).unwrap();
        for (sh, show) in [("zsh", "print -r -- ${path[1]}"), ("bash", "echo ${PATH%%:*}")] {
            if Command::new(sh).arg("-c").arg("true").status().is_err() {
                continue; // shell not installed
            }
            let script = format!("PATH=/usr/bin:/bin:$HOME/.secure-x/bin:/opt/x; . {}; {show}", rc.display());
            let out = Command::new(sh).arg("-c").arg(&script).env("HOME", home.path()).output().unwrap();
            let first = String::from_utf8_lossy(&out.stdout).trim().to_string();
            assert_eq!(first, format!("{}/.secure-x/bin", home.path().display()), "{sh}: {}", String::from_utf8_lossy(&out.stderr));
        }
    }

    #[test]
    fn block_is_idempotent_and_reversible() {
        let orig = "export A=1\nalias x=y";
        let once = add_block(orig);
        assert_eq!(add_block(&once), once, "second add must be a no-op");
        assert!(once.contains(".secure-x/bin"));
        assert_eq!(once.matches(BEGIN).count(), 1);
        assert_eq!(remove_block(&once), "export A=1\nalias x=y\n");
        assert_eq!(remove_block("untouched\n"), "untouched\n");
    }

    #[test]
    fn plist_has_label_runatload_and_escapes_path() {
        let x = plist_xml(Path::new("/tmp/a&b/<x>/securex-app"));
        assert!(x.contains("<string>--background</string>"), "login item must start without opening the window");
        assert!(x.contains("<string>dev.secure-x.app</string>") && x.contains("<key>RunAtLoad</key><true/>"));
        assert!(x.contains("/tmp/a&amp;b/&lt;x&gt;/securex-app"), "{x}");
    }
}
