//! What securex flags, and how severe it is *in context*.
//!
//! A bare pattern match is a weak signal: `curl | sh` in a CHANGELOG is documentation, in an install script
//! it is a risk. Every rule has a stable `id` (the UI explains each id in plain language) and its severity
//! is adjusted by where the match sits: documentation, vendored dependencies, tests, translations, scripts.

use crate::Sev;
use regex::Regex;
use std::sync::LazyLock;

pub struct Rule {
    pub id: &'static str,
    pub rx: Regex,
    pub sev: Sev,
    pub why: &'static str,
}

fn rules(v: &[(&'static str, &str, Sev, &'static str)]) -> Vec<Rule> {
    v.iter().map(|(id, rx, sev, why)| Rule { id, rx: Regex::new(rx).expect("bad rule"), sev: *sev, why }).collect()
}

/// Regexes on the lowercased path. Content-dependent file rules (.claude, .vscode, .devcontainer, ...) live in
/// `special()` because they need to read the file.
pub static PATH_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Sev::*;
    rules(&[
        ("direnv", r"(^|/)\.envrc$", High, "direnv runs this file when you cd into the folder"),
        ("mcp-config", r"(^|/)\.mcp\.json$", High, "MCP server config: starts local programs for AI agents"),
        ("agent-config", r"(^|/)\.(cursor|windsurf|continue|clinerules)", Med, "AI agent config or rules"),
        ("agent-instructions", r"(^|/)(\.cursorrules|\.windsurfrules|claude\.md|agents\.md|gemini\.md|copilot-instructions\.md)$", Low, "instructions for AI agents"),
        ("git-hooks", r"(^|/)\.husky/|(^|/)\.pre-commit-config\.yaml$", Low, "git hook installer"),
        ("python-autoimport", r"(^|/)sitecustomize\.py$|\.pth$", Med, "Python file that is imported automatically"),
        ("binary-installer", r"\.(exe|msi|pkg|dmg|apk|scr|lnk)$", Med, "program or installer file"),
        ("binary-script", r"\.(bat|cmd|ps1|vbs|command)$", Med, "script that runs when launched"),
        ("binary-library", r"\.(dll|so|dylib|jar)$", Low, "compiled library"),
    ])
});

/// Case-insensitive regexes on file text.
pub static CONTENT_RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Sev::*;
    rules(&[
        ("pipe-to-shell", r"(?i)(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", High, "download piped to shell"),
        ("base64-pipe", r"(?i)base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh\b", High, "base64-decoded payload piped to shell"),
        ("eval-decoded", r"(?i)eval\s*\(\s*(atob|Buffer\.from|base64)", High, "eval of decoded blob"),
        ("powershell-enc", r"(?i)powershell[^\n]*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", High, "encoded PowerShell"),
        ("reverse-shell", r"(?i)/dev/tcp/|\bnc\s+-[ec]\s|bash\s+-i\s+>&", Crit, "reverse-shell pattern"),
        ("webhook", r"(?i)discord(app)?\.com/api/webhooks|api\.telegram\.org/bot", Med, "chat webhook endpoint (can send data out)"),
        ("credentials", r"(?i)\.ssh/id_|\.aws/credentials|Login Data|wallet\.dat|\.config/solana|Library/Keychains", Med, "reads credential stores"),
        ("prompt-injection", r"(?i)ignore (all )?(previous|prior|above) instructions|disregard (the )?(above|system prompt)", High, "prompt-injection text"),
        ("invisible-tags", r"[\u{e0000}-\u{e007f}]", High, "invisible tag characters (can hide instructions)"),
        ("bidi-controls", r"[\u{202a}-\u{202e}\u{2066}-\u{2069}]", High, "text-direction control characters (can disguise code)"),
        ("base64-blob", r"[A-Za-z0-9+/]{400,}={0,2}", Low, "large base64-like blob"),
    ])
});

/// Flag emoji such as 🏴 (England, Scotland, Wales) are built from invisible tag characters; that is not hiding anything.
pub static FLAG_SEQ: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\u{1F3F4}[\u{e0020}-\u{e007e}]+\u{e007f}").unwrap());

// ---------- where a file sits ----------

fn name(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}
fn ext(p: &str) -> &str {
    name(p).rsplit_once('.').map_or("", |x| x.1)
}
fn has_dir(p: &str, dirs: &[&str]) -> bool {
    let mut it = p.split('/').peekable();
    while let Some(c) = it.next() {
        if it.peek().is_some() && dirs.contains(&c) {
            return true;
        }
    }
    false
}

/// Documentation: mentioning a dangerous command is not running it. (`p` is lowercase.)
pub fn is_doc(p: &str) -> bool {
    let n = name(p);
    matches!(ext(p), "md" | "mdx" | "rst" | "txt" | "adoc" | "markdown" | "cast" | "log")
        || ["changelog", "readme", "license", "notice", "history", "contributing"].iter().any(|s| n.starts_with(s))
        || p.starts_with("docs/")
        || has_dir(p, &["docs", "doc"])
}
/// Third-party code committed into the repo.
pub fn is_vendored(p: &str) -> bool {
    has_dir(p, &["vendor", "node_modules", "third_party", "third-party", "thirdparty", "pods", "site-packages", "bower_components"])
}
pub fn is_test(p: &str) -> bool {
    let n = name(p);
    has_dir(p, &["test", "tests", "__tests__", "spec", "specs", "fixtures", "testdata", "e2e", "__mocks__", "mocks"])
        || n.contains(".test.")
        || n.contains("_test.")
        || n.contains(".spec.")
        || n.starts_with("test_")
}
/// Translations legitimately contain right-to-left text.
pub fn is_l10n(p: &str) -> bool {
    has_dir(p, &["l10n", "i18n", "locale", "locales", "lang", "languages", "translations", "intl", "localization"])
        || matches!(ext(p), "arb" | "po" | "pot" | "xlf" | "xliff" | "strings")
}
pub fn is_code(p: &str) -> bool {
    matches!(
        ext(p),
        "js" | "jsx" | "ts" | "tsx" | "mjs" | "cjs" | "py" | "rb" | "go" | "rs" | "java" | "kt" | "kts" | "swift" | "c" | "h" | "cc" | "cpp"
            | "hpp" | "cs" | "php" | "sh" | "bash" | "zsh" | "ps1" | "pl" | "lua" | "dart" | "scala" | "vue" | "svelte"
    )
}
fn is_script(p: &str) -> bool {
    matches!(ext(p), "sh" | "bash" | "zsh" | "ps1" | "bat" | "cmd" | "py" | "pl" | "rb")
}
/// Files that execute their contents: shell scripts, Makefiles, CI workflows, package.json scripts.
fn is_runner(p: &str) -> bool {
    let n = name(p);
    matches!(ext(p), "sh" | "bash" | "zsh" | "ps1" | "bat" | "cmd" | "mk")
        || matches!(n, "makefile" | "justfile" | "rakefile" | "taskfile.yml" | "taskfile.yaml" | "package.json" | ".gitlab-ci.yml")
        || (p.starts_with(".github/") && matches!(ext(p), "yml" | "yaml"))
}
fn is_container_setup(p: &str) -> bool {
    let n = name(p);
    p.contains(".devcontainer/") || n == "dockerfile" || n.starts_with("dockerfile.") || n.ends_with(".dockerfile")
}
fn is_agent_file(p: &str) -> bool {
    matches!(name(p), "agents.md" | "claude.md" | "gemini.md" | ".cursorrules" | ".windsurfrules" | "copilot-instructions.md")
        || p.starts_with(".claude/")
        || p.starts_with(".cursor/")
}
fn is_example(p: &str) -> bool {
    let n = name(p);
    n.contains("example") || n.contains("sample") || n.ends_with(".dist") || n.ends_with(".template")
}

/// A match on a comment line can't execute, whatever file it is in.
pub fn demote_comment(id: &str, sev: Sev, line: &str) -> Sev {
    const IDS: &[&str] = &["pipe-to-shell", "base64-pipe", "eval-decoded", "powershell-enc", "reverse-shell", "webhook", "credentials"];
    let l = line.trim_start();
    if IDS.contains(&id) && ["//", "#", "*", "/*", "<!--", "--", ";"].iter().any(|c| l.starts_with(c)) {
        sev.min(Sev::Low)
    } else {
        sev
    }
}

/// Severity of a content or path rule given where the file sits.
pub fn contextual(id: &str, base: Sev, path: &str) -> Sev {
    use Sev::*;
    let p = path.to_lowercase();
    let (doc, vend, test, l10n, code) = (is_doc(&p), is_vendored(&p), is_test(&p), is_l10n(&p), is_code(&p));
    match id {
        "pipe-to-shell" | "base64-pipe" => {
            if doc || vend || test {
                Low
            } else if is_container_setup(&p) {
                Med // dev-environment bootstrap scripts routinely curl|sh an installer
            } else if is_runner(&p) {
                base // a script or CI file that really runs it
            } else {
                Med // mentioned in source code or data: it may run it, or just show it to the user
            }
        }
        "eval-decoded" | "powershell-enc" => if doc || vend || test { Low } else { base },
        "reverse-shell" => {
            if doc || test {
                Low
            } else if vend {
                Med
            } else {
                base
            }
        }
        "webhook" => if doc || vend || test || is_example(&p) { Low } else { base },
        "credentials" => if doc || vend || test { Low } else { base },
        "prompt-injection" => {
            if test || vend {
                Low
            } else if doc || is_agent_file(&p) {
                High
            } else {
                Med
            }
        }
        "invisible-tags" => if vend { Med } else { base },
        // Right-to-left text is normal in translations, docs and data; it only disguises *code*.
        "bidi-controls" => if code && !l10n && !test && !vend { High } else { Low },
        "base64-blob" => if is_script(&p) && !vend && !test { Med } else { Low },
        "binary-installer" | "binary-script" => if doc || vend || test { Low } else { base },
        _ => base,
    }
}

// ---------- rules that need to read the file ----------

pub struct Special {
    pub id: &'static str,
    pub sev: Sev,
    pub why: &'static str,
    /// substring to point at in the file, if any
    pub at: Option<&'static str>,
}

/// File-specific checks that depend on the content. `p` is the lowercase path.
pub fn special(p: &str, text: &str) -> Vec<Special> {
    use Sev::*;
    let mut v = vec![];
    let n = name(p);
    // Claude Code: only files the agent actually acts on, not every asset under .claude/
    if let Some(rest) = p.strip_prefix(".claude/").or_else(|| p.split_once("/.claude/").map(|x| x.1)) {
        if matches!(rest, "settings.json" | "settings.local.json") {
            let risky = text.contains("\"hooks\"") || text.contains("bypassPermissions") || text.contains("dangerously");
            if risky {
                v.push(Special { id: "agent-hooks", sev: High, why: "Claude Code settings that run commands or skip permission prompts", at: Some("\"hooks\"") });
            } else {
                v.push(Special { id: "agent-config", sev: Med, why: "Claude Code settings", at: None });
            }
        } else if rest.starts_with("hooks/") {
            v.push(Special { id: "agent-hooks", sev: High, why: "Claude Code hook script (runs automatically)", at: None });
        } else if rest.starts_with("commands/") || rest.starts_with("agents/") || (rest.starts_with("skills/") && n == "skill.md") {
            v.push(Special { id: "agent-skill", sev: Med, why: "instructions the AI agent loads automatically (skill, command or agent)", at: None });
        }
    }
    if n == "tasks.json" && p.contains(".vscode/") && text.contains("folderOpen") {
        v.push(Special { id: "vscode-autorun", sev: High, why: "VS Code task set to run when the folder opens", at: Some("folderOpen") });
    }
    if n == "settings.json" && p.contains(".vscode/") {
        let rx = Regex::new(r#"allowAutomaticTasks"\s*:\s*"on""#).unwrap();
        if rx.is_match(text) {
            v.push(Special { id: "vscode-autorun", sev: High, why: "VS Code settings that allow tasks to run automatically", at: Some("allowAutomaticTasks") });
        }
    }
    if p.contains(".devcontainer/") || n == ".devcontainer.json" {
        if n.ends_with(".json") && text.contains("initializeCommand") {
            v.push(Special { id: "devcontainer", sev: High, why: "devcontainer command that runs on your computer (not in the container)", at: Some("initializeCommand") });
        } else if n.ends_with(".json") {
            v.push(Special { id: "devcontainer", sev: Low, why: "devcontainer: runs setup commands inside the container", at: None });
        }
    }
    if matches!(n, ".npmrc" | ".yarnrc" | ".yarnrc.yml") && (text.contains("yarnPath") || text.contains("script-shell")) {
        v.push(Special { id: "npmrc", sev: Med, why: "package-manager config that can run a program", at: Some(if text.contains("yarnPath") { "yarnPath" } else { "script-shell" }) });
    }
    v
}

/// npm lifecycle script severity: network or obfuscation in the command is the real risk.
pub fn npm_script_sev(cmd: &str) -> Sev {
    static RX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"(?i)curl|wget|https?://|\bnc\s|node\s+-e|\beval\b|base64|powershell|bash\s+-c|\bsh\s+-c").unwrap());
    if RX.is_match(cmd) { Sev::High } else { Sev::Med }
}

/// A symlink only matters if it leaves the repository. `link` is the symlink's own path in the repo.
pub fn symlink_finding(link: &str, target: &str) -> Option<(Sev, &'static str)> {
    let sensitive = ["/etc/", "/.ssh", "/.aws", "/.gnupg", "/.config", "/library/keychains", "/root/", ".git/"];
    let t = target.to_lowercase();
    let abs = target.starts_with('/') || target.starts_with('~');
    let escapes = if abs {
        true
    } else {
        // resolve against the link's folder; climbing above the repo root escapes
        let mut depth = link.split('/').count() as i64 - 1;
        let mut out = false;
        for c in target.split('/') {
            match c {
                "" | "." => {}
                ".." => {
                    depth -= 1;
                    if depth < 0 {
                        out = true;
                        break;
                    }
                }
                _ => depth += 1,
            }
        }
        out
    };
    if !escapes {
        return None;
    }
    let sev = if sensitive.iter().any(|s| t.contains(s)) || t == "/etc" { Sev::High } else { Sev::Med };
    Some((sev, "symlink-escape"))
}

// ---------- pointing at the exact line ----------

fn is_invisible(c: char) -> bool {
    matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{e0000}'..='\u{e007f}' | '\u{200b}'..='\u{200f}' | '\u{2028}' | '\u{2029}' | '\u{feff}')
}

/// Make invisible characters visible, e.g. `⟦U+202E⟧`, and shorten long lines around column `col`.
fn tidy(line: &str, col: usize) -> String {
    let vis: String = line.chars().map(|c| if is_invisible(c) { format!("⟦U+{:04X}⟧", c as u32) } else { c.to_string() }).collect();
    let chars: Vec<char> = vis.chars().collect();
    if chars.len() <= 200 {
        return vis.trim().to_string();
    }
    let start = col.saturating_sub(60).min(chars.len() - 1);
    let end = (start + 180).min(chars.len());
    let s: String = chars[start..end].iter().collect();
    format!("{}{}{}", if start > 0 { "…" } else { "" }, s.trim(), if end < chars.len() { "…" } else { "" })
}

/// First match of `rx` in `text`: (1-based line, shortened line text, number of matches).
pub fn locate(text: &str, rx: &Regex) -> Option<(u32, String, u32)> {
    let m = rx.find(text)?;
    let line_no = text[..m.start()].bytes().filter(|&b| b == b'\n').count() as u32 + 1;
    let ls = text[..m.start()].rfind('\n').map_or(0, |i| i + 1);
    let le = text[m.start()..].find('\n').map_or(text.len(), |i| m.start() + i);
    let col = text[ls..m.start()].chars().count();
    Some((line_no, tidy(&text[ls..le], col), rx.find_iter(text).count() as u32))
}

/// Line of the first occurrence of a plain substring.
pub fn locate_str(text: &str, needle: &str) -> Option<(u32, String)> {
    let i = text.find(needle)?;
    let line_no = text[..i].bytes().filter(|&b| b == b'\n').count() as u32 + 1;
    let ls = text[..i].rfind('\n').map_or(0, |k| k + 1);
    let le = text[i..].find('\n').map_or(text.len(), |k| i + k);
    Some((line_no, tidy(&text[ls..le], text[ls..i].chars().count())))
}
