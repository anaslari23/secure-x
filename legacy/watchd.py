#!/usr/bin/env python3
"""secure-x background watcher (macOS launchd agent, stdlib only).

Alerts via macOS notification + ~/.secure-x/alerts.log when:
  1. a NEW git repo appears under the watched roots (however it got there: you, an agent, a script)
     and safeclone's scanner rates it HIGH/CRIT;
  2. persistence / agent-config files change: ~/.claude settings+skills+commands, MCP configs,
     shell rc files, ~/.gitconfig, ssh authorized_keys, LaunchAgents.

usage: watchd.py run | once | install | uninstall
env:   SECUREX_ROOTS=dir1:dir2 (default below), SECUREX_INTERVAL=60
"""
import difflib, json, os, plistlib, re, subprocess, sys, time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import safeclone

HOME = Path.home()
STATE_DIR = HOME / ".secure-x"
ROOTS = [Path(p).expanduser() for p in os.environ.get(
    "SECUREX_ROOTS", "~/Downloads:~/Desktop:~/Documents:~/Developer:~/Projects:/Volumes/SSD").split(":")]
INTERVAL = int(os.environ.get("SECUREX_INTERVAL", "60"))
PRUNE = {"node_modules", ".git", ".venv", "venv", "Library", ".Trash", "__pycache__", "site-packages", ".cache"}
MAX_DEPTH = 3
LABEL = "dev.secure-x.watchd"

# (path regex, regex on ADDED text, severity, why)
WATCH_RULES = [
    (r"\.claude/settings|\.cursor/|\.claude\.json", r'"hooks"|"command"', "HIGH", "agent hook / MCP server command added"),
    (r"LaunchAgents/", r".", "HIGH", "LaunchAgent added/changed (persistence)"),
    (r"\.gitconfig$", r"fsmonitor|hooksPath|sshCommand", "HIGH", "git config entry that can run commands"),
    (r"authorized_keys$", r"ssh-", "HIGH", "SSH key authorized"),
    (r"\.claude/(commands|skills)/", r".", "MED", "agent skill/command added or changed"),
]
NOTIFY_FILE = safeclone.SEV["MED"]
NOTIFY_REPO = safeclone.SEV["HIGH"]


def mcp_only(text):
    """~/.claude.json churns constantly; only its MCP server config matters."""
    try:
        j = json.loads(text)
    except ValueError:
        return ""
    servers = [j.get("mcpServers", {})] + [p.get("mcpServers", {}) for p in j.get("projects", {}).values()]
    return json.dumps(servers, indent=1, sort_keys=True)


def watched():
    for r in (".claude/settings.json", ".claude/settings.local.json", ".cursor/mcp.json", ".zshrc", ".zshenv",
              ".zprofile", ".bashrc", ".bash_profile", ".gitconfig", ".ssh/authorized_keys", ".ssh/config"):
        yield HOME / r, str
    yield HOME / ".claude.json", mcp_only
    for g in ("Library/LaunchAgents/*", ".claude/commands/*.md", ".claude/skills/*/SKILL.md"):
        for p in HOME.glob(g):
            yield p, str


def notify(title, msg):
    msg = " | ".join(msg.splitlines())[:300]
    STATE_DIR.mkdir(exist_ok=True)
    with open(STATE_DIR / "alerts.log", "a") as f:
        f.write(f"{time.strftime('%F %T')} {title}: {msg}\n")
    script = f"display notification {json.dumps(msg, ensure_ascii=False)} with title {json.dumps(title, ensure_ascii=False)}"
    subprocess.run(["osascript", "-e", script], capture_output=True)


def check_files(state, first):
    alerts = []
    for p, extract in watched():
        try:
            new = extract(p.read_text(errors="replace"))[:100_000]
        except OSError:
            continue
        old = state["files"].get(str(p))
        state["files"][str(p)] = new
        if first or old == new:
            continue
        added = [l[1:] for l in difflib.unified_diff((old or "").splitlines(), new.splitlines(), lineterm="", n=0)
                 if l.startswith("+") and not l.startswith("+++")]
        text = "\n".join(added)
        hits = [(s, w) for rx, c, s, w in WATCH_RULES if re.search(rx, str(p)) and re.search(c, text)]
        hits += [(s, w) for rx, s, w in safeclone.CONTENT_RULES if re.search(rx, text, re.I)]
        top = max(hits, key=lambda h: safeclone.SEV[h[0]], default=None)
        if top and safeclone.SEV[top[0]] >= NOTIFY_FILE:
            alerts.append((f"secure-x {top[0]}: {p.name} changed", f"{p}: {top[1]}"))
    return alerts


def find_repos():
    found = set()
    for root in ROOTS:
        stack = [(root, 0)] if root.is_dir() else []
        while stack:
            d, depth = stack.pop()
            try:
                entries = list(os.scandir(d))
            except OSError:
                continue
            if any(e.name == ".git" for e in entries):
                found.add(str(d))
                continue  # ponytail: nested repos inside a repo are not watched
            if depth < MAX_DEPTH:
                stack += [(Path(e.path), depth + 1) for e in entries
                          if e.name not in PRUNE and e.is_dir(follow_symlinks=False)]
    return found


def check_repos(state, first):
    alerts = []
    for path in sorted(find_repos() - set(state["repos"])):
        if first:  # baseline: existing repos aren't alerted, only ones that appear later
            state["repos"].append(path)
            continue
        try:
            found = safeclone.scan("file://" + path)
        except RuntimeError:
            continue  # mid-clone or empty repo: retry next tick. ponytail: truly empty repos retry forever (cheap)
        state["repos"].append(path)
        top = max((safeclone.SEV[s] for s, _, _ in found), default=-1)
        if top >= NOTIFY_REPO:
            worst = [f"{w} ({p})" for s, w, p in found if safeclone.SEV[s] == top][:3]
            alerts.append((f"secure-x: new repo is {'DANGEROUS' if top == 3 else 'SUSPICIOUS'}", f"{path}\n" + "\n".join(worst)))
    return alerts


def tick():
    STATE_DIR.mkdir(exist_ok=True)
    sf = STATE_DIR / "state.json"
    state = json.loads(sf.read_text()) if sf.exists() else {"init": False, "repos": [], "files": {}}
    first = not state["init"]
    alerts = check_files(state, first) + check_repos(state, first)
    state["init"] = True
    sf.write_text(json.dumps(state))
    for title, msg in alerts:
        notify(title, msg)
    return alerts


def install():
    path = HOME / "Library/LaunchAgents" / f"{LABEL}.plist"
    path.write_bytes(plistlib.dumps({
        "Label": LABEL, "ProgramArguments": [sys.executable, str(Path(__file__).resolve()), "run"],
        "RunAtLoad": True, "KeepAlive": True, "EnvironmentVariables": {"SECUREX_ROOTS": ":".join(map(str, ROOTS))},
        "StandardErrorPath": str(STATE_DIR / "err.log")}))
    STATE_DIR.mkdir(exist_ok=True)
    subprocess.run(["launchctl", "bootstrap", f"gui/{os.getuid()}", str(path)], check=True)
    print("installed; alerts in", STATE_DIR / "alerts.log")


def uninstall():
    subprocess.run(["launchctl", "bootout", f"gui/{os.getuid()}/{LABEL}"])
    (HOME / "Library/LaunchAgents" / f"{LABEL}.plist").unlink(missing_ok=True)


if __name__ == "__main__":
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    if cmd == "run":
        while True:
            try:
                tick()
            except Exception as e:  # keep the daemon alive
                print("tick failed:", e, file=sys.stderr, flush=True)
            time.sleep(INTERVAL)
    elif cmd == "once":
        print(tick())
    elif cmd == "install":
        install()
    elif cmd == "uninstall":
        uninstall()
    else:
        sys.exit(__doc__)
