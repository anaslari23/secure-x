#!/usr/bin/env python3
"""safeclone: inspect a git repo WITHOUT checking it out, then clone it with hardened flags.

usage: safeclone.py [--scan-only] [--force] URL [DEST]
exit:  0 clean/medium-only, 2 blocked (HIGH/CRIT found), 3 could not fetch

How it stays safe: the scan does a bare, no-checkout, depth-1 fetch into a temp dir and only
*reads* blobs as bytes. No file is written to a worktree, no hook/filter/submodule runs.
"""
import argparse, json, os, re, shutil, subprocess, sys, tempfile
from collections import defaultdict

# Applied to every git call: no ext:: transport, no hooks, no fsmonitor, symlinks become plain files.
SAFE = ["-c", "protocol.ext.allow=never", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false",
        "-c", "core.symlinks=false", "-c", "transfer.fsckObjects=true"]
MAX_BLOB = 256 * 1024
SEV = {"LOW": 0, "MED": 1, "HIGH": 2, "CRIT": 3}
SKIP_EXT = re.compile(r"\.(png|jpe?g|gif|webp|ico|svg|mp[34]|mov|woff2?|ttf|otf|pdf|lock)$", re.I)

# (regex on lowercased path, severity, why)
PATH_RULES = [
    (r"(^|/)\.vscode/(tasks|settings|launch)\.json$", "HIGH", "VS Code config: tasks can auto-run on folder open"),
    (r"(^|/)\.envrc$", "HIGH", "direnv executes this when you cd in"),
    (r"(^|/)\.claude/", "HIGH", "Claude Code config: hooks/permissions/commands"),
    (r"(^|/)\.mcp\.json$", "HIGH", "MCP server config: spawns local processes"),
    (r"(^|/)\.(cursor|windsurf|continue|clinerules)", "MED", "AI-agent config/rules"),
    (r"(^|/)(\.cursorrules|claude\.md|agents\.md|gemini\.md|copilot-instructions\.md)$", "MED", "AI-agent instructions (prompt-injection vector)"),
    (r"(^|/)\.devcontainer(/|\.json$)", "MED", "devcontainer: runs commands on build/attach"),
    (r"(^|/)\.husky/|(^|/)\.pre-commit-config\.yaml$", "MED", "git-hook installer"),
    (r"(^|/)(\.npmrc|\.yarnrc(\.yml)?)$", "MED", "package-manager config (registry redirect / yarnPath)"),
    (r"\.pth$|(^|/)sitecustomize\.py$|(^|/)conftest\.py$", "MED", "Python auto-imported code"),
    (r"\.(exe|dll|scr|bat|cmd|ps1|vbs|msi|jar|dylib|so|pkg|dmg|command|lnk|apk)$", "MED", "executable/binary payload"),
]
# (regex on text content, severity, why)
CONTENT_RULES = [
    (r"(curl|wget)[^\n|]*\|\s*(sudo\s+)?(ba|z|da)?sh\b", "HIGH", "download piped to shell"),
    (r"base64\s+(-d|--decode)[^\n]*\|\s*(ba|z)?sh\b", "HIGH", "base64-decoded payload piped to shell"),
    (r"eval\s*\(\s*(atob|Buffer\.from|base64)", "HIGH", "eval of decoded blob"),
    (r"powershell[^\n]*-e(nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20,}", "HIGH", "encoded PowerShell"),
    (r"/dev/tcp/|\bnc\s+-[ec]\s|bash\s+-i\s+>&", "CRIT", "reverse-shell pattern"),
    (r"discord(app)?\.com/api/webhooks|api\.telegram\.org/bot", "HIGH", "exfil webhook endpoint"),
    (r"\.ssh/id_|\.aws/credentials|Login Data|wallet\.dat|\.config/solana|Library/Keychains", "MED", "reads credential stores"),
    (r"ignore (all )?(previous|prior|above) instructions|disregard (the )?(above|system prompt)", "HIGH", "prompt-injection text"),
    (r"[‪-‮⁦-⁩\U000e0000-\U000e007f]", "HIGH", "hidden/bidi unicode (trojan-source / invisible prompt)"),
    (r"[A-Za-z0-9+/]{400,}={0,2}", "MED", "large base64-like blob"),
]
MAGIC = (b"MZ", b"\x7fELF", b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe")


def scan(url):
    """Return list of (sev, why, path). Raises RuntimeError if the repo can't be fetched."""
    tmp = tempfile.mkdtemp(prefix="safeclone-")
    try:
        env = {**os.environ, "GIT_NO_LAZY_FETCH": "1", "GIT_TERMINAL_PROMPT": "0"}
        repo = tmp + "/r"
        r = subprocess.run(["git", *SAFE, "clone", "--bare", "--depth=1", "--no-tags", f"--filter=blob:limit={MAX_BLOB}",
                            "--", url, repo], capture_output=True, text=True, env=env)
        if r.returncode:
            raise RuntimeError(r.stderr.strip())
        g = ["git", "-C", repo]
        ls = subprocess.run([*g, "ls-tree", "-r", "-z", "HEAD"], capture_output=True, env=env)
        if ls.returncode:
            raise RuntimeError("empty repository or unreadable HEAD: nothing was scanned")
        raw = ls.stdout.decode(errors="replace")
        entries = []
        for rec in filter(None, raw.split("\0")):
            meta, path = rec.split("\t", 1)
            mode, typ, oid = meta.split()
            entries.append((mode, typ, oid, path))

        want = list(dict.fromkeys(o for m, t, o, p in entries if t == "blob" and not SKIP_EXT.search(p)))
        out = subprocess.run([*g, "cat-file", "--batch"], input=("\n".join(want) + "\n").encode(),
                             capture_output=True, env=env).stdout
        blobs, pos = {}, 0  # ponytail: whole batch in RAM, stream if repos with >100MB of small text matter
        for oid in want:
            nl = out.index(b"\n", pos)
            hdr = out[pos:nl].split()
            pos = nl + 1
            if hdr[1] == b"missing":
                continue
            size = int(hdr[2])
            blobs[oid] = out[pos:pos + size]
            pos += size + 1

        found, spellings = [], defaultdict(set)
        add = lambda sev, why, path: found.append((sev, why, path))
        for mode, typ, oid, path in entries:
            low = path.lower()
            parts = path.split("/")
            for i in range(len(parts)):
                spellings["/".join(parts[:i + 1]).lower()].add("/".join(parts[:i + 1]))
            for c in parts:
                if c == ".." or re.match(r"^(\.git|git~\d)([ .:].*)?$", c.lower()):
                    add("CRIT", "path traversal / .git lookalike component", path)
            if "\\" in path:
                add("HIGH", "backslash in path (Windows traversal)", path)
            if typ == "commit":
                add("MED", "submodule (not fetched by safe clone)", path)
                continue
            for rx, sev, why in PATH_RULES:
                if re.search(rx, low):
                    add(sev, why, path)
            data = blobs.get(oid)
            if data is None:
                if not SKIP_EXT.search(path):
                    add("LOW", f"large file >{MAX_BLOB // 1024}KB, not inspected", path)
                continue
            if mode == "120000":
                tgt = data.decode(errors="replace")
                bad = tgt.startswith(("/", "~")) or ".." in tgt.split("/")
                add("CRIT" if low.endswith(".gitmodules") else "HIGH" if bad else "LOW", f"symlink -> {tgt}", path)
                continue
            if data.startswith(MAGIC):
                add("MED", "compiled executable binary", path)
            if b"\0" in data[:8000]:
                continue
            text = data.decode(errors="replace")
            for rx, sev, why in CONTENT_RULES:
                if re.search(rx, text, re.I):
                    add(sev, why, path)
            name = low.rsplit("/", 1)[-1]
            if name == "package.json":
                try:
                    scripts = json.loads(text).get("scripts", {})
                except Exception:
                    scripts = {}
                for k in ("preinstall", "install", "postinstall"):
                    if k in scripts:
                        add("HIGH", f"npm {k} script runs on install: {scripts[k][:60]}", path)
                if "prepare" in scripts:
                    add("MED", "npm prepare script runs on install", path)
            elif name == "setup.py" and re.search(r"cmdclass", text):
                add("MED", "setup.py custom install command", path)
            elif name == ".gitmodules":
                for u in re.findall(r"url\s*=\s*(\S+)", text):
                    if re.match(r"(ext::|file:|-|/|\.)", u):
                        add("HIGH", f"dangerous submodule URL: {u}", path)
                    elif u.startswith("http://"):
                        add("MED", f"unencrypted submodule URL: {u}", path)
        for names in spellings.values():
            if len(names) > 1:
                add("HIGH", "case-colliding paths (macOS/Windows checkout attack)", " vs ".join(sorted(names)))
        return found
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def report(found):
    groups = defaultdict(list)
    for sev, why, path in found:
        groups[(sev, why)].append(path)
    for (sev, why), paths in sorted(groups.items(), key=lambda kv: -SEV[kv[0][0]]):
        more = f" (+{len(paths) - 3} more)" if len(paths) > 3 else ""
        print(f"[{sev:4}] {why}\n         {', '.join(paths[:3])}{more}")
    top = max((SEV[s] for s, _, _ in found), default=-1)
    print("verdict:", {-1: "no findings", 0: "low risk", 1: "review before opening", 2: "SUSPICIOUS", 3: "DANGEROUS"}[top])
    return top


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("url")
    ap.add_argument("dest", nargs="?")
    ap.add_argument("--scan-only", action="store_true")
    ap.add_argument("--force", action="store_true", help="clone even if HIGH/CRIT findings")
    a = ap.parse_args()
    try:
        top = report(scan(a.url))
    except RuntimeError as e:
        sys.exit(f"fetch failed: {e}")
    if a.scan_only:
        sys.exit(2 if top >= SEV["HIGH"] else 0)
    if top >= SEV["HIGH"] and not a.force:
        sys.exit("blocked. re-run with --force to clone anyway.")
    r = subprocess.run(["git", *SAFE, "clone", "--no-recurse-submodules", "--", a.url, *([a.dest] if a.dest else [])])
    if r.returncode == 0:
        print("cloned (hooks off, submodules skipped). Read it in a plain editor before npm/pip/make/IDE-trust.")
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
