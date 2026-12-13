<p align="center">
  <img src="assets/icon-1024.png" alt="securex icon" width="128">
</p>

<p align="center">
  <img src="assets/banner-wide.png" alt="securex" width="760">
</p>

<p align="center">
  <b>Scan a GitHub repo before you clone it. Get told when a repo you already have turns hostile.</b><br>
  A small, local, open-source tray app (Rust). macOS today; Linux and Windows build in CI.
</p>

<p align="center">
  <a href="https://github.com/anaslari23/secure-x/actions/workflows/ci.yml"><img src="https://github.com/anaslari23/secure-x/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/anaslari23/secure-x/actions/workflows/repomark.yml"><img src="https://github.com/anaslari23/secure-x/actions/workflows/repomark.yml/badge.svg" alt="Sealed with RepoMark"></a>
</p>

---

## Why this exists

Open source is being produced faster than anyone can read it, and a new class of attack targets the person who **opens** a repo rather than the person who runs it:

- a `.vscode/tasks.json` that runs on *folder open*
- a `.claude/settings.json` hook or `.mcp.json` server that an AI coding agent trusts
- an `AGENTS.md` / `CLAUDE.md` that tells your agent to "ignore previous instructions"
- an npm `postinstall`, a `.envrc`, a devcontainer command
- symlink, `.git`-lookalike and submodule tricks that fire during checkout itself

Antivirus signatures don't see any of that: it is mostly text and config. securex looks for exactly these things, **before** the code lands on your disk.

## What it does

| | |
|---|---|
| **Scans `git clone` first** | A tiny `git` shim sits first on your `PATH`. `git clone <url>` (and `gh repo clone`, and `npm`/`pip` installs that call `git clone`) is scanned *before* anything is cloned. (`gh repo clone` is verified; other installers that shell out to `git clone`, such as `npm install user/repo`, should be covered too but are untested.) HIGH/CRIT findings block the clone or ask you to confirm. The real clone then runs with hooks, `ext::` transport and submodules disabled. |
| **Scan button** | Paste any repo URL into the window and scan it without cloning. |
| **Shows what each repo can do** | A native window lists the GitHub repos on your disk (yours are hidden), grouped into *Runs automatically*, *AI agent access*, *Network and credentials*, *Clone-time tricks*. |
| **Alerts on updates** | If a `git pull` brings in a new auto-run hook, agent config or `curl \| sh` to a repo you already trust, you get a notification. |
| **Watches persistence points** | Changes to `~/.claude` settings/skills, MCP configs, shell rc files, `~/.gitconfig`, ssh `authorized_keys` and LaunchAgents raise an alert. |
| **Lives in the menu bar / tray and the Dock** | A status icon (green dot normally, red after a recent alert), plus a Dock icon: click either to open the window. Starts at login, quietly in the tray. |

## Install

### macOS (recommended)

1. Download `securex-macos.zip` from [Releases](https://github.com/anaslari23/secure-x/releases), unzip, drag `securex.app` to `/Applications`.
2. The app is **ad-hoc signed, not notarized** (see [Honest limits](#honest-limits)). Right-click → **Open** the first time.
3. Register the login item and the git shim:
   ```bash
   /Applications/securex.app/Contents/MacOS/securex-app install
   ```
   Open a **new** terminal afterwards so the shim is on your `PATH`.

Or build it yourself (recommended if you want to trust the binary, see below):

```bash
git clone https://github.com/anaslari23/secure-x && cd secure-x
./scripts/bundle.sh          # builds dist/securex.app
cp -R dist/securex.app /Applications/
```

### Linux / Windows (experimental)

```bash
cargo build --release -p securex-app -p securex-shim
./target/release/securex-app install     # Linux: autostart entry + shim
```

* **Linux** needs `libgtk-3`, `webkit2gtk-4.1`, `libayatana-appindicator3` (see the CI workflow for the exact apt line).
* **Windows**: the app builds in CI but has not yet been run on a real Windows machine. `install` registers the login item, but the `git` shim is **not** installed automatically yet. Put `git.exe` from the build first on your `PATH` manually if you want clone interception.

### Uninstall (fully reversible)

```bash
/Applications/securex.app/Contents/MacOS/securex-app uninstall
```

This removes the login item, the shim, and the PATH lines it added to your shell startup files. Delete `~/.secure-x` to remove its data.

## Using it

```bash
git clone https://github.com/owner/repo        # scanned first, report printed, then cloned
SECUREX_FORCE=1 git clone https://...          # skip the HIGH/CRIT gate for this one command
securex-app repos                              # CLI: print what the window shows
```

Config lives in `~/.secure-x/`:

| File | Purpose |
|---|---|
| `roots.txt` | Folders to search for repos (one per line, up to 3 levels deep). Defaults to Downloads, Desktop, Documents, Developer, Projects. |
| `owners.txt` | GitHub accounts whose repos are *yours*. They are hidden and not scanned. |
| `history.jsonl` | Every clone scan and alert. |

## Why it is safe to install

You should not install a security tool on faith, least of all one that touches your PATH. Here is exactly what it does and how you can check it.

**It never executes what it scans.** A scan does a bare, depth-1, *no-checkout* fetch into a temp folder and reads files as plain bytes. There is no working tree, so no hook, filter, `.gitattributes` driver or submodule can run. Every git call we make uses `-c protocol.ext.allow=never -c core.hooksPath=/dev/null -c core.fsmonitor=false -c core.symlinks=false -c transfer.fsckObjects=true`, and URLs are passed after `--` so they can never be read as options.

**It stays local.** No telemetry, no accounts, no update checks, no analytics. The only network traffic is `git` fetching the repo *you* asked it to scan or clone. The only socket the app opens is a loopback lock (`127.0.0.1:47651`) to keep a single instance running. The window renders a bundled page and loads nothing from the internet; repo-controlled text is always inserted as text, never as HTML.

**It is small and auditable.** Rust, no `unsafe` in our code, no HTTP client. Direct dependencies: `regex`, `serde`, `serde_json`, `tempfile`, `tao`, `tray-icon`, `wry` (plus `tauri-winrt-notification` on Windows). `Cargo.lock` is committed and CI builds with `--locked`, so the dependency set you audit is the one that ships.

**Releases are verifiable.** Release builds come from tagged commits on GitHub Actions, ship with `SHA256SUMS.txt`, and carry GitHub build-provenance attestations:

```bash
shasum -a 256 -c SHA256SUMS.txt
gh attestation verify securex-macos.zip --repo anaslari23/secure-x
```

All actions in this repo's own workflows are pinned to full commit SHAs, workflows run with read-only permissions except the jobs that sign or release, and checkout does not persist credentials.

**Every push to `main` is sealed with [RepoMark](https://github.com/anaslari23/RepoMark).** The `RepoMark` workflow exports a clean copy of the source, seals it with an ephemeral key, and attaches a Sigstore attestation that binds the sealed archive to this repository and workflow. That is the provenance mark of this code: anyone can check that a copy of the source really came from this repo's CI.

```bash
gh run download -R anaslari23/secure-x -n repomark-sealed-source   # fetches sealed.zip from the latest run
gh attestation verify sealed.zip -R anaslari23/secure-x --signer-repo anaslari23/RepoMark
```

The `--signer-repo` flag is needed because the seal is signed by the reusable workflow that lives in `anaslari23/RepoMark`. The command prints nothing and exits 0 when verification succeeds.

(The seal workflow itself is reused from `anaslari23/RepoMark` at a pinned commit; its own internal steps use version tags rather than commit SHAs.)

**It tells you what it changes.** `install` modifies exactly these things, and `uninstall` reverses them:

| Change | Where |
|---|---|
| Login item | macOS `~/Library/LaunchAgents/dev.secure-x.app.plist` · Linux `~/.config/autostart/securex.desktop` · Windows `HKCU\...\Run` |
| `git` shim | `~/.secure-x/bin/git` |
| PATH line (marked `# >>> securex >>>`) | `~/.zshenv`, `~/.zshrc` (and `~/.bashrc` on Linux) |
| Its own data | `~/.secure-x/` |

It never needs `sudo` and only writes to your home folder (plus your system temp folder while a scan runs). And its own edits to your shell files are recorded so its tamper watcher doesn't flag them (but flags anyone else's).

**If you want zero trust in our binary:** read the source (it is under 2,000 lines of Rust, excluding tests), build it with `cargo build --locked`, and run `securex-app install` from your build.

## Honest limits

securex is a **tripwire, not a sandbox.** Please read this part.

- **Heuristics, not a malware engine.** It catches the common, lazy and well-known patterns. Obfuscated payloads, novel techniques and malicious code buried in ordinary source or dependencies will not be found. A clean report is *"nothing obvious"*, never *"safe"*. For genuinely untrusted code, use a VM or container.
- **False positives happen.** Plenty of legitimate projects have install scripts, devcontainers or agent files. Findings tell you what to look at, not who is guilty.
- **The shim can be bypassed.** Anything that calls `/usr/bin/git` by absolute path, or brings its own PATH or git library (some IDEs, GUI clients, agents, `cargo`, Go), skips it. The background watcher is the safety net for repos that land on disk anyway.
- **It judges committed files**, not what a program does when it runs, and not the permissions an app has actually been *granted*.
- **Not notarized.** The macOS build is ad-hoc signed. macOS will warn on first launch, and securex's own checks would rate an ad-hoc binary as "no developer identity". Notarization needs a paid Apple Developer ID, which this project does not have yet. Build from source or verify the attestation if that matters to you.
- **Platform maturity:** macOS is the daily-driven platform. Linux and Windows build and pass CI, but the window, tray and notifications have had far less real-world use. Windows has no shim installer yet.

## How it works

```
git clone URL ──► git shim ──► scan (bare fetch, read-only) ──► report
                                     │                              │
                          HIGH/CRIT? ├─ block / confirm             └─► ~/.secure-x/history.jsonl
                                     └─ else hardened clone                        │
                                                                                   ▼
background thread (every 60s) ── persistence-file diff, new repos ───►  tray app: notify + red dot
                  (every 5 min) ── rescan repos whose HEAD changed ──►
```

| Path | What |
|---|---|
| `crates/core` | Scanner, rules, repo discovery, watcher (`securex-core`) |
| `crates/shim` | The `git` shim binary |
| `crates/app` | Tray app, window UI (`ui/repos.html`), login-item installer |
| `assets/` | Logo, icon, banner. `scripts/make_assets.py` regenerates derived assets |
| `legacy/` | The original Python prototypes (superseded, kept for reference) |

## Develop

```bash
cargo test --workspace        # builds throwaway git repos in temp dirs; no network
./scripts/bundle.sh           # macOS .app bundle
```

CI builds and tests on Ubuntu, macOS and Windows for every push. The integration tests drive real `git` against fixture repos and run on Unix; Windows CI currently covers build and unit tests.

## Releasing

```bash
git tag v0.1.0 && git push origin v0.1.0
```

builds all three platforms, writes `SHA256SUMS.txt`, attests provenance and publishes the release.

## License

No license has been chosen yet. Until one is added, the default is all rights reserved.
