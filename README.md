<div align="center">

<img src="src-tauri/icons/icon.png" width="96" alt="AgentSweep Icon" />

# AgentSweep

**Reclaim tens of gigabytes of AI agent bloat, build artifacts, MCP caches, and local LLM/Docker storage — safely, honestly, and natively.**

*Built in pure Rust + Tauri v2 — zero Node.js, zero Electron, zero npm dependencies.*

[![CI](https://img.shields.io/github/actions/workflow/status/tsumon/agent-sweep/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI)](https://github.com/tsumon/agent-sweep/actions/workflows/ci.yml)
[![Release v1.0.0](https://img.shields.io/github/v/release/tsumon/agent-sweep?style=flat-square&logo=github&label=Release)](https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg?style=flat-square)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B%20(Edition%202024)-DEA584.svg?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-5B6CF9.svg?style=flat-square)](#platform-prerequisites)
[![Tauri v2](https://img.shields.io/badge/Tauri%20v2-Zero%20Node.js-24C8D8.svg?style=flat-square&logo=tauri&logoColor=white)](https://v2.tauri.app/)

<p>
  <strong>English</strong> · <a href="README.zh-CN.md">简体中文</a>
</p>

<p>
  <a href="#visual-showcase">Showcase</a> ·
  <a href="#whats-new-in-v100">v1.0.0 Highlights</a> ·
  <a href="#why-agentsweep">Why AgentSweep</a> ·
  <a href="#what-it-cleans">What It Cleans</a> ·
  <a href="#honest-space-accounting">Honest Accounting</a> ·
  <a href="#7-stage-fail-closed-safety-architecture">Safety Engine</a> ·
  <a href="#installation--quick-start">Quick Start</a> ·
  <a href="#cli-reference">CLI</a> ·
  <a href="#workspace-architecture">Architecture</a>
</p>

<p>
  <a href="https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0"><strong>Download v1.0.0</strong></a> ·
  <a href="https://github.com/tsumon/agent-sweep/releases/latest">Latest Release</a>
</p>

</div>

---

## Visual Showcase

| Overview Dashboard (Obsidian Glass Dark · 简体中文) | 2-Ring Interactive Sunburst (Obsidian Glass Dark · 简体中文) |
| :---: | :---: |
| ![Overview Dashboard](docs/assets/overview-dark-zh.png)<br/><sub>Animated SVG Donut Gauge, honest **Reclaimable vs. Shared vs. Physical / Logical** accounting, 2×2 Quick Presets, Cumulative Savings Sparkline, and live macOS FDA / `Docker.raw` advisories.</sub> | ![2-Ring Interactive Sunburst](docs/assets/sunburst-dark-zh.png)<br/><sub>Dual-ring category + item sunburst chart with instant drill-down, click-to-toggle selection, Reclaimable / Physical mode switching, and live center telemetry.</sub> |
| **Slide-Over Item Detail Inspector (Dark · 简体中文)** | **Settings & Protection (Porcelain Precision Light · English)** |
| ![Slide-Over Item Detail Inspector](docs/assets/inspector-dark-zh.png)<br/><sub>Visual **7-Stage Safety Checklist**, top largest sub-files drilldown, size/hardlink breakdown, risk tier rationale, and one-click whitelist / OS Reveal actions.</sub> | ![Settings & Protection](docs/assets/settings-light-en.png)<br/><sub>Porcelain Precision Light theme with scoped workspace scan roots, 1d–90d active-days protection window, whitelist paths & globs, category toggles, and instant EN / 简体中文 switching.</sub> |

<details>
<summary><strong>Also included: CJK-Safe Squarified Treemap v2</strong> — click to preview <code>docs/assets/treemap-dark-zh.png</code></summary>

<p align="center">
  <img src="docs/assets/treemap-dark-zh.png" alt="Interactive CJK-Safe Squarified Treemap v2 (Dark · 简体中文)" />
  <br/>
  <sub>Switch seamlessly between the <strong>2-Ring Sunburst</strong> and <strong>CJK-Safe Squarified Treemap v2</strong> — crisp CJK/Latin width measurement, category drill-down, instant toggle selection, and T1 / T2 / T3 hover telemetry.</sub>
</p>

</details>

---

## What's New in v1.0.0

Grab pre-built desktop installers and CLI binaries from **[AgentSweep v1.0.0 Release](https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0)** (or always track **[Latest Release](https://github.com/tsumon/agent-sweep/releases/latest)**).

- **Flagship Dual-Theme Aesthetic**: Hand-crafted **Obsidian Glass Dark** & **Porcelain Precision Light** themes with specular glass elevation, tabular numerics, and zero frontend build tooling.
- **Data-Rich Overview Dashboard**: **Animated SVG Donut Gauge**, **2×2 Quick Presets** (`Safe Quick`, `AI Media & Logs`, `Stale Builds`, `Deep Caches`), **Cumulative Savings Sparkline** computed from your audit journal, **Live Scan Radar**, and a **Celebratory Post-Cleanup Summary**.
- **Dual Space Visualizers**: **2-Ring Interactive Sunburst** paired with **CJK-Safe Squarified Treemap v2** (accurate full-width/half-width glyph layout, breadcrumb drill-down, Reclaimable vs. Physical toggle).
- **Slide-Over Item Detail Inspector**: Click any item to inspect its **Visual 7-Stage Safety Checklist**, **Top Largest Sub-Files** (bounded read-only scan), inode/hardlink breakdown, and instant whitelist / reveal actions.
- **Keyboard-First Power Flow**: Global **`⌘K` / `Ctrl+K` Command Palette** to switch views, launch scans, trigger Quick Presets, toggle theme/language, and search discovered items without leaving the keyboard.
- **Native Desktop Polish**: **macOS Overlay titlebar** integration, **dynamic system tray stats** showing live reclaimable & lifetime freed totals, and monitor-validated window geometry persistence.
- **Expanded 3-OS Rule Coverage**: Added **Kiro**, **Trae**, unified coverage across **all 8 VS Code forks** (VS Code, VS Code Insiders, Cursor, Windsurf, Antigravity, VSCodium, Kiro, Trae), **JetBrains** IDEs & AI Assistant, **Gemini CLI**, **Docker Buildx** (`docker buildx du` + `buildx prune`), **CocoaPods**, **Android**, **Rustup**, **NuGet**, and **PyTorch / Triton** caches.
- **Upgraded Companion CLI (`agent-sweep`)**: New `completions` (`zsh`/`bash`/`fish`/`powershell`/`elvish`), `scan --preset <PRESET>`, `stats`, and `inspect <PATH>` subcommands, plus `--color <auto|always|never>` and `--no-color` global ANSI controls.

---

## Why AgentSweep?

Modern AI-assisted development quietly devours **20–100+ GB** of SSD capacity behind the scenes:

- **AI Coding Agents & IDEs** (**Antigravity**, **Claude Code**, **Cursor**, **Windsurf**, **Kiro**, **Trae**, **Gemini CLI**, **Codex CLI**, **Cline / Roo Code**, **OpenCode**, **JetBrains**, **Zed AI**, **Aider**) accumulate gigabytes of headless browser recordings, session transcripts, scratch artifacts, edit checkpoints, and orphaned IDE caches.
- **Parallel Agent Worktrees & Build Outputs** multiply Rust `target/`, `node_modules`, Python `.venv`, `.next`/`.turbo`, Xcode `DerivedData`, CocoaPods, Android/Gradle, and Rustup toolchains across duplicated Git worktrees and agent sandboxes.
- **Ephemeral Browser, Package & MCP Caches** pile up in Playwright/Puppeteer Chromium bundles, npm `_npx` / Bun `bunx-*` MCP runtimes, `pnpm` stores, `uv` archives, Cargo registries, NuGet, Conda/Mamba, and Homebrew caches.
- **Local LLMs & Containers** leave behind multi-gigabyte Ollama / HuggingFace / LM Studio / PyTorch / Triton weights & kernels, Docker BuildKit & Buildx layers, and sparse VM disk images (`Docker.raw`, WSL2 `ext4.vhdx`).

Generic disk cleaners are not built for AI developer machines — they miss agent directories, inflate numbers with sparse VM files or hardlinked stores, accidentally trigger iCloud/OneDrive downloads, or dangerously wipe active projects, dirty Git worktrees, SQLite databases, and credentials.

**AgentSweep** is engineered specifically for AI developers:

- **Pure Rust + Tauri v2 (Zero Node.js)**: Native desktop app (`cleaner-app`) and scriptable companion CLI (`agent-sweep`) sharing one Rust core — no Electron bloat, no `node_modules`, no bundler.
- **7-Stage Fail-Closed Safety Engine**: If any safety check fails or cannot be verified, AgentSweep blocks the item instead of guessing safe.
- **Honest Physical, Hardlink & Sparse Accounting**: Distinguishes what is truly freed *right now* from shared hardlinks and sparse apparent size.
- **Bilingual Desktop UI + Automation-Ready CLI**: Full **English / 简体中文** localization, Obsidian Glass Dark & Porcelain Precision Light themes, 2-Ring Sunburst + CJK-Safe Treemap v2, `⌘K` Command Palette, OS Trash undo, and `--json` CLI pipelines.

---

## What It Cleans

Cross-platform discovery across **macOS**, **Windows**, and **Linux** organized into **4 canonical categories** with single-owner deduplication (so overlapping caches are never double-counted):

| Category (`--category`) | Key Targets Discovered (macOS / Windows / Linux) | Risk Tiers | Safe Clean Strategies |
| :--- | :--- | :--- | :--- |
| **1. AI Agent & IDE Data**<br/>`agent-data` | **All 8 VS Code Forks** (**VS Code**, **VS Code Insiders**, **Cursor**, **Windsurf**, **Antigravity**, **VSCodium**, **Kiro**, **Trae** — `CachedData`, `GPUCache`, `DawnCache`, orphaned `workspaceStorage`, `User/History`), **Antigravity** (`browser_recordings`, `brain/*/scratch`, aged sessions), **Gemini CLI**, **Claude Code** (`projects/*/*.jsonl` transcripts — never `memory/` or `~/.claude.json`), **Kiro & Trae** home data, **JetBrains** IDEs & AI Assistant caches/logs, **Codex CLI**, **OpenCode**, **Cline / Roo Code**, **Zed AI**, **Aider**, **GitHub Copilot**, **Goose** | `T1` Safe caches (auto-selected)<br/>`T2` Transcripts & history (unchecked)<br/>`T3` SQLite DBs (`state.vscdb`, `opencode.db`, `db.sqlite`) | OS Trash (`NSFileManager` / Recycle Bin / XDG Trash)<br/>`VacuumOffline` advisory for SQLite DBs (never raw-deleted) |
| **2. Project Build Artifacts**<br/>`project-builds` | Scoped strictly to user-configured workspace scan roots (`~/Projects`, `~/Code`, etc.): `node_modules` (verified via `package.json` + APFS/pnpm hardlink awareness), `.next` / `.nuxt` / `.turbo` / `dist` / `build` / `out` (verified git-untracked), Python `.venv` / `__pycache__`, Rust `target/`, Swift `.build/`, Gradle / Maven, Go `GOCACHE` / `GOMODCACHE`, macOS Xcode `DerivedData` / `CoreSimulator` / `Archives`, **CocoaPods** & Carthage, **Android** SDK/Gradle/AVD caches, **Rustup** downloads/toolchains, Git worktrees & agent sandboxes, test media (`playwright-report`, `test-results`, `cypress/videos`) | `T1` Rebuildable outputs (auto-selected when outside active window)<br/>`T2` Stale worktrees & archives (unchecked) | OS Trash<br/>`DelegateCli` (`git worktree remove` without `--force`, `git worktree prune`, `go clean`) |
| **3. Developer & MCP Caches**<br/>`tool-caches` | Playwright / Puppeteer / Selenium browsers, npm `_cacache` & `_npx` (tagged `mcp`), pnpm global store & `dlx`, Yarn Classic / Berry, Bun cache & `bunx-*`, Deno, `uv` (`archive-v0`, `environments-v0`), pip, Poetry cache (never `virtualenvs/`), Conda / Mamba, Cargo `registry/` & `git/` (never `bin/` or `credentials.toml`), **NuGet**, Scoop, compiler caches (`sccache`/`ccache`), Electron caches, Homebrew caches, MCP logs/caches | `T1` Safe rebuildable caches (auto-selected) | OS Trash<br/>Allowlisted `DelegateCli` (`pnpm store prune`, `uv cache prune`, `brew cleanup --prune=all`) |
| **4. Local Models & Docker**<br/>`models-docker` | **Ollama** manifests & unique/shared blobs, **HuggingFace Hub** (`models--*`, `datasets--*`, `xet/`, `.incomplete` — strictly preserving HF tokens), **LM Studio**, **llama.cpp**, **vLLM**, **PyTorch / Triton** (Inductor, Triton kernels, Whisper/CLIP/Torch Hub caches), **Docker** BuildKit cache, **Docker Buildx** container-builder cache (`docker buildx du`), dangling images / stopped containers / unused volumes (`docker system df`), sparse VM disks (`Docker.raw`, OrbStack `data.img`, Colima, WSL2 `docker_data.vhdx` / `ext4.vhdx`) | `T1` BuildKit, Buildx, PyTorch/Triton & dangling images<br/>`T3` Local LLM weights & unused volumes (unchecked)<br/>`Advisory` Sparse VM disks (`reclaimable = 0`) | Allowlisted `DelegateCli` (`ollama rm <model:tag>`, `docker builder/buildx/image/container/volume prune`)<br/>`AdvisoryOnly` for sparse VM disks (never raw-deleted) |

**Risk Tier & Strategy Legend:**
- **`T1` Safe / Rebuildable** — Ephemeral caches & deterministic build outputs; eligible for default selection once all 7 safety stages pass.
- **`T2` Caution / History** — Session logs, transcripts, or worktrees worth reviewing first; unchecked by default.
- **`T3` High-Risk** — Multi-GB local LLM weights, Docker volumes, or SQLite state databases; always unchecked by default (and SQLite/VM disks are never raw-deleted).
- **Strategies** — **OS Trash** (`NSFileManager` on macOS, Recycle Bin on Windows, XDG Trash on Linux), **`DelegateCli`** (strict non-shell allowlist with timeout), **`VacuumOffline`** (non-destructive SQLite compaction guidance), and **`AdvisoryOnly`** (guided host-tool reclaim instructions with `reclaimable = 0`).

---

## Honest Space Accounting

> [!IMPORTANT]
> Many disk cleaners report misleading "100 GB freed!" figures by summing apparent sizes of sparse VM images and double-counting hardlinked package stores. AgentSweep separates every byte into transparent, verifiable metrics.

| Metric | What It Measures | Why It Matters |
| :--- | :--- | :--- |
| **Reclaimable Now** | Unique physical blocks actually freed immediately upon deletion | No inflated promises — excludes shared hardlinks and advisory-only VM files |
| **Shared / Hardlinked** | Multi-link inodes deduplicated by `(dev, ino)` / file index across `pnpm`, `uv`, Cargo, and `node_modules` | Deleting one project's `node_modules` will not free bytes still referenced by a global store |
| **Physical vs. Apparent (Logical)** | Real allocated blocks (`st_blocks * 512` on Unix; compressed/allocated size on Windows) vs. logical file length | A 64 GB sparse `Docker.raw` or WSL2 `ext4.vhdx` using 11.4 GB on disk never inflates totals |
| **APFS CoW Awareness** | Explicit Copy-on-Write / clone estimation disclosures on macOS APFS volumes | Makes users aware when cloned directories share underlying extents |
| **Zero Cloud Hydration** | Detects and skips macOS iCloud (`SF_DATALESS` / `.icloud`) and Windows OneDrive (`FILE_ATTRIBUTE_OFFLINE` / recall attributes) placeholders | Scanning never accidentally triggers gigabytes of cloud downloads |

---

## 7-Stage Fail-Closed Safety Architecture

Every discovered candidate passes through a defense-in-depth pipeline during **scan**, **plan creation**, and **immediately before execution**. If any stage fails or cannot be verified, AgentSweep **fails closed** and blocks the item.

```mermaid
flowchart LR
    C["Candidate Discovered"] --> S1["1. Path, Symlink & Cloud Guard"]
    S1 --> S2["2. Immutable OS & Credential Denylist"]
    S2 --> S3["3. Whitelist & .agent-cleaner-ignore"]
    S3 --> S4["4. Active-Days & 30m Session Floor"]
    S4 --> S5["5. Read-Only Git Worktree Guard"]
    S5 --> S6["6. Process, SQLite WAL & File Locks"]
    S6 --> S7A["7a. SHA-256 PlanManifest (Dry-Run)"]
    S7A --> S7B["7b. TOCTOU Verify, OS Trash & Audit Journal"]
    S1 -. "Fail-Closed" .-> BLK["Blocked / Protected"]
    S2 -. "Fail-Closed" .-> BLK
    S3 -. "Fail-Closed" .-> BLK
    S4 -. "Fail-Closed" .-> BLK
    S5 -. "Fail-Closed" .-> BLK
    S6 -. "Fail-Closed" .-> BLK
    S7B -. "Hash/TOCTOU Mismatch" .-> BLK
```

1. **Canonical Path, Symlink Escape, OS Flags & Cloud Guards** — Non-following parent canonicalization, strict root containment, refusal to follow or delete symlinks or NTFS reparse points, macOS SIP / immutable `st_flags` (`UF_IMMUTABLE` / `SF_IMMUTABLE` / `SF_RESTRICTED`) checks, and cloud placeholder protection.
2. **Immutable OS Root & Credential Denylist** — Un-overridable protection for OS roots (`/`, `/System`, `/Applications`, `C:\Windows`), `$HOME` personal directories (`Desktop`, `Documents`, `Downloads`, `.ssh`, `.gnupg`, `.aws`, `.kube`), and sensitive files (`*auth*.json`, `*credential*`, `*secret*`, `*token*`, `.env*`, `settings*.json`, `mcp*.json`, `CLAUDE.md` / `AGENTS.md` / `GEMINI.md`, `*.pem` / `*.key`, `state.vscdb`).
3. **User Whitelists & `.agent-cleaner-ignore`** — Honors `whitelistPaths`, compiled `whitelistGlobs`, and per-project `.agent-cleaner-ignore` sentinel files.
4. **Active-Days Window & 30-Minute Live Session Floor** — Protects projects with recent `.git/index`, lockfile, or source modifications within `activeDaysThreshold` (default: **7 days**), plus an un-overridable **30-minute live session floor** on `agent-data`.
5. **Read-Only Git Worktree Guard** — Inspects `.git` admin state (`MERGE_HEAD`, `REBASE_HEAD`, `index.lock`, `locked`) and runs strictly read-only `git --no-optional-locks` (`GIT_OPTIONAL_LOCKS=0`) to block dirty, untracked, unpushed, detached, or stashed worktrees — failing closed if `git` errors.
6. **Active Process, SQLite WAL & File Lock Guard** — Detects running AI agent/IDE processes, project CWD/cmdline locks, active SQLite `-wal` / `-shm` / `-journal` sidecars, lockfiles / live `*.pid` files, Unix `fcntl(F_GETLK)` locks, and Windows Restart Manager file lockers.
7. **SHA-256 `PlanManifest`, TOCTOU Re-Verification, OS Trash & Audit Journal**:
   - **Stage 7a (Dry-Run Plan)**: Freezes a SHA-256 signed `PlanManifest` pinning each target's `(dev, ino)` / file identity and `mtime` without modifying disk.
   - **Stage 7b (Execution & Undo)**: Verifies the plan SHA-256 digest and TOCTOU identity/`mtime` immediately before every action; defaults to **OS Trash** (`NSFileManager` on macOS, Recycle Bin on Windows, XDG Trash on Linux); requires explicit double confirmation (`--permanent --i-understand-permanent`) for opt-in permanent deletion; restricts `DelegateCli` to a strict non-shell executable allowlist (with timeout, and `git worktree remove --force` forbidden); logs every intent and outcome to an append-only rotating `journal.jsonl` with `undo` support.

---

## Installation & Quick Start

### 1. Download Pre-Built Releases (`v1.0.0`)

Grab native desktop installers and standalone `agent-sweep` CLI archives from **[GitHub Release v1.0.0](https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0)** (or **[Latest Release](https://github.com/tsumon/agent-sweep/releases/latest)**):

- **macOS (Apple Silicon & Intel)**: `.dmg`, `.app.tar.gz`, and `agent-sweep-{aarch64,x86_64}-apple-darwin.tar.gz`
- **Windows (x64)**: `.msi`, `.exe` (NSIS), and `agent-sweep-x86_64-pc-windows-msvc.zip`
- **Linux (x64)**: `.AppImage`, `.deb`, and `agent-sweep-x86_64-unknown-linux-gnu.tar.gz`
- Every release ships with a unified `SHA256SUMS.txt` and GitHub build provenance attestations.

### 2. Build & Run from Source (Pure Cargo, Zero Node.js)

Requires **Rust 1.95+** (Edition 2024) — no Node.js, no npm, no frontend bundler.

```bash
git clone https://github.com/tsumon/agent-sweep.git
cd agent-sweep

# Launch the native Tauri v2 desktop app (embeds ../ui directly)
cargo run --release -p cleaner-app

# Or run the standalone headless CLI
cargo run --release -p cleaner-cli -- scan
```

> [!TIP]
> To package native OS installers locally (`.dmg` / `.msi` / `.AppImage` / `.deb`), install the zero-Node Tauri CLI and run:
> ```bash
> cargo install tauri-cli --version "^2" --locked
> cargo tauri build
> ```

### 3. Preview the UI in Any Browser (Offline Mock Mode)

Want to explore the Obsidian Glass Dark & Porcelain Precision Light themes, 2-Ring Sunburst, CJK-Safe Treemap v2, Slide-Over Inspector, `⌘K` Command Palette, and EN / 简体中文 switching without compiling Rust?

```bash
python3 -m http.server 8080 --directory ui
# Open http://localhost:8080
```

When `window.__TAURI__` is absent, `ui/js/ipc.js` automatically activates a clearly badged **Demo Data** mock backend so all 5 views (`Overview`, `Space Map`, `Cleanup List`, `History & Undo`, `Settings`) run interactively in-memory without touching your disk.

---

## CLI Reference

The companion binary is named **`agent-sweep`** (built from crate `cleaner-cli`).

### Everyday Workflow Cheatsheet

```bash
# 1. Inspect OS permissions (macOS Full Disk Access), detected CLIs, and disk volumes
agent-sweep doctor

# 2. Strictly read-only scan across all 4 categories — or run a built-in Quick Preset
agent-sweep scan
agent-sweep scan --preset safe-quick --plan quick-plan.json

# 3. Scan a project root and freeze a SHA-256 signed Trash plan
agent-sweep scan \
  --category project-builds \
  --root ~/Projects \
  --active-days 14 \
  --plan cleanup-plan.json

# 4. Inspect the largest immediate sub-files/subdirectories inside a heavy directory (read-only)
agent-sweep inspect ~/Projects/my-app/target --limit 15

# 5. Dry-run preview (default whenever --yes is omitted — zero files touched)
agent-sweep clean --plan cleanup-plan.json

# 6. Execute the signed plan (moves eligible targets to OS Trash)
agent-sweep clean --plan cleanup-plan.json --yes

# 7. View cumulative lifetime disk space savings & audit history, or undo a run
agent-sweep stats
agent-sweep history --limit 50
agent-sweep undo <run-id>

# 8. Protect critical workspaces or patterns from ever being cleaned
agent-sweep whitelist add ~/Projects/production-core
agent-sweep whitelist add "**/important-checkpoints/**" --glob
agent-sweep whitelist list

# 9. Install shell completions (zsh / bash / fish / powershell / elvish)
agent-sweep completions zsh > ~/.zsh/completions/_agent-sweep

# 10. Machine-readable JSON output for scripts & CI pipelines (with ANSI color controls)
agent-sweep --no-color scan --json | jq '.items | length'
```

### Global Flags & Subcommands

Global flags accepted by every subcommand:
- `--config <PATH>` — Override path to `config.toml` (default: OS app config directory).
- `--journal <PATH>` — Override path to `journal.jsonl` (default: OS app local data directory).
- `--color <auto|always|never>` — Control ANSI terminal color output (default: `auto`, honors `NO_COLOR` / `CLICOLOR_FORCE`).
- `--no-color` — Explicitly disable ANSI colors (overrides `--color` and `CLICOLOR_FORCE`).

| Subcommand | Key Flags | Behavior |
| :--- | :--- | :--- |
| `scan` | `--category <agent-data\|project-builds\|tool-caches\|models-docker>` (repeatable / comma-delimited), `--preset <safe-quick\|ai-media-logs\|stale-builds\|deep-caches>`, `--root <PATH>` (repeatable), `--active-days <DAYS>`, `--plan <FILE>`, `--include-caution`, `--mode <trash\|permanent>` (default `trash`), `--json` | Strictly read-only discovery, physical/hardlink sizing, 7-stage safety evaluation, Quick Preset filtering, and optional SHA-256 `PlanManifest` export. |
| `clean` | `--plan <FILE>` (required), `--dry-run` (default unless `--yes`), `--yes`, `--permanent`, `--i-understand-permanent`, `--json` | Verifies SHA-256 & previews or executes a `PlanManifest`. Permanent deletion fails closed unless the plan mode is `permanent` **and** `--yes --permanent --i-understand-permanent` are all passed. |
| `inspect` | `<PATH>`, `--limit <N>` (default `15`, clamped `1..=50`), `--json` | Bounded, strictly read-only inspection of the largest immediate sub-files and subdirectories inside any candidate path. |
| `stats` | `--json` | Computes cumulative lifetime disk space reclaimed, total runs, and category/trend savings statistics from `journal.jsonl`. |
| `whitelist` | `list [--json]`, `add <PATH> [--glob] [--json]`, `remove <PATH> [--glob] [--json]` | Inspects or updates protected `whitelistPaths` and `whitelistGlobs` in `config.toml`. |
| `history` | `--limit <N>` (default `50`), `--json` | Displays recent cleanup and undo audit records from `journal.jsonl`. |
| `undo` | `<RUN_ID>`, `--json` | Restores trashed items from a run via OS Trash on Linux/Windows, or reports Finder `~/.Trash` recovery paths on macOS. |
| `doctor` | `--json` | Reports OS/arch, non-prompting macOS Full Disk Access status, external CLI versions (`git`, `docker`, `ollama`, `pnpm`, `uv`, `go`, `brew`, `xcrun`), disk volumes, and sparse VM advisories. |
| `completions` | `<zsh\|bash\|fish\|powershell\|elvish>` | Generates native shell completion scripts to stdout via `clap_complete`. |

> **Exit codes:** `0` on success, `2` when `clean` or `undo` finishes with partial item failures, and `1` on fatal or validation errors (such as a tampered plan SHA-256 digest).

---

## Workspace Architecture

```text
agent-sweep/
├── Cargo.toml                 # Workspace root (v1.0.0, Rust Edition 2024, MSRV 1.95)
├── crates/
│   ├── cleaner-core/          # DTOs, TOML config, physical/hardlink sizing, Quick Presets, Item Inspector, parallel ScanCoordinator
│   ├── cleaner-rules/         # 4-category cross-platform discovery catalog (macOS / Windows / Linux)
│   ├── cleaner-safety/        # 7-stage fail-closed evaluator, PlanBuilder, PlanExecutor, AuditJournal, SavingsStats, Doctor
│   └── cleaner-cli/           # Standalone `agent-sweep` CLI binary (9 subcommands + shell completions + ANSI palette)
├── src-tauri/                 # Thin Tauri v2 desktop shell (`cleaner-app`: 16 IPC commands, dynamic tray, macOS overlay titlebar, window-state)
├── ui/                        # Zero-Node static HTML / CSS / ES-modules frontend (Obsidian/Porcelain themes, Sunburst, Treemap v2, Inspector, ⌘K Palette, Mock Mode)
├── docs/assets/               # Verified v1.0.0 flagship showcase screenshots
└── .github/workflows/         # 3-OS CI (`ci.yml`) and zero-Node desktop + CLI release matrix (`release.yml`)
```

---

## Platform Prerequisites

Building from source requires **Rust 1.95+** (Edition 2024) and **zero Node.js / npm**.

### macOS (Apple Silicon & Intel, macOS 11.0+)
- Install Xcode Command Line Tools:
  ```bash
  xcode-select --install
  ```
- Builds with **Hardened Runtime** enabled (no App Sandbox, so scanning developer workspaces works seamlessly). **Full Disk Access** is optional — never required for `~/Projects`, `~/.gemini`, `~/.claude`, `~/.codex`, or `~/.cargo` — and `doctor` checks TCC availability non-intrusively without triggering OS popups.

### Windows (x64)
- **Visual Studio 2022 Build Tools** with the *"Desktop development with C++"* workload.
- **Microsoft Edge WebView2 Runtime** (pre-installed on Windows 10/11).
- Embeds a `longPathAware` + Common Controls v6 application manifest via `src-tauri/build.rs` to handle deep `node_modules` trees exceeding `MAX_PATH`.

### Linux (Ubuntu 22.04+ / Debian)
Install Tauri v2 / WebKitGTK system libraries:

```bash
sudo apt-get update
sudo apt-get install -y \
  build-essential \
  pkg-config \
  libssl-dev \
  libgtk-3-dev \
  libwebkit2gtk-4.1-dev \
  libappindicator3-dev \
  librsvg2-dev \
  patchelf
```

---

## License

Dual-licensed under either of the following, at your option:

- **[MIT License](LICENSE-MIT)**
- **[Apache License, Version 2.0](LICENSE-APACHE)**
