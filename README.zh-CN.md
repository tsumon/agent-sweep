<div align="center">

<img src="src-tauri/icons/icon.png" width="96" alt="AgentSweep 图标" />

# AgentSweep

**面向 AI 时代开发者的跨平台磁盘空间清理工具 — 安全、诚实、原生回收 AI Agent、构建产物、MCP 缓存与本地模型/容器占用。**

*纯 Rust + Tauri v2 构建 — 零 Node.js、零 Electron、零 npm 依赖。*

[![CI](https://img.shields.io/github/actions/workflow/status/tsumon/agent-sweep/ci.yml?branch=main&style=flat-square&logo=githubactions&logoColor=white&label=CI)](https://github.com/tsumon/agent-sweep/actions/workflows/ci.yml)
[![Release v1.0.0](https://img.shields.io/github/v/release/tsumon/agent-sweep?style=flat-square&logo=github&label=Release)](https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0)
[![License](https://img.shields.io/badge/License-MIT%20%2F%20Apache--2.0-blue.svg?style=flat-square)](LICENSE-MIT)
[![Rust](https://img.shields.io/badge/Rust-1.95%2B%20(Edition%202024)-DEA584.svg?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-macOS%20%7C%20Windows%20%7C%20Linux-5B6CF9.svg?style=flat-square)](#平台编译前置依赖)
[![Tauri v2](https://img.shields.io/badge/Tauri%20v2-Zero%20Node.js-24C8D8.svg?style=flat-square&logo=tauri&logoColor=white)](https://v2.tauri.app/)

<p>
  <a href="README.md">English</a> · <strong>简体中文</strong>
</p>

<p>
  <a href="#界面预览">界面预览</a> ·
  <a href="#v100-旗舰版核心升级">v1.0.0 升级亮点</a> ·
  <a href="#为什么选择-agentsweep">为什么选择 AgentSweep</a> ·
  <a href="#支持清理的四大分类">清理范围</a> ·
  <a href="#真实可靠的磁盘空间核算">空间核算</a> ·
  <a href="#七阶段-fail-closed-安全架构">安全架构</a> ·
  <a href="#安装与快速开始">快速开始</a> ·
  <a href="#cli-命令速查">CLI 速查</a> ·
  <a href="#工作区架构">工作区架构</a>
</p>

<p>
  <a href="https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0"><strong>下载 v1.0.0 正式版</strong></a> ·
  <a href="https://github.com/tsumon/agent-sweep/releases/latest">最新发行版</a>
</p>

</div>

---

## 界面预览

| 总览仪表盘（曜石玻璃深色 · 简体中文） | 双环交互式旭日图（曜石玻璃深色 · 简体中文） |
| :---: | :---: |
| ![总览仪表盘](docs/assets/overview-dark-zh.png)<br/><sub>动态 SVG 环形占比仪表、诚实区分**立即释放 / 共享硬链接 / 物理占用 / 逻辑大小**、2×2 快捷清理预设、历史累计节省趋势曲线及无损 macOS FDA / `Docker.raw` 指引。</sub> | ![双环交互式旭日图](docs/assets/sunburst-dark-zh.png)<br/><sub>分类 + 条目双环空间旭日图，支持点击下钻、即时勾选清理、立即释放 / 物理占用视图切换与中心实时指标读数。</sub> |
| **侧滑条目详情检视抽屉（深色 · 简体中文）** | **安全设置与保护策略（白瓷精密浅色 · English）** |
| ![侧滑条目详情检视抽屉](docs/assets/inspector-dark-zh.png)<br/><sub>可视化 **7 阶段安全检视清单**、目录内最大子文件/子目录排行、硬链接与物理块拆解、风险分级说明，以及一键加白名单 / 系统访达定位。</sub> | ![安全设置与保护策略](docs/assets/settings-light-en.png)<br/><sub>白瓷精密浅色主题（Porcelain Precision Light），自定义工作区扫描根目录、1–90 天活跃项目保护窗口、白名单路径与 Glob 规则、分类开关及中英文实时切换。</sub> |

<details>
<summary><strong>同时内置：中日韩文字防截断树状图 v2（CJK-Safe Treemap v2）</strong> — 点击展开预览 <code>docs/assets/treemap-dark-zh.png</code></summary>

<p align="center">
  <img src="docs/assets/treemap-dark-zh.png" alt="CJK 安全交互式树状空间分布图 v2（深色 · 简体中文）" />
  <br/>
  <sub>在<strong>双环旭日图</strong>与<strong>CJK 安全树状图 v2</strong>之间无缝切换 — 精准度量全角/半角字宽杜绝标签裁切，支持按分类下钻、单击勾选与 T1 / T2 / T3 悬浮检视卡。</sub>
</p>

</details>

---

## v1.0.0 旗舰版核心升级

前往 **[AgentSweep v1.0.0 正式版发布页](https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0)** 获取全平台原生桌面安装包与独立 CLI（或始终访问 **[最新发行版](https://github.com/tsumon/agent-sweep/releases/latest)**）。

- **旗舰级双主题视觉语言**：全新打造的 **Obsidian Glass Dark（曜石玻璃深色）** 与 **Porcelain Precision Light（白瓷精密浅色）** 主题，高光玻璃层次 + 等宽对齐数字，零前端打包依赖。
- **高信息密度总览仪表盘**：集成 **动态 SVG 环形占比仪表（Donut Gauge）**、**2×2 快捷清理预设**（一键安全快清 / AI 录屏与日志 / 过期构建产物 / 模型与容器深清）、基于审计日志计算的**累计空间节省趋势曲线（Sparkline）**、**实时扫描雷达（Live Scan Radar）**以及**清理完成庆祝总结卡片**。
- **双模式空间可视化引擎**：**双环交互式旭日图（2-Ring Sunburst）** + **CJK 安全矩形树状图 v2（CJK-Safe Treemap v2）**，完整支持面包屑下钻与「立即释放 / 物理占用」实时切换。
- **侧滑条目详情检视器（Slide-Over Inspector）**：点击任意扫描条目即可展开**可视化 7 阶段安全检查清单**、只读受限的**最大子文件/子目录排行**与完整空间核算明细。
- **键盘优先极速交互**：全局 **`⌘K` / `Ctrl+K` 命令面板（Command Palette）**，无需离开键盘即可快速切换视图、发起扫描、套用预设、切换主题/语言或模糊检索清理项。
- **原生桌面体验打磨**：支持 **macOS Overlay 无缝沉浸式标题栏**、实时显示可释放与累计节省空间的**动态系统托盘状态**，以及多显示器边界校验的窗口尺寸位置持久化。
- **全面扩展的三端扫描规则**：新增 **Kiro**、**Trae**、统一覆盖 **全部 8 款 VS Code 系 IDE**（VS Code、VS Code Insiders、Cursor、Windsurf、Antigravity、VSCodium、Kiro、Trae）、**JetBrains** 全家桶与 AI Assistant、**Gemini CLI**、**Docker Buildx**（`docker buildx du` + `buildx prune`）、**CocoaPods**、**Android**、**Rustup**、**NuGet** 及 **PyTorch / Triton** 编译与模型缓存。
- **增强型独立命令行（`agent-sweep`）**：新增 `completions`（支持 `zsh`/`bash`/`fish`/`powershell`/`elvish`）、`scan --preset <PRESET>`、`stats` 与 `inspect <PATH>` 子命令，并支持全局 `--color <auto|always|never>` 与 `--no-color` 终端配色控制。

---

## 为什么选择 AgentSweep？

现代 AI 编程工作流往往在不知不觉间吞噬 **20–100+ GB** 宝贵的 SSD 空间：

- **AI 编程 Agent 与 IDE 数据**：**Antigravity**、**Claude Code**、**Cursor**、**Windsurf**、**Kiro**、**Trae**、**Gemini CLI**、**Codex CLI**、**Cline / Roo Code**、**OpenCode**、**JetBrains**、**Zed AI**、**Aider** 会在后台沉淀大量浏览器录屏、会话历史、临时草稿、检查点与孤立缓存。
- **多 Worktree 并行构建膨胀**：AI Agent 自动创建的 Git Worktree 与沙箱副本，会让 Rust `target/`、`node_modules`、Python `.venv`、`.next`/`.turbo`、Xcode `DerivedData`、CocoaPods、Android/Gradle 与 Rustup 工具链成倍复制。
- **临时浏览器、包管理器与 MCP 缓存**：Playwright / Puppeteer 浏览器内核、npm `_npx` / Bun `bunx-*` 临时 MCP 运行时、`pnpm` 全局存储、`uv` 归档、Cargo 索引、NuGet、Conda/Mamba 与 Homebrew 缓存持续堆积。
- **本地大模型与容器镜像**：数 GB 至数十 GB 的 Ollama / HuggingFace / LM Studio / PyTorch / Triton 权重与算子缓存、Docker BuildKit 与 Buildx 层，以及不断膨胀的稀疏虚拟机镜像（`Docker.raw`、WSL2 `ext4.vhdx`）。

通用清理工具并不理解 AI 开发环境：它们要么漏掉 Agent 目录，要么把稀疏镜像和硬链接重复计入「可释放空间」，要么误触发 iCloud/OneDrive 云端下载，甚至直接破坏活跃项目、未提交的 Git Worktree、SQLite 数据库或密钥配置。

**AgentSweep** 专为 AI 开发者打造：

- **纯 Rust + Tauri v2（零 Node.js）**：桌面应用（`cleaner-app`）与命令行工具（`agent-sweep`）共用同一套 Rust 核心引擎，无 Electron 体积负担、无 `node_modules`、无需前端打包器。
- **七阶段 Fail-Closed 安全引擎**：只要任一安全校验失败或无法证实安全，一律默认拦截保护，绝不猜测放行。
- **诚实的物理块 / 硬链接 / 稀疏文件核算**：精准区分「此刻真正可回收的磁盘空间」与硬链接共享块、稀疏逻辑大小。
- **中英双语旗舰桌面端 + 可脚本化 CLI**：内置 **简体中文 / English**、曜石玻璃深色与白瓷精密浅色主题、双环旭日图 + CJK 安全树状图 v2、`⌘K` 命令面板、废纸篓撤销与 `--json` 自动化流水线支持。

---

## 支持清理的四大分类

覆盖 **macOS**、**Windows** 与 **Linux** 三端，按四大标准分类进行单一归属去重（重叠缓存绝不重复统计）：

| 分类（`--category`） | 跨平台核心扫描目标（macOS / Windows / Linux） | 风险分级 | 安全清理策略 |
| :--- | :--- | :--- | :--- |
| **1. AI Agent 与 IDE 数据**<br/>`agent-data` | **全部 8 款 VS Code 系 IDE**（**VS Code**、**VS Code Insiders**、**Cursor**、**Windsurf**、**Antigravity**、**VSCodium**、**Kiro**、**Trae** — `CachedData`、`GPUCache`、`DawnCache`、孤立 `workspaceStorage`、`User/History`）、**Antigravity**（`browser_recordings`、`brain/*/scratch`、过期会话）、**Gemini CLI**、**Claude Code**（`projects/*/*.jsonl` 对话记录 — 严格保护 `memory/` 与 `~/.claude.json`）、**Kiro 与 Trae** 家目录缓存/日志、**JetBrains** 全家桶与 AI Assistant 缓存/日志、**Codex CLI**、**OpenCode**、**Cline / Roo Code**、**Zed AI**、**Aider**、**GitHub Copilot**、**Goose** | `T1` 安全缓存（默认勾选）<br/>`T2` 历史/会话记录（默认不勾选）<br/>`T3` SQLite 数据库（`state.vscdb`、`opencode.db`、`db.sqlite`） | 系统废纸篓（macOS `NSFileManager` / Windows 回收站 / Linux XDG Trash）<br/>SQLite 数据库仅提供 `VacuumOffline` 离线压缩指引，绝不直接删除 |
| **2. 项目构建产物与 Worktree**<br/>`project-builds` | 严格限定于用户配置的工作区扫描目录（`~/Projects`、`~/Code` 等）：`node_modules`（校验 `package.json` 标记 + APFS/pnpm 硬链接感知）、`.next` / `.nuxt` / `.turbo` / `dist` / `build` / `out`（仅限 Git 未追踪产物）、Python `.venv` / `__pycache__`、Rust `target/`、Swift `.build/`、Gradle / Maven、Go `GOCACHE` / `GOMODCACHE`、macOS Xcode `DerivedData` / `CoreSimulator` / `Archives`、**CocoaPods** 与 Carthage、**Android** SDK/Gradle/AVD 缓存、**Rustup** 下载缓存与工具链、Git Worktree 与 Agent 沙箱、测试录屏与报告（`playwright-report`、`test-results`、`cypress/videos`） | `T1` 可重建构建产物（超出活跃保护期默认勾选）<br/>`T2` 孤立 Worktree 与归档（默认不勾选） | 系统废纸篓<br/>`DelegateCli`（`git worktree remove` 严禁 `--force`、`git worktree prune`、`go clean`） |
| **3. 浏览器、包管理与 MCP 缓存**<br/>`tool-caches` | Playwright / Puppeteer / Selenium 浏览器内核、npm `_cacache` 与 `_npx`（标记 `mcp`）、pnpm 全局存储与 `dlx`、Yarn Classic / Berry、Bun 缓存与 `bunx-*`、Deno、`uv`（`archive-v0`、`environments-v0`）、pip、Poetry 缓存（绝不触碰 `virtualenvs/`）、Conda / Mamba、Cargo `registry/` 与 `git/`（绝不触碰 `bin/` 或 `credentials.toml`）、**NuGet**、Scoop、编译器缓存（`sccache`/`ccache`）、Electron 缓存、Homebrew 缓存、MCP 日志与缓存 | `T1` 安全可重建缓存（默认勾选） | 系统废纸篓<br/>白名单 `DelegateCli`（`pnpm store prune`、`uv cache prune`、`brew cleanup --prune=all`） |
| **4. 本地大模型与 Docker**<br/>`models-docker` | **Ollama** 模型清单及独占/共享 Blob、**HuggingFace Hub**（`models--*`、`datasets--*`、`xet/`、`.incomplete` — 严格保留 HF Token）、**LM Studio**、**llama.cpp**、**vLLM**、**PyTorch / Triton**（Inductor、Triton 内核、Whisper/CLIP/Torch Hub 缓存）、**Docker** BuildKit 缓存、**Docker Buildx** 独立容器构建缓存（`docker buildx du`）、悬空镜像 / 已停止容器 / 未使用卷（`docker system df`）、稀疏虚拟机磁盘（`Docker.raw`、OrbStack `data.img`、Colima、WSL2 `docker_data.vhdx` / `ext4.vhdx`） | `T1` BuildKit、Buildx、PyTorch/Triton 与悬空镜像<br/>`T3` 本地大模型权重与容器卷（默认不勾选）<br/>`Advisory` 稀疏 VM 镜像（`reclaimable = 0`） | 白名单 `DelegateCli`（`ollama rm <model:tag>`、`docker builder/buildx/image/container/volume prune`）<br/>稀疏 VM 磁盘仅做 `AdvisoryOnly` 回收指引，绝不直接删文件 |

**风险分级与清理策略说明：**
- **`T1` 安全可重建**：临时缓存与确定性构建产物，通过全部 7 层安全校验后可默认勾选。
- **`T2` 需确认历史**：会话记录、编辑历史或闲置 Worktree，默认不勾选，交由用户确认。
- **`T3` 高风险项**：大型本地模型权重、Docker 数据卷或 SQLite 状态库，默认永不自动勾选（且 SQLite 与 VM 镜像严禁直接删除）。
- **安全执行策略**：默认移入**系统废纸篓**（macOS `NSFileManager` / Windows 回收站 / Linux XDG Trash）；支持白名单非 Shell **`DelegateCli`**、离线压缩 **`VacuumOffline`** 与零破坏 **`AdvisoryOnly`** 指引。

---

## 真实可靠的磁盘空间核算

> [!IMPORTANT]
> 许多清理工具把稀疏虚拟机逻辑大小和硬链接缓存直接相加，制造「可清理 100 GB」的虚假数字。AgentSweep 坚持逐字节诚实核算，拒绝数字注水。

| 统计维度 | 核算方式 | 解决的痛点 |
| :--- | :--- | :--- |
| **立即释放（Reclaimable Now）** | 仅统计删除后能够**立刻归还操作系统**的独占物理块 | 剔除共享硬链接与仅指引项（VM 磁盘），结果真实可靠 |
| **共享 / 硬链接（Shared / Hardlinked）** | 基于 `(dev, ino)` / 文件索引对 `pnpm`、`uv`、Cargo 与 `node_modules` 中的多链接 inode 去重 | 删除单个项目的 `node_modules` 时，不会误算仍被全局存储引用的空间 |
| **物理占用 vs. 逻辑大小** | Unix 采用 `st_blocks * 512` 真实物理块，Windows 采用压缩/已分配空间，与逻辑长度并列展示 | 64 GB 逻辑大小、实际仅占 11.4 GB 物理空间的稀疏 `Docker.raw` 或 WSL2 `vhdx` 不会虚增总额 |
| **APFS CoW 克隆感知** | 在 macOS APFS 卷上显式标注写时复制（Copy-on-Write）克隆估算提示 | 提醒用户克隆目录可能共享底层数据块 |
| **零云端占位符水合** | 自动识别并跳过 macOS iCloud（`SF_DATALESS` / `.icloud`）与 Windows OneDrive（`FILE_ATTRIBUTE_OFFLINE` 等脱机属性）占位文件 | 扫描绝不会意外触发数 GB 的云盘文件回源下载 |

---

## 七阶段 Fail-Closed 安全架构

每一个候选项在**扫描阶段**、**生成计划阶段**及**执行前瞬间**都会经过完整七层纵深防御流水线。任何阶段校验失败或状态无法确认时，一律 **Fail-Closed（故障安全拦截）**，宁可跳过也绝不误删。

```mermaid
flowchart LR
    C["发现候选项"] --> S1["1. 规范路径、符号链接与云占位符防护"]
    S1 --> S2["2. 不可覆盖的系统目录与凭据黑名单"]
    S2 --> S3["3. 用户白名单与 .agent-cleaner-ignore"]
    S3 --> S4["4. 活跃天数窗口与 30 分钟实时会话底线"]
    S4 --> S5["5. 只读 Git Worktree 状态守卫"]
    S5 --> S6["6. 活跃进程、SQLite WAL 与文件锁检测"]
    S6 --> S7A["7a. SHA-256 签名 PlanManifest (Dry-Run)"]
    S7A --> S7B["7b. TOCTOU 复验、系统废纸篓与审计日志"]
    S1 -. "安全拦截" .-> BLK["已拦截 / 受保护"]
    S2 -. "安全拦截" .-> BLK
    S3 -. "安全拦截" .-> BLK
    S4 -. "安全拦截" .-> BLK
    S5 -. "安全拦截" .-> BLK
    S6 -. "安全拦截" .-> BLK
    S7B -. "哈希或 TOCTOU 失配" .-> BLK
```

1. **规范路径、符号链接逃逸、系统标记与云文件防护** — 不跟随符号链接的父路径规范化、严格根目录边界校验、拒绝跟随或删除符号链接与 NTFS 重解析点、检查 macOS SIP / 不可变标记（`UF_IMMUTABLE` / `SF_IMMUTABLE` / `SF_RESTRICTED`）及云端占位符保护。
2. **不可覆盖的系统根目录与凭据黑名单** — 硬拦截系统核心目录（`/`、`/System`、`/Applications`、`C:\Windows`）、用户个人目录（`Desktop`、`Documents`、`Downloads`、`.ssh`、`.gnupg`、`.aws`、`.kube`）及敏感凭据/配置文件（`*auth*.json`、`*credential*`、`*secret*`、`*token*`、`.env*`、`settings*.json`、`mcp*.json`、`CLAUDE.md` / `AGENTS.md` / `GEMINI.md`、`*.pem` / `*.key`、`state.vscdb`）。
3. **用户白名单与 `.agent-cleaner-ignore`** — 严格遵守 `whitelistPaths`、编译后的 `whitelistGlobs` 匹配规则以及项目级 `.agent-cleaner-ignore` 哨兵文件。
4. **活跃天数保护窗口 + 30 分钟实时会话底线** — 保护在 `activeDaysThreshold`（默认 **7 天**）内有 `.git/index`、锁文件或源码改动的活跃项目，并对 `agent-data` 强制执行不可覆盖的 **30 分钟实时会话保护底线**。
5. **只读 Git Worktree 守卫** — 检查 `.git` 管理状态（`MERGE_HEAD`、`REBASE_HEAD`、`index.lock`、`locked`），并以严格只读模式运行 `git --no-optional-locks`（`GIT_OPTIONAL_LOCKS=0`），拦截含未提交修改、未追踪文件、未推送提交、游离 HEAD 或 Stash 的 Worktree；若 `git` 异常则直接拦截。
6. **活跃进程、SQLite WAL 与文件锁守卫** — 检测正在运行的 AI Agent / IDE 进程、项目 CWD/命令行占用、活跃的 SQLite `-wal` / `-shm` / `-journal` 伴生文件、锁文件与存活的 `*.pid`、Unix `fcntl(F_GETLK)` 文件锁以及 Windows Restart Manager 占用句柄。
7. **SHA-256 防篡改 `PlanManifest`、TOCTOU 复验、系统废纸篓与审计撤销日志**：
   - **7a（Dry-Run 计划冻结）**：在不触碰磁盘的前提下生成带 SHA-256 签名的 `PlanManifest`，锁定每个目标的 `(dev, ino)` / 文件身份与 `mtime`。
   - **7b（安全执行与撤销）**：执行前逐项复验 SHA-256 摘要及 TOCTOU 文件身份/`mtime`；默认移入**系统废纸篓**（macOS `NSFileManager` / Windows 回收站 / Linux XDG Trash）；永久删除必须通过双重显式确认（`--permanent --i-understand-permanent`）；`DelegateCli` 严格限制在无 Shell 可执行白名单内并强制超时（禁止 `git worktree remove --force`）；所有操作意图与结果追加写入可轮转的 `journal.jsonl` 审计日志并支持 `undo`。

---

## 安装与快速开始

### 1. 下载预编译发行版（`v1.0.0`）

前往 **[GitHub Release v1.0.0](https://github.com/tsumon/agent-sweep/releases/tag/v1.0.0)**（或 **[最新发行版](https://github.com/tsumon/agent-sweep/releases/latest)**）下载对应平台的桌面端安装包或独立 CLI：

- **macOS（Apple Silicon & Intel）**：`.dmg`、`.app.tar.gz`，以及 `agent-sweep-{aarch64,x86_64}-apple-darwin.tar.gz`
- **Windows（x64）**：`.msi`、`.exe`（NSIS），以及 `agent-sweep-x86_64-pc-windows-msvc.zip`
- **Linux（x64）**：`.AppImage`、`.deb`，以及 `agent-sweep-x86_64-unknown-linux-gnu.tar.gz`
- 所有发行版均附带统一 `SHA256SUMS.txt` 校验和文件与 GitHub 构建溯源证明（Build Provenance Attestation）。

### 2. 从源码构建与运行（纯 Cargo，零 Node.js）

仅需 **Rust 1.95+**（Edition 2024），无需安装 Node.js、npm 或任何前端构建链：

```bash
git clone https://github.com/tsumon/agent-sweep.git
cd agent-sweep

# 启动原生 Tauri v2 桌面应用（直接内嵌 ../ui 静态前端）
cargo run --release -p cleaner-app

# 或运行独立无头命令行工具
cargo run --release -p cleaner-cli -- scan
```

> [!TIP]
> 如需本地打包原生安装包（`.dmg` / `.msi` / `.AppImage` / `.deb`），安装零 Node.js 的 Tauri CLI 即可：
> ```bash
> cargo install tauri-cli --version "^2" --locked
> cargo tauri build
> ```

### 3. 浏览器离线演示模式（零编译体验 UI）

无需编译 Rust，使用 Python 静态服务器即可直接体验曜石玻璃深色 / 白瓷精密浅色主题、双环旭日图、CJK 安全树状图 v2、侧滑条目检视器、`⌘K` 命令面板及中英双语切换：

```bash
python3 -m http.server 8080 --directory ui
# 浏览器打开 http://localhost:8080
```

当检测到无 `window.__TAURI__` 环境时，`ui/js/ipc.js` 会自动切换至带有醒目「演示数据 / Demo Data」徽标的纯内存模拟后端，完整体验 5 大视图（总览、空间分布、清理清单、历史与撤销、设置与诊断）而绝不触碰真实磁盘。

---

## CLI 命令速查

独立命令行可执行文件名为 **`agent-sweep`**（由 `cleaner-cli` crate 编译）。

### 常用工作流示例

```bash
# 1. 环境自检：检查 macOS 完全磁盘访问权限、外部 CLI 工具与磁盘卷信息
agent-sweep doctor

# 2. 严格只读扫描全部分类，或直接使用内置快捷清理预设
agent-sweep scan
agent-sweep scan --preset safe-quick --plan quick-plan.json

# 3. 扫描指定项目目录，并生成带 SHA-256 签名的废纸篓清理计划
agent-sweep scan \
  --category project-builds \
  --root ~/Projects \
  --active-days 14 \
  --plan cleanup-plan.json

# 4. 只读透视大目录内部占用最高的一级子文件与子目录
agent-sweep inspect ~/Projects/my-app/target --limit 15

# 5. Dry-Run 预览计划（未加 --yes 时默认只预览，零文件变动）
agent-sweep clean --plan cleanup-plan.json

# 6. 执行已签名计划（将合规项目移入系统废纸篓）
agent-sweep clean --plan cleanup-plan.json --yes

# 7. 查看累计空间节省统计、审计日志或撤销指定批次的废纸篓清理
agent-sweep stats
agent-sweep history --limit 50
agent-sweep undo <run-id>

# 8. 将关键目录或通配规则加入保护白名单
agent-sweep whitelist add ~/Projects/production-core
agent-sweep whitelist add "**/important-checkpoints/**" --glob
agent-sweep whitelist list

# 9. 生成 Shell 自动补全脚本（zsh / bash / fish / powershell / elvish）
agent-sweep completions zsh > ~/.zsh/completions/_agent-sweep

# 10. 输出标准 JSON 便于脚本与自动化集成（支持 ANSI 色彩开关）
agent-sweep --no-color scan --json | jq '.items | length'
```

### 全局选项与子命令表

所有子命令均支持以下全局参数：
- `--config <PATH>` — 指定自定义 `config.toml` 路径（默认为系统应用配置目录）。
- `--journal <PATH>` — 指定自定义 `journal.jsonl` 审计日志路径（默认为系统应用本地数据目录）。
- `--color <auto|always|never>` — 控制 ANSI 终端色彩输出（默认 `auto`，遵循 `NO_COLOR` / `CLICOLOR_FORCE`）。
- `--no-color` — 强制关闭 ANSI 色彩输出（优先级高于 `--color` 与 `CLICOLOR_FORCE`）。

| 子命令 | 核心参数 | 功能说明 |
| :--- | :--- | :--- |
| `scan` | `--category <agent-data\|project-builds\|tool-caches\|models-docker>`（可重复或逗号分隔）、`--preset <safe-quick\|ai-media-logs\|stale-builds\|deep-caches>`、`--root <PATH>`（可重复）、`--active-days <DAYS>`、`--plan <FILE>`、`--include-caution`、`--mode <trash\|permanent>`（默认 `trash`）、`--json` | 严格只读扫描、物理/硬链接核算、七阶段安全评估、内置快捷预设筛选，并可选导出 SHA-256 `PlanManifest`。 |
| `clean` | `--plan <FILE>`（必填）、`--dry-run`（未传 `--yes` 时默认启用）、`--yes`、`--permanent`、`--i-understand-permanent`、`--json` | 校验 SHA-256 后预览或执行计划。永久删除默认关闭，必须同时满足计划模式为 `permanent` 且显式传入 `--yes --permanent --i-understand-permanent`。 |
| `inspect` | `<PATH>`、`--limit <N>`（默认 `15`，范围 `1..=50`）、`--json` | 受限只读检视目标路径下体积最大的一级子文件与子目录。 |
| `stats` | `--json` | 基于 `journal.jsonl` 统计历史累计回收磁盘空间、总清理次数与分类节省趋势。 |
| `whitelist` | `list [--json]`、`add <PATH> [--glob] [--json]`、`remove <PATH> [--glob] [--json]` | 查看或修改 `config.toml` 中的 `whitelistPaths` 与 `whitelistGlobs` 白名单。 |
| `history` | `--limit <N>`（默认 `50`）、`--json` | 读取并展示 `journal.jsonl` 中最近的清理与撤销审计记录。 |
| `undo` | `<RUN_ID>`、`--json` | 在 Linux/Windows 上通过系统废纸篓恢复指定批次的文件，或在 macOS 上列出 Finder `~/.Trash` 找回路径。 |
| `doctor` | `--json` | 输出系统架构、无弹窗 macOS 完全磁盘访问权限状态、外部 CLI 版本（`git`、`docker`、`ollama`、`pnpm`、`uv`、`go`、`brew`、`xcrun`）、磁盘卷及稀疏镜像建议。 |
| `completions` | `<zsh\|bash\|fish\|powershell\|elvish>` | 基于 `clap_complete` 向标准输出生成各主流 Shell 的自动补全脚本。 |

> **退出码说明：** 成功返回 `0`；`clean` 或 `undo` 出现部分条目失败返回 `2`；发生致命错误或校验失败（如计划 SHA-256 被篡改）返回 `1`。

---

## 工作区架构

```text
agent-sweep/
├── Cargo.toml                 # Cargo 工作区根配置（v1.0.0，Rust Edition 2024，MSRV 1.95）
├── crates/
│   ├── cleaner-core/          # 核心 DTO、TOML 配置、物理/硬链接核算、快捷预设、条目透视、并行 ScanCoordinator
│   ├── cleaner-rules/         # 四大分类跨平台扫描规则目录（macOS / Windows / Linux）
│   ├── cleaner-safety/        # 七阶段 Fail-Closed 评估器、PlanBuilder、PlanExecutor、AuditJournal、SavingsStats、Doctor
│   └── cleaner-cli/           # 独立命令行二进制 `agent-sweep`（9 大子命令 + Shell 补全 + ANSI 配色）
├── src-tauri/                 # 轻量化 Tauri v2 桌面外壳（`cleaner-app`：16 个 IPC 命令、动态托盘、macOS 沉浸标题栏、窗口状态持久化）
├── ui/                        # 零 Node.js 原生 HTML / CSS / ES Module 前端（曜石/白瓷双主题、双环旭日图、CJK 树状图 v2、检视抽屉、⌘K 面板、演示模式）
├── docs/assets/               # 经过实测验证的 v1.0.0 旗舰界面展示截图
└── .github/workflows/         # 三端 CI（`ci.yml`）与零 Node.js 桌面端 + CLI 发布矩阵（`release.yml`）
```

---

## 平台编译前置依赖

源码编译需要 **Rust 1.95+**（Edition 2024），**全程无需 Node.js / npm**。

### macOS（Apple Silicon & Intel，macOS 11.0+）
- 安装 Xcode Command Line Tools：
  ```bash
  xcode-select --install
  ```
- 默认启用 **Hardened Runtime**（无 App Sandbox 限制，顺畅扫描开发者工作目录）。**完全磁盘访问权限（Full Disk Access）** 为可选项——扫描 `~/Projects`、`~/.gemini`、`~/.claude`、`~/.codex` 与 `~/.cargo` 均无需授予；`doctor` 采用无弹窗方式检测 TCC 状态。

### Windows（x64）
- **Visual Studio 2022 Build Tools**（勾选 *"Desktop development with C++"* 工作负载）。
- **Microsoft Edge WebView2 Runtime**（Windows 10/11 已默认预装）。
- 通过 `src-tauri/build.rs` 内嵌 `longPathAware` 与 Common Controls v6 应用清单，完整支持超出 `MAX_PATH` 限制的深层 `node_modules` 路径。

### Linux（Ubuntu 22.04+ / Debian）
安装 Tauri v2 / WebKitGTK 系统依赖：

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

## 开源协议

本项目采用双协议开源，您可任选其一遵守：

- **[MIT License](LICENSE-MIT)**
- **[Apache License, Version 2.0](LICENSE-APACHE)**
