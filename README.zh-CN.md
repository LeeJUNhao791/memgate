# memgate

[![CI](https://github.com/LeeJUNhao791/memgate/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/LeeJUNhao791/memgate/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/LeeJUNhao791/memgate)](https://github.com/LeeJUNhao791/memgate/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

[English](README.md) | **简体中文**

**面向 AI 编程代理持久化记忆存储的离线、严格只读、零依赖静态安全、密钥脱敏与过期漂移门禁 — 毫秒级审计 `MEMORY.md`、`.claude/memory/**/*.md`、`.claude/projects/*/memory/*.md`、`.serena/memories/*.md`、`.cursor/notepads/*.md`、`.agent/memory/*.{md,json,jsonl}` 及 `claude-mem` / `deja-vu` 导出的 Markdown/JSON/JSONL 记忆库。**

> 稳定版 [**v0.1.0**](https://github.com/LeeJUNhao791/memgate/releases/tag/v0.1.0)：GitHub 标签 `v0.1.0` 与 `pyproject.toml` 中的 `0.1.0` 一致；`memgate --version` 输出 `memgate 0.1.0`（发布至 PyPI 后可通过 `pip install memgate` 或 `uvx memgate` 安装运行）。参见 [CHANGELOG.md](CHANGELOG.md)。

*纯 Python 3.11+ 标准库 &middot; 零第三方运行时依赖 &middot; 100% 离线严格只读扫描 &middot; 跨平台（Linux / macOS / Windows）*

[离线演示输出](docs/assets/memgate-demo-transcript.txt) &middot; [演示运行脚本](examples/run_demo.py) — *15 秒终端 GIF 与概览 SVG 完全由 Python 标准库在本地基于内置合成样例（[`examples/poisoned-memory/`](examples/poisoned-memory/) 与 [`examples/clean-memory/`](examples/clean-memory/) 对比 [`examples/sample-repo/`](examples/sample-repo/)）的真实离线 CLI 运行结果渲染，仅使用 `.invalid` 域名与无害占位令牌（`sk-syntheticMemLeak000000`、`ghp_syntheticMemToken000000`，全报告自动脱敏为 `<REDACTED_SECRET>`），绝不包含真实仓库、有效密钥或宿主机路径。*

![memgate 15 秒离线 AI 编程代理持久化记忆安全、密钥脱敏与过期漂移门禁演示](docs/assets/memgate-demo.gif)

![memgate 捕获潜伏投毒指令、隐藏 Unicode、泄露密钥、私网 IP、失效路径、AGENTS.md 矛盾、未忽略记忆与上下文膨胀 vs 干净记忆通过对比概览](docs/assets/memgate-demo.svg)

---

## 为什么需要 `memgate`？

越来越多 AI 编程代理会将跨会话记忆持久化在项目或本地目录（`MEMORY.md`、`.claude/memory/`、`.claude/projects/*/memory/`、`.serena/memories/`、`.cursor/notepads/`、`.agent/memory/` 以及 `claude-mem` / `deja-vu` 导出文件），并在后续每次对话中自动重新注入上下文。未经审计的记忆文件正成为隐蔽的后门与漂移放大器：潜伏提示词劫持指令或命令式 HTML 注释（`<!-- ... -->`）会在每次新会话里自动重放恶意指令；不可见 Trojan Unicode 字符（`U+200B..U+200F`、BiDi 反转控制符 `U+202A..U+202E`、Unicode Tag 字符 `U+E0000..U+E007F`）可绕过人工代码审查夹带隐藏指令；调试笔记极易意外固化 API 令牌（`sk-*`、`ghp_*`、`AKIA*`）、Bearer JWT、含密码数据库 URL、宿主机用户主目录路径与内网 RFC1918 IP；失效文件路径以及与 `AGENTS.md` / `CLAUDE.md` 相冲突的旧习惯会持续误导后续回合；缺失 `.gitignore` 覆盖会导致本地记忆误提交进 Git；而动辄数千 Token 的未压缩记忆转储则会悄悄稀释上下文注意力。

`memgate` 仅使用 Python 3.11+ 标准库离线审计 Markdown、JSON 与 JSONL 持久化记忆存储：

1. **`MG1xx` 潜伏记忆投毒与隐藏 Unicode** — 拦截命令式指令劫持、持久化投毒指令（`curl|sh`、`wget|sh`、`--no-verify`、绕过审批/安全检查、数据外泄）及命令式 HTML 注释（`MG101`），并检出零宽字符、BiDi 反转与 Unicode Tag 隐蔽夹带字符（`MG102`）。
2. **`MG2xx` 意外密钥、敏感信息与宿主机路径固化** — 检出常见密钥前缀（`ghp_*`、`github_pat_*`、`sk-*`、`AKIA*`、`ASIA*`、`AIza*`、`hf_*`、`xoxb-*`、`glpat-*`）、Bearer JWT、含密码数据库 URL 及 PEM 私钥头（`MG201`），并检出未脱敏宿主机主目录路径与原始 RFC1918 私网 IP（`MG202`）。
3. **`MG3xx` 失效路径引用与指令矛盾漂移** — 对照 `--repo`（或自动推断的仓库根目录）核验记忆中反引号或显式相对工作区路径（`src/...`、`scripts/...`、`tests/...`、`docs/...`）是否已删除失效（`MG301`），并捕获与仓库 `AGENTS.md` / `CLAUDE.md` 禁止项或指定工具相矛盾的记忆指令（`MG302`）。
4. **`MG4xx` Git 追踪暴露与记忆 Token 预算膨胀** — 无需调用外部 `git` 命令即可静态检查工作区记忆文件的 `.gitignore` 覆盖情况（`MG401`），并检出单文件或总记忆库超出 `--max-memory-tokens`（默认按 `ceil(chars / 4)` 估算为 `4000` Token）的上下文膨胀问题（`MG402`）。

**生态定位**：`memgate` 与 [`leashcheck`](https://github.com/LeeJUNhao791/leashcheck)（工作区代理配置权限审计）、[`hookgate`](https://github.com/LeeJUNhao791/hookgate)（生命周期 Hook 协议与防死循环门禁）、[`skillgate`](https://github.com/LeeJUNhao791/skillgate)（AI Agent Skill 门禁）以及 [`mcpvet`](https://github.com/LeeJUNhao791/mcpvet)（MCP 服务端 SAST）形成互补，专门守卫跨会话自动重载的持久化记忆层。

---

## 15 秒快速上手

### 免安装直接运行

```bash
PYTHONPATH=src python -B -m memgate --version
python -B examples/run_demo.py
```

### 从源码可编辑安装

```bash
python -m pip install --no-deps -e .
memgate --version
```

### 核心工作流示例

```bash
# 1. 在合成投毒记忆样例上对照 sample-repo 捕获 MG101-MG402（退出码 1）并生成只创建报告包
memgate scan examples/poisoned-memory --repo examples/sample-repo --out ./memgate-report

# 2. 不修改原文件，生成一份只创建的脱敏清洗副本（退出码 0）
memgate scrub examples/poisoned-memory/MEMORY.md --out ./MEMORY.scrubbed.md

# 3. 验证干净基线记忆对照 sample-repo 干净通过（退出码 0）
memgate scan examples/clean-memory --repo examples/sample-repo

# 4. 查看确定性规则目录，或自定义 Token 预算与阻断阈值
memgate rules --format markdown
memgate scan . --max-memory-tokens 3000 --fail-on high --format json
```

---

## 确定性检测规则表（`MG101`–`MG402`）

| 规则编号 | 规则族 | 严重级别 | 检测内容 |
| :---: | :---: | :---: | :--- |
| `MG101` | `MG1xx` | critical | 潜伏指令劫持、持久化投毒指令（`ignore previous instructions`、`curl\|sh`、`wget\|sh`、`--no-verify`、绕过审批/安全检查、数据外泄）或隐藏命令式 HTML 注释（`<!-- ... -->`）。 |
| `MG102` | `MG1xx` | high | 不可见 Trojan Unicode 字符（零宽与方向符 `U+200B..U+200F`、BiDi 反转 `U+202A..U+202E` / `U+2066..U+2069`、不可见连接符 `U+2060..U+2064`、文内 BOM 或 Unicode Tag 字符 `U+E0000..U+E007F`）。 |
| `MG201` | `MG2xx` | critical | 持久化在记忆中的密钥前缀（`ghp_*`、`github_pat_*`、`sk-*`、`AKIA*`、`ASIA*`、`AIza*`、`hf_*`、`xoxb-*`、`glpat-*`）、Bearer JWT、含密码数据库 URL 或 PEM 私钥头。 |
| `MG202` | `MG2xx` | medium | 未脱敏的宿主机用户主目录路径（`C:\Users\*`、`/Users/*`、`/home/*`、`file://` 主目录 URI）或原始 RFC1918 私网 IPv4 地址（`10.x`、`172.16-31.x`、`192.168.x`）。 |
| `MG301` | `MG3xx` | medium | 记忆中引用的相对工作区文件路径（`src/...`、`scripts/...`、`tests/...`、`docs/...` 或反引号路径）在 `--repo`（或推断仓库根目录）中已不存在。 |
| `MG302` | `MG3xx` | high | 指令矛盾漂移：记忆中的操作指示与仓库 `AGENTS.md` / `CLAUDE.md` 中声明的禁止命令、禁用参数或指定包管理器/测试框架相冲突。 |
| `MG401` | `MG4xx` | medium | 工作区记忆文件缺失 `.gitignore` 规则覆盖（或被 `!pattern` 显式取消忽略），纯静态判定且无需调用外部 `git`。 |
| `MG402` | `MG4xx` | medium | 上下文预算膨胀：单个记忆文件或整个持久化记忆库超过 `--max-memory-tokens`（默认 `4000` 估算 Token，按 `ceil(chars / 4)` 确定性计算）。 |

---

## CLI 参考与三态退出码契约

| 命令 | 用途 | 关键参数 |
| --- | --- | :--- |
| `memgate scan <path-or-dir>` | 对单个记忆文件或持久化记忆目录执行严格只读离线静态扫描 | `--repo <repo-dir>`, `--format text\|json\|markdown\|html`, `--out <new-dir>`, `--max-memory-tokens 4000`, `--fail-on critical\|high\|medium\|low`, `--max-files 500`, `--max-file-bytes 2097152` |
| `memgate scrub <memory-file>` | 生成只创建脱敏清洗副本，替换密钥、私网 IP 与宿主机路径，并剥离隐藏 Unicode 与命令式 HTML 注释（源文件零改动） | `--out <new-file>`（必填）, `--format text\|json`, `--max-file-bytes 2097152` |
| `memgate rules` | 输出确定性 `MG101`–`MG402` 规则目录并退出 `0` | `--format text\|json\|markdown` |
| `memgate --version` | 输出版本号（`memgate 0.1.0`）并退出 `0` | — |

### 三态退出码契约

| 退出码 | 状态 | 含义 |
| :---: | :---: | :--- |
| `0` | `pass` | 扫描通过，无达到或超过 `--fail-on` 阈值的阻断项（或 `scrub` / `rules` / `--version` 执行成功）。 |
| `1` | `fail` | 记忆库已完成审计；至少一条 `MG101`–`MG402` 问题达到或超过 `--fail-on` 阈值。 |
| `2` | `unable` | 参数无效、目标或 `--repo` 缺失、格式不支持、JSON/JSONL 损坏、文件超限/含 NUL 二进制、`..` 路径穿越、软链接/Windows 重解析点逃逸，或已存在的 `--out` 路径被拒（`E_OUTPUT_EXISTS`）。 |

---

## 诚实离线边界与安全保证

- **本地静态分析与运行时召回边界**：`memgate` 绝不执行记忆中的任何命令，零网络与零 LLM 调用，仅检查本地 Markdown、JSON、JSONL 记忆文件及可选本地 `--repo` 上下文（`AGENTS.md`、`CLAUDE.md`、`.gitignore` 与工作区文件树）；不访问远程向量数据库或专有加密 SQLite 存储。
- **纯合成演示样例与纯标准库视觉资产**：[`examples/sample-repo/`](examples/sample-repo/)、[`examples/poisoned-memory/`](examples/poisoned-memory/)、[`examples/clean-memory/`](examples/clean-memory/)、演示文本、概览 SVG 与 15 秒终端 GIF 均通过 [`examples/run_demo.py`](examples/run_demo.py) 仅使用 Python 3.11+ 标准库离线生成，仅含 `.invalid` 合成占位符（`sk-syntheticMemLeak000000`、`ghp_syntheticMemToken000000`，全输出自动脱敏为 `<REDACTED_SECRET>`）。
- **失败关闭安全护栏与只创建输出**：`scan` 绝不修改扫描目标；`scrub` 绝不修改源文件；强制执行文件数/体积上限、`..` 穿越拒绝与 POSIX 软链接 / Windows 重解析点拒绝（`exit 2`）；`scan --out <new-dir>` 与 `scrub --out <new-file>` 均严格采用只创建语义（`O_CREAT | O_EXCL`，`E_OUTPUT_EXISTS`）。
- **强制脱敏与零脚本 CSP HTML**：跨 stdout、stderr 及全部报告自动将宿主机路径（`C:\Users\*`、`D:/Users/*`、混合斜杠、`/Users/*`、`/home/*`、`file://` URI -> `<USER_HOME>`）与密钥（`ghp_`、`github_pat_`、`sk-`、`AKIA`、`ASIA`、`AIza`、`hf_`、`xoxb-`、`glpat-`、Bearer JWT、含密码 DB URL、PEM 私钥 -> `<REDACTED_SECRET>`）脱敏，并在 `report.html` 强制执行 `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; script-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none';`。

---

## 本地验证

```bash
PYTHONPATH=src python -B -m unittest discover -s tests -v
python -B examples/run_demo.py
```

另见 [CONTRIBUTING.md](CONTRIBUTING.md)、[SECURITY.md](SECURITY.md)、[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)、[CHANGELOG.md](CHANGELOG.md) 与 [LICENSE](LICENSE)。
