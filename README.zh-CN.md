<div align="center">

# SwitchEnv

**快速、安全、采用后量子加密的 Windows 环境变量方案切换工具。**

使用 Rust、CPUI 与 Windows 原生 Win32 API 构建。

[![Build & Release](https://github.com/gooddayday009/switchenv/actions/workflows/release.yml/badge.svg)](https://github.com/gooddayday009/switchenv/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/gooddayday009/switchenv?style=flat-square)](https://github.com/gooddayday009/switchenv/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/gooddayday009/switchenv/releases)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Languages](https://img.shields.io/badge/i18n-EN%20%7C%20%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-blueviolet?style=flat-square)](#)

[English](./README.md) | **简体中文**

</div>

---

## 项目简介

<img width="1069" height="716" alt="image" src="https://github.com/user-attachments/assets/8b28be83-668a-4377-a1a1-f39f31a91166" />


在日常开发与调试中，经常需要在多套环境变量之间切换（如本地开发、联调测试、临时命令行代理、多版本 JDK/Node/Python 的 `Path` 目录等），使用 Windows 自带的环境变量对话框既繁琐又容易误删原配置。

**SwitchEnv** 让你以「方案」为单位管理环境变量：写入前提供完整差异审阅、内置外部冲突保护与异常回滚、针对 `Path` 提供专用安全校验与命令命中预览，并采用 **NIST FIPS 203 ML-KEM-1024** 后量子信封加密保护全部本地配置与历史备份。

---

## 核心特性

- **中英文双语支持（首次自动适配系统地区）**  
  首次启动自动读取 Windows 系统地区与语言设置并切换界面语言，随时可在「设置」中一键切换「简体中文 / English」。
- **方案管理与表格 / 文本双向同步**  
  支持新建、复制、重命名、删除方案；支持「表格」视图与「文本」视图（`KEY=VALUE` / `unset KEY` / `#` 注释 / `Ctrl+/` 快捷注释 / 撤销重做）双向同步编辑。
- **专用 `Path` 安全流程**  
  通过「编辑 Path」前置本地目录到当前用户 `Path`，自动校验本地固定卷、符号链接/重解析点与目录 ACL 权限；实时预览 `系统级 → 方案前置 → 原有用户级` 有效顺序及常用命令（`java`、`node`、`python`、`git`、`cargo` 等）静态命中变化；停用时无损恢复原值与注册表类型（含 `REG_EXPAND_SZ` 与空条目）。
- **差异审阅、冲突保护与崩溃恢复**  
  写入注册表前展示三栏分组差异审阅；自动检测受管键的外部修改并提供「停用并保留外部改动」；写入前记录事务意图，遇到写入失败或进程异常中断时自动逆序回滚。
- **直接编辑系统级（`HKLM`）与用户级（`HKCU`）环境变量**  
  在「系统Env」中通过 `CreateEnvironmentBlock(bInherit=FALSE)` 查看新进程真实生效环境；可直接新增、修改（支持 `Path` 逐行编辑）或删除系统级/用户级变量，修改系统级变量支持一键以管理员身份（UAC）重启提权，每次修改前自动加密备份原值。
- **环境配置导入导出（可选 Key）**  
  支持从方案或当前系统/用户环境导出为 `.env` 或结构化 `.json` 文件，并在导入/导出弹窗中按 Key 勾选过滤（支持合并到当前方案或导入为新方案）。
- **系统托盘与验证终端**  
  支持关闭收起到系统托盘、托盘快切已确认方案；点击底部「验证终端」即可以 `CreateEnvironmentBlock(bInherit=FALSE)` 启动全新 PowerShell 立即核对生效环境。
- **安全优先的命令行工具（`switchenv-cli`）**  
  提供独立控制台工具 `switchenv-cli.exe`，支持 `list`、`status`、`use`、`off`（含 `--dry-run`、`--json`、`--keep-external`）。默认关闭，需在桌面端「设置」中手动开启；**最多仅输出变量名（Key），绝不打印任何敏感变量值。**
- **后量子加密与加密历史备份**  
  数据保存在 `%LOCALAPPDATA%\SwitchEnv\switchenv.db`，方案内容、应用设置、状态记录与全部备份均采用 **NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM** 后量子信封加密（主密钥存储于 `pqc_master.key` 并由当前用户 Windows DPAPI 保护）。

---

## 安装方式

### 方式一：从 GitHub Releases 下载（推荐）

前往 [Releases 页面](https://github.com/gooddayday009/switchenv/releases/latest) 下载最新版本：

| 安装包 | 说明 |
| :--- | :--- |
| **`SwitchEnv-*-Setup.exe`** | 单文件 NSIS 安装包（当前用户目录安装，含开始菜单/桌面快捷方式与卸载程序） |
| **`SwitchEnv-*-Portable.zip`** | 免安装便携压缩包，包含 `switchenv.exe`（桌面端）与 `switchenv-cli.exe`（命令行工具） |

### 方式二：从源码构建

**环境要求：** Windows 10/11 (x64) 及 [Rust](https://rustup.rs/)（`x86_64-pc-windows-msvc` 工具链）。

```powershell
git clone https://github.com/gooddayday009/switchenv.git
cd switchenv
cargo build --release
```

构建产物位于：
- `target\release\switchenv.exe`（桌面端）
- `target\release\switchenv-cli.exe`（命令行工具）

---

## 命令行工具（`switchenv-cli`）

出于安全考虑，命令行工具默认关闭。请先在桌面端右上角 **「设置」→ 开启「启用命令行工具（switchenv-cli）」**。

> [!NOTE]
> **仅展示 Key 的安全原则：** 为防止敏感密钥或 Token 泄露到终端历史与自动化日志中，`switchenv-cli` 不提供明文值查看命令，无论文本还是 `--json` 输出均**最多仅展示变量名（Key）**，绝不输出变量值。

```powershell
# 列出所有方案与当前启用状态（支持 --json）
switchenv-cli list

# 查看当前启用方案、受管变量名与冲突变量名
switchenv-cli status

# 预览变量名级别的切换差异（不写入注册表或数据库）
switchenv-cli use "开发环境" --dry-run

# 切换到指定方案（支持方案名、完整 ID 或唯一 ID 前缀）
switchenv-cli use "开发环境"

# 停用当前方案并恢复原始用户基线（存在外部修改冲突时可加 --keep-external）
switchenv-cli off
```

### 退出码说明

| 退出码 | 含义 |
| :---: | :--- |
| `0` | 执行成功 |
| `1` | 运行时 / 查找 / I/O 错误 |
| `2` | CLI 未启用、存在外部冲突、存在阻止项或未完成的异常恢复 |
| `64` | 命令行参数用法错误 |

---

## 工作原理与数据安全

### 变量何时生效？

应用方案后，SwitchEnv 写入当前用户注册表 `HKCU\Environment` 并发送 `WM_SETTINGCHANGE` 广播：
- **新启动的进程**（如通过窗口底部「验证终端」打开的 PowerShell）会立即读取最新环境。
- **已打开的终端或 IDE** 仍保留其启动时的环境快照，需要重启才能看到变更。

### 如何恢复原环境？

1. 在左侧方案列表关闭已启用方案开关、在系统托盘点击「停用当前方案」或运行 `switchenv-cli off`，即可逐键无损恢复首次接管前的原始用户值（原不存在的键会被移除）。
2. 如需回退到更早的历史状态，点击右上角「历史与备份」，选择对应记录点击「恢复前状态 / 恢复备份」，审阅差异后确认即可。

### 本地文件与加密

| 文件路径 | 用途 |
| :--- | :--- |
| `%LOCALAPPDATA%\SwitchEnv\switchenv.db` | 本地 SQLite 数据库，保存经后量子信封加密的方案、设置、状态与全部备份 |
| `%LOCALAPPDATA%\SwitchEnv\pqc_master.key` | ML-KEM-1024 主密钥对，静态由当前用户 Windows DPAPI 保护 |

---

## 构建与测试

```powershell
# 运行单元测试与 Windows 原生集成测试（隔离测试注册表键，不影响真实环境）
cargo test

# 构建 Windows x64 Release 可执行文件
cargo build --release
```

---

## 参与贡献

欢迎提交 Issue 与 Pull Request！

1. Fork 本仓库并创建功能分支（`git checkout -b feat/my-feature`）。
2. 运行 `cargo test` 确保所有单元测试与 Windows 集成测试通过。
3. 提交 Pull Request 并简要说明变更内容。

---

## 赞助支持

SwitchEnv 是一款免费、开源的桌面工具。如果它为你的日常开发节省了时间，欢迎通过以下方式支持项目的持续维护与更新：

- 为仓库点一颗 **Star**，让更多开发者发现 SwitchEnv。
- 通过 [GitHub Issues](https://github.com/gooddayday009/switchenv/issues) 提交使用反馈或改进建议。
- **赞助作者喝杯咖啡**：

<div align="center">

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor%20on-GitHub-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/gooddayday009)

</div>

> 感谢每一位使用、测试、分享与赞助 SwitchEnv 的朋友！
