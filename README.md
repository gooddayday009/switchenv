# SwitchEnv

面向 Windows 11 (x64) 普通用户的桌面环境变量方案切换工具，使用 Rust + CPUI + Windows 原生 API 实现。

## 核心能力

- **方案管理**：新建、复制、重命名、删除方案；支持「表格」与「文本（`KEY=VALUE` / `unset KEY` / `#` 注释 / `Ctrl+/`）」双向同步编辑。
- **专用 Path 安全流程**：通过「编辑 Path」前置目录到当前用户 `Path`，自动校验本地固定卷、重解析点与目录权限，预览 `系统级 → 方案前置 → 原有用户级` 有效顺序及常见命令静态命中变化，停用时精确恢复原值与注册表类型（含 `REG_EXPAND_SZ` 与空条目）。
- **差异审阅与冲突保护**：写入前预览新增/更新/移除/恢复变更；检测受管键的外部修改并提供「停用并保留外部改动」；写入失败或进程异常中断后自动按写入意图逆序回滚。
- **系统托盘与验证终端**：支持关闭到系统托盘、托盘快切已确认方案；通过底部「验证终端」以 `CreateEnvironmentBlock(bInherit=FALSE)` 启动全新 PowerShell 核对生效环境。
- **直接编辑系统级与用户级变量**：在「系统Env」的「系统级」/「用户级」页可直接新增、修改（含 `Path` 拆行编辑）或删除环境变量；修改系统级变量（`HKLM`）支持一键以管理员身份（UAC）重启提权。
- **环境配置导入导出（可选 Key）**：支持从方案或当前环境导出为 `.env` / `.json` 文件，并在导入或导出弹窗中按 Key 勾选过滤（支持全选/全不选、合并到当前方案或作为新方案导入）。
- **命令行工具（CLI）**：提供独立控制台可执行文件 `switchenv-cli.exe`，支持查询方案列表、查看当前状态与方案详情、预览差异并切换或停用方案（支持 `--dry-run` 与 `--json`）；默认关闭，需在桌面端「设置」中开启「启用命令行工具（switchenv-cli）」。
- **后量子加密与历史备份**：数据保存于 `%LOCALAPPDATA%\SwitchEnv\switchenv.db`，方案内容、应用设置、状态记录与全部备份均采用 **NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM** 后量子信封加密（主密钥存储于 `%LOCALAPPDATA%\SwitchEnv\pqc_master.key`，由当前用户 Windows DPAPI 保护），并向下兼容旧 DPAPI 数据；所有编辑、切换与手动备份均支持预览差异后恢复。

## 命令行工具（CLI）

在桌面端右上角「设置」中打开 **「启用命令行工具（switchenv-cli）」** 后，即可在 PowerShell / CMD 中使用：

```powershell
# 列出所有方案与当前启用状态（支持 --json）
switchenv-cli list

# 查看当前启用方案、受管变量与冲突状态
switchenv-cli status

# 查看指定方案的变量与 Path 配置（省略参数则查看当前启用方案）
switchenv-cli show "开发环境"

# 预览切换差异（不写入注册表或数据库）
switchenv-cli use "开发环境" --dry-run

# 切换到指定方案（支持方案名或 ID / ID 前缀）
switchenv-cli use "开发环境"

# 停用当前方案并恢复原值（存在外部修改冲突时可加 --keep-external）
switchenv-cli off
```

## 变量何时生效与如何恢复

1. **何时生效**：应用方案后，SwitchEnv 写入当前用户注册表 `HKCU\Environment` 并发送 `WM_SETTINGCHANGE` 广播。**新启动的进程**（例如通过窗口底部「验证终端」打开的 PowerShell）会立即读取最新环境；**已打开的终端或 IDE** 仍保留其启动时的环境块，需要重开才能看到变化。
2. **如何恢复**：
   - 在左侧方案列表关闭已启用方案的开关，或在系统托盘选择「停用当前方案」，即可逐键恢复首次接管前的原始用户值（原不存在的键将被移除）。
   - 若需回退到更早的历史状态，点击右上角「历史与备份」，选择对应记录点击「恢复预览」并确认即可。

## 构建与测试

```powershell
# 运行单元测试与 Windows 原生集成测试（隔离测试注册表键，不影响真实环境）
cargo test

# 构建 Windows x64 Release 可执行文件
cargo build --release
```

构建产物位于 `target\release\switchenv.exe`（桌面端）与 `target\release\switchenv-cli.exe`（命令行工具）。
