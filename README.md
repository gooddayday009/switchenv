<div align="center">

# SwitchEnv

**A fast, safe, post-quantum encrypted Windows environment variable profile switcher.**

Built with Rust, CPUI, and native Win32 APIs.

[![Build & Release](https://github.com/gooddayday009/switchenv/actions/workflows/release.yml/badge.svg)](https://github.com/gooddayday009/switchenv/actions/workflows/release.yml)
[![Latest Release](https://img.shields.io/github/v/release/gooddayday009/switchenv?style=flat-square)](https://github.com/gooddayday009/switchenv/releases/latest)
[![Platform](https://img.shields.io/badge/platform-Windows%2011%20x64-0078D6?style=flat-square&logo=windows)](https://github.com/gooddayday009/switchenv/releases)
[![Rust](https://img.shields.io/badge/built%20with-Rust-orange?style=flat-square&logo=rust)](https://www.rust-lang.org/)
[![Languages](https://img.shields.io/badge/i18n-EN%20%7C%20%E7%AE%80%E4%BD%93%E4%B8%AD%E6%96%87-blueviolet?style=flat-square)](#)

**English** | [简体中文](./README.zh-CN.md)

</div>

---

## Overview

<img width="1069" height="716" alt="image" src="https://github.com/user-attachments/assets/09f536ed-271a-4da1-95f7-52d694aa5bc3" />


Managing multiple sets of Windows environment variables—local development, staging endpoints, temporary CLI proxies, or competing JDK/Node/Python `Path` directories—is tedious and error-prone with the built-in System Properties dialog.

**SwitchEnv** lets you organize variables into named profiles, preview every registry diff before applying, protect against external edits and unsafe `Path` entries, and restore your original baseline with a single click—all backed by **NIST FIPS 203 ML-KEM-1024** post-quantum encryption.

---

## Key Features

- **Bilingual UI & CLI (`EN` / `简体中文`)**  
  Automatically detects your Windows region/locale on first launch and switches between English and Simplified Chinese seamlessly in **Settings**.
- **Profile Management with Table & Text Sync**  
  Create, duplicate, rename, and delete profiles. Edit variables in a structured **Table** view or a **Text** view (`KEY=VALUE`, `unset KEY`, `#` comments, `Ctrl+/` comment toggling, undo/redo) with automatic two-way sync.
- **Dedicated Safe `Path` Workflow**  
  Prepend local directories to your user `Path` with built-in security checks (fixed local drives only, symlink/reparse-point blocking, broad-write ACL checks). Preview effective resolution order (`System → Profile Prepend → User`) and static command hit changes (`java`, `node`, `python`, `git`, `cargo`, etc.), and losslessly restore your original `Path` value and registry type (`REG_EXPAND_SZ`, empty entries) on deactivation.
- **Diff Review, Conflict Protection & Crash Recovery**  
  Review a grouped 3-column diff before any registry write. Detects external changes to managed keys and offers **Deactivate & Keep External** so your manual tweaks are never silently overwritten. Transactional write-intent logging automatically rolls back partial writes after failures or unexpected crashes.
- **Direct System (`HKLM`) & User (`HKCU`) Environment Editor**  
  Inspect the live effective environment block via `CreateEnvironmentBlock(bInherit=FALSE)`, or directly add, edit (including line-by-line `Path` editing), and delete User/System variables—with one-click UAC administrator elevation and automatic encrypted pre-edit snapshots.
- **Selective Import & Export (`.env` / `.json`)**  
  Export profiles or current System/User environments to `.env` or structured `.json`, and selectively check/uncheck individual keys when importing (merge into current profile or create a new profile).
- **System Tray & Fresh Verification Terminal**  
  Minimize to the Windows system tray, quick-switch confirmed profiles from the tray menu, and open a clean verification PowerShell window (`CreateEnvironmentBlock(bInherit=FALSE)`) to inspect newly effective variables immediately.
- **Privacy-First Command-Line Tool (`switchenv-cli`)**  
  Opt-in standalone CLI (`list`, `status`, `use`, `off`) with `--dry-run`, `--json`, and `--keep-external` support. **Displays variable key names only and never prints secret values to stdout or JSON.**
- **Post-Quantum Encryption & History Backups**  
  All profiles, applied states, settings, and history snapshots are stored in `%LOCALAPPDATA%\SwitchEnv\switchenv.db` and encrypted with **NIST FIPS 203 ML-KEM-1024 + HKDF-SHA3-256 + AES-256-GCM** envelope encryption. The master keypair (`pqc_master.key`) is protected at rest by current-user Windows DPAPI.

---

## Installation

### Option 1: GitHub Releases (Recommended)

Download the latest release from the [Releases page](https://github.com/gooddayday009/switchenv/releases/latest):

| Package | Description |
| :--- | :--- |
| **`SwitchEnv-*-Setup.exe`** | Single-file NSIS installer (per-user install, Start Menu & Desktop shortcuts, clean uninstaller) |
| **`SwitchEnv-*-Portable.zip`** | Portable archive containing `switchenv.exe` (Desktop) and `switchenv-cli.exe` (CLI) |

### Option 2: Build from Source

**Prerequisites:** Windows 10/11 (x64) with [Rust](https://rustup.rs/) (`x86_64-pc-windows-msvc` toolchain).

```powershell
git clone https://github.com/gooddayday009/switchenv.git
cd switchenv
cargo build --release
```

Compiled binaries are located at:
- `target\release\switchenv.exe` — Desktop application
- `target\release\switchenv-cli.exe` — Command-line tool

---

## Command-Line Tool (`switchenv-cli`)

For security, CLI access is **disabled by default**. Enable **Settings → Enable Command-Line Tool (`switchenv-cli`)** in the desktop app first.

> [!NOTE]
> **Key-Only Security Policy:** `switchenv-cli` intentionally omits value-dumping commands and **only displays variable key names** (never values) in both text and `--json` outputs, preventing accidental secret leaks in terminal logs or automation pipelines.

```powershell
# List all profiles and active status (supports --json)
switchenv-cli list

# Show active profile, managed variable keys, and any conflict keys
switchenv-cli status

# Preview key-level changes without modifying the registry or database
switchenv-cli use "Development" --dry-run

# Switch to a profile (matches by name, full ID, or unique ID prefix)
switchenv-cli use "Development"

# Deactivate current profile and restore original user baseline
# Pass --keep-external if externally modified keys exist
switchenv-cli off
```

### Exit Codes

| Code | Meaning |
| :---: | :--- |
| `0` | Success |
| `1` | Runtime / lookup / I/O error |
| `2` | CLI disabled, external conflict detected, blocked path, or pending recovery |
| `64` | Invalid command-line usage |

---

## How It Works & Security

### When Do Changes Take Effect?

When a profile is applied, SwitchEnv writes to `HKCU\Environment` and broadcasts `WM_SETTINGCHANGE`.
- **Newly launched processes** (such as the built-in **Verify Terminal** button) receive the updated environment immediately.
- **Already running terminals or IDEs** retain the environment snapshot captured when they started; restart them to pick up changes.

### How to Restore Your Original Environment

1. Toggle off the active profile in the left sidebar, choose **Deactivate Current Profile** in the system tray, or run `switchenv-cli off`. Every managed key is restored to its exact pre-takeover value and registry type (keys that did not exist before are removed).
2. To roll back to any earlier state, open **History & Backups**, click **Rollback** / **Restore** on a snapshot, inspect the diff, and confirm.

### Local Data & Encryption

| File | Purpose |
| :--- | :--- |
| `%LOCALAPPDATA%\SwitchEnv\switchenv.db` | SQLite database storing PQC-encrypted profiles, settings, applied state, confirmations, and backups |
| `%LOCALAPPDATA%\SwitchEnv\pqc_master.key` | ML-KEM-1024 master keypair protected at rest by current-user Windows DPAPI |

---

## Development & Testing

```powershell
# Run unit tests and isolated Windows integration tests
# (Uses an isolated HKCU test subkey and never touches your real environment)
cargo test

# Build optimized release binaries
cargo build --release
```

---

## Contributing

Contributions, bug reports, and feature suggestions are welcome!

1. Fork the repository and create your feature branch (`git checkout -b feat/my-feature`).
2. Run `cargo test` to ensure all unit and Windows integration tests pass.
3. Open a Pull Request describing your changes clearly.

---

## Sponsor & Support

SwitchEnv is free and open-source software built and maintained with care. If SwitchEnv saves you time in your daily workflow, consider supporting its continued development:

- **Star this repository** on GitHub to help others discover SwitchEnv.
- **Share feedback or report issues** via [GitHub Issues](https://github.com/gooddayday009/switchenv/issues).
- **Sponsor the author**:

<div align="center">

[![GitHub Sponsors](https://img.shields.io/badge/Sponsor%20on-GitHub-EA4AAA?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/gooddayday009)

</div>

> Thank you to everyone who uses, tests, shares, or sponsors SwitchEnv!
