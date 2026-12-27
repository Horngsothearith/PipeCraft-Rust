# PipeCraft Studio Windows Installer

This directory builds the standalone Windows x64 Setup executable (`PipeCraft-Studio-Setup-<version>-x64.exe`) for **PipeCraft Studio** using Inno Setup 6.

## Prerequisites

- Rust toolchain targeting Windows x64 (uses `rc.exe` on MSVC or `windres` on GNU/LLVM-MinGW to embed `PipeCraft.ico` and `VERSIONINFO` into `PipeCraft-Rust.exe`).
- [Inno Setup 6](https://jrsoftware.org/isinfo.php):

```powershell
winget install --id JRSoftware.InnoSetup --exact --scope user
```

## Build the installer

From the `PipeCraft-Rust` repository root:

```powershell
.\deploy\studio\build-installer.ps1
```

Outputs are written to `dist\`:

- `PipeCraft-Studio-Setup-<version>-x64.exe`
- `PipeCraft-Studio-Setup-<version>-x64.exe.sha256`

Useful flags:

- `-SkipCargoBuild` — package the existing `target\release\PipeCraft-Rust.exe` without rebuilding.
- `-Version 1.0.0` — override the version read from `Cargo.toml` (`[workspace.package].version`).
- `-OutputDir C:\path\to\out` — write installer artifacts to another folder.
- `-IsccPath C:\path\to\ISCC.exe` — specify a custom Inno Setup compiler path.

## Silent install & uninstall

The installer supports both all-users (`Program Files`) and non-admin per-user (`%LOCALAPPDATA%\Programs\PipeCraft Studio`) installs:

```powershell
# All users (elevated)
.\PipeCraft-Studio-Setup-0.1.0-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /ALLUSERS

# Current user (no admin required)
.\PipeCraft-Studio-Setup-0.1.0-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER

# Custom directory without Desktop shortcut
.\PipeCraft-Studio-Setup-0.1.0-x64.exe /VERYSILENT /SUPPRESSMSGBOXES /NORESTART /CURRENTUSER /DIR="D:\Apps\PipeCraft Studio" /MERGETASKS="!desktopicon"

# Silent uninstall (preserves user Workspace)
"C:\Program Files\PipeCraft Studio\unins000.exe" /VERYSILENT /SUPPRESSMSGBOXES /NORESTART
```

## Workspace location

- **Installed mode** (detected by `.installed`, `unins000.exe`, or running under `Program Files` / `Program Files (x86)`): user data is stored at `%LOCALAPPDATA%\PipeCraft Studio\Workspace`.
  Uninstalling the app leaves this folder intact so projects, inputs, saved database connections, and Git repositories are preserved across upgrades and reinstalls.
- **Portable mode** (standalone `PipeCraft-Rust.exe` outside an install folder): user data stays in `Workspace\` next to the executable.
- **Explicit override**: pass `--workspace <DIR>` (or `--workspace=<DIR>`) or set the `PIPECRAFT_WORKSPACE` environment variable.
