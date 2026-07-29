# Sentinel SAST v2.2.2 - Windows Edition

This archive is the Windows release of Sentinel SAST. It does not include the
Linux launcher, Docker files, local CVE databases, scan history, IDE files, or
caches.

## Requirements

- Windows 10 or Windows 11
- Python 3.9 or newer
- Internet access for the first dependency installation and optional CVE sync

## Start

Right-click `run.ps1` and select **Run with PowerShell**, or run:

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\run.ps1
```

The launcher creates an isolated `.venv`, installs dependencies on first use,
and starts Sentinel SAST. Open <http://127.0.0.1:8765> after it starts.

To listen on all interfaces in a trusted network:

```powershell
$env:SENTINEL_HOST = "0.0.0.0"
$env:PORT = "8765"
.\run.ps1
```

## Offline Mode

```powershell
$env:SENTINEL_OFFLINE = "1"
$env:SENTINEL_AUTO_CVE_SYNC = "0"
.\run.ps1
```
