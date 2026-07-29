# Sentinel SAST v2.2.1 - Linux Edition

This archive is the Linux release of Sentinel SAST. It does not include the
Windows launcher, local CVE databases, scan history, IDE files, or caches.

## Requirements

- Linux x86_64 or arm64
- Python 3.9 or newer
- `python3-venv`
- Internet access for the first dependency installation and optional CVE sync

Debian or Ubuntu prerequisites:

```bash
sudo apt-get update
sudo apt-get install -y python3 python3-venv python3-pip git
```

## Start

```bash
chmod +x run.sh
./run.sh
```

Open <http://127.0.0.1:8765> after the service starts.

To listen on all interfaces in a trusted network:

```bash
SENTINEL_HOST=0.0.0.0 PORT=8765 ./run.sh
```

## Docker

```bash
docker compose up -d --build
```

The Docker deployment stores scan history and the local CVE database in the
named volume `sentinel-data`.

## Offline Mode

```bash
SENTINEL_OFFLINE=1 SENTINEL_AUTO_CVE_SYNC=0 ./run.sh
```
