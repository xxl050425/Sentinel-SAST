#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ -n "${SENTINEL_PYTHON:-}" ]]; then
  BASE_PYTHON="$SENTINEL_PYTHON"
elif command -v python3 >/dev/null 2>&1; then
  BASE_PYTHON="$(command -v python3)"
elif command -v python >/dev/null 2>&1; then
  BASE_PYTHON="$(command -v python)"
else
  echo "未找到 Python。请先安装 Python 3.9 或更高版本。" >&2
  exit 1
fi

if ! "$BASE_PYTHON" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)'; then
  echo "Sentinel SAST 需要 Python 3.9 或更高版本。" >&2
  exit 1
fi

VENV_DIR="${SENTINEL_VENV:-$SCRIPT_DIR/.venv}"
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  echo "首次运行：正在创建 Python 虚拟环境..."
  "$BASE_PYTHON" -m venv "$VENV_DIR"
fi

PYTHON="$VENV_DIR/bin/python"
if ! "$PYTHON" -c 'import flask, py7zr' >/dev/null 2>&1; then
  echo "首次运行：正在安装平台依赖..."
  "$PYTHON" -m pip install --disable-pip-version-check -r requirements.txt
fi

exec "$PYTHON" app.py
