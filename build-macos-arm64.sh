#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    echo "Este script requiere un Mac Apple Silicon (arm64)." >&2
    exit 1
fi

PYTHON="${PYTHON:-python3}"
if ! "$PYTHON" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
    echo "Se requiere Python 3.11 o superior. Usa PYTHON=/ruta/a/python3.14 bash build-macos-arm64.sh." >&2
    exit 1
fi
if [[ ! -x .venv/bin/python ]]; then
    "$PYTHON" -m venv .venv
elif ! .venv/bin/python -c 'import sys; sys.exit(sys.version_info < (3, 11))'; then
    echo ".venv usa un Python antiguo. Elimina solo ese entorno y vuelve a construir." >&2
    exit 1
fi

.venv/bin/python -m pip install nuitka imageio 'pillow==13.0.0' \
    'opencv-python-headless==5.0.0.93' 'PySide6==6.12.0' \
    'PySide6-WebEngine==6.12.0.140'
.venv/bin/python -m nuitka \
    --standalone \
    --macos-create-app-bundle \
    --macos-target-arch=arm64 \
    --macos-app-icon=hercules_256.png \
    --enable-plugin=pyside6 \
    --include-data-files=config.ini=config.ini \
    --include-data-files=tools.ini=tools.ini \
    --include-data-files=subtareas.ini=subtareas.ini \
    --include-data-files=hercules_256.png=hercules_256.png \
    --output-dir=build \
    hercules.py

if [[ "${SKIP_DMG:-0}" != 1 ]]; then
    bash package-macos-dmg.sh
fi
echo "Aplicación generada: $(pwd)/build/hercules.app"
