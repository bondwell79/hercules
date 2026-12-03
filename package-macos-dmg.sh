#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
if [[ "$(uname -s)" != Darwin || "$(uname -m)" != arm64 ]]; then
    echo "Este script requiere un Mac Apple Silicon (arm64)." >&2
    exit 1
fi

app="$(pwd)/build/hercules.app"
if [[ ! -x "$app/Contents/MacOS/hercules" ]]; then
    echo "Falta build/hercules.app. Ejecuta primero bash build-macos-arm64.sh." >&2
    exit 1
fi
version="$(awk -F '\"' '/^VERSION = \"/ {print $2; exit}' hercules.py)"
if [[ -z "$version" ]]; then
    echo "No se pudo leer VERSION de hercules.py." >&2
    exit 1
fi

if [[ ! -x .dmg-venv/bin/python ]]; then
    python3 -m venv .dmg-venv
fi
.dmg-venv/bin/python -m pip install 'ds_store==1.3.1' 'pillow>=11.3,<14'

work="$(mktemp -d "${TMPDIR:-/tmp/}hercules-dmg.XXXXXX")"
mount_dir="$work/volume"
mkdir "$mount_dir"
mounted=false
cleanup() {
    if [[ "$mounted" == true ]]; then
        hdiutil detach "$mount_dir" || return
    fi
    rm -rf "$work"
}
trap cleanup EXIT

hdiutil create -size 2g -fs HFS+ -volname "Instalar Hercules" \
    -type SPARSE "$work/instalador.sparseimage"
hdiutil attach -nobrowse -mountpoint "$mount_dir" "$work/instalador.sparseimage"
mounted=true
ditto "$app" "$mount_dir/Hercules.app"
ln -s /Applications "$mount_dir/Applications"
.dmg-venv/bin/python macos-dmg-layout.py "$mount_dir"
hdiutil detach "$mount_dir"
mounted=false

COPYFILE_DISABLE=1 hdiutil convert "$work/instalador.sparseimage" \
    -format UDZO -o "$work/Hercules-${version}-arm64.dmg"
hdiutil verify "$work/Hercules-${version}-arm64.dmg"
dmg="$(pwd)/build/Hercules-${version}-arm64.dmg"
mv -f "$work/Hercules-${version}-arm64.dmg" "$dmg"
echo "DMG con ventana de instalación generado: $dmg"
