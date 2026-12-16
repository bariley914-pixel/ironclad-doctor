#!/usr/bin/env bash
# Build ironclad-doctor and install it for the current user (no root needed).
set -euo pipefail

HERE="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
BIN="$HOME/.local/bin"
APPS="$HOME/.local/share/applications"
ICONS="$HOME/.local/share/icons/hicolor/scalable/apps"

command -v cargo >/dev/null || { echo "Rust is required: https://rustup.rs" >&2; exit 1; }
cargo build --release --manifest-path "$HERE/Cargo.toml"

mkdir -p "$BIN" "$APPS" "$ICONS"
ln -sf "$HERE/target/release/ironclad-doctor" "$BIN/ironclad-doctor"
chmod +x "$HERE/gui/ironclad_doctor_gui.py"
ln -sf "$HERE/gui/ironclad_doctor_gui.py" "$BIN/ironclad-doctor-gui"
cp "$HERE/gui/ironclad-doctor.svg" "$ICONS/ironclad-doctor.svg"

cat > "$APPS/ironclad-doctor.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=IRONCLAD Doctor
GenericName=System Troubleshooter
Comment=Check this laptop's health, find what's wrong, and fix it safely (offline)
Exec=$BIN/ironclad-doctor-gui
Icon=ironclad-doctor
Terminal=false
Categories=System;Monitor;
Keywords=diagnose;troubleshoot;wifi;network;battery;thermal;fix;health;
StartupNotify=true
DESKTOP
command -v update-desktop-database >/dev/null && update-desktop-database "$APPS" 2>/dev/null || true

echo "Installed. Run 'ironclad-doctor' or open IRONCLAD Doctor from your menu."
case ":$PATH:" in *":$BIN:"*) ;; *) echo "Note: $BIN is not on your PATH." ;; esac
