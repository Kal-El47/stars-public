# STARS App Icons

This directory holds the app icons used by electron-builder when packaging STARS as a standalone desktop app.

## Required files (for building installers)

| File | Platform | Format | Size |
|------|----------|--------|------|
| `icon.ico` | Windows | ICO | 256x256 (multi-size: 16, 32, 48, 256) |
| `icon.icns` | macOS | ICNS | 512x512 or 1024x1024 |
| `icon.png` | Linux | PNG | 512x512 |

## Current status

**No icons yet.** electron-builder will use Electron's default icon if these files are missing. The app works fine without custom icons — they only affect the installer's appearance, the desktop shortcut, and the taskbar/dock icon.

## Creating icons

The STARS emblem (8-pointed star) works well as a starting point.
- Generate a 512x512 PNG, then convert:
  - Windows .ico: use an online converter or ImageMagick (`convert icon.png -define icon:auto-resize=256,48,32,16 icon.ico`)
  - macOS .icns: use `iconutil` on a Mac, or an online converter

This is a Phase 2 polish item — not required for the app to work.
