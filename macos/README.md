# APGO for macOS

A menu-bar app and the command `apgo`. Most people should install the package from
[apgoverlay.com](https://www.apgoverlay.com). This page is about building it.

## Build and install

You need a Mac with the Xcode Command Line Tools (`xcode-select --install`). The
installer gets Go if it is missing.

```sh
bash macos/install-macos.sh
```

It builds the app, puts it in `/Applications`, and links `apgo` to
`/usr/local/bin`. Run it again to update. Your settings and this Mac's identity are
kept.

| Command | What it does |
|---|---|
| `bash macos/install-macos.sh` | Build and install, or update. |
| `bash macos/install-macos.sh --fresh` | The same, but delete `~/.apgo` first. The Mac is then a new device, and has to be approved again. |
| `bash macos/build.sh` | Only build `macos/APGO.app`. |

If you build it on another machine and copy it, macOS may refuse to open the app.
Right-click it and choose *Open*, or run
`xattr -dr com.apple.quarantine /Applications/APGO.app`.

## Use

Click the icon in the menu bar. Under **Settings**, make a network or paste a join
code, then **Connect**. macOS asks for your password, because a network interface
needs administrator rights.

The same from a terminal, also over SSH:

```sh
apgo create blue-heron-42   # any name nobody else uses. Or: apgo join
apgo connect
apgo status
apgo autostart boot on      # connect when the Mac starts, before anyone logs in
```

Every command is in [docs/cli.md](../docs/cli.md).

## Where things are

| | |
|---|---|
| `~/.apgo` | Settings, saved networks and this Mac's identity, encrypted. |
| `/Library/Application Support/APGO` | The client that runs as root, its log, its control socket and what it must be able to trust. |

Back up `~/.apgo` before you erase the Mac if it should stay the same device.
[What is encrypted, and with which key](../docs/encryption-at-rest.md).

A Mac can be an exit node only while it is awake. For that, turn on *System Settings
→ Battery → Options → Prevent automatic sleeping on power adapter when the display
is off*, and keep the lid open.
