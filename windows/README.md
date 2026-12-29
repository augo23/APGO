# APGO for Windows

A tray app and the command `apgo`, for Windows 10 (1803 or later) and 11. Most
people should install the setup program from
[apgoverlay.com](https://www.apgoverlay.com). This page is about building it.

## Build and install

From the repository, on a Windows PC:

```bat
windows\install.cmd
```

It gets Go if it is missing, builds the app, downloads the
[Wintun](https://www.wintun.net) driver file, checks both downloads against pinned
checksums, and installs to `%LOCALAPPDATA%\APGO` with a shortcut that starts the app
when you log in. It needs no administrator rights. Run it again to update. Your
settings and this PC's identity are kept.

| Option | What it does |
|---|---|
| `windows\install.cmd -Fresh` | Delete `%USERPROFILE%\.apgo` first. The PC is then a new device, and has to be approved again. |
| `windows\install.cmd -SkipGo` | Stop if Go is missing instead of downloading it. |

## Use

Click the icon in the tray. Under **Settings**, make a network or paste a join code,
then **Connect**. Windows asks for permission, because a network interface needs
administrator rights.

The same from a terminal. Open a new one after installing:

```bat
apgo create blue-heron-42
apgo connect
apgo status
apgo autostart boot on
```

Any name will do that nobody else is likely to use. To join a network instead of
making one, use `apgo join`. Every command is in
[docs/cli.md](../docs/cli.md).

If `apgo` is not found, run
`"%LOCALAPPDATA%\APGO\cli\apgo.exe" path add` and open another terminal.

## Where things are

| | |
|---|---|
| `%USERPROFILE%\.apgo` | Settings, saved networks and this PC's identity, encrypted. |
| `%ProgramData%\APGO` | The client that runs as SYSTEM, its log, and what it must be able to trust. |

Back up `%USERPROFILE%\.apgo` before you reinstall Windows if it should stay the
same device. [What is encrypted, and with which key](../docs/encryption-at-rest.md).

## In the source

The app is the module [`desktop/`](../desktop), the same one as on the Mac. The files
`*_windows.go` hold what differs, and [`client/tun_windows.go`](../client/tun_windows.go)
is the network interface.
