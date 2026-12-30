# APGO for Linux desktops

The same app as on macOS and Windows: an icon in the tray, the same settings and
admin panel, and the command `apgo`. Most people should install a package from
[apgoverlay.com](https://www.apgoverlay.com). For a server, use the
[container](../README.md) instead.

## Install

| Your Linux | Download | Install |
|---|---|---|
| Ubuntu, Debian, Mint, Pop!_OS, Raspberry Pi OS | `.deb` | Double-click it, or `sudo apt install ./APGO-*.deb` |
| Fedora, openSUSE and relatives | `.rpm` | Double-click it, or `sudo dnf install ./APGO-*.rpm` (openSUSE: `sudo zypper install --allow-unsigned-rpm ./APGO-*.rpm`) |
| Arch, Void, Gentoo and others | `.tar.gz` | Unpack it in a new folder and run `sudo ./install.sh` |

`amd64` and `x86_64` are for ordinary PCs, `arm64` and `aarch64` for ARM ones. To
update, install the new package the same way. Your settings and this computer's
identity are kept.

## Use

Open **APGO** from the applications menu. The panel opens in your browser: make a
network or paste a join code under **Settings**, then **Connect**. Linux asks for
an administrator's password, because a network interface needs those rights.

The tray icon has the same menu as on a Mac or a PC. Turn on **Connect at system
startup** there and APGO runs from boot, without asking again. **Start at login**
starts the app when you log in, which then asks for the password to connect.

The same from a terminal, also over SSH:

```sh
apgo create blue-heron-42   # any name nobody else uses. Or: apgo join
apgo connect
apgo status
apgo autostart boot on
```

Every command is in [docs/cli.md](../docs/cli.md).

## Which desktops

It does not depend on one. Only the tray icon differs:

| Desktop | Tray icon |
|---|---|
| KDE Plasma, XFCE, Cinnamon, MATE, LXQt, Budgie | Yes. |
| GNOME on Ubuntu | Yes. |
| GNOME elsewhere | With the extension [AppIndicator and KStatusNotifierItem Support](https://extensions.gnome.org/extension/615/appindicator-support/). |
| Sway, Hyprland, i3 and other window managers | If your bar has a tray, as Waybar does. |

Without the icon nothing is missing. Opening APGO from the applications menu opens
the panel, which has **Connect** and **Disconnect** too. A right click on the menu
entry offers **Settings**, **Connect**, **Disconnect** and **Quit**.

Window managers that start nothing by themselves need two more things for the
password question and for *Start at login*: a polkit agent, such as `lxpolkit`, and
something that runs `~/.config/autostart`, such as `dex -a`. Without an agent, use
`apgo connect` in a terminal.

## Where things are

| | |
|---|---|
| `~/.apgo` | Settings, saved networks and this computer's identity, encrypted. |
| Your keyring (GNOME Keyring, KWallet, KeePassXC) | The key to them. Without a keyring it is in `~/.local/share/apgo`. |
| `/var/lib/apgo` | What the client that runs as root keeps for itself, and what it must be able to trust. |
| `/var/log/apgo/client.log` | Its log, also `apgo log`. |
| `apgo.service` | The client as a systemd service. Without systemd everything works except connecting at startup. |

Back up `~/.apgo` and the keyring before you reinstall if it should stay the same
device. [What is encrypted, and with which key](../docs/encryption-at-rest.md).

## Remove

`sudo apt remove apgo`, `sudo dnf remove apgo`, or `sudo ./install.sh --uninstall`.
Your settings in `~/.apgo` stay; delete them yourself if you want this computer to be
a new device next time.

`apt purge` also deletes `/var/lib/apgo` and the log. If you then install APGO again
and `apgo status` says that this device is not approved, approve it on the device that
manages the network. If this is that device, run `apgo zt upgrade`.

## Build

```sh
bash linux/build.sh 1.2.3
```

It needs Go and works on any system. The packages for both architectures are then in
`linux/dist`. The app is the module [`desktop/`](../desktop), the same one as on the
Mac and on Windows; the files `*_linux.go` hold what differs.
