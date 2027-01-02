# APGO for OpenWrt

Runs the APGO client on the router itself, so the router is a device on your
network. It comes with the command `apgo`, is configured through UCI
(`/etc/config/apgo`) and is supervised by procd.

## Build the .ipk

Use the OpenWrt SDK matching your router's release + target (download from
https://downloads.openwrt.org, e.g. `openwrt-sdk-23.05.*`):

```
cp -r openwrt/apgo <sdk>/package/apgo
cd <sdk>
./scripts/feeds update -a
./scripts/feeds install -a          # pulls the golang build support
make defconfig
make package/apgo/compile V=s
```

The package lands in `bin/packages/<arch>/base/apgo_*.ipk`. Notes:

- The Makefile fetches the GitHub release named in `PKG_VERSION`: set it to the
  [newest one](https://github.com/augo23/APGO/tags). The first build prints the
  tarball's hash; paste it into `PKG_HASH`. To build your own checkout, set
  `USE_SOURCE_DIR` to it instead.
- Go binaries are ~10 MB even stripped — fine for most routers with 16 MB+
  flash or an external overlay; too big for 8 MB devices.

## Install & configure

```
scp bin/packages/<arch>/base/apgo_*.ipk root@router:/tmp/
ssh root@router opkg install /tmp/apgo_*.ipk

ssh root@router
uci set apgo.main.enabled='1'
uci commit apgo
/etc/init.d/apgo enable
/etc/init.d/apgo start
apgo join                   # paste the join code of your network
apgo status
```

Get the join code with `apgo join-code` on the device that manages the network, or
from *Join QR* on its dashboard, and approve the router there. Instead of
`apgo join`, the code can also be an option: `uci set apgo.main.join_code='...'`.

Every command is in [docs/cli.md](../docs/cli.md). The commands that manage the
network run on the device with the dashboard. The log is in the system log:
`logread -e overlay-client -f`.

The router has a stable address on `ovl0`. The node key and managed state live in `/etc/apgo/`
(preserved across reboots and sysupgrade if you add `/etc/apgo/` to
`/etc/sysupgrade.conf`).

## Firewall

- **Transport in (optional but recommended)**: allow UDP `6969` on WAN so
  this router is directly reachable — it then acts as the well-connected
  node that relays for phones behind hard NATs:

  ```
  uci add firewall rule
  uci set firewall.@rule[-1].name='APGO'
  uci set firewall.@rule[-1].src='wan'
  uci set firewall.@rule[-1].proto='udp'
  uci set firewall.@rule[-1].dest_port='6969'
  uci set firewall.@rule[-1].target='ACCEPT'
  uci commit firewall && /etc/init.d/firewall reload
  ```

- **Overlay zone**: to let overlay peers reach the router (or LAN), cover
  `ovl0` with a zone:

  ```
  uci add firewall zone
  uci set firewall.@zone[-1].name='apgo'
  uci set firewall.@zone[-1].device='ovl0'
  uci set firewall.@zone[-1].input='ACCEPT'
  uci set firewall.@zone[-1].forward='REJECT'
  uci set firewall.@zone[-1].output='ACCEPT'
  uci commit firewall && /etc/init.d/firewall reload
  ```

  Add a forwarding from `apgo` to `lan` if overlay peers should reach LAN
  devices (peers also need a route for your LAN subnet via this router's
  overlay IP).

## Internal exit node

`uci set apgo.main.exit_node='1'` lets your devices use the router's internet
connection. The client sets up the NAT with iptables. On newer, nftables-based
OpenWrt either install `iptables-nft`, or do it yourself: enable `masq` on the `wan`
zone for the overlay subnet (`uci set firewall.@zone[1].masq_src='10.22.55.0/24'`)
and add a forwarding from `apgo` to `wan`. An admin has to allow
it too: `apgo set openwrt-router exit_node=on`.

## Public exit node

`option public_exit '1'` shares the router's internet with **any APGO user**
(public internet only) and turns on the DHT and the public relay it needs. It starts once
an admin of your network allows it: `apgo set openwrt-router public_exit=on`.
The in-process NAT and block rules use iptables, like the internal exit, so on
nftables-based OpenWrt install `iptables-nft` first. Its own limits:
`public_exit_up_limit`, `public_exit_down_limit`, `public_exit_quota`,
`public_exit_max_clients`. Their traffic leaves from the router's WAN address.

## Settings

Everything in `/etc/config/apgo` has a comment there. After a change:
`uci commit apgo && /etc/init.d/apgo restart`. Settings that an admin gives the
router with `apgo set` or on a dashboard win over the ones in the file.
