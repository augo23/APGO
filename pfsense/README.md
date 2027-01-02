# APGO for pfSense and OPNsense

Runs the APGO client on the router itself, so the router is a device on your
network: every other device can reach it and, with a couple of rules in the web
interface, the LAN behind it. It comes with the command `apgo`.

## Install

1. **Build** it on any machine with [Go](https://go.dev/dl/). No FreeBSD is needed:

   ```
   bash pfsense/build-freebsd.sh              # amd64
   ARCH=arm64 bash pfsense/build-freebsd.sh   # Netgate ARM appliances
   ```

2. **Enable SSH** on pfSense (System → Advanced → Secure Shell), then:

   ```
   bash pfsense/install-pfsense.sh admin@<router-ip> [amd64|arm64]
   ```

   This installs `/usr/local/bin/overlay-client` and the command `apgo`, the boot
   service `/usr/local/etc/rc.d/apgo.sh`, and a configuration file.

3. **Join** your network, on the router:

   ```
   service apgo.sh start
   apgo join                # paste the join code of your network
   apgo status
   ```

   Get the join code with `apgo join-code` on the device that manages the network,
   or from *Join QR* on its dashboard, and approve the router there.

The router has a stable address on `ovl0`. Settings are in
`/usr/local/etc/apgo/client.yaml`, and the log is in `/var/log/apgo.log`
(`apgo log -f`). Every command is in [docs/cli.md](../docs/cli.md). The commands that
manage the network run on the device with the dashboard.

## Firewall (pfSense GUI)

- **Allow the transport in**: Firewall → Rules → WAN — pass UDP to
  `udp_listen_port` (default 6969). Optional but makes this router directly
  reachable (it can then act as the well-connected node that relays for
  phones behind hard NATs). Without it, outbound hole-punching still works.
- **Allow overlay traffic**: Interfaces → Assignments — assign `ovl0` as an
  optional interface (e.g. `APGO`), enable it (no address — the client
  manages that), then Firewall → Rules → APGO — pass what you want overlay
  peers to reach (the router itself, or hosts on LAN).
- **Reach the LAN behind the router** (advanced): overlay peers reach the
  router itself out of the box. To reach devices behind it, add on the peer a
  static route for the router's LAN subnet via the router's overlay IP
  (e.g. `route add -net 192.168.1.0/24 10.22.55.1`), pass that traffic in the
  APGO interface rules, and add an Outbound NAT rule on LAN for the overlay
  subnet so replies return (or add a matching static route on LAN hosts).

## Internal exit node (full-VPN outproxy for your network)

Set `exit_node: true` in `client.yaml`, and add the NAT rule once in the web
interface, because pfSense manages its firewall itself: Firewall → NAT → Outbound →
Hybrid mode, and a rule that translates source = your `overlay_cidr` (for example
`10.22.55.0/24`) to the WAN address. An admin has to allow it too:
`apgo set pfsense-router exit_node=on`. Then `apgo vpn on pfsense-router` on another
device, or *Full VPN* in its app, uses it.

## Public exit node

A public exit shares your WAN with **any APGO user** (public internet only). It starts once
an admin of your network allows it: `apgo set pfsense-router public_exit=on`.

pfSense manages pf itself, so the client cannot install the rules; add them
once, then set `public_exit_manual_nat: true` (plus `dht: true`,
`public_relay: true`, `public_exit: true`). The client refuses to start the
service until you confirm this.

The client pool is `198.18.0.0/15` (or `100.127.0.0/16` if 198.18/15 is
already used on this box — the log line `[public-exit]` names the one chosen).

1. **Firewall → NAT → Outbound** (Hybrid mode): add a rule translating source
   = the client pool → WAN address.
2. **Firewall → Rules**, on the interface the overlay tun is assigned to (or
   *Floating*, direction *in*, quick), **in this order**:
   - block, source = client pool, destination = *This Firewall (self)*;
   - block, source = client pool, destination = an alias containing
     `10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16
     127.0.0.0/8 224.0.0.0/4 240.0.0.0/4 0.0.0.0/8 198.18.0.0/15` and your
     overlay subnet;
   - block, source = client pool, destination port 25 (TCP);
   - pass, source = client pool, destination = any.

The client also filters every packet itself (public destinations only, TCP /
UDP / ICMP echo, rate and bandwidth limits); these rules are the second layer.

## Updates & pfSense upgrades

pfSense OS upgrades can remove custom files under `/usr/local`. Keep the
built binary around and re-run `install-pfsense.sh` after an upgrade (your
`client.yaml` and node key in `/usr/local/etc/apgo/` are preserved unless the
upgrade wipes `/usr/local/etc` — take a backup of that folder to be safe).
