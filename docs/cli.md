# APGO on the command line

Everything the APGO app and the web dashboard do, the command `apgo` does too.
This page starts with a first network, then lists every command, and ends with
every setting for servers.

- [Get the command](#get-the-command)
- [Your first network](#your-first-network)
- [All commands](#all-commands)
- [How do I…](#how-do-i)
- [Use it in scripts](#use-it-in-scripts)
- [Run a node on a server](#run-a-node-on-a-server)
- [Settings](#settings)
- [The control API](#the-control-api)
- [When something does not work](#when-something-does-not-work)

`apgo help` prints the list of commands, and `apgo help COMMAND` explains one.

## Get the command

| On | How |
|---|---|
| macOS, Windows | Install the app from [apgoverlay.com](https://www.apgoverlay.com). The command comes with it. On Windows, open a new terminal after installing. |
| Linux desktop | Install the app's `.deb`, `.rpm` or `.tar.gz` ([which one](../linux/README.md)). The command comes with it. |
| Linux server | `./easy-deploy.sh` in this repository starts APGO in containers and sets the command up ([more](#run-a-node-on-a-server)). |
| OpenWrt, pfSense, OPNsense | It is part of the package: [OpenWrt](../openwrt/README.md), [pfSense](../pfsense/README.md). |

With the app, on a Mac, a Windows PC or a Linux desktop, `apgo connect` starts
APGO and `apgo disconnect` stops it. It asks for the computer's password, like the
app does. On a server it always runs.

## Your first network

**1. Make the network** on the device that will manage it, ideally one that is
always on:

```console
$ apgo create blue-heron-42
Choose a network admin password (at least 12 characters). It decides who gets on
the network and cannot be recovered: write it down.
...
The network "blue-heron-42" is ready. This device has the address 10.22.55.66.
```

Pick a name that nobody else is likely to use: devices find each other under a hash
of it.

**2. Get its join code:**

```console
$ apgo join-code
apgo-join:eyJraW5kIjoi...
```

It contains the network key, so treat it like a password. `apgo join-code --qr`
draws it as a QR code for the phone app.

**3. Join** on the other device, and paste the code when it asks:

```console
$ apgo join
This device is on the network, with the address 10.22.55.179.
Now approve it on a device that manages the network. Its device code is

    7a2d-ccc3-8523-784b-9a7a
```

**4. Let it in** on the first device. Compare the device code before you do:

```console
$ apgo peers
Waiting for approval:
CALLS ITSELF  ADDRESS       DEVICE CODE
nas           10.22.55.179  7a2d-ccc3-8523-784b-9a7a

$ apgo approve nas
```

That's it. Both devices reach each other at their addresses, with every program:

```console
$ apgo peers
NAME  ADDRESS       PATH  DELAY  LAST SEEN  NOTES
nas   10.22.55.179  lan   2 ms   0s ago     -

$ ssh me@10.22.55.179
```

## All commands

`DEVICE` is a name, an address or a device code from `apgo peers`.

### This device

| Command | What it does |
|---|---|
| `apgo status` | Network, address, device code, and anything that is wrong. |
| `apgo join [CODE]` | Join a network. Without `CODE` it asks for it, which keeps the code out of your shell history. `--name NAME` sets what this device is called. |
| `apgo trust [FINGERPRINT]` | Confirm the network's admin key. Only for a device that joined [without a join code](zero-trust.md#how-a-device-learns-its-admin-key). |
| `apgo ipv6 on\|off` | Use IPv6 to reach other devices. |
| `apgo log [LINES]` | The log. `-f` follows it. |

### Devices

| Command | What it does |
|---|---|
| `apgo peers` | Devices with address, path and delay, and those waiting for approval. |
| `apgo retry DEVICE` | Try again to connect directly instead of through a relay. |
| `apgo revocations` | Devices that were locked out. |
| `apgo services` | Addresses that [several devices serve](#one-service-on-several-devices). |

`PATH` in `apgo peers` is how packets get there: `lan` over the local network,
`direct` over another private network, `wan` or `v6` straight over the internet,
and `relay` through another device, which cannot read them.

### Your network

These work on a device that manages the network: a server with the dashboard, or a
Mac or PC with the app. They ask for the network admin password when they need it.
A server's dashboard can approve devices without it.

| Command | What it does |
|---|---|
| `apgo create NAME` | Make a network. `--cidr 10.22.55.0/24` chooses its addresses, `--name NAME` what this device is called. |
| `apgo join-code` | What a new device needs to join. `--qr` draws it for a phone. |
| `apgo approve DEVICE...` | Let a waiting device in. `--all` takes every one that waits now. |
| `apgo deny DEVICE...` | Take the approval and the certificate back. |
| `apgo revoke DEVICE...` | Lock a device out of the whole network. `apgo restore DEVICE...` undoes it. |
| `apgo rename DEVICE NAME` | Give a device a name. |
| `apgo assign DEVICE ADDRESS` | Give a device a fixed address. |
| `apgo settings [DEVICE\|all]` | Settings an admin gave a device, or all of them. |
| `apgo set DEVICE\|all NAME=VALUE...` | [Change settings](#settings-of-any-device-from-here) on any device from here. |
| `apgo rotate-key` | Replace the network key everywhere. `--name NAME` renames the network too. |

### Trust

| Command | What it does |
|---|---|
| `apgo zt` | [Zero trust](zero-trust.md): state, certificates, what needs attention. |
| `apgo zt upgrade [--hours 24]` | Give the devices of an [older network](zero-trust.md#an-older-network) their certificates. Nothing is blocked before the time is up. |
| `apgo zt certify` | Certify approved devices that have no certificate. |
| `apgo zt enforce` | Start blocking now. |
| `apgo zt extend [--hours 72]` | Start blocking later, as long as it has not started. |
| `apgo zt renew`, `apgo zt auto-renew` | Renew the certificates now, or let this server do it from now on. |
| `apgo zt lifetime DAYS` | How long new certificates last. |
| `apgo zt tag DEVICE [TAG...]` | The tags of a device, for the access rules. |
| `apgo zt rules [FILE]` | Show the [access rules](zero-trust.md#access-rules), or publish the ones in `FILE` (`-` for standard input). |
| `apgo zt admins` | Other devices that may manage the network. |
| `apgo zt make-admin` | Make this device one of them. |
| `apgo zt add-admin KEY --name NAME` | Allow a key that another device showed. `--days 365` sets for how long. `apgo zt remove-admin NAME` takes it back. |
| `apgo key` | The network admin key: its fingerprint, and whether this device holds it. |
| `apgo key create` | Make one for a network that has none. |
| `apgo key password` | Change the network admin password. |
| `apgo key adopt` | Use the key file of another network for this one. |
| `apgo dashboard-login [USER]` | Set the user name and password of the web dashboard. |

### Internet through another device

| Command | What it does |
|---|---|
| `apgo vpn on [EXIT]` | Send this device's internet traffic through an exit node: the fastest one or always the one you name. `apgo vpn off` ends it, `apgo vpn` shows it. |
| `apgo exits` | Exit nodes and their delay. |
| `apgo exit-node on\|off` | Let your devices use this device's internet connection. |
| `apgo public-exit on\|off` | Let [any APGO user](../README.md#public-nodes) use it. Limits: `up=20mbit down=20mbit quota=200GB max_clients=16`. It starts once an admin allows it: `apgo set DEVICE public_exit=on`. |

### Finding each other

| Command | What it does |
|---|---|
| `apgo discovery [NAME=VALUE...]` | Show how devices are found, and whether the rendezvous server answers, or change it: `trackers=on\|off`, `dht=on\|off`, `use_public_relays=on\|off`, and `public_relay=on\|off` with `up= down= quota=` to be a relay for others. |
| `apgo trackers [add\|remove URL...]` | The tracker list. |
| `apgo rendezvous [URL...\|on\|off\|test]` | [Discovery over HTTPS](../rendezvous/README.md), for networks that block BitTorrent. |
| `apgo rendezvous sign-in [--user NAME]` | Its password, or its token without `--user`. `sign-out` forgets it. |

### More networks

One device can be on several networks at once. See [guest networks](guest-networks.md).

| Command | What it does |
|---|---|
| `apgo networks` | The networks this device is on. |
| `apgo network create [NAME]` | Make a guest network. `--cidr 10.22.60.0/24` chooses its addresses. |
| `apgo network join [CODE]` | Join another network next to the main one. Its admin has to approve this device there; `apgo networks` shows the device code. |
| `apgo network invite NAME` | Print its join code. |
| `apgo network on\|off NAME` | Start it, or keep it without running it. |
| `apgo network remove NAME` | Leave it. |
| `apgo share DEVICE NETWORK` | Put a device on one of your guest networks. With `--exit-node` it also shares its internet connection there. |
| `apgo unshare DEVICE NETWORK` | Take it off again. |
| `apgo shares` | Which device is on which guest network. |

`status`, `peers`, `approve`, `deny`, `revoke`, `restore`, `revocations`, `vpn`,
`exits`, `zt`, `get` and `post` work on another network with `--net NAME`.

### A Mac or Windows PC

| Command | What it does |
|---|---|
| `apgo connect`, `apgo disconnect` | Start and stop APGO on this computer. |
| `apgo config [NAME=VALUE...]` | This computer's own settings, for example `apgo config name=laptop`. They apply when you connect next. `apgo help config` lists them. |
| `apgo autostart [login\|boot on\|off]` | Connect when you log in, or when the computer starts. |
| `apgo profiles [use NAME\|forget NAME]` | Networks this computer can switch between. |

## How do I…

### Send my internet traffic through a device at home

On the device at home:

```sh
apgo exit-node on
```

An admin has to allow it too:

```sh
apgo set nas exit_node=on
```

On the device that is away:

```sh
apgo vpn on nas
apgo vpn off
```

`apgo vpn` shows which way the traffic goes. Until the exit node has answered once,
it still goes out directly. If the exit node disappears later, the traffic waits.
On a server, `exit-node` and `vpn` last until it restarts. To keep them, set
`EXIT_NODE=1`, or `USE_EXIT=1` with `VPN_ROUTES=1` and `EXIT_PEER`, in its
[settings](#settings).

#### Full VPN on Linux

On a Linux machine, `apgo vpn on` covers what the machine itself starts. It is made
so that a server stays reachable:

- **Connections from outside keep working.** Whoever reaches the machine, for example
  you over SSH, gets the answers the normal way. So do connections that were open
  already.
- **Local networks are reached directly**, and so are containers on the machine.
- **Containers with a network of their own**, and devices behind the machine if it is
  a router, keep using its normal connection.
- **Services that answer over UDP** (a DNS or game server) may not reach people on the
  internet while it is on.
- **IPv6** is refused while it is on, so programs use IPv4 through the exit node.
- **If APGO stops**, traffic goes out directly again.

Nothing of this happens unless you ask for it with `apgo vpn on` or `VPN_ROUTES=1`.
`USE_EXIT=1` alone leaves the machine's routes as they are, and the exit node gets
only what you route into the overlay interface yourself:

```sh
sudo ip route add 198.51.100.0/24 dev ovl0      # these addresses go through the exit node
```

`apgo vpn` names the interface; a guest network has its own. Such a route is gone when
APGO or the machine restarts.

### Lock out a lost or stolen device

```sh
apgo revoke phone
apgo rotate-key
```

`revoke` ends its connections on every device and refuses new ones. `rotate-key`
gives the remaining devices a new network key, because the lost one still knows
the old key. Devices that are off at that moment have to join again.

### Give a friend access to one device only

```sh
apgo network create guests
apgo share nas guests
apgo network invite guests            # send this code to your friend
```

Your friend joins with it, in the app or with `apgo join`. Then let them in:

```sh
apgo peers --net guests               # compare the device code
apgo approve friend --net guests
```

They reach `nas` at its address on the guest network, and nothing else of yours.
[More about guest networks](guest-networks.md).

### Decide who may reach what

```sh
apgo zt tag nas server
apgo zt tag phone phone
```

Write the rules to a file, one per line. The first one that matches counts:

```
# FROM     -> TO          PROTO  PORTS
tag:phone  -> tag:server  tcp    22,443
*          -> *           icmp   *
```

```sh
apgo zt rules rules.txt
```

From then on everything else is refused. [All about rules](zero-trust.md#access-rules).

### Settings of any device, from here

```sh
apgo set nas exit_node=on       # one device
apgo set all dht=on             # every device
apgo settings nas               # what was set
```

A device that is off gets them when it connects. Its own setting here wins over
the one for all. `apgo help set` lists every name.

## Use it in scripts

- `--json` prints JSON instead of a table, for every command that shows something.
- `--yes` answers the confirmation. Without a terminal, a command that needs one
  stops and says so.
- Passwords and join codes are read from standard input when it is not a terminal,
  one per line:

  ```sh
  apgo approve nas --yes < admin-password.txt
  apgo join --name web1 < join-code.txt
  ```

- The exit status is 0 if it worked, 1 if it did not, and 2 if the command was
  written wrong.
- `apgo get PATH` and `apgo post PATH JSON` reach the whole
  [control API](#the-control-api).

```sh
# addresses of all connected devices
apgo peers --json | jq -r '.[].overlay_ip'
```

## Run a node on a server

You need Linux with podman or docker, and root.

```sh
git clone https://github.com/augo23/APGO.git && cd APGO
sudo ./easy-deploy.sh
```

It builds two images, starts them, and asks whether to make a network or join one.

| Command | What it does |
|---|---|
| `./easy-deploy.sh` | Build and start. Run it again after an update (`git pull`); the network stays. |
| `./easy-deploy.sh --create NAME` | The same, and make a network. |
| `./easy-deploy.sh --join [CODE]` | The same, and join one. |
| `./easy-deploy.sh --rebuild` | Build everything again, without the cache. |
| `./easy-deploy.sh --down` | Stop it. The network and its keys are kept. |

- **The command.** Run as root, it links `apgo` into `/usr/local/bin`. Otherwise
  use `./apgo` in this folder. The command runs inside the container.
- **The dashboard** is at `http://127.0.0.1:8788`, on this machine only. Set its
  login with `apgo dashboard-login`. To open it from elsewhere, use an SSH tunnel
  (`ssh -L 8788:127.0.0.1:8788 server`) or a reverse proxy with HTTPS.
- **Settings** go in the file `.env`, one `NAME=value` per line, and apply after
  `./easy-deploy.sh`.
- **Back up** the admin key on the machine that made the network:
  `sudo podman cp overlay-admin:/adminkey apgo-backup` (or `docker`). Nobody can
  manage the network without it.
- **Encrypt** the files it keeps: [one key and one line](encryption-at-rest.md#containers-and-servers).
- **Start over** with `sudo podman-compose -f easy-compose.yml down -v` (or
  `docker compose`). This deletes the network and its keys from the machine, which
  is a new device after that.
- **By hand**, without the script: [`easy-compose.yml`](../easy-compose.yml) shows
  what the containers need.

Without containers, the client is one program with no arguments:

```sh
cd client && go build -o overlay-client . && ln -s overlay-client apgo
sudo CLIENT_CONFIG=/etc/apgo/client.yaml CONTROL_SOCKET=/var/run/apgo/control.sock ./overlay-client
```

It starts from [`config/client.yaml`](../config/client.yaml), waits for `apgo join`
if that file names no network, and needs `/dev/net/tun` and root (or
`CAP_NET_ADMIN`). Name the [state files](#files) too, or they end up in `/state`.

## Settings

A node reads its configuration file (`client.yaml`), and then environment
variables, which win. In `.env` for the containers, use the variables. A setting
that an admin made with `apgo set` or on a dashboard wins over both.

Switches take `1` or `0`. Rates are written like `20mbit` or `2MB` (per second),
amounts like `200GB`.

### The network

`apgo create` and `apgo join` take care of these. Set them only to configure a node
without either. They have to be the same on every device.

| Variable | In the file | Default | Meaning |
|---|---|---|---|
| `APGO_JOIN` | `join_code` | | A join code. It sets everything in this table. A network name, key or fingerprint set next to it must match, or the node does not start. |
| `NETWORK_NAME` | `network_name` | | The name. Devices find each other by its SHA-1 hash. |
| `PSK` | `psk` | | The network key: `base64:` and the output of `openssl rand -base64 32`. |
| `OVERLAY_CIDR` | `overlay_cidr` | `10.22.55.0/24` | The addresses of the network. |
| | `cipher` | `chacha` | Or `aesgcm`, which is faster on processors with AES instructions. |
| `POST_QUANTUM` | `post_quantum` | on | The ML-KEM layer. |
| `PQ_AUTH` | `pq_auth` | on | The network key in the handshake, against quantum computers. |
| `ADMIN_KEY_FP` | `admin_key_fp` | | The fingerprint of the admin key to trust (`apgo key`). Any other is refused. |
| `ZERO_TRUST` | `zero_trust` | | `1` closes an [older network](zero-trust.md#an-older-network) on this node at once, instead of within two weeks. Every other network is closed anyway, and nothing opens one. |

A network set up by hand has no admin key, and without one nobody gets in: run
`apgo key create` on one device, and give the others its fingerprint.

### This device

| Variable | In the file | Default | Meaning |
|---|---|---|---|
| `FRIENDLY_NAME` | `friendly_name` | | What it is called. |
| `OVERLAY_ADDRESS` | `tun.address_cidr` | from its key | A fixed address. `apgo assign` is the better way: nobody can contest that one. |
| | `tun.name` | `ovl0` | The network interface. |
| | `tun.mtu` | `1280` | Its packet size. |
| | `udp_listen_port` | `6969` | The UDP port. Forward it on your router if you can: that device then helps the others. |
| `ADVERTISE_PORT` | `advertise_port` | | The port others should use, if it is a different one (a port forward, a Kubernetes `hostPort`). |
| `EXTRA_CANDIDATES` | `extra_candidates` | | More `address:port` at which it can be reached, with commas. |
| `IPV6` | `ipv6` | on | Use IPv6 between devices. |
| `KEEPALIVE_SECONDS` | `keepalive_seconds` | `10` | Time between the packets that keep a connection open, 5 to 120. |
| `PORT_PREDICTION` | `port_prediction` | automatic | Guess the ports of a NAT that uses a new one for every destination. `1` does it always. |
| `NAT_SPRAY` | `nat_spray` | off | Try many ports at once if the other side's NAT picks them at random. Without it, such a pair uses a relay. |
| | `static_peers` | | Devices with a known public `address:port`, tried first. |
| | `compression` | off | Compress packets. |
| `IP_BINDING` | `ip_binding` | | `strict` accepts no address that a device gave itself by hand. |
| `APGO_NICE` | | `-10` | Priority of the client on Linux, so that pings do not wait on a busy machine. `off` leaves it alone. |

### Finding each other

At least one of trackers, DHT and rendezvous stays on. With all three off the node
could not find its network, so it keeps the trackers on and says so in the log.

With a [rendezvous server](../rendezvous/README.md) on every device, trackers can go:
`apgo set all trackers_on=off`. If the server would then be the only way left, it has to
answer first, or the change is refused. Settings made here in variables or the file are not
checked like that. Without trackers and the DHT, a device finds only the
[public relays and exits](../README.md#public-nodes) that use the same server.

| Variable | In the file | Default | Meaning |
|---|---|---|---|
| `TRACKERS_ENABLED` | `trackers_enabled` | on | Find devices, public relays and public exits through BitTorrent trackers. Off, none is contacted. An [additional network](guest-networks.md) without a rendezvous server of its own still uses them. |
| `TRACKERS_FILE` | `trackers`, `tracker_list_file` | `/state/trackers.txt` | The list, one URL per line. A list in this file wins over the ones in the configuration. |
| | `tracker_mode` | `bootstrap` | `passive`: find others, but do not appear on the trackers yourself. |
| | `min_announce_interval_seconds` | `900` | Time between two announces to trackers. A rendezvous server hears from the device every 4 minutes. |
| `DHT` | `dht` | off | Find devices through the BitTorrent DHT. |
| `RENDEZVOUS_SERVERS` | `rendezvous_servers` | | HTTPS servers for networks that block BitTorrent, with commas. |
| `RENDEZVOUS_ENABLED` | `rendezvous_enabled` | on | Use them. |
| `RENDEZVOUS_USER`, `RENDEZVOUS_PASSWORD` | `rendezvous_user`, `rendezvous_password` | | Their sign-in, |
| `RENDEZVOUS_TOKEN` | `rendezvous_token` | | or a token. |
| `RENDEZVOUS_AUTH` | `rendezvous_auth` | | Either one in a single value: `user:password`, or a token. |
| | `stun_servers` | Google, Twilio | Servers that tell a device its public address. |
| `DHT_PUBLIC_KEY` | `dht_public_key` | off | Leave it off. It lets anyone who guesses the network name list your devices' addresses. |

### Exit nodes and relays

| Variable | In the file | Default | Meaning |
|---|---|---|---|
| `EXIT_NODE` | `exit_node` | off | Let your devices use this device's internet connection. |
| `EXIT_ALLOW_LAN` | `exit_allow_lan` | off | Also let them into this device's local network. |
| `USE_EXIT` | `use_exit` | off | Send this device's internet traffic through an exit node. |
| `VPN_ROUTES` | `vpn_routes` | off | On Linux: let `USE_EXIT` cover [everything this machine starts](#full-vpn-on-linux). The app does that on every system. |
| `EXIT_PEER` | `exit_peer` | the fastest | Always this one: a name or address. `public`: only public ones. |
| `USE_PUBLIC_EXITS` | `use_public_exits` | off | Use a [public exit node](../README.md#public-nodes) if none of yours is online. |
| `STATIC_PUBLIC_EXITS` | `static_public_exits` | | Public exit nodes to try as well, `address:port` with commas. |
| `USE_PUBLIC_RELAYS` | `use_public_relays` | off | Use strangers' relays if there is no other path. They cannot read the traffic. |
| `STATIC_RELAYS` | `static_relays` | | Relays to use, `address:port` with commas. |
| `PUBLIC_RELAY` | `public_relay` | off | Be a relay for any APGO user. |
| `RELAY_UP_LIMIT`, `RELAY_DOWN_LIMIT` | `relay_up_limit`, `relay_down_limit` | `1MB` | Its bandwidth. |
| `RELAY_QUOTA`, `RELAY_QUOTA_DAYS` | `relay_quota`, `relay_quota_days` | none, `30` | Its volume, and for how many days. |
| `RELAY_MAX_CIRCUITS`, `RELAY_MAX_PER_IP` | `relay_max_circuits`, `relay_max_per_ip` | `64`, `4` | Connections at once: all, and from one address. |
| `RELAY_PER_CIRCUIT_LIMIT` | `relay_per_circuit_limit` | `256kB` | Bandwidth of one connection. |
| `PUBLIC_EXIT` | `public_exit` | off | Let any APGO user use this device's internet connection. Needs `DHT=1`, `PUBLIC_RELAY=1`, and an admin's `apgo set DEVICE public_exit=on`; it waits for that. |
| `PUBLIC_EXIT_UP_LIMIT`, `PUBLIC_EXIT_DOWN_LIMIT` | `public_exit_up_limit`, `public_exit_down_limit` | none | Its bandwidth. |
| `PUBLIC_EXIT_QUOTA` | `public_exit_quota`, `public_exit_quota_days` | none, `30` | Its volume, and for how many days. |
| `PUBLIC_EXIT_MAX_CLIENTS` | `public_exit_max_clients` | `16` | Users at once. |
| `PUBLIC_EXIT_PER_CLIENT_LIMIT` | `public_exit_per_client_limit` | `10mbit` | Bandwidth of one user. |
| | `public_exit_block_ports` | `[25]` | Ports they may not use. |
| `PUBLIC_EXIT_MANUAL_NAT` | `public_exit_manual_nat` | off | pfSense only: you made the [firewall rules](../pfsense/README.md#public-exit-node). |

### A SOCKS5 proxy

For programs that should use the network without the whole device being on it.

| Variable | In the file | Default | Meaning |
|---|---|---|---|
| `SOCKS5_LISTEN` | `socks5_listen` | off | `127.0.0.1:1080`, for example. |
| `SOCKS5_USER`, `SOCKS5_PASS` | `socks5_user`, `socks5_pass` | | Its sign-in. Required unless it listens on this device only. |
| `SOCKS5_OVERLAY_ONLY` | `socks5_overlay_only` | off | Reach only the network, not the internet. |

### One service on several devices

Copies of a service can run on several devices. Others then use the address of one
device and reach the nearest copy that works. Set this on the device that has the
address:

| Variable | In the file | Meaning |
|---|---|---|
| `REPLICA_PORTS` | `replica_ports` | Its port, and the one the copies use: `tcp/80=8080,tcp/443=8443`. |
| `REPLICA_NODES` | `replica_nodes` | The addresses of the devices with a copy, with commas. |

`apgo services` on any device shows which copy it uses. Phones always use the
device that has the address.

### Admin key and approval

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_PUBLIC_KEY` | | The whole public admin key, instead of its fingerprint. |
| `ADMISSION_ENFORCE` | automatic | Counts only while an [older network](zero-trust.md#an-older-network) is moving: `1` blocks devices that are not approved, `0` does not. Automatic starts with the first approval. |
| `REVOCATION_TTL_SECONDS` | `1800` | How long a device stays locked out on a network without an admin key. With one it is until you undo it. |
| `APGO_RESET_ADMIN` | | `1` for one start: forget the admin key. |

### Files

The images and packages set these. If you run the client yourself, give it at least
the ones without a default. Without them, that information is lost on a restart.

| Variable | Default | Holds |
|---|---|---|
| `CLIENT_CONFIG` | `/config/client.yaml` | The configuration. It may be missing. |
| `NODE_KEY_FILE` (`node_private_key`) | `/state/node.key` | **The identity of this device.** Without it, the device is a new one. |
| `SETUP_FILE` | `/state/setup.json` | The network from `apgo create` or `apgo join`. |
| `REVOCATIONS_FILE` | | Locked-out devices. |
| `PROVISIONS_FILE` | | Names and addresses an admin assigned. |
| `ADMIN_PUBKEY_FILE` | | The public admin key. |
| `SEALED_ADMIN_KEY_FILE` | | The admin key, locked with the admin password. Older versions kept a copy on every device; new networks have none. |
| `APPROVALS_FILE` | `/state/approvals.json` | Approved devices. |
| `ZT_STATE_FILE` | next to `APPROVALS_FILE` | Certificates and rules. |
| `NETCONFIG_FILE` | `/state/netconfig.json` | A network name and key that an admin rotated to. |
| `POLICY_FILE` | `/state/policy.json` | Network-wide settings. |
| `NODE_CONFIG_FILE` | `/state/nodeconfig.json` | Settings an admin gave to devices. |
| `NODE_SETTINGS_FILE` | next to `NODE_CONFIG_FILE` | Settings made on this device. |
| `NETSHARES_FILE`, `APGO_NETWORKS_DIR` | `/state/netshares.json`, `/state/networks` | Guest networks. |
| `RELAY_STATE_FILE`, `EXIT_STATE_FILE`, `PUBLIC_EXIT_STATE_FILE`, `DHT_STATE_FILE`, `SELF_ENDPOINTS_FILE` | next to the others | Volume used, and addresses to start from. |
| `LOG_FILE` | | Write the log here as well. |
| `CONTROL_SOCKET` | | Where the node listens for `apgo` and the dashboard. |
| `CONTROL_SOCKET_OWNER`, `CONTROL_SOCKET_MODE` | the folder's owner | Who may use it: `1000:1000`, `660`. Whoever may controls the node. |
| `APGO_STATE_KEY_FILE` | | The key that [encrypts these files](encryption-at-rest.md). |

### The container image

| Variable | Meaning |
|---|---|
| `FORCE_CONFIG_RESEED` | `1` replaces `client.yaml` and `trackers.txt` in `/config` with the ones of the image. |
| `NODE_NAME`, `NODE_PUBLIC_IPS` | For Kubernetes: the machine this pod runs on, and the public address of each machine (`node1=203.0.113.10,node2=203.0.113.11`). The pod then tells others the right one. |
| `LAN_CANDIDATES` | `off`: do not tell others the machine's local addresses. The pod can only find them if the machine's `/proc` is mounted at `/host/proc`. |

### The dashboard

The dashboard is its own program, `overlay-admin`, next to the node on servers.

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_LISTEN` | `:8088` (`:8788` in `easy-compose.yml`) | Where it listens. |
| `ADMIN_USER`, `ADMIN_PASSWORD` | `admin`, none | Its login. Without a password, set one with `apgo dashboard-login`, or on the first visit with the setup code from its log. |
| `ADMIN_TLS_CERT`, `ADMIN_TLS_KEY` | | Files for HTTPS. |
| `CONTROL_SOCKET` | `/shared/control.sock` | The node it manages. |
| `LOG_FILE` | `/shared/overlay-client.log` | The log it shows. |
| `ADMIN_KEY_FILE` | `/adminkey/admin.key` | The network admin key. Back it up. |
| `ADMIN_CREDS_FILE`, `ADMIN_THROTTLE_FILE` | in `/adminkey` | The login, and failed attempts. |
| `APGO_STATE_KEY_FILE` | | The key that [encrypts these files](encryption-at-rest.md). |

## The control API

The app, the dashboard and `apgo` all talk to the node over a local socket. It
speaks HTTP and JSON, and has no login: whoever may open the file controls the node.

```sh
apgo get /api/info
apgo post /api/use-exit '{"use_exit": true}'
```

To use it without `apgo`:

```sh
curl --unix-socket /shared/control.sock http://apgo/api/info
```

| Where | Socket |
|---|---|
| Containers | `/shared/control.sock` |
| OpenWrt, pfSense | `/var/run/apgo/control.sock` |
| Linux desktop app | `/run/apgo/control.sock` |
| macOS | `/Library/Application Support/APGO/control.sock` |
| Windows | `%USERPROFILE%\.apgo\control.sock` |

| Path | Method | |
|---|---|---|
| `/api/info` | GET | This device: address, device code, NAT, counters, problems. |
| `/api/sessions` | GET | Connected devices. |
| `/api/revocations` | GET | Locked-out devices. |
| `/api/exits` | GET | Exit nodes, and which one is used. |
| `/api/use-exit` | POST | `{"use_exit": true}`, on Linux with `"vpn_routes": true` for everything |
| `/api/exit-pin` | POST | `{"pin": "10.22.55.7"}`, empty for the fastest. |
| `/api/use-public-exits` | POST | `{"use_public_exits": true}`: fall back to public ones. |
| `/api/exit-node` | POST | `{"exit_node": true}` |
| `/api/public-exit` | GET, POST | `{"enabled": true, "up": "50mbit"}` |
| `/api/discovery` | GET, POST | Trackers, DHT and relays. |
| `/api/trackers` | GET, POST | The tracker list. |
| `/api/rendezvous-config` | GET, POST | Discovery over HTTPS. `/api/rendezvous-test` (POST) tries it. |
| `/api/services` | GET | Services with copies on several devices. |
| `/api/retry-direct` | POST | `{"overlay_ip": "10.22.55.7"}`: try a direct connection again. |
| `/api/set-ipv6` | POST | `{"enabled": true}` |
| `/api/networks`, `/api/network-add`, `/api/network-set`, `/api/network-remove`, `/api/network-profile`, `/api/netshares` | GET, POST | More networks. `network-profile` contains the network's key. |
| `/api/node-config` | GET | Settings an admin gave to devices. |
| `/api/zt` | GET, POST | [Zero trust](zero-trust.md#control-api). |
| `/api/join-info` | GET | The contents of the join code, with the network key. |
| `/api/setup` | POST | Give a node without a network one. |
| `/api/trust-admin-key` | POST | `{"fingerprint": "sha256:..."}` |
| `/api/revoke` | POST | Lock a device out for a while, on a network without an admin key. |

What changes the network for everyone (`/api/approve-signed`, `/api/revoke-signed`,
`/api/provision-signed`, `/api/policy-signed`, `/api/network-config-signed`,
`/api/node-config-record`, `/api/netshare-signed`) takes records signed with the
admin key. `apgo` and the dashboard make those.

## When something does not work

Start with `apgo status`. It names the problem if it knows it.

| What you see | What to do |
|---|---|
| `apgo: ... does not answer` | The node is not running. Server: `./easy-deploy.sh`. Mac, PC: `apgo connect`. |
| `Approved  NO` | Run `apgo approve` on the device that manages the network. Until then the device looks connected but reaches nothing. |
| No devices at all | Compare the network name in `apgo status` on both, and look for `[tracker]` lines in `apgo log 200`. If the network blocks BitTorrent, use a [rendezvous server](../rendezvous/README.md). |
| `PATH` says `relay` | Neither side can be reached from outside. It works, with more delay. Forward UDP port 6969 on one router, or use IPv6. `apgo retry DEVICE` tries again. |
| `relay` between devices on the same Wi-Fi | The access point keeps devices apart ("client isolation", often on guest Wi-Fi). |
| Another address than you set | Another device has it. `apgo assign DEVICE ADDRESS` settles whose it is. |
| "Already in use" after a reinstall | The address still belongs to the old installation. Assign it to the new one the same way. |
| Internet stops with `vpn on` | No exit node can be reached. See `apgo exits`. |
