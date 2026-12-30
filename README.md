# APGO (Another Pretty Good Overlay)

**Website: [https://www.apgoverlay.com](https://www.apgoverlay.com)**
**i2p Website: [http://apgoverlay.i2p](http://apgoverlay.i2p)**

**APGO is a quantum-resistant zero-trust network overlay.** It is self-organizing, peer-to-peer and end-to-end encrypted, and written in Go. Knowing the network key is not enough to get in: on a new network each device needs a certificate signed by your admin key before any other device accepts its traffic ([zero trust](docs/zero-trust.md)). Nodes discover each other through public BitTorrent trackers (and LAN broadcast), punch through NAT with STUN-assisted UDP hole punching, and establish end-to-end encrypted tunnels using the Noise XX protocol. Each node exposes a Linux TUN interface (ovl0), so any IP traffic—SSH, HTTP, ping, anything—flows over the overlay as if the machines shared a private LAN.

**No central server. No VPN provider. No port forwarding. No static IP.** Just two or more machines, anywhere on the internet, that find each other and talk privately. The transport is dual-stack and NAT-adaptive: it connects directly over IPv6 where available, auto-opens a router port via NAT-PMP/PCP on IPv4, and falls back to STUN hole punching and peer relay — so it self-heals across home routers, phone hotspots, and CGNAT.

## License — Free and Open Source, Iron-Clad

**APGO is free software, licensed under the GNU General Public License, version 3 or (at your option) any later version (GPL-3.0-or-later).** The complete, unmodified license text is in [`LICENSE`](LICENSE) at the root of this repository.

This means — permanently and irrevocably for every copy ever distributed:

- **You are free to use** this software for any purpose, commercial or non-commercial, with no fee and no permission required.
- **You are free to study and modify** the source code. The full source is right here.
- **You are free to redistribute** exact copies, to anyone, by any means.
- **You are free to distribute modified versions**, provided they are also licensed under the GPL, so the same freedoms pass to everyone downstream (copyleft).
- **No one can ever close it.** Under GPLv3 §10, every recipient automatically receives a license from the original licensors. Under §8, your rights cannot be terminated as long as you comply. No future maintainer can revoke the license on copies you already have.

There is **no warranty**, as stated in GPLv3 §15–16. If a file in this repository lacks a license header, it is nevertheless covered by the GPL-3.0-or-later license of the project as a whole.

```
APGO (Another Pretty Good Overlay)
Copyright (C) 2026  The APGO Team

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program.  If not, see <https://www.gnu.org/licenses/>.
```

## How It Works

```mermaid
flowchart TB
    subgraph Internet["Public Internet"]
        T["BitTorrent Trackers<br/>(udp://...:.../announce)"]
        S["STUN Servers<br/>(Google / Twilio)"]
    end

    subgraph NodeA["Node A (behind NAT)"]
        A1["overlay-client container<br/>(network_mode: host)"]
        A2["TUN ovl0<br/>10.22.55.x/24"]
        A1 --- A2
    end

    subgraph NodeB["Node B (behind NAT)"]
        B1["overlay-client container<br/>(network_mode: host)"]
        B2["TUN ovl0<br/>10.22.55.y/24"]
        B1 --- B2
    end

    A1 -- "1: discover public IP:port" --> S
    B1 -- "1: discover public IP:port" --> S
    A1 -- "2: announce info_hash = SHA1(network_name)" --> T
    B1 -- "2: announce + fetch peer list" --> T
    A1 <-. "3: UDP hole punch (msg1 blast, 300 ms)" .-> B1
    A1 <== "4: Noise XX handshake (X25519 + PSK prologue)<br/>5: encrypted IP packets (ChaCha20-Poly1305 or AES-GCM)" ==> B1
```

A standalone shareable diagram is in [`docs/apgo-architecture.svg`](docs/apgo-architecture.svg).

### The life of a connection

1. **Identity.** On first start each node generates an X25519 keypair (`node.key`). The public key deterministically derives the node's stable overlay IP inside `overlay_cidr` — no per-node address configuration needed.
2. **Rendezvous.** All nodes sharing a `network_name` announce to public BitTorrent trackers under `info_hash = SHA1(network_name)`. The tracker never sees any payload — it's used purely as a peer-address bulletin board. Same-subnet peers also find each other instantly via a LAN broadcast beacon.
3. **NAT traversal.** Each node learns its public `IP:port` mapping via STUN, keeps the mapping stable with a fixed listen port (default `6969`), and hole-punches by blasting handshake msg1 at 300 ms intervals for up to 8 s — enough to survive announce skew between peers.
4. **Encryption.** Peers run a **Noise XX** handshake (X25519, BLAKE2b) with the network's pre-shared key mixed into the prologue — a node that doesn't know the PSK cannot complete a handshake, even if it finds you through the tracker. The AEAD used for both the handshake and the data tunnel is selectable per network via `cipher`: **ChaCha20-Poly1305** (default — constant-time in software on any CPU) or **AES-256-GCM**, which runs on hardware AES instructions (AES-NI on x86, the crypto extensions on ARMv8) for a substantial throughput gain on modern hardware. The value must be identical on every node, or handshakes fail. Data packets carry an explicit 8-byte nonce with a 64-entry sliding window for replay protection.
5. **Tunneling.** Decrypted packets are written to the `ovl0` TUN device; the kernel routes them like any other interface. Optional LZ4 compression for packets ≥ 64 bytes.

### Repository layout

| Path | Purpose |
|---|---|
| `client/` | The client: network interface, discovery, NAT traversal, encryption, and the command `apgo` |
| `admin/` | The web dashboard for servers |
| `desktop/` | The app for macOS, Windows and Linux desktops, with the client and the dashboard built in |
| `linux/` | [Its packages for Linux desktops](linux/README.md) (.deb, .rpm, .tar.gz) |
| `ios/`, `android/` | The phone apps. Both use the Go code in `ios/core/` |
| `openwrt/`, `pfsense/` | Packages for routers |
| `rendezvous/` | A small HTTPS discovery server, for networks that block BitTorrent |
| `config/` | The starting configuration and the list of public trackers |
| `easy-deploy.sh`, `easy-compose.yml`, `apgo` | Run APGO on a Linux server with podman or docker |
| `docs/` | [Command line and all settings](docs/cli.md), [zero trust](docs/zero-trust.md), [guest networks](docs/guest-networks.md), [encryption on disk](docs/encryption-at-rest.md) |

## Get started

Everything can be done in the app, on the web dashboard, or with the command `apgo`.
They do the same, so use what you like.

### 1. Install it

| On | How |
|---|---|
| macOS, Windows, Android, iPhone | Get the app from [apgoverlay.com](https://www.apgoverlay.com). On a Mac or a PC it brings the command `apgo` too. |
| Linux desktop | The same app as a `.deb`, `.rpm` or `.tar.gz`: [linux/README.md](linux/README.md). |
| Linux server | See below. |
| OpenWrt, pfSense, OPNsense | [openwrt/README.md](openwrt/README.md), [pfsense/README.md](pfsense/README.md) |

On a **Linux server** with podman or docker:

```bash
git clone https://github.com/augo23/APGO.git && cd APGO
sudo ./easy-deploy.sh
```

It builds two images on your machine, starts them, and asks whether to make a new
network or join one. No registry, no account. The dashboard is at
`http://127.0.0.1:8788`, reachable from that machine only
([more about servers](docs/cli.md#run-a-node-on-a-server)).

### 2. Make a network

Do this once, on the device that will manage the network. One that is always on is
best.

- **App:** Settings → *Create a new network*, then **Connect**.
- **Dashboard:** the page opens with *Create a new network*.
- **Command line:** `apgo create blue-heron-42`

Give it a name that nobody else is likely to use: devices find each other by it. You
also choose a *network admin password*. It decides who gets on the network and cannot
be recovered, so write it down.

### Add a device: the join code

A join code holds everything a new device needs: the network's name and key, its
addresses, and the fingerprint of the admin key it may trust. **Treat it like a
password.**

| | Show the code | Use it on the new device |
|---|---|---|
| Phone | *Join QR* | Scan it |
| App, dashboard | *Join QR*, the text below the picture | Settings → *Join code* |
| Command line | `apgo join-code`, or `--qr` for a phone | `apgo join` |

Then **approve** the device: press *Approve* where you manage the network, or:

```console
$ apgo peers
Waiting for approval:
CALLS ITSELF  ADDRESS       DEVICE CODE
nas           10.22.55.179  7a2d-ccc3-8523-784b-9a7a

$ apgo approve nas
```

Compare the *device code* first. The new device shows the same one (`apgo status`).
The name is only what it calls itself.

That's all. The devices now reach each other at their addresses with every program:
SSH, a browser, a file share, a game.

### 3. Everyday commands

```bash
apgo status              # is everything all right?
apgo peers               # devices, their address and how they are connected
apgo rename nas storage  # names and fixed addresses
apgo assign nas 10.22.55.10
apgo vpn on nas          # send this device's internet traffic through nas
apgo revoke phone        # lock out a lost device
apgo help                # all of them
```

The [command-line guide](docs/cli.md) has every command, step-by-step answers for
common tasks, and every setting for servers.

## How devices reach each other

Every device picks the best path to each other one by itself, in this order:

- **The local network**, if both are on it.
- **IPv6.** Where both have it, they connect directly, without any NAT. This is what
  helps on phone networks and behind carrier-grade NAT. The network itself stays IPv4
  (`10.22.55.x`), so nothing changes for you.
- **A port on your router.** On IPv4, a device asks its router to open its port
  (NAT-PMP, PCP). `[portmap] SUCCESS` in the log says that it did.
- **Hole punching** with STUN, and guessing the ports of routers that use a new one
  for every destination.
- **A relay.** If nothing else works, another device of your network passes the
  packets on. It cannot read them.

`apgo peers` shows which one is in use. The only case that cannot fix itself is when
*every* device is behind a NAT without IPv6 and no router opens a port. Then forward
UDP port 6969 to one device, and the others connect through it.

Between two NATs that both use random ports, `NAT_SPRAY=1` tries many ports at once.
It is off by default, because the relay already carries such pairs.

## Networks that block BitTorrent

Devices *find* each other through BitTorrent trackers: each one announces a hash of the network's name there. The *traffic* between them is not BitTorrent but encrypted UDP on your own port, so a filter against torrents does not touch it. A device behind such a filter only needs another way to find the others.

**A server of your own.** [`rendezvous/`](rendezvous/README.md) is a small discovery server that speaks plain HTTPS. It only passes addresses on, like a tracker. It never sees keys, so it can neither join nor read the network. It runs on any host, also behind a Cloudflare Tunnel or another reverse proxy. Then, on the device that manages the network:

```bash
apgo set all rendezvous=https://rv.example.com rendezvous_auth=
```

This gives the server to every device, and asks for its sign-in. In the app and on the dashboard it is *Discovery for every node*. A device that cannot find the network yet gets it with the join code, or with `apgo rendezvous https://rv.example.com`.

**A device with a fixed address.** Without a server, name a device that can be reached from the internet in the configuration file of the blocked one:

```yaml
static_peers: ["203.0.113.10:6969"]
```

Once connected to it, the device learns about all others.

## Send your internet traffic through another device

By default APGO only carries traffic *between* your devices. It can also be a full VPN: all your internet traffic then leaves from one of them, for example from home while you are on a hotel Wi-Fi. That device is an **exit node**. There are two kinds:

- an **internal exit node** serves only the devices of its own network;
- a **public exit node** serves any APGO user, for public internet addresses only ([more](#public-exit-nodes)).

**Make a device an exit node.**

- App: Settings → *Internal exit node*. Dashboard: the settings of that device.
- Command line: `apgo exit-node on` on that device. On a zero-trust network an admin allows it as well: `apgo set DEVICE exit_node=on`.
- On a server, set `EXIT_NODE=1` in `.env`, so that it is still one after a restart.

Linux, macOS and Windows set up the forwarding themselves. [OpenWrt](openwrt/README.md#internal-exit-node) and [pfSense](pfsense/README.md#internal-exit-node-full-vpn-outproxy-for-your-network) need a firewall rule. Phones can use an exit node, but not be one. A laptop is one only while it is awake.

It forwards to the public internet only. `EXIT_ALLOW_LAN=1` also lets your devices into its local network.

**Use it.**

- App and phones: *Full VPN*.
- Command line: `apgo vpn on` for the fastest exit node, or `apgo vpn on nas` for a certain one. `apgo exits` lists them, `apgo vpn off` ends it.
- On a server, to keep it after a restart: `USE_EXIT=1` and `VPN_ROUTES=1`, and `EXIT_PEER=nas` for a certain one.

Without a choice, APGO measures all of them, takes the fastest, checks again every 5 minutes, and changes when it goes away. If you choose one, traffic goes only there.

**If the exit node disappears, internet traffic stops** instead of leaving directly. "No internet" with Full VPN on usually means that the exit node is off. Only until the exit node has answered for the first time does traffic still go out directly; `apgo vpn` shows which way it goes.

**On a Linux server**, it covers what the machine itself starts. Connections from outside, such as your SSH session, keep working. [What it covers, and how to route only some addresses](docs/cli.md#full-vpn-on-linux).

An exit node sees your internet traffic like any VPN provider would, so choose one you trust. It carries IPv4. While Full VPN is on, a Mac or a phone holds IPv6 back. Windows still sends it out directly: turn IPv6 off there if that matters to you.

### Public exit nodes

A computer or server that is already a **public relay** (DHT on, public relay on)
can also offer itself as a **public exit node**: any APGO user whose own network has
no internal exit online can send internet traffic out through it. Phones can use
public exits but cannot be one. A zero-trust network, which every new one is, does
not allow it: use a network of its own for such a server, without zero trust.

- **Turn it on.** App: Settings → *Public exit node*. Dashboard: the settings of a
  device, or Settings → *Exit node* for the server itself. Command line:
  `apgo discovery dht=on public_relay=on up=20mbit down=20mbit`, then
  `apgo public-exit on up=20mbit down=20mbit quota=200GB`. It has its own limits,
  separate from the relay's and the internal exit's, and one for each user
  ([all of them](docs/cli.md#exit-nodes-and-relays)).
- **Use one.** Turn on *Use public exit nodes* next to Full VPN, or set
  `USE_PUBLIC_EXITS=1`. Your own network's exit nodes still come first; a public one
  is used only when none of them is online for a few seconds. `apgo vpn on public`
  uses only public ones.
- **What users can reach.** Public internet addresses only. The exit refuses
  (in its own packet filter, and again in the kernel firewall) anything aimed at
  itself, its LAN, the overlay, private/reserved/multicast ranges, and IPv6;
  only TCP, UDP and ICMP echo are carried, outgoing SMTP (port 25) is refused
  (`public_exit_block_ports`), and every user's source address is rewritten to a
  pool address (198.18.0.0/15, or 100.127.0.0/16 if that is in use) so nobody
  can spoof another user or the host.
- **How it is protected.** Each user gets a fresh Noise XX session with an
  ML-KEM-768 hybrid key, replay protection, and its own identity key that is not
  the node key (the exit never learns which network a user belongs to, and users
  never touch the exit's own overlay). Handshakes are rate-limited and padded
  against amplification; users, flows, new flows per second and bandwidth are all
  capped; idle sessions end after 3 minutes and every session after 6 hours.
  The service stops by itself if the DHT or the public relay is turned off.
- **Think before enabling it.** Everything public users do online appears to
  come from **your IP address**. Only enable it on a connection you are allowed
  to share. A user of a public exit should likewise assume the exit's operator
  can see which sites they visit (the traffic itself is still end-to-end TLS
  wherever the site uses it).

## Managing the network

### The dashboard

The app has it built in (*Admin panel* in its menu). On a server it is a second container, which talks to the client over a local socket and is published on `127.0.0.1:8788` only.

- **Its login** is set with `apgo dashboard-login`. Without that, the first visit asks for a user name, a password and a *setup code* from its log (`sudo podman logs overlay-admin`), so reaching the port is not enough to take it over.
- **To open it from elsewhere**, use an SSH tunnel (`ssh -L 8788:127.0.0.1:8788 server`), or a reverse proxy with HTTPS. `ADMIN_TLS_CERT` and `ADMIN_TLS_KEY` let it serve HTTPS itself.

It shows connected devices, exit nodes and the log, and changes everything the command line does.

### Two passwords

- The **dashboard login** opens the dashboard of one device, and nothing else.
- The **network admin password** unlocks the network's *admin key*. It approves and locks out devices, assigns names and addresses, and changes settings for every device. Every window that asks for it says "Network admin password".

The admin key signs each of these actions, and every device checks the signature, so no single device can forge one. It is an ML-DSA-65 key, which quantum computers cannot break, and it is stored encrypted with your password (PBKDF2 and AES-256-GCM). It is unlocked in memory for the moment it signs.

**Back it up.** On a new network it exists only on the device that made the network. Copy `~/.apgo` from a Mac or PC, or the key folder from a server:

```bash
sudo podman cp overlay-admin:/adminkey apgo-backup      # or: docker
```

To manage the network from a second device or a phone, make it an *admin device* on the **Zero trust** page or with `apgo zt make-admin`. It gets a key of its own, which you can take back.

### Who gets in

**A new network is [zero trust](docs/zero-trust.md) from its first packet.** A device gets in only with a certificate, which you sign by approving it. Knowing the network key is not enough. You can also say [who may reach what](docs/zero-trust.md#access-rules).

**An older network** is moved over with **Upgrade this network** on the *Zero trust* page, or `apgo zt upgrade`. This certifies the devices you have, and [blocks nothing during a trial period](docs/zero-trust.md#upgrading-an-existing-network).

**Without zero trust** it works like this:

- Every device that knows the network key gets in until you approve the first one. From then on, a device that is not approved is connected but reaches nothing. `ADMISSION_ENFORCE=1` blocks from the start.
- The encrypted admin key is copied to every approved device, so you can manage the network from any of them with the password. Use a long one: whoever can read a device's disk could try to guess it.

**Locking out** works the same on both. `apgo revoke` ends the device's connections, and every other device refuses it from then on, also through relays. If it could still know the network key, change that too: `apgo rotate-key` gives all other devices a new one.

### Which admin key a device trusts

A device that joins with a join code knows the fingerprint of the admin key, and refuses every other one. A device that was set up by hand shows the fingerprint that others offer, and trusts it only after you have compared and confirmed it (`apgo trust`, or the *Admin key* page). `apgo key` shows the right one.

To change the admin key of a device, start it once with `APGO_RESET_ADMIN=1`, and then join again or confirm the new key.

## Encryption & post-quantum

The tunnel is **quantum-resistant by default**. There is nothing to configure. The base layer is **Noise XX**: an X25519 handshake that also needs the network key, and **ChaCha20-Poly1305** for the data. Processors with AES instructions are faster with **AES-256-GCM** (`cipher: aesgcm`, the same on every device). Three more layers hold against a future quantum computer:

- **Confidentiality: ML-KEM-768** (Kyber, FIPS 203). Two devices exchange a second key *inside* the authenticated Noise channel and encrypt everything a second time with it. This is *hybrid*: your traffic is safe if *either* X25519 or ML-KEM holds. Recording it today to decrypt it later is of no use. Traffic through a relay is sealed the same way from end to end, so the relay cannot read it.
- **Authentication: the network key in the key schedule** (XXpsk0, `pq_auth`). Even an attacker with a quantum computer who sits between two devices cannot read traffic or pose as one of them without the network key. This holds from the first packet.
- **Control: ML-DSA-65** (Dilithium, FIPS 204). Certificates, approvals, lock-outs, addresses and network settings are signed with this kind of key, so they cannot be forged.

One gap remains: for about one round trip at the start of a session, until ML-KEM is agreed on, data has only the first layer.

**Turning it off** is rarely needed. `apgo set DEVICE post_quantum=off` does it for one device, `apgo set all post_quantum=off` for the network. The second layer is used only when *both* sides have it on, so a mixture works. `PQ_AUTH` changes the handshake itself and must be the same on every device.

**What it costs.** One extra key exchange for each connection (less than a millisecond), a second encryption, and about 36 bytes for each packet: roughly 5–15% of the throughput, depending on the processor. If large transfers stall on a path with small packets, lower `tun.mtu` a little, for example to `1240`.

## Making It Safe

Most of this is already in place on a new network. What is left is up to you.

**1. Protect the admin key and its password.** They decide who is on the network. Use a long password, and [back the key up](#two-passwords): neither can be recovered.

**2. Treat a join code like a password.** It contains the network key. On a zero-trust network it lets nobody in on its own, but it does let its holder find your devices. Send it over a channel you trust, and compare the *device code* before you approve a device.

**3. Give the network a name that nobody else uses**, such as `blue-heron-42`. Devices find each other under a hash of the name. If someone else picked the same one, your devices and theirs keep finding each other, and see each other's public addresses. Neither can join the other.

**4. Lock out devices you lose or give away**, right away: `apgo revoke phone`. Follow with `apgo rotate-key`, because that device still knows the network key.

**5. Decide who may reach what.** At first, every device on the network can reach every port of every other one, as on a home network. [Access rules](docs/zero-trust.md#access-rules) change that for the whole network. On one Linux machine, its firewall does:

```bash
# from the overlay: SSH only
sudo iptables -A INPUT -i ovl0 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -i ovl0 -p tcp --dport 22 -j ACCEPT
sudo iptables -A INPUT -i ovl0 -j DROP
```

**6. Open no more than you need.** APGO works without any open port. If you forward one to help other devices connect, it is `6969/udp` and nothing else. Keep the dashboard on `127.0.0.1`.

**7. Encrypt what is kept on disk.** The apps do this by themselves. A server needs [one key and one line](docs/encryption-at-rest.md#containers-and-servers).

**8. Keep it up to date.** Install new versions of the app. On a server, `git pull && sudo ./easy-deploy.sh --rebuild` also fetches fixed base images.

**What others can still see:**

- Trackers and STUN servers learn your public IP address, and trackers the hash of the network's name. They never see traffic. To avoid public trackers, run [your own discovery server](#networks-that-block-bittorrent) and switch trackers off (`apgo set all trackers_on=off`). `tracker_mode: passive` keeps the trackers and does not list this device on them.
- On your local network, a device announces itself with a short unencrypted message (the hash of the network's name, and its port). It contains no secret, but shows that APGO is running there.
- Each session has its own keys, so a key stolen later does not open recorded traffic.
- On a network *without* zero trust, whoever has the network key can join until you approve the first device. [Move it over](docs/zero-trust.md#upgrading-an-existing-network) if you have one.

## Copying

This program is free software: you can redistribute it and/or modify it under the terms of the GNU General Public License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version. See [`LICENSE`](LICENSE) for the full text.

## Support This Project
If you found this software helpful please support by buying me a cup of coffee, or a beer. These gifts help fund the iOS app and all hosting costs etc..

Anything is appreciated!

**Please note:** APGO is not a charity or a registered non-profit. Any support you send is a personal gift to the project and is not tax-deductible. No goods or services are provided in exchange.

CashApp: [$APGOverlay](https://cash.app/$APGOverlay)
Venmo: https://www.venmo.com/u/APGOverlay

Monero : 463y7FwfniMAsR2a3hQAQCh4FVuv2bKU86yFBj1SGUmkdgieFi2U4qaSuyyJNfgqEHd7gciN8YfnuGES3dEb1uimLnaQSTr
