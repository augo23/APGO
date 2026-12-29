# APGO command-line reference

Every command in the repository, what it does, and every flag and environment
variable it reads.

**The first thing to know:** the APGO binaries take almost no flags. The client
has none at all — it is configured entirely by a YAML file and environment
variables, because it is built to run identically from a container, a systemd
unit, an OpenWrt init script and a desktop app. The `--flags` in this document
belong to the *build and install scripts*, not to the daemons.

| You want to… | Command |
|---|---|
| Run a node on Linux | `./easy-deploy.sh` |
| Run a node on macOS / Windows | `bash macos/install-macos.sh` / `windows\install.cmd` |
| Create the network admin key | `overlay-admin genkey` |
| Ask a running node anything | `curl --unix-socket <control.sock> http://x/api/info` |
| Build every installer and publish | `./build-release.sh` |

---

## 1. `overlay-client` — the node daemon

The overlay engine: TUN device, tracker/DHT discovery, STUN, hole punching,
Noise sessions, relaying, exits.

```bash
overlay-client            # no arguments, no flags
```

It reads `$CLIENT_CONFIG` (default `/config/client.yaml`), then lets environment
variables override anything the file set. **A missing config file is not an
error** — a node can be configured entirely from the environment, which is how
the container and Kubernetes deployments work. Two nodes are on the same network
if and only if they agree on `NETWORK_NAME` and `PSK`.

Started with no network name and no PSK, the client runs a one-shot **setup
server** on its control socket instead of joining anything: it waits for a
desktop app or dashboard to post a configuration, persists it, and exits so the
supervisor restarts it configured.

Requires `/dev/net/tun` (Linux), and root or `CAP_NET_ADMIN` to create the
interface and routes.

### Network identity — must match on every node

| Variable | Default | Meaning |
|---|---|---|
| `APGO_JOIN` | — | A join code (config `join_code`): network name, PSK, subnet, crypto profile, discovery and the admin key's fingerprint in one value. Copy it from *Join QR* on a panel, or print it with `overlay-admin joincode`. Settings you also give explicitly are kept, but a different network name, PSK or admin key stops the node with an error. |
| `NETWORK_NAME` | — | The network. Hashed to the tracker info-hash (`SHA1(network_name)`). |
| `PSK` | — | Pre-shared key, `base64:…`. Mixed into the Noise prologue: without it a handshake cannot complete even for a peer that finds you. |
| `OVERLAY_CIDR` | `10.22.55.0/24` | The overlay subnet every node addresses inside. |
| `CLIENT_CONFIG` | `/config/client.yaml` | Path to the YAML config. |

### Identity and address of this node

| Variable | Default | Meaning |
|---|---|---|
| `NODE_KEY_FILE` | `/state/node.key` | This node's X25519 private key. **Its overlay identity.** Lose it and the node rejoins as a stranger — a new fingerprint, and on a network with admission control it lands back in "pending". Back this file up. |
| `OVERLAY_ADDRESS` | derived | Pin this node's overlay IP (`10.22.55.5/24`). Blank derives it from the node key. A pinned address is never moved automatically. Peers hold a pinned address for the first node that uses it; a node's own key-derived address or an admin assignment always wins over it. Assign important addresses in the admin panel — that is the only binding nothing can contest. |
| `IP_BINDING` (`ip_binding`) | default | How peers decide which node owns an overlay address. Always: an admin assignment decides; otherwise a node's primary key-derived address beats a collision-hop address, which beats a device-set address; a live node keeps its address against any weaker or equal claim; and a node can only send from an address it holds. `strict` additionally refuses device-set addresses entirely (assign them in the admin panel), and such a node warns on its dashboard. |
| `FRIENDLY_NAME` | hostname | The name shown next to this node in dashboards. |
| `ADVERTISE_PORT` | — | The port to publish to peers when it differs from the local listen port (Kubernetes `hostPort`, manual port-forward). |
| `KEEPALIVE_SECONDS` | `10` | Keepalive interval; clamped to 5–120. |

### Discovery

| Variable | Default | Meaning |
|---|---|---|
| `TRACKERS_FILE` | `/state/trackers.txt` | Tracker list. |
| `DHT` | on | BitTorrent DHT discovery (`1`/`0`). |
| `DHT_PUBLIC_KEY` | off | Publish under a public-key topic rather than the plain info-hash. |
| `DHT_STATE_FILE` | beside the node state | Persisted DHT routing table. Derived from `NODE_SETTINGS_FILE` when unset. |
| `RENDEZVOUS_SERVERS` | — | Space-separated HTTPS discovery URLs, for networks that block BitTorrent. |
| `RENDEZVOUS_USER` / `RENDEZVOUS_PASSWORD` | — | Basic-auth credentials for those servers. |
| `RENDEZVOUS_TOKEN` / `RENDEZVOUS_AUTH` | — | Bearer token form of the same. |
| `RENDEZVOUS_ENABLED` | on | Use the rendezvous servers (`1`/`0`). Off keeps the servers and credential configured. |
| `TRACKERS_ENABLED` | on | Announce to public trackers (`1`/`0`). Off keeps the tracker list. |
| `EXTRA_CANDIDATES` | — | Extra `ip:port` candidates to advertise (a known public address). |
| `SELF_ENDPOINTS_FILE` | beside the node state | Remembered own endpoints, for faster reconnect. |
| `CONTROLLER_BASE_URL` | — | Optional external controller to fetch bootstrap data from. |

Trackers, the DHT and the rendezvous can each be switched off, but at least one
stays on: a node with none could never find its network, or be told to turn
one back on. If the settings leave all three off (a rendezvous that is on but
has no server counts as off), the node keeps trackers on and logs why. Each
switch is decided by, lowest priority first: these variables and
`client.yaml`; the node's own settings saved from an admin panel
(`NODE_SETTINGS_FILE`); an admin-signed record for this node or for the whole
network (admin panel → Network → *Discovery for every node*). A blank
rendezvous URL or credential at a higher level means "not set here", not "off".

**Addresses that belong to nobody you know.** Some machines on the public DHT
pass every packet on under an address of their own. Such an address can end up
stored as one of yours, and a device that looks the network up then reaches
another one through that machine. It isn't a member and can't read the traffic,
but it sees which addresses talk, when and how much, and it adds delay. Nodes
therefore tell each other, inside the encrypted session, where they see one
another and which public addresses they have. If neither end recognises its own
address for 3 minutes, both drop that path, avoid it for 6 hours and log
`[path] ... is not ...'s own address`. This needs a version with the check on both
ends. Local networks and addresses under `static_peers` are never dropped. DHT
nodes that see this node at a foreign address are ignored as well.

### Transport and crypto

| Variable | Default | Meaning |
|---|---|---|
| `POST_QUANTUM` | `1` | ML-KEM layer over the Noise session. |
| `PQ_AUTH` | `1` | Quantum-resistant handshake authentication. **Changes the wire format — keep the fleet consistent.** |
| `IPV6` | `1` | Dual-stack transport; direct IPv6 where both ends have it. On unless set to `0`, `false`, `no` or `off` (or `ipv6: false` in the config file). |
| `PORT_PREDICTION` | `1` | Symmetric-NAT/CGNAT port prediction. Only used behind a symmetric NAT. |

Cipher (`chacha` default, or `aesgcm`), MTU, compression and the UDP listen port
(`6969`) are YAML-only keys: `cipher`, `mtu`, `compression`, `udp_listen_port`.
`cipher` must be identical network-wide or handshakes fail.

### Relaying and exits

Traffic relayed through another mesh node is **sealed end-to-end** for the destination node (`OVLYCTL1 Z` frames): the relay sees only the two overlay addresses, the sender's public key and ciphertext. Each relayed packet's key combines X25519 (ephemeral-static and static-static), an ML-KEM-768 secret that the two end nodes agree on through the relay, and the network PSK, so relayed traffic is post-quantum protected end to end. There is no classical fallback: the first packet to a newly relayed destination is held back (dropped) for the one round trip the ML-KEM exchange takes; TCP retransmits it. The old plaintext relay frame (`R`) is refused, so relaying only works between nodes that all run this build — upgrade the whole fleet together. A packet is only relayed once the sender can verify the destination's key; until then it is dropped rather than sent readable. A relayed packet is 115 bytes larger than a direct one; with the default MTU of 1280 a full-size relayed packet can exceed 1500 bytes on an IPv6 underlay and be fragmented — use `mtu: 1260` if relays are reached over IPv6.

| Variable | Default | Meaning |
|---|---|---|
| `NAT_SPRAY` | **off** | Opt in to punching a peer whose NAT allocates a random port per destination (a Kubernetes pod behind kube-proxy's `--random-fully` masquerade, most often): the unaddressable side opens many mappings with TTL-limited probes, the other probes many ports, and a hit becomes the session's path. Set 0 to leave such peers on the relay. |
| `USE_PUBLIC_RELAYS` | on | Use volunteer public relays when a direct path fails. |
| `PUBLIC_RELAY` | off | Offer THIS node as a public relay. |
| `STATIC_RELAYS` | — | Explicit relay endpoints. |
| `RELAY_UP_LIMIT` / `RELAY_DOWN_LIMIT` | — | Bandwidth caps for relayed traffic. |
| `RELAY_QUOTA` / `RELAY_QUOTA_DAYS` | — | Volume cap over a rolling window. |
| `RELAY_MAX_CIRCUITS` / `RELAY_MAX_PER_IP` / `RELAY_PER_CIRCUIT_LIMIT` | — | Relay fairness limits. |
| `RELAY_STATE_FILE` | beside the node state | Relay accounting. Derived from `NODE_SETTINGS_FILE` when unset. |
| `APGO_STATE_KEY_FILE` | — | File with the key that encrypts this node's state (`openssl rand -base64 32`). Containers and servers only; macOS and Windows manage their own. See [encryption-at-rest.md](encryption-at-rest.md). |
| `EXIT_NODE` | off | Make this node an **internal** exit node for its own network (needs NAT/firewall setup — see the README). |
| `USE_EXIT` | off | Send *this* node's internet traffic out through an exit (full VPN). |
| `EXIT_PEER` | — | Pin a specific internal exit instead of the fastest; `public` = public exits only. |
| `EXIT_STATE_FILE` | beside the relay state | Internal exit bandwidth accounting. |
| `USE_PUBLIC_EXITS` | off | Let full VPN fall back to a **public** exit node when no internal exit is online. |
| `STATIC_PUBLIC_EXITS` | — | Extra public exits to try, `host:port,…`. |
| `PUBLIC_EXIT` | off | Offer THIS node as a public exit node to any APGO user (public internet only). Requires `DHT=1` and `PUBLIC_RELAY=1`. |
| `PUBLIC_EXIT_UP_LIMIT` / `PUBLIC_EXIT_DOWN_LIMIT` | unlimited | Total bandwidth for all public exit users. |
| `PUBLIC_EXIT_QUOTA` | — | Volume cap per period (`public_exit_quota_days`, default 30). |
| `PUBLIC_EXIT_MAX_CLIENTS` | 16 | Concurrent public exit users (1–1024). |
| `PUBLIC_EXIT_PER_CLIENT_LIMIT` | 10mbit | Per-user rate. |
| `SOCKS5_LISTEN` | — | Serve a SOCKS5 proxy on this address. |
| `SOCKS5_USER` / `SOCKS5_PASS` | — | Credentials for it. |
| `SOCKS5_OVERLAY_ONLY` | — | Restrict the proxy to overlay destinations. |

### Admission control, admin key, state

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_PUBLIC_KEY` | — | The network admin public key, set explicitly. |
| `ADMIN_PUBKEY_FILE` | `/state/admin-pubkey` | Where the learned/pinned key is stored. |
| `SEALED_ADMIN_KEY_FILE` | `/state/admin-key-sealed.json` | The password-encrypted admin key, gossiped so any node's panel can sign given the password. |
| `APGO_RESET_ADMIN` | — | One boot with this set wipes the admin key on this node. Peers that still hold the old key keep offering it; the node trusts none until you confirm one. |
| `ADMISSION_ENFORCE` | auto | Force blocking of unapproved peers on or off. Unset, enforcement turns on once this node holds its first approval record. |
| `APPROVALS_FILE` | `/state/approvals.json` | Signed admission records. |
| `REVOCATIONS_FILE` | `/state/revocations.json` | Signed revocations. |
| `REVOCATION_TTL_SECONDS` | — | How long a revocation is re-gossiped. |
| `PROVISIONS_FILE` | `/state/provisions.json` | Admin address/name assignments. The newest assignment of an address wins for good: older assignments of it (e.g. from a reinstalled machine's previous key) are dropped and never accepted again — `<file>.addrseq.json` remembers the newest assignment per address. A node whose address the admin gives to another key moves to a free automatic address on its own and says so on its dashboard; to put it back, assign the address to that node's key. |
| `POLICY_FILE` | `/state/policy.json` | Signed network policy. |
| `NETCONFIG_FILE` | `/state/netconfig.json` | Admin-pushed network config. |
| `NETSHARES_FILE` | `/state/netshares.json` | Shared-subnet records. |
| `NODE_CONFIG_FILE` / `NODE_SETTINGS_FILE` | `/state/…` | Per-node settings set from a dashboard. |
| `SETUP_FILE` | `/state/setup.json` | Config captured by the first-run setup server. |
| `ADMIN_KEY_FP` | — | Pin the admin key by fingerprint (`sha256:…`); config `admin_key_fp`. Any other seeded key is refused. Set by a join code. |
| `ADMIN_TOFU` | off | `1` = a node with no pin trusts the first admin key a peer offers. Off, it shows the offered fingerprint and waits for you to confirm it (*Admin key* page). |
| `ZERO_TRUST` | — | `1` = require zero trust locally (config `zero_trust: true`): no TOFU, no sealed-key gossip, no public exits. See [zero-trust.md](zero-trust.md). |
| `ZT_STATE_FILE` | beside `APPROVALS_FILE` | Zero-trust records: delegations, device certificates, mode, ACL. |
| `APGO_TRUST_BASE` | — | Root-owned folder in which the client keeps one trust directory per network (the pin, admin key and zero-trust state) once that network is zero trust. Set by the desktop app; the client then ignores the config/env pin. |
| `APGO_TRUST_DIR` | — | Names one such directory outright. |

### Plumbing

| Variable | Default | Meaning |
|---|---|---|
| `CONTROL_SOCKET` | — | Unix socket for the local control API (below). Also how the client detects a second copy of itself. |
| `LOG_FILE` | stderr | Log destination. |
| `APGO_NICE` | `-10` | Linux: CPU priority for the client, so overlay packets don't wait behind other work on a busy host (a LAN ping is answered by the kernel; an overlay ping wakes the client on both ends). `0` or `off` leaves it alone. Needs root or `CAP_SYS_NICE` (a privileged container has it); without that, the client logs once and runs at normal priority. |
| `APGO_NETWORKS_DIR` | — | Root for secondary-network profiles. |
| `APGO_NET_CHILD` | — | Set by the parent when it spawns a per-network child. Not for hand use. |

### The control API

Every dashboard action is an HTTP call on the control socket, so anything the UI
can do is scriptable:

```bash
SOCK=/shared/control.sock                  # containers
SOCK=~/.apgo/control.sock                  # macOS / Windows desktop

curl --unix-socket $SOCK http://x/api/info      | jq   # this node: IP, key, NAT, PQ, conflicts
curl --unix-socket $SOCK http://x/api/sessions  | jq   # peers, paths, traffic
curl --unix-socket $SOCK http://x/api/exits     | jq   # known exit nodes + RTT, public-exit client state
curl --unix-socket $SOCK http://x/api/public-exit | jq  # this node as a public exit
curl --unix-socket $SOCK http://x/api/revocations | jq
```

Read endpoints: `/api/info`, `/api/sessions`, `/api/exits`, `/api/discovery`,
`/api/trackers`, `/api/revocations`, `/api/netshares`, `/api/node-config`,
`/api/rendezvous-config`, `/api/join-info`, `/api/net-epoch`, `/api/gen-psk`.

Write endpoints take JSON POSTs and, where they change network-wide state,
require an admin signature: `/api/revoke`, `/api/revoke-signed`,
`/api/approve-signed`, `/api/provision-signed`, `/api/policy-signed`,
`/api/network-config-signed`, `/api/netshare-signed`, `/api/exit-pin`,
`/api/use-exit`, `/api/exit-node`, `/api/use-public-exits`, `/api/public-exit`
(local node settings, no signature: `{"enabled":true,"up":"50mbit",…}`),
`/api/set-ipv6`, `/api/set-admin-pubkey`, `/api/admin-key-sealed`,
`/api/local-restore`, `/api/zt` (GET status; POST a signed zero-trust record —
see [zero-trust.md](zero-trust.md)).

---

## 2. `overlay-admin` — the dashboard

```bash
overlay-admin              # serve the dashboard
overlay-admin genkey       # create the network admin key; password on stdin
overlay-admin joincode     # print the join code for adding a device (contains the PSK)
```

`genkey` reads the password from
stdin, writes the password-encrypted signing key, and prints the public key:

```bash
printf 'my-admin-password' | overlay-admin genkey
```

The password cannot be recovered, and every revoke, approve and address
assignment needs it.

It also switches zero trust on for the new network. To create the key without
that, set `ZERO_TRUST_DEFAULT=0` for the command (see
[zero-trust.md](zero-trust.md#new-networks)).

| Variable | Default | Meaning |
|---|---|---|
| `ADMIN_LISTEN` | `:8088` | Listen address. Normally pinned to the node's overlay IP so the panel exists only on the overlay. |
| `ADMIN_USER` | `admin` | Dashboard username. |
| `ADMIN_PASSWORD` | — | Dashboard password. Blank means the login is created on the first visit, with the setup code printed in the panel's log. |
| `ADMIN_CREDS_FILE` | `/adminkey/credentials.json` | Stored dashboard login. |
| `ADMIN_KEY_FILE` | `/adminkey/admin.key` | The encrypted network admin signing key. |
| `ADMIN_THROTTLE_FILE` | `/adminkey/login-throttle.json` | Brute-force backoff state, kept across restarts. |
| `ADMIN_TLS_CERT` / `ADMIN_TLS_KEY` | — | Serve HTTPS instead of HTTP. |
| `CONTROL_SOCKET` | `/shared/control.sock` | The client to drive. |
| `LOG_FILE` | `/shared/overlay-client.log` | The client log to display. |

---

## 3. `rendezvous` — HTTPS discovery server

An alternative to public trackers for networks that block BitTorrent. One tiny
binary, no database.

| Variable | Default | Meaning |
|---|---|---|
| `LISTEN_ADDR` | `:8080` | Listen address. |
| `PEER_TTL_SECONDS` | `300` | How long an announced peer stays listed. |
| `AUTH_USERS` | — | `user:password` pairs for basic auth. |
| `AUTH_TOKENS` | — | Accepted bearer tokens. |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | — | Serve HTTPS directly instead of behind a proxy. |

Endpoints: `/api/rendezvous` (announce + fetch), `/api/auth-check`, `/healthz`.

---

## 4. Desktop app (macOS / Windows)

The tray/menu-bar app supervises a bundled `overlay-client` and serves the same
dashboard locally. It has no command-line interface and takes no settings
from environment variables. It always runs the `overlay-client` installed next to it (inside
`APGO.app/Contents/MacOS`, or the Windows install folder); there is no
override, because that binary is installed to run as root/SYSTEM.

Settings and state live in `~/.apgo` (`%USERPROFILE%\.apgo` on Windows):
`node.key`, `client.yaml`, `provisions.json`, `revocations.json`,
`approvals.json`, `admin-key-sealed.json`. What the privileged client owns
lives where only root/SYSTEM can modify it: on macOS
`/Library/Application Support/APGO` (`control.sock`, `overlay-client.log`, the
installed client), on Windows `%ProgramData%\APGO` (`overlay-client.log`, the
installed client; `control.sock` stays in `.apgo`).

**`node.key` is the machine's identity on the overlay.** Copy it before wiping a
machine; without it, a reinstall rejoins as a new device.

---

## 5. Running a node with containers

```bash
./easy-deploy.sh              # build both images, start the stack
./easy-deploy.sh --rebuild    # force a no-cache rebuild, then start
./easy-deploy.sh --down       # stop and remove the stack
```

Auto-detects podman or docker. The first run writes `.env` with a fresh `PSK`
and a random dashboard password and prints them; **add every other
node with a join code** (`APGO_JOIN`, see §1). Everything in `.env` is passed through to the containers,
so any client variable from §1 can be set there.

```bash
podman compose -f easy-compose.yml logs -f client   # follow the node log
podman compose -f easy-compose.yml restart client
podman exec overlay-client sh -c 'ip addr show ovl0'
```

The dashboard is published on `127.0.0.1:8788` — put a reverse proxy in front to
expose it. `apgo.yaml` / `compose.yml` are the fuller multi-service variants.

---

## 6. Platform installers

### macOS

```bash
bash macos/install-macos.sh          # build + install /Applications/APGO.app
bash macos/install-macos.sh --fresh  # ALSO delete ~/.apgo (new node identity)
bash macos/build.sh                  # just build the .app, no install
bash mac-ios-easy.sh                 # iOS xcframework + project, then install the Mac app
```

`--fresh` is not the default on purpose: it discards `node.key`, so the Mac
rejoins as an unknown device and, with admission control on, waits in "pending"
until an admin re-approves it.

### Windows

```bat
windows\install.cmd
```

```powershell
powershell -File windows\install.ps1 -Fresh    # also wipe ~\.apgo (new identity)
powershell -File windows\install.ps1 -SkipGo   # fail rather than download Go
```

Installs to `%LOCALAPPDATA%\APGO` with a startup shortcut. No admin rights to
install; the client elevates via UAC when you press Connect.

### pfSense / OPNsense (FreeBSD)

```bash
bash pfsense/build-freebsd.sh                              # amd64
ARCH=arm64 bash pfsense/build-freebsd.sh                   # Netgate 2100/3100
bash pfsense/install-pfsense.sh admin@192.168.1.1 [amd64|arm64]
```

Cross-compiles from any machine with Go — no FreeBSD host needed. The installer
copies the binary, `client.yaml` and `pfsense/apgo.rc` over SSH (enable SSH under
System → Advanced → Secure Shell first). One FreeBSD build serves both pfSense
and OPNsense.

### OpenWrt

Built as a normal OpenWrt package from `openwrt/apgo` (`GO_PKG` points at
`client/`), configured through UCI rather than environment variables:

```sh
uci set apgo.main.enabled='1'
uci set apgo.main.network_name='my-net'
uci set apgo.main.psk='base64:…'
uci commit apgo && /etc/init.d/apgo restart
```

UCI options mirror §1: `friendly_name`, `overlay_cidr`, `overlay_address`,
`udp_listen_port`, `mtu`, `post_quantum`, `pq_auth`, `ipv6`, `cipher`,
`use_exit`, `exit_peer`, `exit_node` (internal exit), `use_public_exits`,
`public_exit` (+ `public_exit_up_limit`, `public_exit_down_limit`,
`public_exit_quota`, `public_exit_max_clients`), `rendezvous_servers`.

### Android

```bash
bash android/build-apk.sh    # installs every prerequisite, then builds a debug APK
bash android/build-aar.sh    # just the Go core → app/libs/overlaymobile.aar
```

Output: `android/app/build/outputs/apk/play/debug/app-play-debug.apk`. `APGO_VERSION=`
names the build (`build-release.sh` sets it from the newest git tag).

### iOS

```bash
bash ios/build-xcframework.sh   # installs prerequisites, builds Overlaymobile.xcframework
bash ios/bump-build.sh          # bump version + build number
cd ios && xcodegen generate && open APGO.xcodeproj
```

Needs a Mac with the full Xcode app. Both mobile apps bind the **same** Go core
in `ios/core` — a vendored copy of `client/`, so a core fix has to be mirrored
into it.

---

## 7. Release tooling

```bash
./build-release.sh                    # build every installer, publish, cut the next patch version
./build-release.sh --no-bump          # rebuild the current version
./build-release.sh --no-push          # build only; inspect release/ first (never bumps)
./build-release.sh --push-only        # push the staged release/ without rebuilding
./build-release.sh --torrent-only     # regenerate torrents/magnets/manifest from the existing payload
./build-release.sh --restore-payload  # re-download the published payload into release/APGO/
./build-release.sh --publish          # legacy: upload straight to the release API (needs RELEASE_TOKEN)
./build-release.sh --publish-only     # publish what is already staged
./build-release.sh --bump patch|minor|major|X.Y.Z   # cut a tag and stop
```

| Variable | Meaning |
|---|---|
| `APGO_BUMP` | Bump level for a normal build: `patch` (default), `minor`, `major`, or `X.Y.Z`. |
| `APGO_VERSION` | Name this build explicitly; suppresses the bump. |
| `RELEASE_TOKEN` | Only needed for the direct `--publish` paths. |

`--torrent-only` exists because the info-hash is computed over the payload, not
the announce URLs: regenerating from an unchanged payload keeps the same
info-hash, so published magnets and tracker registrations stay valid. Do not run
this script with sudo.

```bash
./push-github.sh [url]    # publish a filtered snapshot to GitHub
```

Pushes a single squashed snapshot commit with private paths (the ones holding
the PSK) removed — `git push` would publish them in history.

---

## 8. Diagnostics

```bash
curl --unix-socket $SOCK http://x/api/info | jq '{overlay_ip, key_fp, nat_type, self_approved, ip_conflict}'
```

| Symptom | What to look at |
|---|---|
| Peers listed, nothing reachable | `self_approved` in `/api/info` — an unapproved node's data is dropped while its control traffic flows, so it looks connected. |
| Overlay IP is not the one you set | `ip_conflict` in `/api/info` — an address another node held is vacated automatically and the banner says where it went. |
| "Already in use" after a reinstall | `ip_conflict.stale` — a leftover claim from the old node key. Re-provision the address onto `ip_conflict.self_fp`. |
| Everything relayed | `nat_type` — two symmetric NATs cannot punch; traffic still flows, with one extra hop. |
| Nothing found on the same Wi-Fi | `lan_targets` / `lan_peer` — zero targets means no local addresses; targets with no peer usually means AP/client isolation. |
