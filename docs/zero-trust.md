# Zero trust

Every APGO network is zero trust, from its first packet, and there is no switch to
turn it off. A device gets in only with a certificate that the network's admin signed.
A network from before that has [two weeks to move](#an-older-network) after an update,
and nothing is cut off while it moves.

- **Knowing the network key is not enough.** A peer is admitted only if it holds a
  valid device certificate signed by the network admin. Without one, its data is
  dropped from the first packet, and it may exchange only the control frames
  it needs to get certified. It is told nothing about other devices: no names,
  addresses, settings, shares or services.
- **The admin key never comes from a peer.** Every node pins it by fingerprint
  and refuses any other key ([more](#how-a-device-learns-its-admin-key)). The admin
  key itself stays on the device that made it: no other device gets a copy, not even
  an encrypted one.
- **Addresses are bound to certificates.** A certificate names one overlay IP.
  Only its holder may send from that IP, and peers route that IP only to it.
- **Exit rights are explicit.** A node acts as an exit only if its
  certificate says `exit`. Offering a connection to strangers, as a
  [public exit](../README.md#public-nodes), takes a valid certificate and a setting
  for that device that the admin signed.
- **Public nodes stay outside.** A public relay passes on encrypted packets and is no
  member of the network it helps. Devices that meet through one check each other's
  certificates as on any other path.
- **Default-deny access rules (optional).** Once you publish an ACL, a node
  accepts only traffic that a rule allows, plus replies to its own outgoing
  connections.
- **The root admin key can stay offline.** Day-to-day signing is done by
  *admin devices* that hold delegated keys. Only the root key can create
  delegations, set how long certificates last, rotate the network key or share subnets.

Everything here can be done on the **Zero trust** page of the app or the web
dashboard, and with `apgo zt` on the [command line](cli.md#trust). Both are shown
below.

Each node enforces the rules on the traffic it receives, so nobody else can switch
them off for it. A device that still runs an older version is held to them by all the
updated ones.

What it costs is not noticeable: the signatures are checked when a certificate arrives,
not for each packet. [Post-quantum encryption](../README.md#encryption--post-quantum) is
a separate setting, and that one can be turned off.

## How a device learns its admin key

Everything here rests on each device knowing the right admin key, so no device
takes it from a peer by itself:

| Device | Where the admin key comes from |
|---|---|
| The first one | It creates the key. |
| A phone | The join QR, which carries the key's fingerprint. |
| A computer, server or router | The join code: the same contents as text (`apgo-join:…`), given to `apgo join`, pasted into Settings or the setup page, or set as `APGO_JOIN` / `join_code`. |
| Any device set up by hand with the name and PSK | It connects and shows the fingerprint its peers name (`apgo trust`). It trusts that key once a person has compared it with the one on an existing admin panel (`apgo key`) and confirmed it on this device (`apgo trust FINGERPRINT`). |

The last case is the weak one. Anyone with the network key can name an admin key, so
if a device shows two different fingerprints, at least one is wrong. Use a join code
where you can. Until someone confirms a key, the device lets nobody in.

## Records

All records are signed with ML-DSA-65 and spread by mesh gossip. Each one
also names the network it was signed for (a hash of the network name), so a
record cannot be replayed into another network that uses the same admin key,
as [guest networks](guest-networks.md) do. A node remembers its earlier names across a signed
rename, so a rename does not void existing records. Each node
keeps them in `zt-state.json` and checks every signature again when it loads
that file.

| Record | Signed by | Contents |
|---|---|---|
| Delegation | root | An admin device's public key, a name and a validity window. A later revocation cancels it. |
| Device certificate | root or an admin device | A node's key, overlay IP, name, tags, the exit right and a validity window (30 or 90 days, see [Renewal](#renewal)). The highest serial wins. |
| Mode | root | The date an older network closes, and how long certificates last. A record that says "off" is refused. |
| ACL | root or an admin device | Ordered access rules (see below). |

A delegate signature is an envelope (`OVLYDLG1`, then the delegate key's
SHA-256, then the inner signature). A node accepts it only while the
delegation is valid and has not been revoked. A certificate stays valid only
while the delegation that signed it does. Revoking an admin device therefore
voids every certificate it issued, so re-issue those from another admin device
first.

## A new network

The app, the setup page of a server and the command line offer the same three ways:

- **Create a new network** (`apgo create NAME`). Type a name and an admin password. The app generates
  the network key and the admin key before anything connects, and pins the admin
  key. Once it runs on the network it signs its own certificate, usually
  within seconds. If the app is closed before that, the network stays closed, and
  the **Zero trust** page asks for the password to finish.
- **Join a network with a code** (`apgo join`). The code carries the admin key's
  fingerprint, so nothing has to be confirmed by hand.
- **Join a network by hand** with its name and key.

To add a device, let it scan or paste the join QR or code (`apgo join-code`), then
approve it on the dashboard or with `apgo approve`. Before you approve, compare the
*device code* shown there with the one on the new device (`apgo status`). The name beside it is only what the device calls
itself. Approving also signs the certificate, and the device is let in about a
second later. *Deny* (`apgo deny`) makes that certificate worthless again.

Good to know:

- Back up the machine that created the network: the admin key is nowhere else. Make
  other panels or phones admin devices on the **Zero trust** page.
- Certified devices can all reach each other until you publish an
  [access rule](#access-rules).
- A network that gets its name and key from environment variables or a config file
  (`NETWORK_NAME`/`PSK`) has no admin yet, so its devices find each other but nobody
  gets in. Create the admin password on one of them (dashboard, or `apgo key create`),
  and give the others its fingerprint as `ADMIN_KEY_FP`, or confirm it there with
  `apgo trust`.

## An older network

A network from before zero trust has devices without certificates. So that an update
does not cut them off from each other, a device that is already on such a network keeps
talking to it for **14 days** after its own update, and says so in the app, on the
dashboard and in `apgo status`. Then it closes by itself, for good. You can close it
earlier, but not later. The period is given once: a network that is joined after the
update is closed from the start.

If your network already was zero trust, nothing changes with the update.

1. Update APGO on every device. Older versions keep working, but they don't
   block anyone themselves.
2. Open the **Zero trust** page on a panel that holds the main admin key,
   preferably on a machine that is always on, because a container panel renews
   the certificates by itself. If the page says the key is not there, open the
   panel of the device where the network was created. If the network never had an
   admin, create the admin password now: that also does the next steps.
3. Read the list of devices that would not get a certificate, and approve the
   ones you know on the dashboard.
4. Choose a trial period (24 hours, 3 days or 7 days), type the admin password and
   click **Sign the certificates**.

On the command line, on the device that holds the main admin key:

```sh
apgo zt                      # who would not get a certificate
apgo approve DEVICE          # the ones you know
apgo zt upgrade --hours 72   # the trial period
```

This copies the network as it works today. Every approved device that is
connected gets a certificate for the address it uses now, and stays an exit node
if it is one. The date is published last, and only if the panel's own certificate
was accepted, so a failure on the way changes nothing. It can be run again at any
time and signs only what is missing.

During the trial nothing is blocked. The page lists what would be, and which
devices have not confirmed the date. A device that was switched off gets its
certificate when it connects: by itself on a container panel, or after you click
**Certify** on a desktop one. When the page says *ready*, wait for the end of the
trial or click **Start blocking now**. **3 more days** extends the trial, within the
14 days that each device allows. The commands are `apgo zt certify`, `apgo zt enforce`
and `apgo zt extend --hours 72`.

A device that connects for the first time after that waits for your approval
like any new device. It is not lost.

## One step at a time

*Advanced* on the same page does the steps separately:

- **Admin devices.** *Make this an admin device* gives a panel a key of its own.
  If the root password is entered, it is certified at once. Otherwise certify the
  key it shows from a panel that holds the root key. The desktop app encrypts that
  key with a passphrase. The container panel keeps it in a 0600 file beside the
  admin key, which lets it renew certificates on its own. On a phone, tap *Make
  this phone an admin device* in Settings. That copies the phone's key, which you
  then paste into *Certify another admin device* on a panel. Commands:
  `apgo zt make-admin`, and `apgo zt add-admin KEY --name NAME` with the key it
  shows. `apgo zt admins` lists them.
- **Certificates.** *Issue* or *Reissue* on a row changes one device's address,
  tags or exit right. *Certify all approved devices* does it for all of them.
  Commands: `apgo assign`, `apgo zt tag`, `apgo set DEVICE exit_node=on`,
  `apgo zt certify`.
- **Access rules.** See below.
- **How long certificates last.** `apgo zt lifetime DAYS`. It counts for the ones signed
  from then on.

On a [guest network](guest-networks.md) the same page and commands work: choose the
network at the top of the page, or add `--net NAME`.

## Renewal

Certificates run out on purpose: after 30 days if a container panel set the network up,
after 90 days if the desktop app did. A panel renews any certificate that
is past half its lifetime and not revoked.

- **The container panel** has an admin device key it can use unattended (valid for
  5 years), and does this on its own every 10 minutes. *Let this panel renew
  certificates* gives it that key if it has none yet.
- **The desktop app** renews whenever you enter the admin password or passphrase
  for any signed action (at most once an hour), or when you click *Renew
  certificates*. It shows a warning when a quarter of a certificate's lifetime is
  left.

A device that stays offline past its expiry is renewed when it comes back, as long
as it has been gone for less than one lifetime. After that, issue its certificate
again by hand.

## Access rules

Write them on the Zero trust page under *Advanced → Access rules*, or in a file that
you publish with `apgo zt rules FILE`. One rule per line, first match wins, `#`
starts a comment:

```
# FROM      -> TO          PROTO  PORTS
tag:admin   -> *           *      *
*           -> tag:web     tcp    80,443
tag:laptop  -> tag:nas     tcp    445,2049
*           -> ip:10.22.55.1 udp  53
tag:laptop  -> internet    *      *
*           -> *           icmp   *
```

Tags are part of a device's certificate. Give them with *Reissue* on the page, or:

```sh
apgo zt tag nas nas backup      # the device nas gets the tags nas and backup
apgo zt tag nas                 # none
```

- **Selectors:** `*` matches every certified device. `tag:NAME` matches
  certificates carrying that tag. `ip:A.B.C.D` matches the certificate for
  that overlay IP. `internet` (TO only) means traffic sent through an exit.
- **Protocols:** `*`, `tcp`, `udp` or `icmp`.
- **Ports:** `*` or a list such as `22,80,8000-8100`.

With no ACL published, every certified device may reach every other one.
After the first ACL, anything that no rule allows is dropped. Each receiving
node checks its rules against the sender's certificate. It records its own
outgoing flows, so replies always pass. Flows time out after 30 minutes for
TCP, 3 minutes for UDP and 30 seconds for anything else. An exit forwards a
packet only if the sender may reach `internet`. It sends a packet coming from
the internet back only as a reply to a flow it saw going out.

## Trust anchors on desktop nodes

The desktop app runs the client as root (macOS, Linux) or SYSTEM (Windows). Its admin
pin must not come from a file the logged-in user can edit. So the client keeps one trust
directory per network in a folder only root or SYSTEM can write:

- macOS: `/Library/Application Support/APGO/trust` (`root:wheel`, 755)
- Linux: `/var/lib/apgo/trust` (`root:root`, 755)
- Windows: `%ProgramData%\APGO\trust` (writable only by Administrators and SYSTEM)

The client creates a network's directory by itself as soon as it knows the network's
admin key. It
writes the pin once and never overwrites it. From then on it reads its pin, the
admin public key and `zt-state.json` only from there. It ignores `ADMIN_KEY_FP` in
the config and the environment, and accepts `ADMIN_PUBLIC_KEY` only if the key
matches the pin. If the directory or its parent is a symlink, or can be written by
anyone other than root, the client refuses to trust any admin key. A copy of the
learned key is still written to the user's folder, but only for display.

The end of an older network's [two weeks](#an-older-network) is kept there too, so a
program of the user cannot move it.

To change the pin on such a machine, disconnect, delete the network's directory
under `trust` as an administrator (`admin_key_fp` in it shows which admin key it
belongs to) and connect again.

## Settings

| Setting | Where | Meaning |
|---|---|---|
| `zero_trust: true` or `ZERO_TRUST=1` | client config, environment | Close at once on this device, without the two weeks an [older network](#an-older-network) gets. No value switches zero trust off. |
| `ZT_STATE_FILE` | client environment | Where the records are kept. The default is `zt-state.json` beside `APPROVALS_FILE`, or in the trust directory when there is one. |
| `APGO_TRUST_BASE` | client environment | The root-owned folder with one trust directory per network, described above. The desktop app sets it. |
| `APGO_TRUST_DIR` | client environment | Names one trust directory outright, for a client you launch yourself. |
| `ZT_DELEGATE_KEY_FILE` | mobile core | The phone's admin device key. The apps set it to a file in the per-network state folder. |
| `zero_trust` | join QR and join code | For devices with an older version, which are open unless told. |

## Control API

`GET /api/zt` on a node's control socket returns whether it blocks (`active`), the end
of its two weeks (`move_ends`, 0 without), the mode, the ACL, every
certificate (with its validity, signer and time left), the delegations, this
node's own certificate, and how many packets were dropped. During a trial, `trial`
lists what this node would have blocked and why, and `mode_holders` the devices
known to have the current mode. `POST /api/zt`
with `{"kind":"cert"|"delegation"|"mode"|"acl","record":{…}}` submits a
signed record. The node checks it, stores it and gossips it.

`/api/info` also reports `zero_trust` (it blocks now), `zt_ready` (an admin has signed
the certificates), `zt_enforce_after`, `zt_uncertified` (connected devices without a
certificate), `self_cert_valid`, `trust_dir` and `device_code`. `/api/sessions` adds each
device's `code`, and `claimed_name` for one that has not been admitted.
`GET /api/zt-address?pubkey=KEY` returns the address that a certificate for that device
should carry.

## Limits

- **First contact.** A node trusts the pin it has when it first connects. A
  join QR or code from a compromised panel can carry the wrong pin. Compare the
  fingerprint shown on the panel with the one each device shows.
- **Duplicate addresses.** If two valid certificates name the same overlay
  IP, no node routes that IP until one of them expires or is revoked. Issue a
  new certificate rather than a second one.
- **No threshold signing.** The root key is a single key. Instead of M-of-N
  signing, the critical operations (PSK rotation, subnet sharing,
  delegations, the mode) need the root key, and it can stay offline.
- **Key storage.** ML-DSA keys can't live in the Secure Enclave or Android
  Keystore, which offer only classical algorithms. Admin device keys are
  protected by the app sandbox on phones and by a passphrase on desktop.
- **The PSK still matters.** It still hides the network from outsiders and
  encrypts the transport. Zero trust stops a PSK holder without a certificate
  from reaching anything and from learning names, addresses or services, but that
  holder can still see which nodes are online.
