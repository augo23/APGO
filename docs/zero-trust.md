# Zero-trust networks

Networks are zero trust by default from the moment their admin key is created
(see [New networks](#new-networks)). Without zero trust, an APGO network trusts
every node that knows the PSK until an admin says otherwise. Zero-trust mode
removes that trust:

- **No trust from the PSK.** A peer is admitted only if it holds a valid
  device certificate signed by the network admin. Without one, its data is
  dropped from the first packet, and it may exchange only the control frames
  it needs to get certified.
- **The admin key never comes from a peer.** Every node pins it by fingerprint
  and refuses any other key. Sealed admin keys are no longer gossiped. (Nodes on
  networks without zero trust don't take a peer's word for it either: see
  [How a device learns its admin key](#how-a-device-learns-its-admin-key).)
- **Addresses are bound to certificates.** A certificate names one overlay IP.
  Only its holder may send from that IP, and peers route that IP only to it.
- **Exit rights are explicit.** A node acts as an exit only if its
  certificate says `exit`. Public exits are switched off.
- **Default-deny access rules (optional).** Once you publish an ACL, a node
  accepts only traffic that a rule allows, plus replies to its own outgoing
  connections.
- **The root admin key can stay offline.** Day-to-day signing is done by
  *admin devices* that hold delegated keys. Only the root key can create
  delegations, change the zero-trust mode, rotate the PSK or share subnets.

Each node enforces the rules on the traffic it receives. That makes a mixed
network work: older nodes ignore the new records, while upgraded nodes enforce
them against everyone, older nodes included.

## How a device learns its admin key

Everything here rests on each device knowing the right admin key, so no device
takes it from a peer by itself:

| Device | Where the admin key comes from |
|---|---|
| The first one | It creates the key. |
| A phone | The join QR, which carries the key's fingerprint. |
| A computer, container or router | The join code: the same contents as text (`apgo-join:…`), pasted into Settings or the setup page, or set as `APGO_JOIN` / `join_code`. |
| Any device set up by hand with the name and PSK | It connects and shows the fingerprint its peers name. It trusts that key once a person has compared it with the one on an existing admin panel and confirmed it on this device. |

The last case is the weak one. Until someone confirms the key, the device can't
check approvals or certificates, so it accepts traffic from any device that has
the PSK. Anyone with the PSK can name a key, so if a device shows two different
fingerprints, at least one is wrong. Use a join code where you can.

`ADMIN_TOFU=1` restores the behaviour of older versions, which trusted the first
key offered. A device that learned its key before upgrading keeps it.

## Records

All records are signed with ML-DSA-65 and spread by mesh gossip. Each one
also names the network it was signed for (a hash of the network name), so a
record cannot be replayed into another network that uses the same admin key,
as secondary networks do. A node remembers its earlier names across a signed
rename, so a rename does not void existing records. Each node
keeps them in `zt-state.json` and checks every signature again when it loads
that file.

| Record | Signed by | Contents |
|---|---|---|
| Delegation | root | An admin device's public key, a name and a validity window. A later revocation cancels it. |
| Device certificate | root or an admin device | A node's key, overlay IP, name, tags, the exit right and a validity window (7 days by default). The highest serial wins. |
| Mode | root | On or off, the time enforcement starts, and the certificate lifetime. |
| ACL | root or an admin device | Ordered access rules (see below). |

A delegate signature is an envelope (`OVLYDLG1`, then the delegate key's
SHA-256, then the inner signature). A node accepts it only while the
delegation is valid and has not been revoked. A certificate stays valid only
while the delegation that signed it does. Revoking an admin device therefore
voids every certificate it issued, so re-issue those from another admin device
first.

## New networks

Creating the network admin key also switches zero trust on, unless you clear
the *Zero trust* checkbox next to the password (or run `genkey` with
`ZERO_TRUST_DEFAULT=0`). The panel that creates the key:

1. certifies itself and every device connected at that moment, with the exit
   right for those acting as an exit;
2. publishes the mode, last, and only if its own certificate was accepted. If
   any step fails, zero trust stays off and the panel says so.

If no other device is connected, the rules are enforced at once. Otherwise
nodes only warn for the first 24 hours. Approve any device that was offline
before then.

What differs from a network without zero trust:

- A device gets in only once you approve it. Knowing the PSK is not enough.
- Other nodes get no copy of the admin key. Back up the machine that created
  it, and make other panels or phones admin devices on the **Zero trust** page.
- Public exit nodes are off.
- Certified devices can still all reach each other until you publish an ACL.

The container panel creates its own admin device key (valid for 5 years) and
renews certificates by itself, so they last 7 days. The desktop app has no key
it can use unattended, so there they last 90 days. See [Renewal](#renewal).

Networks that already had an admin key are not changed. Use the steps below.

## Switching it on for an existing network

Do this from the **Zero trust** page of an admin panel (the `overlay-admin`
dashboard or the desktop app). It is in the navigation bar next to Network.

1. **Pin the admin key everywhere.** Each node needs `admin_key_fp`. Join QRs
   and join codes from the panel already carry it. On a node set up some other way, set
   `admin_key_fp` in its config or `ADMIN_KEY_FP` in its environment. In
   zero-trust mode a node with no pin can never learn the admin key.
2. **Create an admin device.** Click *Make this an admin device* on the panel
   you will use day to day. If the root password is entered, it certifies the
   new key at once. Otherwise certify the key it shows from a panel that holds
   the root key. The desktop app encrypts that key with a passphrase. The
   container panel keeps it in a 0600 file beside the admin key, which lets it
   renew certificates on its own every 10 minutes. On a phone, tap *Make this
   phone an admin device* in Settings. That copies the phone's key, which you
   then paste into *Certify admin device* on a panel.
3. **Certify the devices.** *Certify all approved devices* issues a
   certificate for every approved device at the address it has now, with the
   tags you type next to it. Use *Issue* (or *Reissue*) on a row for a single
   device, for example to change its tags or give it the exit right.
   From then on, approving a device also certifies it.
4. **Publish an ACL (optional).** See below.
5. **Switch the mode on.** Choose a delay (60 minutes by default) and a
   certificate lifetime. Until the delay ends, nodes only *warn*: they log
   every uncertified peer they would block. Check the panel's certificate
   list and the client logs (`[zt]` lines) for devices you missed. Once the
   delay ends, enforcement begins on every node.

To switch zero trust off, publish the mode again with *Switch off*. Nodes
that have zero trust required locally (see below) keep refusing TOFU and
sealed-key gossip, but they stop requiring certificates.

### Renewal

Certificates are short-lived on purpose. A panel renews any certificate that
is past half its lifetime and not revoked. The container panel does this on
its own. The desktop panel renews whenever you enter the admin password or
passphrase for any signed action (at most once an hour), or when you click
*Renew certificates*. It shows a warning when a quarter of a certificate's
lifetime is left. A device that stays offline past its expiry is renewed when
it comes back, as long as it has been gone for less than one lifetime. After
that, issue its certificate again by hand.

## Access rules

One rule per line, first match wins, `#` starts a comment:

```
# FROM      -> TO          PROTO  PORTS
tag:admin   -> *           *      *
*           -> tag:web     tcp    80,443
tag:laptop  -> tag:nas     tcp    445,2049
*           -> ip:10.22.55.1 udp  53
tag:laptop  -> internet    *      *
*           -> *           icmp   *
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

The desktop app runs the client as root (macOS) or SYSTEM (Windows). On a
zero-trust network, the client's admin pin must not come from a file the
logged-in user can edit. When **Zero-trust network** is ticked in Settings,
or the running client reports that zero trust is required, each connect
creates a root-owned trust directory:

- macOS: `/Library/Application Support/APGO/trust` (`root:wheel`, 755)
- Windows: `%ProgramData%\APGO\trust` (writable only by Administrators and SYSTEM)

The connect step writes `admin_key_fp` into that directory once and never
overwrites it. The client then reads its pin, the admin public key and
`zt-state.json` only from there. It ignores `ADMIN_KEY_FP` in the config and
the environment. It accepts `ADMIN_PUBLIC_KEY` only if the key matches the
pin. If the directory or its parent is a symlink, or can be written by
anyone other than root, the client refuses to trust any admin key. A copy of
the learned key is still written to the user's folder, but only for display.

To change the pin on such a machine, delete the trust directory as an
administrator and connect again.

## Settings

| Setting | Where | Meaning |
|---|---|---|
| `zero_trust: true` | client config | Require zero trust locally: no TOFU, no sealed-key gossip, 'Q' frames ignored, and public exits off, even before the network announces the mode. The pin is required. |
| `ZERO_TRUST=1` | client environment | Same as `zero_trust: true`. |
| `ZT_STATE_FILE` | client environment | Where the records are kept. The default is `zt-state.json` beside `APPROVALS_FILE`, or in the trust directory when there is one. |
| `APGO_TRUST_DIR` | client environment | The root-owned trust directory described above. The desktop app sets it. |
| `ZT_DELEGATE_KEY_FILE` | mobile core | The phone's admin device key. The apps set it to a file in the per-network state folder. |
| `zero_trust` | join QR and join code | Set by a panel whose network runs zero trust. A device that scans the QR requires zero trust locally from its first connect. |

## Control API

`GET /api/zt` on a node's control socket returns the mode, the ACL, every
certificate (with its validity, signer and time left), the delegations, this
node's own certificate, and how many packets were dropped. `POST /api/zt`
with `{"kind":"cert"|"delegation"|"mode"|"acl","record":{…}}` submits a
signed record. The node checks it, stores it and gossips it.

`/api/info` also reports `zero_trust` (enforced), `zero_trust_required` and
`self_cert_valid`.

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
  from reaching anything, but that holder can still see which nodes are
  online.
