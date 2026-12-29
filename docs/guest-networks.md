# Guest networks

A device can be on several APGO networks at once. A *guest network* is a second
network that you make for other people: you put the devices on it that they may
reach, and they never see the rest.

- **Only the devices you share can be reached.** A guest network has its own key,
  its own addresses and its own list of devices. A guest cannot connect to a device
  that is not on it, and cannot find it either.
- **You decide who gets in.** Each guest device waits until you approve it, and you
  can lock out a single one.
- **Shared exit nodes.** A device on a guest network can also share its internet
  connection there. The other way round works too: rent a server, put *only* the
  guest network on it, and send your internet traffic through it. It never holds
  the key of your own network.

It works on servers, routers, Macs and Windows PCs. Phones can join a guest network
as their network, but cannot be on a second one at the same time.

## Set one up

| | In the app or on the dashboard | On the command line |
|---|---|---|
| Make it | **+ Add Network** → *Create* | `apgo network create guests` |
| Put a device on it | *Edit* the device, tick the network | `apgo share nas guests` |
| ... and share its internet there | tick *internal exit* too | `apgo share nas guests --exit-node` |
| Invite someone | *Join QR* of that network | `apgo network invite guests` |
| Let their device in | *Approve*, in the section of that network | `apgo approve friend --net guests` |
| Lock it out | *Revoke* | `apgo revoke friend --net guests` |
| Take your device off | *Edit*, untick the network | `apgo unshare nas guests` |
| Use an exit node there | *Use as VPN exit* | `apgo vpn on --net guests` |
| End it | *Remove* | `apgo network remove guests` |

Approving and sharing ask for the network admin password, because only the main
admin key is valid on another network.

Until the first device is approved or shared, a guest network lets in everyone who
has its code. Share a device or approve one before you send the code to anybody.

To join a network that someone else made, next to your own, use **+ Add Network** →
*Join*, or `apgo network join`.

## Good to know

- Guests see and reach each other, and every device you shared. If that is too
  much, make one guest network for each group.
- A guest can pass the code on. Whoever joins with it still has to be approved.
- A device never forwards packets from one network to another.
- Only one network at a time can carry a device's internet traffic.
- A guest network does not use certificates like your
  [zero-trust](zero-trust.md) main network does. Approval decides who gets in.

## In the configuration file

`apgo network create` and `join` save networks next to the node's other state. They
can also be written into `client.yaml`:

```yaml
network_name: "home"
psk: "base64:..."
overlay_cidr: "10.22.55.0/24"

networks:
  - network_name: "home.guests"
    psk: "base64:..."               # another one than above
    overlay_cidr: "10.22.56.0/24"
    # optional: tun_name, mtu, udp_listen_port, cipher, post_quantum, pq_auth,
    # static_peers, rendezvous_servers, trackers, enabled,
    # exit_node (be an exit node there), use_exit and exit_peer (use one there), vpn_routes
```

## How it works inside

Every additional network runs as its own process of the client, with its own network
interface, UDP port, control socket and folder. Nothing is shared between networks
except this device's key, and a crash in one does not touch the others.

- A network's id is the first 8 hex digits of the SHA-256 hash of its name. The
  interface is called `apg` and the first 4 of them, the control socket is the main
  one with `.id` added, and log lines start with `[net:id]`.
- The devices of a guest network trust the same admin key as your main network.
  Each approval names the network it is for, so it is worth nothing on another one.
- "Put device X on network Y" is a record signed with the admin key that spreads
  over the main network, like a revocation. The guest network's key inside is
  encrypted for that device alone (X25519 and AES-256-GCM). A device that is off
  gets the record when it is back.
- The control API is in [cli.md](cli.md#the-control-api). For a guest network, use
  `apgo get /api/sessions --net guests`.
