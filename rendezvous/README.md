# APGO rendezvous server

A tiny discovery server for networks that **block BitTorrent**. It's a drop-in
alternative to a BitTorrent tracker: a node POSTs its network id (info-hash) and
public endpoint, and gets back the other endpoints in that network. It speaks
plain HTTP(S), so behind TLS on port 443 it's indistinguishable from any HTTPS
service and sails through filters that block torrent traffic.

It only exchanges endpoints — the same metadata a tracker sees. It never handles
keys or the PSK, so it **cannot join or read** your overlay; membership stays
gated by the Noise handshake + PSK on the nodes.

## When you need it

The overlay's *data* traffic is Noise-encrypted UDP and doesn't look like
BitTorrent, so it isn't blocked. Only peer **discovery** uses BitTorrent
trackers. If a node sits on a network that blocks BitTorrent, run one of these on
a host with a public IP and point your nodes at it.

(You can also skip discovery entirely and list a public node under
`static_peers` — that needs no server at all. The rendezvous is the option when
you want automatic discovery like the trackers give you.)

## Run it

Anywhere with a public IP (a small VPS is plenty):

```
docker build -t apgo-rendezvous ./rendezvous
docker run -d --name apgo-rendezvous --restart always -p 127.0.0.1:8080:8080 \
  -e AUTH_USERS="alice:$(openssl rand -hex 16)" apgo-rendezvous
docker inspect -f '{{.Config.Env}}' apgo-rendezvous     # shows the password it made
```

It does not start without a [sign-in](#authentication). `podman` works the same.

Then put TLS in front on 443 (recommended — that's what makes it look like
ordinary HTTPS). Easiest is Caddy:

```
# Caddyfile
rv.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

Or serve HTTPS directly:

```
docker run -d -p 443:8443 \
  -e AUTH_TOKENS="$TOKEN" \
  -e LISTEN_ADDR=:8443 \
  -e TLS_CERT_FILE=/certs/fullchain.pem -e TLS_KEY_FILE=/certs/privkey.pem \
  -v /etc/letsencrypt/live/rv.example.com:/certs:ro \
  apgo-rendezvous
```

## Point nodes at it

Use the **same server on every device** that should find each other. On the command
line, on one device:

```sh
apgo rendezvous https://rv.example.com
apgo rendezvous sign-in --user alice      # asks for the password
apgo rendezvous test
```

or for the whole network at once, from the device that manages it. It asks for the
sign-in:

```sh
apgo set all rendezvous=https://rv.example.com rendezvous_auth=
```

Elsewhere:

- **Dashboard and desktop app:** Settings → *Discovery & relays*. For every
  device: Network → *Discovery for every node*.
- **Phones:** Settings → *Discovery*. A join QR or code carries the servers and the
  sign-in too.
- **Configuration file or environment:** `rendezvous_servers` and
  `rendezvous_auth`, or `RENDEZVOUS_SERVERS` and `RENDEZVOUS_AUTH`
  ([all settings](../docs/cli.md#finding-each-other)).

Trackers still run too, so devices behind a filter and others find each other. Once
every device has the server, you can [do without them](../README.md#networks-that-block-bittorrent):
`apgo set all trackers_on=off`. `apgo discovery` shows whether the server answers.

It also lists the [public relays and exits](../README.md#public-nodes) among the devices that
use it. Networks that share a server find each other's public nodes there, and nothing else
of each other.

## Settings

Environment variables. The sign-in is described [below](#authentication).

| Variable | Default | Meaning |
|-----|---------|---------|
| `LISTEN_ADDR` | `:8080` | where it listens |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | — | serve HTTPS directly (optional) |
| `PEER_TTL_SECONDS` | `300` | how long an endpoint stays listed; not less than 300, devices renew it every 4 minutes |
| `RATE_PER_SECOND` / `RATE_BURST` | `2` / `30` | requests per client address |
| `TRUST_PROXY_HEADERS` | automatic | see [Abuse protection](#abuse-protection) |

## Authentication

Set either (or both) on the server. **With neither set it refuses to start**
(an `AUTH_USERS` with an empty username or password counts as not set). To run
an open server on purpose, on a private network only, set `ALLOW_OPEN=1`.

| Env | Meaning | Example |
|---|---|---|
| `AUTH_TOKENS` | comma-separated bearer tokens | `AUTH_TOKENS="tok1,tok2"` |
| `AUTH_USERS` | comma-separated `user:password` pairs (HTTP Basic) | `AUTH_USERS="alice:pw1,bob:pw2"` |

Generate a good token with `openssl rand -hex 24`. Avoid commas in passwords:
`AUTH_USERS` is a comma-separated list. A colon in a password is fine.

Check a deployment from outside:

```sh
curl -s -o /dev/null -w '%{http_code}\n' https://rv.example.com/api/auth-check            # 401
curl -s -o /dev/null -w '%{http_code}\n' -u USER:PASS https://rv.example.com/api/auth-check # 200
```

On the devices, one value covers both schemes: with a colon it is sent as HTTP Basic,
without one as a bearer token.

The rendezvous, public trackers and the DHT can each be switched on or off, for one
device or for all (`apgo discovery`, `apgo set all`). At least one stays on.

`/healthz` stays unauthenticated (probes and load balancers have no
credential, and it reveals nothing). `/api/auth-check` requires the credential
and is a cheap way to verify one is correct.

**Always run this behind TLS.** Both schemes send the secret in a header; the
auth protects the *service* from abuse and endpoint enumeration, not the
overlay itself — network membership stays gated by the Noise handshake + PSK.

## Abuse protection

- **Endpoints are bound to the caller's address.** A node may only announce an
  endpoint whose IP is the address its request came from (the port is its own
  NAT mapping). Announcements the server can't check — a dual-stack node
  reaching it over IPv6 while announcing IPv4, or a node on the server's own
  LAN — are accepted but capped at 4 per client per network, so nobody can
  point a network at a victim's address or fill it with fake peers.
- **Rate limit:** 2 requests/second per client IP, burst 30 (`RATE_PER_SECOND`,
  `RATE_BURST`). Nodes announce about once a minute, so a large site behind one
  NAT fits easily.
- **Behind a reverse proxy / Cloudflare Tunnel:** when the direct peer is a
  local proxy (loopback or private address), the client IP is read from
  `CF-Connecting-IP`, `X-Real-IP` or the last hop of `X-Forwarded-For`.
  `TRUST_PROXY_HEADERS=0` disables that; `=1` trusts the headers from any peer
  (only if the server is reachable solely through the proxy).

