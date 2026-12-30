# Encryption of files on disk

APGO encrypts what it stores: the network key (PSK), rendezvous and proxy
passwords, this device's private key, saved networks, the dashboard login, and
every record it keeps about the network. Each file is sealed with AES-256-GCM
under one random key per device, the *state key*. A changed, renamed or swapped
file is refused.

## Where the key is

| Device | Where the state key is kept |
|---|---|
| macOS | The app's copy is in your login Keychain. The background client, which has to start before anyone logs in, has one in `/Library/Application Support/APGO/state.key`, readable by root only and left out of Time Machine. |
| Windows | The app's copy is protected by DPAPI for your account. The client's copy, in `%ProgramData%\APGO\state.key`, is protected by DPAPI for the computer and readable by SYSTEM and Administrators only. |
| Linux desktop app | The app's copy is in your desktop's keyring (GNOME Keyring, KWallet, KeePassXC). While there is none, or it is out of reach as over SSH, it is in `~/.local/share/apgo/state.key`, readable by you only, and moves to the keyring when that opens. The client's copy is in `/var/lib/apgo/state.key`, readable by root only. |
| iPhone, iPad | The Keychain, on this device only, never in a backup. |
| Android | Wrapped by a key that never leaves the Android Keystore. |
| Containers, servers, routers | You provide it. See below. |

The apps need no setup. Files from earlier versions are
encrypted the first time the new version reads them.

## Containers and servers

A server has no place of its own that a copy of its disk would not include, so
APGO does not invent a key there: next to the files it protects, it would only
look like encryption. Until you give it one, the files are protected by their
permissions alone, and the client says so in its log.

Make a key and keep a copy somewhere safe:

```sh
openssl rand -base64 32
```

Then point `APGO_STATE_KEY_FILE` at a file with it, in the client **and** the
admin panel.

**Kubernetes:**

```yaml
env:
  - name: APGO_STATE_KEY_FILE
    value: /run/secrets/apgo/state-key
volumeMounts:
  - name: state-key
    mountPath: /run/secrets/apgo
    readOnly: true
volumes:
  - name: state-key
    secret:
      secretName: apgo-state-key
```

**[`easy-deploy.sh`](../easy-deploy.sh)** mounts its folder `secrets` into both
containers:

```sh
sudo sh -c 'umask 077; mkdir -p secrets; openssl rand -base64 32 > secrets/state-key'
echo 'APGO_STATE_KEY_FILE=/run/secrets/apgo/state-key' | sudo tee -a .env
sudo ./easy-deploy.sh
```

**systemd** can tie the key to the machine's TPM:

```sh
openssl rand -base64 32 | systemd-creds encrypt --name=apgo-state-key - /etc/apgo/state-key.cred
```

```ini
[Service]
LoadCredentialEncrypted=apgo-state-key:/etc/apgo/state-key.cred
```

The client finds that one by itself; `APGO_STATE_KEY_FILE` is not needed.

The configuration you deploy (`client.yaml`, environment variables) is yours and
is not rewritten. Keep the PSK in a Secret rather than in that file.

**Do not lose the key.** Without it the client refuses to start instead of
quietly coming up as a new device without its revocations.

## What this protects, and what it does not

It protects copies: a backup, a synced or copied folder, a storage volume read by
someone else, another user of the computer.

It does not protect a computer's whole disk that is stolen or thrown away, because
the client's copy of the key is on that same disk. Turn on FileVault (macOS),
BitLocker (Windows) or LUKS (Linux) for that.

It does not protect against a program running as you, or as root, while you are
logged in. Such a program can ask the running client for the same secrets, as
the APGO app does.

Not encrypted, because they hold no secrets: the admin **public** key and its
fingerprint, and the logs. Logs do show device names and IP addresses.

## After upgrading

Encrypting a file does not reach older copies of it in backups and snapshots, or
blocks the disk has not reused yet. If a copy of an unencrypted `~/.apgo` or
state volume may be in the wrong hands, change the network key with
`apgo rotate-key`, or under Settings → **Network** → **Rotate network identity** on a
server's admin panel, or Settings → Network → **identity rotation** in the desktop
app. Update every device first, and have them online: a device that is off when you
do it has to join again.

## Going back, moving, and lost keys

- **An older version** cannot read these files. To go back, delete the network in
  the new version first and join again in the old one.
- **A new Mac** set up with Migration Assistant, or restored from Time Machine,
  brings the login Keychain along and keeps working.
- **A Linux desktop**: copy the keyring together with `~/.apgo`. After a change
  from one desktop to another, whose keyring does not have the key, press Connect:
  the app gets it back from the client.
- **A new phone** makes its own key and joins its networks again.
- **A lost key**: the app shows *Locked*. Join the network again in Settings, or with
  `apgo join`. The old files stay next to the new ones, with `.unreadable` in their
  names.
