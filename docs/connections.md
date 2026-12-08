# Connections

A connection is an interface in a network instance with routes over it: a VPN tunnel (IPsec, WireGuard, SSH) or a physical interface.

```yaml
0:                            # 0-9; named <network instance>-<n>, e.g. C0001-00-0
  enabled: true               # false: admin down (interface down, VPN not set up)
  mtu: 1400                   # optional, 1280 or more; default: the interface's own
  interface:                  # optional on downlinks in hub mode (calculated)
    ipv4: [100.99.0.1/28]
    ipv6: [fdcc:cbe::1/64]
  routes:
    ipv4:
    - to: 10.0.0.0/8          # or: default
      via: 192.0.2.1          # physical connections only
    ipv6:
    - to: fdff:db8:c57::/52
      nptv6: true             # translate (default); vpnc adds nptv6_prefix
  probes:                     # optional, downlinks only; see Probes
  - address: 10.0.0.10
    test_type: ICMP           # or TCP, with a port
  config: {...}               # one of the types below
```

Routes over a connection that doesn't pass traffic are blackholes, so traffic isn't sent elsewhere; see [Routing and BGP](architecture.md#routing-and-bgp-hub).

## Types

| `type` | Settings (defaults) |
|---|---|
| `IPSEC` | `remote_addrs`, `psk`, `local_id`, `remote_id`, `ike_version` (2), `ike_proposal` (`aes256gcm16-prfsha384-ecp384`), `ipsec_proposal` (`aes256gcm16-ecp384`), `ike_rekey_time` (14400), `ike_reauth_time` (86400), `ipsec_rekey_time` (3600), `initiation` (`START`: initiate and respond; `NONE`: respond only), `traffic_selectors` (`local`, `remote`; empty means route based), `ipsec_sas` (`SINGLE`), `post_quantum` |
| `WIREGUARD` | `remote_addrs`, `private_key`, `public_key`, `local_port` and `remote_port` (51820), `post_quantum` |
| `SSH` | `remote_addrs`, `username`, `remote_tunnel_id`, `remote_config_interface`, `host_key`, `post_quantum` |
| `PHYSICAL` | `interface_name` |

`psk`, `private_key` and the PPKs are secrets: hidden in output unless asked for (`--reveal-secrets`), and `vpnctl config set` without a value prompts for them.

A commit generates the secrets that aren't set, and says which (`Generated C0001-00-0 psk`):

| Secret | Generated |
|---|---|
| IPsec `psk` | 64 letters and digits |
| IPsec `post_quantum.ppk.key` | 64 letters and digits, when `ppk` is set without a `key` (e.g. `ppk: {}`) |
| WireGuard `private_key` | a new key, as `wg genkey` makes it |
| WireGuard `post_quantum.ppk` | 32 bytes in base64, when `enabled` is true |

A PSK or PPK has to be the same on the peer: read it with `vpnctl config show ... --reveal-secrets`. An active file edited by hand without one isn't loaded until a commit.

### IPsec

charon (strongSwan) with XFRM interfaces: route based, so traffic selectors are `0.0.0.0/0, ::/0` unless `traffic_selectors` are set (for peers that need policy-based selectors).

`ipsec_sas` sets how many IPsec SAs carry the traffic selectors, all under one IKE SA:

* `SINGLE`: one with all of them, named as the connection (`C0001-00-0`).
* `PER_AFI`: one per address family, with all its local and remote networks: `C0001-00-0-ipv4` and `C0001-00-0-ipv6`. For peers that keep IPv4 and IPv6 apart, such as Palo Alto and Fortinet.
* `PER_PAIR`: one per local and remote network of the same family, with `_` for `.` and `:`, e.g. `C0001-00-0-10_1_0_0/16-10_2_0_0/16` and `C0001-00-0-fd01__/48-2a00__/48`; route based `C0001-00-0-0_0_0_0/0-0_0_0_0/0` and `C0001-00-0-__/0-__/0`. For peers with an IPsec SA per local and remote network, such as Check Point with tunnels per subnet pair.

Configure the networks exactly as the peer has them: not every peer narrows a wider network to one of its own. A family or pair the peer lacks is refused, and asked again with the next IKE SA.

* Proposals use strongSwan syntax. They're checked as strongSwan does when staged, and tab completion offers the algorithms charon has.
* `local_id` defaults to the service's `local_id`; `remote_id` to the first of `remote_addrs`.
* `initiation: NONE` makes vpnc responder only: the peer has to set up the tunnel.
* PSK authentication only.
* A peer may set up an IKE SA per traffic selector, e.g. a Palo Alto with an IPv4 and an IPv6 proxy ID: vpnc keeps them all. It only closes an IKE SA it set up itself, as a duplicate, when the peer's or a newer one has all its traffic selectors. A peer that restarts without sending INITIAL_CONTACT leaves its old IKE SA until dead peer detection closes it, after about 3 minutes; traffic uses the new one.
* `ike_rekey_time` and `ipsec_rekey_time`: the seconds after which the IKE SA and the IPsec SAs get new keys. It happens up to a tenth earlier, at random, and the connection stays up.
* `ike_reauth_time`: the seconds after which the peers authenticate again, with a new IKE SA and new IPsec SAs. The ones they replace are closed after it, so the connection stays up. Only the side that sets the connection up starts it: with `initiation: NONE` it's left to the peer. `0`: never, e.g. for a peer that drops the connection when it's reauthenticated. IKEv1 has no rekey of the IKE SA: both times reauthenticate.

The peer side needs matching proposals, rekey times of its own choice, and the same PSK; with `traffic_selectors`, the mirrored selectors.

### WireGuard

`private_key` is this side's key (generated on commit when not set), `public_key` the peer's. The peer needs this side's public key: `vpnctl connections show` shows it as the local identity. `EXTERNAL` only accepts WireGuard from the `remote_addrs`, on `local_port`; a peer that moves to another address isn't accepted.

### SSH

An SSH connection is a layer 3 tunnel (`ssh -w`, a `tun` interface) to an Ubuntu server, which can be reached over another connection. vpnc logs in as `username` and only opens the tunnel: it doesn't configure the server.

Set up the server once, as root, with the script `vpnctl` makes for the connection:

```bash
~$ sudo vpnctl connections ssh-setup C0001-00-1 [--username vpnc] [--interface eth0] | ssh root@server sh
```

The script adds:

* the account, with the connection's key;
* the tunnel's interface (`tun<remote_tunnel_id>`) and routes;
* firewall rules, masquerading out of `--interface` (default: `remote_config_interface`);
* an sshd configuration in which the account can only open the tunnel.

The script isn't for root: give another account with `--username` and make it the connection's `username`.

**Host key.** ssh only connects to a server whose key is the connection's `host_key`; without one the connection stays down (`NO_HOST_KEY`). vpnc never accepts a key by itself. Set it in one of two ways:

* The script prints the commands that set `host_key` to the server's own key (a line of its `/etc/ssh/ssh_host_*_key.pub`, without the comment). Nothing is left to the network.
* `vpnctl connections ssh-host-key C0001-00-1` shows the key the server presents now and asks whether to accept it (`--accept`: without asking). Nothing vouches for that key: compare its fingerprint with the ones the script printed, or with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server. Accepting sets `host_key` right away, like `stop` and `start` set `enabled` (event `HOST_KEY_ACCEPTED`).

After a server is replaced the connection fails with `HOST_KEY_MISMATCH`: accept its new key the same way.

**Client keys.** ssh runs as the `vpnc-ssh` account, without privileges. Every connection logs in with its own key, which vpnc makes (`/opt/ncubed/config/vpnc/ssh_keys/C0001-00-1`, in the configuration directory, so a backup of that has the keys) and the script adds to the account on the server.

### Physical

An interface of the host, moved into the network instance. `via` in routes gives the next hop. Typically the uplinks in `EXTERNAL` and `CORE`.

## Automatic resets

After an outage a tunnel can get stuck halfway, e.g. with a half-open IKE SA. vpnc resets a VPN connection, like `vpnctl connections reset`, that isn't up for 3 minutes (event `AUTO_RESET`). Each reset that doesn't help doubles the wait, up to 30 minutes.

* An IPsec responder (`initiation: NONE`) that isn't up is only reset when it has an SA (a half-state): only its peer can set it up.
* An SSH connection isn't reset while the connection its server is routed via is down.
* A connection that's up while none of its probes answers is reset the same way; see below.

## Probes

A VPN can be up without passing traffic: a stale SA, a peer whose inside interface is down, a routing problem behind it. With `probes`, vpnc tests every 30 seconds whether hosts behind a connection answer, while the connection is up:

```yaml
probes:                       # 8 at most
- description: file server    # optional
  address: 10.0.0.10          # in the connection's routes
  test_type: ICMP             # an echo request
- address: 2001:db8:c57::10
  test_type: TCP              # a connection that's opened and closed; refused counts as answered
  port: 443
```

* **Reset:** the connection is reset, like `vpnctl connections reset`, when none of its probes is answered for 3 minutes. Each reset that doesn't help doubles the wait, up to 30 minutes. With probes on hosts in different networks, one host that's down doesn't reset the connection.
* **Scope:** only the VPN connections of `DOWNLINK` network instances. A connection without probes isn't tested.
* **Source:** a probe is sent out of the connection's interface, from that interface's IPv4 or IPv6 address, so the other side needs a route back to it. Only the host's own answer through that interface counts.
* **Firewall:** the network instance's firewall only lets out what its probes send.
* **State:** `vpnctl connections probes` shows each probe's last six tests (3 minutes) with their response time, `vpnctl connections show` the last test, and `vpnctl connections list -o wide` the number answered. `oper_status` isn't affected.

## Post-quantum cryptography

`post_quantum` protects against traffic recorded now and decrypted later with a quantum computer. IPsec and SSH add a hybrid ML-KEM key exchange to the classical one; WireGuard mixes a PPK into its handshake. ML-KEM requires Ubuntu 26.04 (strongSwan 6, OpenSSH 10): vpnc refuses it, and doesn't set up the connection, where charon or OpenSSH lacks it.

IPsec and SSH:

```yaml
post_quantum:
  enabled: true             # default false
  ml_kem: ML_KEM_768        # or, IPsec only: ML_KEM_1024, NONE (only the PPK)
  ppk:                      # IPsec only; optional, unless ml_kem is NONE
    id: C0001-00-0-hub00    # sent to the peer: the same on both sides, unique per node;
                            # default: the connection's name and this node's hostname,
                            # written into the configuration on commit
    key: "0x..."            # at least 32 bytes: text, 0x hex or 0s base64; quote it;
                            # vpnctl generate ppk text|hex
```

* **IPsec:** ML-KEM is added to `ike_proposal` and `ipsec_proposal` as an additional key exchange (RFC 9370, e.g. `ke1_mlkem768`), so they need a classical one (e.g. `ecp384`); ML-KEM in the proposals themselves is refused. The optional PPK (RFC 8784) is mixed into the keys and required by both sides. With `ml_kem: NONE` no ML-KEM is added and the PPK is all that's post-quantum, for peers that only have PPKs: it works on any Ubuntu version, and protects as long as the PPK stays secret.
* **SSH:** only the hybrid `mlkem768x25519-sha256` key exchange is allowed, so a server without it is refused instead of falling back to a classical one.

WireGuard:

```yaml
post_quantum:
  enabled: true             # default false
  ppk: "..."                # 32 bytes in base64 or 0x hex, the same on both sides:
                            # vpnctl generate ppk base64|hex
```

* The PPK is WireGuard's preshared key (`PresharedKey` on other implementations), so any WireGuard peer can use it: give other implementations the base64 form. A commit generates it when `enabled` is true and it isn't set.
* A changed PPK drops the session (`CONFIG_RESET`), so a wrong one shows right away: no handshake completes (`KEY_MISMATCH`).
* It protects as long as the PPK stays secret: there's no post-quantum forward secrecy. Use a PPK per connection.
* `vpnctl connections show` shows the key exchange as `CURVE_25519 + PPK`.
