"""Peers that keep traffic selectors apart (Palo Alto, Fortinet) get what they have."""

from __future__ import annotations

import contextlib
import json
import shlex
import subprocess
from typing import TYPE_CHECKING

import pytest
import yaml

from . import conftest

if TYPE_CHECKING:
    from collections.abc import Iterator

HOST = "hub00"
VPNCTL = "/opt/ncubed/vpnc/bin/vpnctl"
PEER = "mgt00"
TENANT = "C0010"
TENANT_FILE = f"/opt/ncubed/config/vpnc/active/{TENANT}.yaml"
CONNECTION = f"{TENANT}-00-0"
PSK = "dual-stack-peers-test-psk-0123456789abc"
# The peer's addresses on the external network, and hub00's.
PEER_EXTERNAL = "192.0.2.3"
HOST_EXTERNAL = "192.0.2.5"
# hub00's tunnel addresses (IPv4, IPv6), and the peer's.
HOST_TUNNEL = ("10.210.0.1", "fdcc:210::1")
PEER_TUNNEL = ("10.210.0.2", "fdcc:210::2")
# A second IPv4 network: hub00's address, the peer's.
HOST_SECOND, PEER_SECOND = "10.210.0.5", "10.210.0.6"
# The networks, as traffic selectors.
FIRST, SECOND, SIXTH = "10.210.0.0/30", "10.210.0.4/30", "fdcc:210::/64"
# Seconds: hub00's rekeys, and the peer's.
IKE_REKEY = 20
IPSEC_REKEY = 10
# Later than hub00's: rekeys of an IPsec SA at the same time collide.
PEER_IPSEC_REKEY = 3 * IPSEC_REKEY
# Pinged through: more than both sides' IKE rekeys.
DURATION = 60
APPLY_TIMEOUT = 60

PEER_NETNS = "pa"
PEER_CONF = "/etc/swanctl/conf.d/dual-stack-peers.conf"
IF_ID = "0x4242"
# The traffic selector per family.
IPV4, IPV6 = "0.0.0.0/0", "::/0"


def tenant_yaml(
    initiation: str,
    ipsec_sas: str = "SINGLE",
    selectors: tuple[str, ...] = (),
) -> str:
    """Return the test tenant's configuration, with one connection to the peer.

    With the same local and remote selectors; a second IPv4 address with SECOND.
    """
    ipv4 = [f"{HOST_TUNNEL[0]}/30"] + [f"{HOST_SECOND}/30"] * (SECOND in selectors)
    return yaml.safe_dump(
        {
            "version": "0.1.6",
            "id": TENANT,
            "name": "Dual-stack peers",
            "network_instances": {
                "00": {
                    "type": "DOWNLINK",
                    "connections": {
                        0: {
                            "interface": {
                                "ipv4": ipv4,
                                "ipv6": [f"{HOST_TUNNEL[1]}/64"],
                            },
                            "config": {
                                "type": "IPSEC",
                                "remote_addrs": [PEER_EXTERNAL],
                                "remote_id": "pa-fw",
                                "ike_rekey_time": IKE_REKEY,
                                "ipsec_rekey_time": IPSEC_REKEY,
                                "initiation": initiation,
                                "psk": PSK,
                                "ipsec_sas": ipsec_sas,
                                "traffic_selectors": {
                                    "local": list(selectors),
                                    "remote": list(selectors),
                                },
                            },
                        },
                    },
                },
            },
        }
    )


def peer_connection(
    name: str,
    selectors: tuple[str, ...],
    rekey: int,
    start_action: str,
    close_action: str,
) -> str:
    """Return a peer's IKE SA (swanctl.conf), with an IPsec SA per selector."""
    children = "".join(
        f"""
            {name}-{number} {{
                local_ts = {selector}
                remote_ts = {selector}
                esp_proposals = aes256gcm16-ecp384
                rekey_time = {PEER_IPSEC_REKEY}s
                start_action = {start_action}
                close_action = {close_action}
                dpd_action = {"restart" if start_action == "start" else "clear"}
            }}"""
        for number, selector in enumerate(selectors)
    )
    return f"""
    {name} {{
        local_addrs = {PEER_EXTERNAL}
        remote_addrs = {HOST_EXTERNAL}
        proposals = aes256gcm16-prfsha384-ecp384
        rekey_time = {rekey}s
        reauth_time = 0
        dpd_delay = 5s
        keyingtries = 0
        if_id_in = {IF_ID}
        if_id_out = {IF_ID}
        local {{
            auth = psk
            id = pa-fw
        }}
        remote {{
            auth = psk
        }}
        children {{{children}
        }}
    }}"""


# The peers: their IKE SAs.
PEERS = {
    # One IKE SA per family, both initiated (a Palo Alto's proxy IDs). With
    # close_action "none" it doesn't set up again what hub00 closes, as a Palo
    # Alto; with "start" it does, as strongSwan can.
    "ike_sa_per_family": lambda close_action: [
        peer_connection("pa-v4", (IPV4,), IKE_REKEY + 5, "start", close_action),
        peer_connection("pa-v6", (IPV6,), IKE_REKEY + 10, "start", close_action),
    ],
    # A responder with an IPsec SA per family: it narrows hub00's to one.
    "ipsec_sa_per_family": lambda _: [
        peer_connection("pa", (IPV4, IPV6), IKE_REKEY + 5, "none", "none"),
    ],
    # A responder with IPv4 only.
    "ipv4_only": lambda _: [
        peer_connection("pa", (IPV4,), IKE_REKEY + 5, "none", "none"),
    ],
    # A responder with an IPsec SA per family, of both its IPv4 networks.
    "ipsec_sa_per_afi": lambda _: [
        peer_connection(
            "pa", (f"{FIRST},{SECOND}", SIXTH), IKE_REKEY + 5, "none", "none"
        ),
    ],
    # A responder with an IPsec SA per network (proxy ID).
    "ipsec_sa_per_network": lambda _: [
        peer_connection("pa", (FIRST, SECOND, SIXTH), IKE_REKEY + 5, "none", "none"),
    ],
}


def peer_swanctl(kind: str, close_action: str) -> str:
    """Return the peer's swanctl.conf."""
    return f"""connections {{{"".join(PEERS[kind](close_action))}
}}
secrets {{
    ike-pa {{
        id = pa-fw
        secret = {PSK}
    }}
}}
"""


def peer(command: str) -> str:
    """Run a shell command line on the peer."""
    return conftest.run_cmd_shell(PEER, f"bash -c {shlex.quote(command)}")


@contextlib.contextmanager
def peer_up(kind: str, close_action: str = "none") -> Iterator[None]:
    """Set up the peer on mgt00: a namespace with an XFRM interface, its IKE SAs."""
    peer(
        f"ip netns add {PEER_NETNS}"
        f" && ip -n EXTERNAL link add xfrmpa type xfrm dev eth1 if_id {IF_ID}"
        f" && ip -n EXTERNAL link set xfrmpa netns {PEER_NETNS}"
        f" && ip -n {PEER_NETNS} link set lo up"
        f" && ip -n {PEER_NETNS} link set xfrmpa up"
        f" && ip -n {PEER_NETNS} addr add {PEER_TUNNEL[0]}/30 dev xfrmpa"
        f" && ip -n {PEER_NETNS} addr add {PEER_SECOND}/30 dev xfrmpa"
        f" && ip -n {PEER_NETNS} addr add {PEER_TUNNEL[1]}/64 dev xfrmpa nodad",
    )
    conftest.write_file(PEER, PEER_CONF, peer_swanctl(kind, close_action))
    peer("swanctl --load-all")
    try:
        yield
    finally:
        peer(
            f"rm -f {PEER_CONF}; swanctl --load-all;"
            " for ike in pa pa-v4 pa-v6; do"
            " swanctl --terminate --ike $ike --force --timeout 2; done;"
            f" ip netns del {PEER_NETNS}; true",
        )
        conftest.run_cmd(HOST, f"rm -f {TENANT_FILE}")
        conftest.wait_until(
            lambda: f"{TENANT}-00" not in conftest.run_cmd(HOST, "ip netns list"),
            timeout=APPLY_TIMEOUT,
            message=f"tenant {TENANT} to be removed",
        )


def pings(address: str) -> bool:
    """Return whether the peer pings hub00 over the tunnel once."""
    try:
        peer(f"ip netns exec {PEER_NETNS} ping -c 1 -W 1 {address}")
    except subprocess.CalledProcessError:
        return False
    return True


def ipsec_sas() -> set[tuple[str, ...]]:
    """Return the local traffic selectors of hub00's IPsec SAs, as vpnctl shows."""
    state = json.loads(
        conftest.run_cmd(HOST, f"{VPNCTL} -o json connections show {CONNECTION}"),
    )
    return {tuple(sorted(sa["local_ts"])) for sa in state["tunnel"]["sas"]}


def wait_for_pings(addresses: tuple[str, ...]) -> None:
    """Wait until the peer pings each address over the tunnel."""
    for address in addresses:
        conftest.wait_until(
            lambda address=address: pings(address),
            timeout=APPLY_TIMEOUT,
            message=f"a ping to {address}",
        )


def start_pings(addresses: tuple[str, ...]) -> list[subprocess.Popen[str]]:
    """Ping the addresses from the peer for DURATION seconds, in the background."""
    command = f"ip netns exec {PEER_NETNS} ping -i 0.2 -w {DURATION}"
    return [
        subprocess.Popen(  # noqa: S603
            [  # noqa: S607
                "podman",
                "exec",
                f"{conftest.CONTAINER_PREFIX}{PEER}",
                "bash",
                "-c",
                f"{command} {address} | tail -2",
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        for address in addresses
    ]


def check_no_loss(
    addresses: tuple[str, ...],
    processes: list[subprocess.Popen[str]],
) -> None:
    """Check that the pings (start_pings) to the addresses lost nothing."""
    results = [process.communicate(timeout=DURATION + 30)[0] for process in processes]
    for address, result in zip(addresses, results, strict=True):
        assert " 0% packet loss" in result, (address, result)


def check_pings(tenant: str, addresses: tuple[str, ...]) -> None:
    """Add the tenant, and ping the addresses without loss through the rekeys."""
    conftest.write_file(HOST, TENANT_FILE, tenant)
    wait_for_pings(addresses)
    check_no_loss(addresses, start_pings(addresses))


class TestDualStackPeers:
    """Both families pass, whether the peer keeps them apart in IKE or IPsec SAs."""

    # A responder doesn't close the peer's IKE SAs: what the peer does then
    # doesn't matter.
    @pytest.mark.parametrize(
        ("initiation", "close_action"),
        [("NONE", "none"), ("START", "none"), ("START", "start")],
    )
    def test_ike_sa_per_family(self, initiation: str, close_action: str) -> None:
        """Its IKE SAs aren't replaced by each other, as initiator or responder."""
        with peer_up("ike_sa_per_family", close_action):
            check_pings(tenant_yaml(initiation), HOST_TUNNEL)
            # vpnctl shows the IPsec SAs of both.
            assert {ts for sas in ipsec_sas() for ts in sas} == {IPV4, IPV6}

    def test_ipsec_sa_per_family(self) -> None:
        """PER_AFI: a peer with an IPsec SA per family gets both."""
        with peer_up("ipsec_sa_per_family"):
            check_pings(tenant_yaml("START", "PER_AFI"), HOST_TUNNEL)
            assert ipsec_sas() == {(IPV4,), (IPV6,)}

    def test_ipv4_only(self) -> None:
        """PER_AFI: a peer with IPv4 only keeps it, though it refuses IPv6."""
        with peer_up("ipv4_only"):
            check_pings(tenant_yaml("START", "PER_AFI"), HOST_TUNNEL[:1])
            assert ipsec_sas() == {(IPV4,)}

    def test_ipsec_sa_per_afi(self) -> None:
        """PER_AFI: a peer with an IPsec SA per family, of several networks, gets it."""
        with peer_up("ipsec_sa_per_afi"):
            tenant = tenant_yaml("START", "PER_AFI", (FIRST, SECOND, SIXTH))
            check_pings(tenant, (*HOST_TUNNEL, HOST_SECOND))
            assert ipsec_sas() == {(FIRST, SECOND), (SIXTH,)}

    def test_ipsec_sa_per_network(self) -> None:
        """PER_PAIR: a peer with a proxy ID per network gets each, not the rest."""
        with peer_up("ipsec_sa_per_network"):
            tenant = tenant_yaml("START", "PER_PAIR", (FIRST, SECOND, SIXTH))
            check_pings(tenant, (*HOST_TUNNEL, HOST_SECOND))
            assert ipsec_sas() == {(FIRST,), (SECOND,), (SIXTH,)}

    def test_split_add_network(self) -> None:
        """PER_PAIR: adding a network sets up its IPsec SA; the others pass on."""
        with peer_up("ipsec_sa_per_network"):
            conftest.write_file(
                HOST,
                TENANT_FILE,
                tenant_yaml("START", "PER_PAIR", (FIRST, SIXTH)),
            )
            wait_for_pings(HOST_TUNNEL)
            processes = start_pings(HOST_TUNNEL)
            conftest.write_file(
                HOST,
                TENANT_FILE,
                tenant_yaml("START", "PER_PAIR", (FIRST, SECOND, SIXTH)),
            )
            wait_for_pings((HOST_SECOND,))
            check_no_loss(HOST_TUNNEL, processes)
            assert ipsec_sas() == {(FIRST,), (SECOND,), (SIXTH,)}
