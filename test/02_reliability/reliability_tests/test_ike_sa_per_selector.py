"""A peer with an IKE SA per traffic selector (Palo Alto: IPv4, IPv6) stays up."""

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
PSK = "ike-sa-per-selector-test-psk-0123456789"
# The peer's addresses on the external network, and hub00's.
PEER_EXTERNAL = "192.0.2.3"
HOST_EXTERNAL = "192.0.2.5"
# hub00's tunnel addresses (IPv4, IPv6), and the peer's.
HOST_TUNNEL = ("10.210.0.1", "fdcc:210::1")
PEER_TUNNEL = ("10.210.0.2", "fdcc:210::2")
# Seconds: hub00's rekeys, and the peer's.
IKE_REKEY = 20
IPSEC_REKEY = 10
# Pinged through: more than both sides' IKE rekeys.
DURATION = 60
APPLY_TIMEOUT = 60

PEER_NETNS = "pa"
PEER_CONF = "/etc/swanctl/conf.d/ike-sa-per-selector.conf"
IF_ID = "0x4242"


def tenant_yaml(initiation: str) -> str:
    """Return the test tenant's configuration, with one connection to the peer."""
    return yaml.safe_dump(
        {
            "version": "0.1.6",
            "id": TENANT,
            "name": "IKE SA per traffic selector",
            "network_instances": {
                "00": {
                    "type": "DOWNLINK",
                    "connections": {
                        0: {
                            "interface": {
                                "ipv4": [f"{HOST_TUNNEL[0]}/30"],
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
                            },
                        },
                    },
                },
            },
        }
    )


def peer_connection(
    family: str, traffic_selector: str, rekey: int, close_action: str
) -> str:
    """Return the peer's IKE SA (swanctl.conf) for one traffic selector."""
    return f"""
    pa-{family} {{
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
        children {{
            pa-{family} {{
                local_ts = {traffic_selector}
                remote_ts = {traffic_selector}
                esp_proposals = aes256gcm16-ecp384
                rekey_time = {IPSEC_REKEY}s
                start_action = start
                close_action = {close_action}
                dpd_action = restart
            }}
        }}
    }}"""


def peer_swanctl(close_action: str) -> str:
    """Return the peer's swanctl.conf: an IKE SA for IPv4 and one for IPv6."""
    return f"""connections {{
{peer_connection("v4", "0.0.0.0/0", IKE_REKEY + 5, close_action)}
{peer_connection("v6", "::/0", IKE_REKEY + 10, close_action)}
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
def palo_alto(close_action: str) -> Iterator[None]:
    """Set up the peer on mgt00: a namespace with an XFRM interface, two IKE SAs.

    With close_action "none" it doesn't set up again what hub00 closes, as a Palo
    Alto; with "start" it does, as strongSwan can.
    """
    peer(
        f"ip netns add {PEER_NETNS}"
        f" && ip -n EXTERNAL link add xfrmpa type xfrm dev eth1 if_id {IF_ID}"
        f" && ip -n EXTERNAL link set xfrmpa netns {PEER_NETNS}"
        f" && ip -n {PEER_NETNS} link set lo up"
        f" && ip -n {PEER_NETNS} link set xfrmpa up"
        f" && ip -n {PEER_NETNS} addr add {PEER_TUNNEL[0]}/30 dev xfrmpa"
        f" && ip -n {PEER_NETNS} addr add {PEER_TUNNEL[1]}/64 dev xfrmpa nodad",
    )
    conftest.write_file(PEER, PEER_CONF, peer_swanctl(close_action))
    peer("swanctl --load-all")
    try:
        yield
    finally:
        peer(
            f"rm -f {PEER_CONF}; swanctl --load-all;"
            " swanctl --terminate --ike pa-v4 --force --timeout 2;"
            " swanctl --terminate --ike pa-v6 --force --timeout 2;"
            f" ip netns del {PEER_NETNS}; true",
        )
        conftest.run_cmd(HOST, f"rm -f {TENANT_FILE}")
        conftest.wait_until(
            lambda: f"{TENANT}-00" not in conftest.run_cmd(HOST, "ip netns list"),
            timeout=APPLY_TIMEOUT,
            message=f"tenant {TENANT} to be removed",
        )


def pings(family: int) -> bool:
    """Return whether the peer pings hub00 over a tunnel's family once."""
    try:
        peer(f"ip netns exec {PEER_NETNS} ping -c 1 -W 1 {HOST_TUNNEL[family]}")
    except subprocess.CalledProcessError:
        return False
    return True


class TestIkeSaPerSelector:
    """The peer's IKE SAs aren't replaced by each other, as initiator or responder."""

    # A responder doesn't close the peer's IKE SAs: what the peer does then
    # doesn't matter.
    @pytest.mark.parametrize(
        ("initiation", "close_action"),
        [("NONE", "none"), ("START", "none"), ("START", "start")],
    )
    def test_both_stay_up(self, initiation: str, close_action: str) -> None:
        """IPv4 and IPv6 pass without loss through the rekeys of both sides."""
        with palo_alto(close_action):
            self.check_pings(initiation)

    @staticmethod
    def check_pings(initiation: str) -> None:
        """Add the connection, and ping over both families through the rekeys."""
        conftest.write_file(HOST, TENANT_FILE, tenant_yaml(initiation))
        for family in (0, 1):
            conftest.wait_until(
                lambda family=family: pings(family),
                timeout=APPLY_TIMEOUT,
                message=f"a ping to {HOST_TUNNEL[family]}",
            )

        command = f"ip netns exec {PEER_NETNS} ping -i 0.2 -w {DURATION}"
        processes = [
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
            for address in HOST_TUNNEL
        ]
        results = [
            process.communicate(timeout=DURATION + 30)[0] for process in processes
        ]

        for address, result in zip(HOST_TUNNEL, results, strict=True):
            assert " 0% packet loss" in result, (address, result)
        # vpnctl shows the child SAs of both.
        state = json.loads(
            conftest.run_cmd(HOST, f"{VPNCTL} -o json connections show {CONNECTION}"),
        )
        selectors = {ts for sa in state["tunnel"]["sas"] for ts in sa["local_ts"]}
        assert selectors == {"0.0.0.0/0", "::/0"}
