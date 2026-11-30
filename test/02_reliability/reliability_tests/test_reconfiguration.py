"""vpnc applies configuration changes and corrects drift (end results on hub00)."""

from __future__ import annotations

import contextlib
import copy
import datetime as dt
import json
import re
import subprocess
import time
from typing import TYPE_CHECKING, Any

import pytest
import yaml

from . import conftest

if TYPE_CHECKING:
    from collections.abc import Iterator

HOST = "hub00"
HUBS = ("hub00", "hub01")
TENANT_FILE = "/opt/ncubed/config/vpnc/active/C0002.yaml"
CANDIDATE_FILE = "/opt/ncubed/config/vpnc/candidate/C0002.yaml"
HISTORY_DIR = "/opt/ncubed/config/vpnc/history/C0002"
VPNCTL = "/opt/ncubed/vpnc/bin/vpnctl"
NI = "C0002-00"
# Its key in the tenant's configuration.
NI_KEY = "00"
CORE_LINK = f"{NI}_C"
APPLY_TIMEOUT = 60
# Applied, plus a refresh of what SNMP shows.
SNMP_TIMEOUT = 120
# Drift is corrected by the full check, which runs every 30 seconds.
DRIFT_TIMEOUT = 120
# A deleted interface is recreated right away, not by the full check.
RECREATE_TIMEOUT = 10
# Time to confirm a commit: much longer than applying one takes.
CONFIRM = 30

DRIFT_NI = "C0001-00"
DRIFT_NI_KEY = "00"
# An address of its xfrm0 on hub00.
DRIFT_ADDRESS = "100.99.0.1/28"

# A DNS server of C0001-00 (through NAT64), and a name with only an AAAA record
# in a network that is translated with NPTv6.
DNS_SERVER = "fdcc:0:c:1::172.16.31.1"
DNS_NAME = "v6lonly.example.com"
DNS_ROUTE = "fdff:db8:c57::/52"
DNS_ANSWER = "fd6c:1:0:31::6"
DNS_ANSWER_WITHOUT_NPTV6 = "fdff:db8:c57:31::6"

# Route destinations as "ip --json route" reports them.
ROUTES_4 = ["10.201.0.0/24"]
ROUTES_6 = ["fdcc:201::/48"]

# mgt00's IPv4 address in its EXTERNAL, which isn't a peer of hub00, and hub00's.
PROBE_ADDRESS = "192.0.2.3"
HOST_ADDRESS = "192.0.2.5"


def ipsec_connection(
    connection_id: int,
    addresses: tuple[str, str],
    routes_4: list[str],
    routes_6: list[str],
    remote_addrs: list[str] | None = None,
) -> dict[str, Any]:
    """Return an IPsec responder connection, by default to a peer that doesn't exist.

    Its id is its key in the configuration.
    """
    return {
        "id": connection_id,
        "interface": {"ipv4": [addresses[0]], "ipv6": [addresses[1]]},
        "routes": {
            "ipv4": [{"to": route} for route in routes_4],
            "ipv6": [{"to": route} for route in routes_6],
        },
        "config": {
            "type": "ipsec",
            "remote_addrs": remote_addrs or ["192.0.2.99"],
            "ike_proposal": "aes128gcm16-prfsha384-ecp384",
            "ipsec_proposal": "aes128gcm16-prfsha384-ecp384",
            "initiation": "none",
            "psk": "reconfigurationtest",
        },
    }


BASE_CONNECTION = ipsec_connection(
    0,
    ("10.200.0.1/30", "fdcc:200::1/64"),
    ROUTES_4,
    ROUTES_6,
)


def write_tenant(connections: list[dict[str, Any]]) -> None:
    """Write the test tenant's configuration."""
    conftest.write_file(HOST, TENANT_FILE, tenant_yaml(connections))


def tenant_yaml(connections: list[dict[str, Any]]) -> str:
    """Return the test tenant's configuration."""
    tenant = {
        "version": "0.1.6",
        "id": "C0002",
        "name": "Reconfiguration test",
        "network_instances": {
            NI_KEY: {
                "type": "downlink",
                "connections": {
                    c["id"]: {k: v for k, v in c.items() if k != "id"}
                    for c in connections
                },
            },
        },
    }
    return yaml.safe_dump(tenant)


SSH_CONNECTION = {
    "id": 1,
    "interface": {"ipv4": ["10.200.0.5/30"], "ipv6": ["fdcc:200:0:1::1/64"]},
    "routes": {"ipv4": [], "ipv6": []},
    "config": {
        "type": "ssh",
        "remote_addrs": ["192.0.2.99"],
        "remote_tunnel_id": 5,
        "username": "vpnc",
    },
}
API_SOCKET = "/run/vpnc/api.sock"
SSH_SETUP_URL = f"http://localhost/v1/connections/{NI}-1/ssh-setup"
SSH_KEY_FILE = f"/opt/ncubed/config/vpnc/ssh_keys/{NI}-1"
# The directory of ssh's account.
SSH_DIR = "/var/lib/vpnc-ssh/.ssh"


def key_in(script: str) -> str:
    """Return the public key in an ssh-setup script."""
    return re.search(r"^key='(.+)'$", script, re.MULTILINE).group(1)


def ssh_key(connection: str) -> str:
    """Return the public key of an SSH connection, as ssh-setup shows it."""
    return key_in(vpnctl(f"connections ssh-setup {connection}"))


def added_ssh_key() -> str:
    """Add the SSH connection and return its key."""
    write_tenant([BASE_CONNECTION, SSH_CONNECTION])
    return conftest.wait_until(
        lambda: ssh_key(f"{NI}-1"),
        timeout=APPLY_TIMEOUT,
        message="the SSH connection's key",
    )


def file_exists(path: str) -> bool:
    """Return whether a file exists on the host."""
    return (
        conftest.run_cmd_shell(HOST, f"test -e {path} && echo yes || echo no").strip()
        == "yes"
    )


def dns_answer() -> str:
    """Return the answer mgt00 gets for the test name."""
    return conftest.run_cmd(
        "mgt00",
        f"dig +short +time=1 +tries=1 {DNS_NAME} AAAA @{DNS_SERVER}",
    ).strip()


def netns_list() -> set[str]:
    """Return the network namespaces."""
    output = conftest.run_cmd(HOST, "ip netns list")
    return {line.split()[0] for line in output.splitlines() if line}


def links(netns: str) -> set[str]:
    """Return the interface names in a network namespace."""
    output = json.loads(conftest.run_cmd(HOST, f"ip --json --netns {netns} link"))
    return {link["ifname"] for link in output}


def addresses(netns: str, ifname: str) -> set[str]:
    """Return the global addresses of an interface as address/prefixlen."""
    output = json.loads(
        conftest.run_cmd(HOST, f"ip --json --netns {netns} address show dev {ifname}"),
    )
    return {
        f"{a['local']}/{a['prefixlen']}"
        for link in output
        for a in link["addr_info"]
        if a.get("scope") == "global"
    }


def route_destinations(netns: str) -> set[str]:
    """Return the route destinations in a network namespace."""
    destinations: set[str] = set()
    for family in ("-4", "-6"):
        output = json.loads(
            conftest.run_cmd(HOST, f"ip --json --netns {netns} {family} route"),
        )
        destinations |= {route["dst"] for route in output}
    return destinations


def connections() -> set[str]:
    """Return the connections loaded in charon."""
    output = conftest.run_cmd_shell(HOST, "swanctl --list-conns 2>/dev/null")
    return {line.split(":")[0] for line in output.splitlines() if line[:1].isalnum()}


def ike_answered() -> bool:
    """Return whether hub00 answers IKE from mgt00's IPv4 address."""
    return conftest.ike_answered("mgt00", "EXTERNAL", HOST_ADDRESS)


def tenant_removed() -> bool:
    """Return whether nothing of the test tenant is left."""
    return (
        NI not in netns_list()
        and CORE_LINK not in links("CORE")
        and not {c for c in connections() if c.startswith(NI)}
    )


def connection_applied(connection: dict[str, Any]) -> bool:
    """Return whether a connection's interface, addresses, routes and conn exist."""
    ifname = f"xfrm{connection['id']}"
    expected_addresses = set(connection["interface"]["ipv4"]) | set(
        connection["interface"]["ipv6"],
    )
    expected_routes = {r["to"] for r in connection["routes"]["ipv4"]} | {
        r["to"] for r in connection["routes"]["ipv6"]
    }
    return (
        ifname in links(NI)
        and addresses(NI, ifname) == expected_addresses
        and expected_routes <= route_destinations(NI)
        and f"{NI}-{connection['id']}" in connections()
    )


@pytest.fixture
def test_tenant() -> Iterator[None]:
    """Add the test tenant and remove it afterwards."""
    write_tenant([BASE_CONNECTION])
    conftest.wait_until(
        lambda: connection_applied(BASE_CONNECTION) and CORE_LINK in links("CORE"),
        timeout=APPLY_TIMEOUT,
        message=f"tenant C0002 to be applied on {HOST}",
    )
    yield
    # Without its pending file, an unconfirmed commit isn't rolled back.
    conftest.run_cmd(HOST, f"rm -rf {TENANT_FILE} {CANDIDATE_FILE} {HISTORY_DIR}")
    conftest.wait_until(
        tenant_removed,
        timeout=APPLY_TIMEOUT,
        message=f"tenant C0002 to be removed from {HOST}",
    )


@pytest.mark.usefixtures("test_tenant")
class TestReconfiguration:
    """Configuration changes are applied."""

    def test_add_and_remove_connection(self) -> None:
        """A connection added to a network instance is set up, and removed again.

        SNMP gets the connection and its routes, and loses them again.
        """
        second = ipsec_connection(
            1,
            ("10.200.0.5/30", "fdcc:200:0:1::1/64"),
            ["10.203.0.0/24"],
            ["fdcc:203::/48"],
        )
        snmp_routes = {(NI, "10.203.0.0/24", None), (NI, "fdcc:203::/48", None)}

        write_tenant([BASE_CONNECTION, second])
        conftest.wait_until(
            lambda: connection_applied(second),
            timeout=APPLY_TIMEOUT,
            message="connection 1 to be applied",
        )
        conftest.wait_until(
            lambda: (
                f"{NI}-1" in conftest.snmp_interfaces(HOST)
                and snmp_routes <= conftest.snmp_routes(HOST)
            ),
            timeout=SNMP_TIMEOUT,
            message="connection 1 and its routes in SNMP",
        )

        write_tenant([BASE_CONNECTION])
        conftest.wait_until(
            lambda: (
                "xfrm1" not in links(NI)
                and f"{NI}-1" not in connections()
                and not {"10.203.0.0/24", "fdcc:203::/48"} & route_destinations(NI)
            ),
            timeout=APPLY_TIMEOUT,
            message="connection 1 to be removed",
        )
        assert connection_applied(BASE_CONNECTION)
        conftest.wait_until(
            lambda: (
                f"{NI}-1" not in conftest.snmp_interfaces(HOST)
                and not snmp_routes & conftest.snmp_routes(HOST)
            ),
            timeout=SNMP_TIMEOUT,
            message="connection 1 and its routes gone from SNMP",
        )
        assert f"{NI}-0" in conftest.snmp_interfaces(HOST)

    def test_probes_of_down_connection(self) -> None:
        """A down connection's probes show as none of them answered."""
        probed = {
            **BASE_CONNECTION,
            "probes": [
                {"address": "10.201.0.1", "test_type": "icmp"},
                {"address": "fdcc:201::1", "test_type": "tcp", "port": 22},
            ],
        }
        write_tenant([probed])

        def probes_column() -> str | None:
            """Return the PROBES cell of the connection, by its header's position."""
            header, *rows = vpnctl(f"connections list {NI} -o wide").splitlines()
            start = header.index("PROBES")
            end = header.index("ADDRESSES")
            for row in rows:
                if row.startswith(f"{NI}-0 "):
                    return row[start:end].strip()
            return None

        conftest.wait_until(
            lambda: probes_column() == "0/2",
            timeout=APPLY_TIMEOUT,
            message="0/2 probes answered",
        )

    def test_ssh_connection_gets_its_own_key(self) -> None:
        """An SSH connection gets a key of its own, and a new one when added again."""
        first = added_ssh_key()
        assert first != ssh_key("C0001-00-1")
        conftest.wait_until(
            lambda: "tun1" in links(NI),
            timeout=APPLY_TIMEOUT,
            message="the SSH connection to be set up",
        )

        write_tenant([BASE_CONNECTION])
        conftest.wait_until(
            lambda: "tun1" not in links(NI),
            timeout=APPLY_TIMEOUT,
            message="the SSH connection to be removed",
        )
        assert added_ssh_key() != first

    def test_ssh_key_of_connection_removed_before_set_up(self) -> None:
        """A connection removed before it's set up loses the key the API made."""
        conftest.write_file(
            HOST, "/root/with_ssh.yaml", tenant_yaml([BASE_CONNECTION, SSH_CONNECTION])
        )
        conftest.write_file(HOST, "/root/base.yaml", tenant_yaml([BASE_CONNECTION]))
        # Added, its key asked for and removed, within the reconciler's delay.
        script = conftest.run_cmd_shell(
            HOST,
            f"timeout {APPLY_TIMEOUT} bash -c '"
            f"cp /root/with_ssh.yaml {TENANT_FILE}; "
            f"until setup=$(curl -sf --unix-socket {API_SOCKET} {SSH_SETUP_URL}); "
            "do :; done; "
            f"cp /root/base.yaml {TENANT_FILE}; "
            "rm /root/with_ssh.yaml /root/base.yaml; "
            'echo "$setup"\'',
        )
        first = key_in(script)
        conftest.wait_until(
            lambda: not file_exists(SSH_KEY_FILE),
            timeout=APPLY_TIMEOUT,
            message="the SSH key to be deleted",
        )
        assert added_ssh_key() != first

    def test_ssh_key_cleanup_stays_in_its_directory(self) -> None:
        """Deleting a key that isn't configured follows no link of ssh's account."""
        # A key and host key of no tenant, the key where only root may delete.
        name = "C0009-00-1"
        elsewhere = "/run/vpnc/elsewhere"
        host_key = f"/opt/ncubed/config/vpnc/host_keys/{name}"
        conftest.run_cmd_shell(
            HOST,
            f"bash -c 'mkdir -m 700 {elsewhere} && "
            f"touch {elsewhere}/{name} {host_key} && mkdir -p {SSH_DIR} && "
            f"mv {SSH_DIR} {SSH_DIR}.real && ln -s {elsewhere} {SSH_DIR}'",
        )
        try:
            # The host key goes right after the key.
            conftest.wait_until(
                lambda: not file_exists(host_key),
                timeout=APPLY_TIMEOUT,
                message="the host key of no connection to be deleted",
            )
            assert file_exists(f"{elsewhere}/{name}")
        finally:
            conftest.run_cmd_shell(
                HOST,
                f"bash -c 'rm {SSH_DIR} && mv {SSH_DIR}.real {SSH_DIR}; "
                f"rm -rf {elsewhere} {host_key}'",
            )

    def test_peers_follow_connections(self) -> None:
        """A connection's peer is accepted only while it's configured and enabled."""
        peer = ipsec_connection(
            1,
            ("10.200.0.5/30", "fdcc:200:0:1::1/64"),
            [],
            [],
            remote_addrs=[PROBE_ADDRESS],
        )
        assert not ike_answered()
        for connections_, expected, change in (
            ([BASE_CONNECTION, peer], "answered", "added"),
            ([BASE_CONNECTION, {**peer, "enabled": False}], "dropped", "disabled"),
            ([BASE_CONNECTION, peer], "answered", "enabled"),
            ([BASE_CONNECTION], "dropped", "removed"),
        ):
            write_tenant(connections_)
            conftest.wait_until(
                lambda expected=expected: ike_answered() == (expected == "answered"),
                timeout=APPLY_TIMEOUT,
                message=f"IKE from {PROBE_ADDRESS} to be {expected} ({change})",
            )

    def test_failed_attempts_are_one_event(self) -> None:
        """What a peer proposes doesn't make its failed attempts new events."""
        peer = ipsec_connection(
            1,
            ("10.200.0.5/30", "fdcc:200:0:1::1/64"),
            [],
            [],
            remote_addrs=[PROBE_ADDRESS],
        )
        name = f"{NI}-1"
        # Earlier tests had a connection of this name too.
        start = dt.datetime.fromisoformat(
            conftest.run_cmd(HOST, "date -Iseconds").strip(),
        )
        write_tenant([BASE_CONNECTION, peer])
        conftest.wait_until(
            ike_answered,
            timeout=APPLY_TIMEOUT,
            message=f"IKE from {PROBE_ADDRESS} to be answered",
        )

        # With the PRFs SHA-256, SHA-384 and SHA-512.
        for prf in (5, 6, 7, 5, 6, 7):
            assert conftest.ike_answered("mgt00", "EXTERNAL", HOST_ADDRESS, prf)

        conftest.wait_until(
            lambda: vpnctl_json(f"connections diagnose {name}")["count"] >= 6,  # noqa: PLR2004
            timeout=APPLY_TIMEOUT,
            message="the failed attempts to be noted",
        )
        events = vpnctl_json(f"connections events {name} -n 200")
        mismatches = [
            e
            for e in events
            if e["event"] == "IKE_PROPOSAL_MISMATCH"
            and dt.datetime.fromisoformat(e["time"]) >= start
        ]
        assert len(mismatches) == 1

    def test_change_addresses(self) -> None:
        """Changed interface addresses replace the old ones."""
        changed = ipsec_connection(
            0,
            ("10.200.0.9/30", "fdcc:200:0:2::1/64"),
            ROUTES_4,
            ROUTES_6,
        )
        write_tenant([changed])
        conftest.wait_until(
            lambda: connection_applied(changed),
            timeout=APPLY_TIMEOUT,
            message="changed addresses to be applied",
        )

    def test_nptv6_prefixes_dont_overlap(self) -> None:
        """New NPTv6 prefixes don't overlap assigned ones; too big routes are skipped.

        C0002-00's NPTv6 scope is fd6c:2::/48.
        """
        connection = ipsec_connection(
            0,
            ("10.200.0.1/30", "fdcc:200::1/64"),
            ROUTES_4,
            [],
        )
        connection["routes"]["ipv6"] = [
            # Assigned earlier.
            {"to": "fdcc:211::/56", "nptv6_prefix": "fd6c:2:0:100::/56"},
            # Bigger than the scope.
            {"to": "fdcc:220::/44"},
            # fd6c:2::/52 would contain fd6c:2:0:100::/56.
            {"to": "fdcc:212::/52"},
        ]
        write_tenant([connection])
        expected = {
            ("fd6c:2:0:100::/56", "fdcc:211::/56"),
            ("fd6c:2:0:1000::/52", "fdcc:212::/52"),
        }
        # On a timeout the assert shows what differs.
        with contextlib.suppress(TimeoutError):
            conftest.wait_until(
                lambda: nptv6_mappings(NI) == expected,
                timeout=APPLY_TIMEOUT,
            )
        assert nptv6_mappings(NI) == expected

    def test_config_edit_and_commit(self) -> None:
        """An edited candidate shows in the diff and is applied on commit."""
        output = vpnctl_edit("s|fdcc:201::/48|fdcc:209::/48|")
        assert any(
            line.startswith("+") and "fdcc:209::/48" in line
            for line in output.splitlines()
        )

        staged = {c["id"]: c["status"] for c in vpnctl_json("config list")}
        assert staged["C0002"] == "MODIFIED"

        assert conftest.run_cmd(HOST, f"{VPNCTL} config commit C0002") == "Committed.\n"
        conftest.wait_until(
            lambda: (
                "fdcc:209::/48" in route_destinations(NI)
                and "fdcc:201::/48" not in route_destinations(NI)
            ),
            timeout=APPLY_TIMEOUT,
            message="the committed route to be applied",
        )
        assert conftest.run_cmd(HOST, f"{VPNCTL} config diff C0002") == "No changes.\n"

    def test_config_edit_invalid(self) -> None:
        """An invalid edit is rejected and leaves the candidate unchanged."""
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl_edit("s|C0002|C0003|")

        assert "doesn't match 'C0002'" in err.value.stderr
        assert conftest.run_cmd(HOST, f"{VPNCTL} config diff C0002") == "No changes.\n"

    def test_config_discard(self) -> None:
        """Discarding a candidate undoes the edit; nothing is applied."""
        vpnctl_edit("s|Reconfiguration|Discarded|")
        output = conftest.run_cmd(HOST, f"{VPNCTL} config discard C0002")

        assert output == "Discarded the changes.\n"
        assert conftest.run_cmd(HOST, f"{VPNCTL} config diff C0002") == "No changes.\n"
        assert vpnctl_json("tenants show C0002")["name"] == "Reconfiguration test"

    def test_config_delete_path(self) -> None:
        """Deleting a route removes it on commit."""
        vpnctl(f"config delete C0002 {ROUTES_PATH}.ipv6.0")
        vpnctl("config commit C0002")
        conftest.wait_until(
            lambda: "fdcc:201::/48" not in route_destinations(NI),
            timeout=APPLY_TIMEOUT,
            message="the deleted route to be removed",
        )
        assert "10.201.0.0/24" in route_destinations(NI)

    def test_config_delete_tenant(self) -> None:
        """Deleting a tenant is staged; commit removes it."""
        vpnctl("config delete C0002")
        staged = {c["id"]: c["status"] for c in vpnctl_json("config list")}
        assert staged["C0002"] == "DELETED"
        assert NI in netns_list()

        vpnctl("config commit C0002")
        conftest.wait_until(
            tenant_removed,
            timeout=APPLY_TIMEOUT,
            message="tenant C0002 to be removed",
        )

    def test_added_again_with_firewall(self) -> None:
        """A network instance removed and added again gets its firewall right away.

        Not after the drift check (5 minutes): its namespace may reuse the inode.
        """
        conftest.run_cmd(HOST, f"rm -f {TENANT_FILE}")
        conftest.wait_until(
            tenant_removed,
            timeout=APPLY_TIMEOUT,
            message="tenant C0002 to be removed",
        )
        write_tenant([BASE_CONNECTION])
        tables = f"ip netns exec {NI} nft list tables"
        conftest.wait_until(
            lambda: (
                connection_applied(BASE_CONNECTION)
                and "table inet vpnc" in conftest.run_cmd(HOST, tables)
            ),
            timeout=APPLY_TIMEOUT,
            message=f"{NI} to be applied with its firewall",
        )

    def test_broken_active_file(self) -> None:
        """An active file that can't be loaded is reported; the tenant keeps running.

        A commit replaces the file with what runs.
        """
        conftest.write_file(HOST, TENANT_FILE, "{")
        conftest.wait_until(
            lambda: listed("C0002")["error"],
            timeout=APPLY_TIMEOUT,
            message="the broken file to be reported",
        )

        assert "isn't valid YAML" in listed("C0002")["error"]
        assert vpnctl_json("config show C0002")["name"] == "Reconfiguration test"
        assert connection_applied(BASE_CONNECTION)

        assert vpnctl("config commit C0002") == "Committed.\n"
        assert listed("C0002")["error"] is None
        assert connection_applied(BASE_CONNECTION)

    def test_active_file_without_secret(self) -> None:
        """An active file without a PSK isn't loaded; a commit replaces it."""
        without_psk = copy.deepcopy(BASE_CONNECTION)
        del without_psk["config"]["psk"]
        write_tenant([without_psk])
        conftest.wait_until(
            lambda: listed("C0002")["error"],
            timeout=APPLY_TIMEOUT,
            message="the file without a PSK to be reported",
        )

        assert f"{NI}-0 psk not set: commit to generate" in listed("C0002")["error"]
        assert connection_applied(BASE_CONNECTION)

        assert vpnctl("config commit C0002") == "Committed.\n"
        assert listed("C0002")["error"] is None

    def test_refused_active_file(self) -> None:
        """An active file a commit would refuse isn't applied, and is reported."""
        refused = ipsec_connection(0, ("10.200.0.9/30", "fdcc:200:0:2::1/64"), [], [])
        # Without NPTv6 inside the uplinks' route fd00::/16.
        refused["routes"]["ipv6"] = [{"to": "fd00:5::/64", "nptv6": False}]
        write_tenant([refused])
        conftest.wait_until(
            lambda: listed("C0002")["error"],
            timeout=APPLY_TIMEOUT,
            message="the refused file to be reported",
        )

        assert "overlaps fd00::/16" in listed("C0002")["error"]
        assert connection_applied(BASE_CONNECTION)

        write_tenant([BASE_CONNECTION])
        conftest.wait_until(
            lambda: listed("C0002")["error"] is None,
            timeout=APPLY_TIMEOUT,
            message="the file to be loaded",
        )

    def test_file_removed_right_away(self) -> None:
        """A file removed right after it's written isn't reported as not loaded."""
        path = "/opt/ncubed/config/vpnc/active/C0009.yaml"
        before = vpnctl_json("events --event CONFIG_NOT_LOADED --since 1h C0009")
        conftest.run_cmd_shell(HOST, f"bash -c 'echo {{}} > {path} && rm {path}'")
        # The watcher handles each event 0.1 s after it.
        time.sleep(2)

        assert not any(c["id"] == "C0009" for c in vpnctl_json("config list"))
        after = vpnctl_json("events --event CONFIG_NOT_LOADED --since 1h C0009")
        assert after == before

    def test_delete_tenant_with_broken_file(self) -> None:
        """A tenant whose active file is broken is deleted like any other."""
        conftest.write_file(HOST, TENANT_FILE, "{")
        conftest.wait_until(
            lambda: listed("C0002")["error"],
            timeout=APPLY_TIMEOUT,
            message="the broken file to be reported",
        )

        vpnctl("config delete C0002")
        assert vpnctl("config commit C0002") == "Committed.\n"
        conftest.wait_until(
            tenant_removed,
            timeout=APPLY_TIMEOUT,
            message="tenant C0002 to be removed",
        )
        assert "C0002" not in [c["id"] for c in vpnctl_json("config list")]

    def test_config_tenant_lifecycle(self) -> None:
        """A tenant is created, changed and deleted with vpnctl."""
        try:
            # A new tenant starts empty; \x20 is a space.
            conftest.run_cmd_shell(
                HOST,
                f"env EDITOR='sed -i s|name:.*|name:\\x20Created|' "
                f"{VPNCTL} config edit C0003",
            )
            vpnctl("config commit C0003")
            conftest.wait_until(
                lambda: "C0003" in tenant_ids(),
                timeout=APPLY_TIMEOUT,
                message="tenant C0003 to be created",
            )
            assert vpnctl_json("tenants show C0003")["name"] == "Created"

            vpnctl("config set C0003 name Changed")
            vpnctl("config commit C0003")
            conftest.wait_until(
                lambda: vpnctl_json("tenants show C0003")["name"] == "Changed",
                timeout=APPLY_TIMEOUT,
                message="the name to change",
            )

            vpnctl("config delete C0003")
            vpnctl("config commit C0003")
            conftest.wait_until(
                lambda: "C0003" not in tenant_ids(),
                timeout=APPLY_TIMEOUT,
                message="tenant C0003 to be removed",
            )
            assert "C0003" not in [c["id"] for c in vpnctl_json("config list")]
        finally:
            conftest.run_cmd(
                HOST,
                f"rm -rf {TENANT_FILE.replace('C0002', 'C0003')} "
                f"{CANDIDATE_FILE.replace('C0002', 'C0003')} "
                f"{HISTORY_DIR.replace('C0002', 'C0003')}",
            )

    def test_config_add_tenant(self) -> None:
        """A tenant is added with its first connection, without a name.

        set needs a tenant that exists.
        """
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl("config set C0003 name Set")
        assert "add the tenant first" in err.value.stderr
        try:
            # \x20 is a space.
            vpnctl_editor(
                "add C0003-00-0 IPSEC",
                r"s|remote_addrs:.*|remote_addrs:\x20[192.0.2.97]|",
                r"s|initiation:.*|initiation:\x20NONE|",
            )
            with pytest.raises(subprocess.CalledProcessError) as err:
                vpnctl("config add C0003")
            assert "has configuration already" in err.value.stderr

            vpnctl("config commit C0003")
            conftest.wait_until(
                lambda: "C0003" in tenant_ids() and "C0003-00-0" in connections(),
                timeout=APPLY_TIMEOUT,
                message="tenant C0003 and its connection to be created",
            )
            assert vpnctl_json("tenants show C0003")["name"] == ""
        finally:
            conftest.run_cmd(
                HOST,
                f"rm -rf {TENANT_FILE.replace('C0002', 'C0003')} "
                f"{CANDIDATE_FILE.replace('C0002', 'C0003')} "
                f"{HISTORY_DIR.replace('C0002', 'C0003')}",
            )
            conftest.wait_until(
                lambda: "C0003" not in tenant_ids(),
                timeout=APPLY_TIMEOUT,
                message="tenant C0003 to be removed",
            )

    def test_config_add_connection(self) -> None:
        """A connection added from a template brings its network instance.

        Deleting the connection keeps the network instance; deleting that removes it.
        """
        ni = "C0002-01"
        vpnctl_editor(
            f"add {ni}-0 IPSEC",
            r"s|remote_addrs:.*|remote_addrs:\x20[192.0.2.98]|",
            r"s|initiation:.*|initiation:\x20NONE|",
            r"/^routes:/,/^probes:/s|^\x20\x20ipv4:.*|\x20\x20ipv4:\x20[{to:\x2010.205.0.0/24}]|",
        )
        vpnctl("config commit C0002")
        conftest.wait_until(
            lambda: (
                ni in netns_list()
                and "xfrm0" in links(ni)
                and "10.205.0.0/24" in route_destinations(ni)
                and f"{ni}-0" in connections()
            ),
            timeout=APPLY_TIMEOUT,
            message=f"{ni}-0 to be applied",
        )

        vpnctl(f"config delete {ni}-0")
        vpnctl("config commit C0002")
        conftest.wait_until(
            lambda: "xfrm0" not in links(ni) and f"{ni}-0" not in connections(),
            timeout=APPLY_TIMEOUT,
            message=f"{ni}-0 to be removed",
        )
        assert ni in netns_list()

        vpnctl(f"config delete {ni}")
        vpnctl("config commit C0002")
        conftest.wait_until(
            lambda: ni not in netns_list(),
            timeout=APPLY_TIMEOUT,
            message=f"{ni} to be removed",
        )
        assert connection_applied(BASE_CONNECTION)

    def test_config_add_route(self) -> None:
        """A route added from a template is applied on commit."""
        vpnctl_editor(f"add {NI}-0 routes.ipv4", r"s|^to:.*|to:\x2010.206.0.0/24|")
        vpnctl("config commit C0002")
        conftest.wait_until(
            lambda: "10.206.0.0/24" in route_destinations(NI),
            timeout=APPLY_TIMEOUT,
            message="the added route to be applied",
        )
        assert "10.201.0.0/24" in route_destinations(NI)

    def test_config_add_nothing(self) -> None:
        """An unchanged template or a connection that's there adds nothing."""
        output = conftest.run_cmd_shell(
            HOST,
            f"env EDITOR=true {VPNCTL} config add {NI} IPSEC",
        )
        assert output == "No changes: nothing was added.\n"
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl(f"config add {NI}-0 IPSEC")
        assert "exists already" in err.value.stderr
        assert vpnctl("config diff C0002") == "No changes.\n"

    def test_staged_changes_survive_nptv6_assignment(self) -> None:
        """Assigning NPTv6 prefixes doesn't overwrite staged changes.

        vpnc writes assigned prefixes back to the configuration files.
        """
        addresses = ("10.200.0.1/30", "fdcc:200::1/64")
        write_tenant([ipsec_connection(0, addresses, ROUTES_4, [])])
        conftest.wait_until(
            lambda: not nptv6_mappings(NI),
            timeout=APPLY_TIMEOUT,
            message="the IPv6 route to be removed",
        )
        vpnctl("config set C0002 name Staged")

        # Applied directly; vpnc assigns the route a prefix and writes it back.
        write_tenant([ipsec_connection(0, addresses, ROUTES_4, ["fdcc:203::/48"])])
        conftest.wait_until(
            lambda: any(remote == "fdcc:203::/48" for _, remote in nptv6_mappings(NI)),
            timeout=APPLY_TIMEOUT,
            message="the NPTv6 prefix to be assigned",
        )

        assert vpnctl("config show C0002 name --candidate") == "Staged\n"

    def test_config_history_and_restore(self) -> None:
        """A commit keeps the replaced configuration; restoring it brings it back."""
        set_route("10.209.0.0/24")
        assert vpnctl("config commit C0002") == "Committed.\n"
        wait_for_route("10.209.0.0/24")

        history = vpnctl_json("config history C0002")
        assert [(h["revision"], h["exists"]) for h in history] == [(1, True)]
        revision = vpnctl_json("config history C0002 1")
        assert revision["network_instances"][NI_KEY]["connections"]["0"]["routes"][
            "ipv4"
        ] == [{"to": "10.201.0.0/24", "via": None}]

        output = vpnctl("config restore C0002 1")
        assert any(
            line.startswith("+") and "to: 10.201.0.0/24" in line
            for line in output.splitlines()
        )
        vpnctl("config commit C0002")
        wait_for_route("10.201.0.0/24")
        assert len(vpnctl_json("config history C0002")) == 2  # noqa: PLR2004

    def test_config_diff_of_revisions(self) -> None:
        """Any two of active, candidate and the history are compared."""
        psk_path = f"network_instances.{NI_KEY}.connections.0.config.psk"
        psk = "k" * 40
        set_route("10.209.0.0/24")
        vpnctl("config commit C0002")
        vpnctl(f"config set C0002 {psk_path} {psk}")
        vpnctl("config commit C0002")
        # Revision 2 has the first route, 1 the second, active the new PSK too.
        set_route("10.210.0.0/24")

        def changes(revisions: str) -> list[str]:
            """Return the changed lines: their sign and text."""
            diff = vpnctl(f"config diff C0002 {revisions}")
            assert psk not in diff
            return [
                f"{line[0]}{line[1:].strip(' -')}"
                for line in diff.splitlines()
                if line[:1] in "+-" and line[:3] not in ("+++", "---")
            ]

        staged = ["-to: 10.209.0.0/24", "+to: 10.210.0.0/24"]
        assert changes("") == staged
        assert changes("active candidate") == staged
        assert changes("2 1") == ["-to: 10.201.0.0/24", "+to: 10.209.0.0/24"]
        # The same command by its other name.
        assert vpnctl("config compare C0002 2 1") == vpnctl("config diff C0002 2 1")
        # A secret that changed says so, without showing.
        (removed, added) = changes("1 active")
        assert removed.startswith("-psk: ")
        assert added.startswith("+psk: ")
        assert "changed" in added
        assert len(changes("2")) == 4  # noqa: PLR2004
        assert vpnctl("config diff C0002 1 1") == "No changes.\n"
        for revisions in ("9 active", "active x"):
            with pytest.raises(subprocess.CalledProcessError):
                vpnctl(f"config diff C0002 {revisions}")
        # Nothing is staged or restored by it.
        assert changes("") == staged
        assert len(vpnctl_json("config history C0002")) == 2  # noqa: PLR2004

        def offered(words: str) -> list[str]:
            """Return what tab completion offers for the next word."""
            command = f"{VPNCTL} __complete {words} ''"
            return conftest.run_cmd_shell(HOST, command).split()

        assert offered("config diff C0002") == ["active", "candidate", "1", "2"]
        assert offered("config diff C0002 2 1") == []
        assert offered("config compare C0002 2") == ["active", "candidate", "1", "2"]
        assert offered("config restore C0002") == ["1", "2"]

    def test_unconfirmed_commit_rolls_back(self) -> None:
        """A commit that isn't confirmed in time is rolled back; it stays staged."""
        set_route("10.209.0.0/24")
        output = vpnctl(f"config commit C0002 --confirm {CONFIRM}s")
        assert "vpnctl config confirm C0002" in output
        staged = {c["id"]: c for c in vpnctl_json("config list")}
        assert staged["C0002"]["confirm_by"] is not None
        wait_for_route("10.209.0.0/24", timeout=CONFIRM)

        wait_for_route("10.201.0.0/24", timeout=CONFIRM + APPLY_TIMEOUT)
        staged = {c["id"]: c for c in vpnctl_json("config list")}
        assert staged["C0002"]["status"] == "MODIFIED"
        assert staged["C0002"]["confirm_by"] is None

    def test_confirmed_commit_stays(self) -> None:
        """A confirmed commit isn't rolled back."""
        set_route("10.209.0.0/24")
        vpnctl(f"config commit C0002 --confirm {CONFIRM}s")
        wait_for_route("10.209.0.0/24", timeout=CONFIRM)
        assert vpnctl("config confirm C0002") == "Confirmed.\n"

        time.sleep(CONFIRM + 5)
        assert "10.209.0.0/24" in route_destinations(NI)
        assert vpnctl("config diff C0002") == "No changes.\n"

    def test_config_commit_all(self) -> None:
        """--all commits and discards the staged changes of every tenant."""
        set_route("10.209.0.0/24")
        assert vpnctl("config commit --all") == "Committed C0002.\n"
        wait_for_route("10.209.0.0/24")

        vpnctl("config set C0002 name Discarded")
        assert vpnctl("config discard --all") == "Discarded the changes of C0002.\n"
        assert vpnctl("config commit --all") == "No changes.\n"

    def test_commit_writes_default_ppk_id(self) -> None:
        """A commit writes the default PPK id, the name and hostname, in the config."""
        pq = f"network_instances.{NI_KEY}.connections.0.config.post_quantum"
        vpnctl(f"config set C0002 {pq}.enabled true")
        conftest.run_cmd_shell(
            HOST,
            f"bash -c 'echo {'ab' * 16} | {VPNCTL} config set C0002 {pq}.ppk.key'",
        )
        assert vpnctl_json(f"config show C0002 {pq}.ppk.id --candidate") is None

        vpnctl("config commit C0002")

        assert vpnctl_json(f"config show C0002 {pq}.ppk.id") == f"{NI}-0-{HOST}"
        assert vpnctl("config diff C0002") == "No changes.\n"

    @pytest.mark.parametrize("secret", ["new secret", "12345"])
    def test_config_set_prompted_secret(self, secret: str) -> None:
        """A prompted value (here on stdin) is taken as text, e.g. a secret."""
        psk = f"network_instances.{NI_KEY}.connections.0.config.psk"
        conftest.run_cmd_shell(
            HOST,
            f"bash -c 'echo \"{secret}\" | {VPNCTL} config set C0002 {psk}'",
        )

        shown = vpnctl_json(f"config show C0002 {psk} --candidate --reveal-secrets")
        assert shown == secret

    @pytest.mark.parametrize(
        ("key", "value"),
        [
            ("psk", "tooshort"),
            ("ike_version", "1"),
            ("ipsec_proposal", "aes256-sha256-modp1024"),
            ("ike_proposal", "aes256-sha1-modp2048"),
            ("ipsec_proposal", "aes256gcm16"),
        ],
    )
    def test_weak_cryptography_needs_allow_weak(self, key: str, value: str) -> None:
        """A short PSK, IKEv1, weak algorithms or no PFS: committed only if allowed."""
        path = f"network_instances.{NI_KEY}.connections.0.config.{key}"
        vpnctl(f"config set C0002 {path} {value}")

        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl("config commit C0002")
        assert f"{NI}-0" in err.value.stderr
        assert "--allow-weak" in err.value.stderr
        assert vpnctl_json(f"config show C0002 {path} --reveal-secrets") != value

        assert f"Weak cryptography: {NI}-0" in vpnctl(
            "config commit C0002 --allow-weak"
        )
        assert str(vpnctl_json(f"config show C0002 {path} --reveal-secrets")) == value
        # What it has stays, without asking again.
        vpnctl("config set C0002 name Renamed")
        assert vpnctl("config commit C0002") == "Committed.\n"

    @pytest.mark.parametrize(
        ("key", "value", "reason"),
        [
            (
                "ike_proposal",
                "aes257-sha256-ecp384",
                "algorithm 'aes257' isn't known (did you mean aes256",
            ),
            ("ike_proposal", "aes256-sha256", "an IKE proposal needs a key exchange"),
            ("ipsec_proposal", "sha256-ecp384", "a proposal needs an encryption"),
            # The lab's charon has no Serpent (strongSwan's serpent plugin).
            ("ipsec_proposal", "serpent256-sha256", "charon doesn't have serpent256"),
        ],
    )
    def test_proposal_refused_when_staged(
        self,
        key: str,
        value: str,
        reason: str,
    ) -> None:
        """A proposal charon would refuse, or can't use, isn't staged."""
        path = f"network_instances.{NI_KEY}.connections.0.config.{key}"
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl(f"config set C0002 {path} {value}")

        assert f"{NI}-0: {key} {value}: {reason}" in err.value.stderr
        assert vpnctl("config diff C0002") == "No changes.\n"

    def test_generated_psk_is_committed(self) -> None:
        """A generated PSK is committed as it is."""
        path = f"network_instances.{NI_KEY}.connections.0.config.psk"
        psk = vpnctl("generate psk text").strip()

        vpnctl(f"config set C0002 {path} {psk}")
        assert vpnctl("config commit C0002") == "Committed.\n"
        assert vpnctl_json(f"config show C0002 {path} --reveal-secrets") == psk

    def test_unset_psk_generated(self) -> None:
        """A commit generates a PSK that isn't set, and says so."""
        path = f"network_instances.{NI_KEY}.connections.0.config.psk"
        vpnctl(f"config delete C0002 {path}")

        assert f"Generated {NI}-0 psk" in vpnctl("config commit C0002")
        psk = vpnctl_json(f"config show C0002 {path} --reveal-secrets")
        assert re.fullmatch(r"[A-Za-z0-9]{64}", psk)
        assert vpnctl("config diff C0002") == "No changes.\n"

    def test_unset_wireguard_keys_generated(self) -> None:
        """A commit generates a WireGuard connection's private key and PPK."""
        path = f"network_instances.{NI_KEY}.connections.1"
        connection = {
            "interface": {"ipv4": ["10.200.0.9/30"], "ipv6": ["fdcc:200:0:3::1/64"]},
            "routes": {"ipv4": [], "ipv6": []},
            "config": {
                "type": "wireguard",
                "remote_addrs": ["192.0.2.99"],
                "local_port": 51830,
                "public_key": "CwrBqabA9BrZMF6n6+H3d+lOfvorO6QrjZEX1KBWmk0=",
                "post_quantum": {"enabled": True},
            },
        }
        vpnctl(
            f"config set C0002 {path} {json.dumps(connection, separators=(',', ':'))}"
        )
        try:
            output = vpnctl("config commit C0002")
            assert f"Generated {NI}-1 private_key" in output
            assert f"Generated {NI}-1 post_quantum.ppk" in output
            private = vpnctl_json(
                f"config show C0002 {path}.config.private_key --reveal-secrets",
            )
            public = conftest.run_cmd_shell(
                HOST,
                f"bash -c 'echo {private} | wg pubkey'",
            ).strip()

            def generated_keys_used() -> bool:
                tunnel = vpnctl_json(f"connections show {NI}-1")["tunnel"] or {}
                return tunnel.get("local_identity") == public and tunnel.get("ppk")

            conftest.wait_until(
                generated_keys_used,
                timeout=APPLY_TIMEOUT,
                message="the generated keys to be used",
            )
        finally:
            vpnctl(f"config delete C0002 {path}")
            vpnctl("config commit C0002")


class TestRestartNotice:
    """Service settings that apply after a restart are pointed out."""

    def test_restart_notice(self) -> None:
        """Changing the NAT64 prefix needs a restart; changing it back doesn't."""
        host = "hub01"
        path = "prefix_downlink_nat64"
        original = conftest.run_cmd(host, f"{VPNCTL} config show service {path}")
        try:
            conftest.run_cmd(host, f"{VPNCTL} config set service {path} 64:ff9a::/32")
            output = conftest.run_cmd(host, f"{VPNCTL} config commit service")
            assert f"Restart vpnc to apply {path}" in output
            status = json.loads(conftest.run_cmd(host, f"{VPNCTL} -o json status"))
            assert status["restart_needed"] == [path]
        finally:
            conftest.run_cmd(host, f"{VPNCTL} config set service {path} {original}")
            output = conftest.run_cmd(host, f"{VPNCTL} config commit service")

        assert "Restart" not in output
        conftest.wait_until(
            lambda: (
                json.loads(
                    conftest.run_cmd(host, f"{VPNCTL} -o json ni show C0001-00"),
                )["translations"][0]["local"]
                == "fdcc:0:c:1::/96"
            ),
            timeout=APPLY_TIMEOUT,
            message="the NAT64 translation to be restored",
        )


# Of C0001-01, which mgt00 reaches through hub00 too.
OTHER_DNS_SERVER = "fdcc:0:c:1:1::172.17.31.1"
# Longer than vpncmangle's 30 seconds between writes of its counters.
COUNTERS_TIMEOUT = 45


def dns_answers(
    server: str,
    name: str = DNS_NAME,
    record: str = "AAAA",
    count: int = 1,
) -> int:
    """Return how many of mgt00's queries, sent at once, a DNS server answers."""
    dig = f"dig +short +time=1 +tries=1 {name} {record} @{server}"
    output = conftest.run_cmd_shell(
        "mgt00",
        f"bash -c 'for i in $(seq {count}); do {dig} & done; wait' || true",
    )
    return sum(not line.startswith(";") for line in output.splitlines() if line)


def dns_dropped(reason: str, network_instance: str = DRIFT_NI) -> int:
    """Return the DNS answers of a network instance dropped for a reason."""
    state = vpnctl_json(f"ni show {network_instance}")
    return state["dns_drop_reasons"].get(reason, 0)


@contextlib.contextmanager
def dns_limit(name: str, value: int, default: int) -> Iterator[None]:
    """Give the service a dns limit until the context exits."""
    vpnctl(f"config set service dns.{name} {value}")
    vpnctl("config commit service")
    try:
        yield
    finally:
        vpnctl(f"config set service dns.{name} {default}")
        vpnctl("config commit service")
        conftest.wait_until(
            lambda: dns_answers(DNS_SERVER) == 1,
            timeout=APPLY_TIMEOUT,
            message="DNS answers after the limit is back",
        )


class TestDnsLimits:
    """The service's dns settings limit what a network instance's answers cost."""

    def test_rate_limit(self) -> None:
        """Answers over the rate limit are dropped; other network instances' aren't."""
        queries = 60
        dropped = dns_dropped("RATE_LIMITED")
        assert dns_answers(DNS_SERVER, count=queries) == queries

        # 1 kbyte per second, 2 at once: some 20 answers.
        with dns_limit("rate_limit", 1, 50):
            conftest.wait_until(
                lambda: 0 < dns_answers(DNS_SERVER, count=queries) < queries,
                timeout=APPLY_TIMEOUT,
                message="some answers over the rate limit to be dropped",
            )
            assert dns_answers(OTHER_DNS_SERVER) == 1

        conftest.wait_until(
            lambda: dns_dropped("RATE_LIMITED") > dropped,
            timeout=COUNTERS_TIMEOUT,
            message="the dropped answers to be counted",
        )

    @pytest.mark.parametrize(
        ("limit", "value", "default", "name", "record", "reason"),
        [
            ("max_size", 512, 4096, "big.example.com", "TXT", "OVERSIZED"),
            # An answer and its EDNS record.
            ("max_records", 1, 100, DNS_NAME, "AAAA", "TOO_MANY_RECORDS"),
        ],
    )
    def test_costly_answer_dropped(  # noqa: PLR0913, PLR0917
        self,
        limit: str,
        value: int,
        default: int,
        name: str,
        record: str,
        reason: str,
    ) -> None:
        """An answer over a limit is dropped and counted; a small one isn't."""
        dropped = dns_dropped(reason)
        assert dns_answers(DNS_SERVER, name, record) == 1

        with dns_limit(limit, value, default):
            conftest.wait_until(
                lambda: dns_answers(DNS_SERVER, name, record) == 0,
                timeout=APPLY_TIMEOUT,
                message=f"an answer over {limit} to be dropped",
            )
            if limit == "max_size":
                assert dns_answers(DNS_SERVER, "txt.example.com", "TXT") == 1

        conftest.wait_until(
            lambda: dns_dropped(reason) > dropped,
            timeout=COUNTERS_TIMEOUT,
            message="the dropped answer to be counted",
        )


# hub00's first BGP neighbor (mgt00), mgt00's AS and hub00's address there.
BGP_NEIGHBOR = "fd00:1:2::1"
BGP_PEER = ("mgt00", "4233333333", "fd00:1:2::")
BGP_TIMEOUT = 120


def bgp_established() -> bool:
    """Return whether hub00's BGP session with mgt00 is established."""
    neighbor = vpnctl_json(f"bgp neighbor {BGP_NEIGHBOR}")
    return neighbor["session_state"] == "ESTABLISHED"


def peer_password(password: str | None) -> None:
    """Set or remove the password of hub00's session on mgt00."""
    host, asn, address = BGP_PEER
    no = "" if password else "no "
    conftest.run_cmd_shell(
        host,
        f"vtysh -c 'configure terminal' -c 'router bgp {asn}' "
        f"-c '{no}neighbor {address} password {password or ''}'",
    )


class TestBgpPassword:
    """A BGP session can have a password."""

    def test_bgp_password(self) -> None:
        """A session with a password is only established with it on both sides."""
        path = "bgp.neighbors.0.password"
        assert bgp_established()
        try:
            vpnctl(f"config set service {path} labpassword")
            vpnctl("config commit service")
            conftest.wait_until(
                lambda: not bgp_established(),
                timeout=BGP_TIMEOUT,
                message="the session to go down without the password on mgt00",
            )

            peer_password("labpassword")
            conftest.wait_until(
                bgp_established,
                timeout=BGP_TIMEOUT,
                message="the session to be established with the password",
            )
        finally:
            vpnctl(f"config delete service {path}")
            vpnctl("config commit service")
            peer_password(None)
            conftest.wait_until(
                bgp_established,
                timeout=BGP_TIMEOUT,
                message="the session to be established without a password",
            )


class TestOldConfiguration:
    """Configuration of the previous version is converted."""

    def test_old_file_is_converted(self) -> None:
        """A 0.1.4 file is applied, converted in place and its original kept.

        Backups of versions that aren't converted anymore are deleted.
        """
        backup = "/opt/ncubed/config/vpnc/backup/0.1.4/active/C0002.yaml"
        # Older than the versions converted.
        old_backups = "/opt/ncubed/config/vpnc/backup/0.1.3"
        connection = {k: v for k, v in BASE_CONNECTION.items() if k != "id"}
        connection["config"] = {
            **connection["config"],
            "ike_lifetime": 86400,
            "ipsec_lifetime": 1800,
        }
        old = yaml.safe_dump(
            {
                "version": "0.1.4",
                "id": "C0002",
                "name": "Conversion test",
                "network_instances": {
                    NI_KEY: {"type": "DOWNLINK", "connections": {0: connection}},
                },
            },
        )
        try:
            conftest.run_cmd(HOST, f"mkdir -p {old_backups}/active")
            conftest.write_file(HOST, f"{old_backups}/active/C0002.yaml", old)
            conftest.write_file(HOST, TENANT_FILE, old)
            conftest.wait_until(
                lambda: connection_applied(BASE_CONNECTION),
                timeout=APPLY_TIMEOUT,
                message=f"the 0.1.4 tenant C0002 to be applied on {HOST}",
            )
            new = yaml.safe_load(conftest.run_cmd(HOST, f"cat {TENANT_FILE}"))
            assert new["version"] == "0.1.6"
            network_instance = next(iter(new["network_instances"].values()))
            # vpnc may have written the file again (NPTv6 prefixes).
            assert [int(key) for key in network_instance["connections"]] == [0]
            settings = next(iter(network_instance["connections"].values()))["config"]
            # The lifetimes are rekey times: the IKE one was the default, and is
            # the new one; the other keeps its value.
            assert settings["ike_rekey_time"] == 14400  # noqa: PLR2004
            assert settings["ipsec_rekey_time"] == 1800  # noqa: PLR2004
            assert not {"ike_lifetime", "ipsec_lifetime"} & settings.keys()
            assert conftest.run_cmd(HOST, f"cat {backup}") == old
            backups = conftest.run_cmd(HOST, "ls /opt/ncubed/config/vpnc/backup")
            assert backups.split() == ["0.1.4"]
        finally:
            conftest.run_cmd(HOST, f"rm -rf {TENANT_FILE} {backup} {old_backups}")
            conftest.wait_until(
                tenant_removed,
                timeout=APPLY_TIMEOUT,
                message=f"tenant C0002 to be removed from {HOST}",
            )


def set_route(route: str) -> None:
    """Stage the test connection's IPv4 route."""
    vpnctl(f"config set C0002 {ROUTES_PATH}.ipv4.0.to {route}")


def wait_for_route(route: str, timeout: float = APPLY_TIMEOUT) -> None:
    """Wait until the IPv4 route is the only one applied of the test routes."""
    other = {"10.201.0.0/24", "10.209.0.0/24"} - {route}
    conftest.wait_until(
        lambda: route in route_destinations(NI) and not other & route_destinations(NI),
        timeout=timeout,
        message=f"route {route} to be applied",
    )


ROUTES_PATH = f"network_instances.{NI_KEY}.connections.0.routes"


def tenant_ids() -> list[str]:
    """Return the tenants vpnc runs."""
    return [t["id"] for t in vpnctl_json("tenants list")]


def listed(tenant_id: str) -> dict[str, Any]:
    """Return a tenant's line in vpnctl config list."""
    return next(c for c in vpnctl_json("config list") if c["id"] == tenant_id)


def vpnctl(args: str) -> str:
    """Run vpnctl on the host (no spaces in arguments)."""
    return conftest.run_cmd(HOST, f"{VPNCTL} {args}")


def vpnctl_json(args: str) -> Any:  # noqa: ANN401
    """Run vpnctl on the host with JSON output."""
    return json.loads(conftest.run_cmd(HOST, f"{VPNCTL} -o json {args}"))


def vpnctl_edit(sed_expression: str) -> str:
    """Edit C0002's candidate with sed as the editor (no spaces in the expression)."""
    return vpnctl_editor("edit C0002", sed_expression)


def vpnctl_editor(args: str, *sed_expressions: str) -> str:
    """Run vpnctl config with sed as the editor (no spaces in the expressions)."""
    expressions = " ".join(f"-e {expression}" for expression in sed_expressions)
    return conftest.run_cmd_shell(
        HOST,
        f"env EDITOR='sed -i {expressions}' {VPNCTL} config {args}",
    )


NPTV6_RULE_RE = re.compile(
    r"ip6 daddr (\S+) (?:counter packets \d+ bytes \d+ )?dnat (?:ip6 )?prefix to (\S+)",
)


def nptv6_mappings(netns: str) -> set[tuple[str, str]]:
    """Return the NPTv6 translations of a network instance (prefix, route)."""
    rules = conftest.run_cmd(
        HOST,
        f"ip netns exec {netns} nft list chain inet vpnc prerouting",
    )
    return set(NPTV6_RULE_RE.findall(rules))


def drift_snapshot() -> dict[str, Any]:
    """Return links, global addresses and non-BGP routes of C0001-00 and CORE."""
    snapshot: dict[str, Any] = {}
    for netns in (DRIFT_NI, "CORE"):
        names = links(netns)
        routes: set[tuple[str, str]] = set()
        for family in ("-4", "-6"):
            output = json.loads(
                conftest.run_cmd(HOST, f"ip --json --netns {netns} {family} route"),
            )
            routes |= {
                (r["dst"], r.get("dev", r.get("type", "")))
                for r in output
                if r.get("protocol") not in ("kernel", "bgp")
            }
        snapshot[netns] = {
            "links": names,
            "addresses": {n: addresses(netns, n) for n in names},
            "routes": routes,
        }
    return snapshot


def hub_settled() -> bool:
    """Return whether the lab's connections are up and the SSH tunnel passes traffic."""
    return all(
        c["oper_status"] == "UP"
        for c in vpnctl_json("connections list")
        if c["id"].startswith(("C0001-", "CORE-"))
    ) and conftest.ssh_tunnel_works(HOST)


@pytest.fixture(scope="class")
def drift_baseline() -> dict[str, Any]:
    """Return the state the drift tests start from and return to.

    Taken once, before anything is changed: a snapshot between two tests could
    be of a connection that is still recovering.
    """

    def stable() -> dict[str, Any] | None:
        snapshot = drift_snapshot()
        return snapshot if hub_settled() and drift_snapshot() == snapshot else None

    return conftest.wait_until(
        stable,
        timeout=DRIFT_TIMEOUT,
        message=f"{HOST} to be up before the drift tests",
    )


def assert_drift_corrected(
    tamper: str,
    expected: dict[str, Any],
    recreated: tuple[str, str] | None = None,
) -> None:
    """Run a command that removes something by hand and wait until it's corrected.

    The command fails if there's nothing to remove. Starts and ends in the
    expected state, with the connections up. recreated: a (netns, interface)
    that's back within RECREATE_TIMEOUT.
    """

    def corrected() -> bool:
        return drift_snapshot() == expected and hub_settled()

    conftest.wait_until(
        corrected,
        timeout=DRIFT_TIMEOUT,
        message=f"{HOST} to be as before the drift tests",
    )
    conftest.run_cmd_shell(HOST, tamper)
    if recreated:
        netns, ifname = recreated
        conftest.wait_until(
            lambda: ifname in links(netns),
            timeout=RECREATE_TIMEOUT,
            message=f"{ifname} to be recreated in {netns}",
        )
    conftest.wait_until(
        corrected,
        timeout=DRIFT_TIMEOUT,
        message=f"drift from '{tamper}' to be corrected",
    )


class TestDrift:
    """Manual changes are corrected by the full check."""

    def test_deleted_route(self, drift_baseline: dict[str, Any]) -> None:
        """A deleted route is restored."""
        assert_drift_corrected(
            f"ip --netns {DRIFT_NI} route del 172.16.30.1/32",
            drift_baseline,
        )

    def test_deleted_address(self, drift_baseline: dict[str, Any]) -> None:
        """A deleted interface address is restored."""
        assert_drift_corrected(
            f"ip --netns {DRIFT_NI} address del {DRIFT_ADDRESS} dev xfrm0",
            drift_baseline,
        )

    def test_deleted_interface(self, drift_baseline: dict[str, Any]) -> None:
        """A deleted XFRM interface is recreated with its addresses and routes."""
        assert_drift_corrected(
            f"ip --netns {DRIFT_NI} link del xfrm0",
            drift_baseline,
        )

    def test_xfrm_interface_left_in_external(
        self,
        drift_baseline: dict[str, Any],
    ) -> None:
        """An XFRM interface a failed move left in EXTERNAL doesn't block its own."""
        # It's made in EXTERNAL, then moved; this one has its if_id.
        leftover = "xc0001000"
        assert_drift_corrected(
            f"bash -c 'ip --netns {DRIFT_NI} link del xfrm0 && "
            f"ip --netns EXTERNAL link add {leftover} type xfrm if_id 0xc0001000'",
            drift_baseline,
            recreated=(DRIFT_NI, "xfrm0"),
        )
        assert leftover not in links("EXTERNAL")

    def test_wireguard_interface_left_in_external(
        self,
        drift_baseline: dict[str, Any],
    ) -> None:
        """The same for a WireGuard interface, named after its connection there."""
        leftover = "wg-C0001-01-0"
        assert_drift_corrected(
            f"bash -c 'ip --netns EXTERNAL link add {leftover} type wireguard && "
            "ip --netns C0001-01 link del wg0'",
            drift_baseline,
            recreated=("C0001-01", "wg0"),
        )
        assert leftover not in links("EXTERNAL")

    def test_deleted_core_link(self, drift_baseline: dict[str, Any]) -> None:
        """A deleted link between CORE and a network instance is recreated."""
        assert_drift_corrected(
            f"ip --netns CORE link del {DRIFT_NI}_C",
            drift_baseline,
        )

    def test_removed_wireguard_peer(self) -> None:
        """A WireGuard peer removed by hand is restored."""
        wg = "ip netns exec C0001-01 wg show wg0 peers"
        peer = conftest.run_cmd_shell(HOST, wg).strip()
        assert peer, "No WireGuard peer before the test"
        conftest.run_cmd_shell(
            HOST,
            f"ip netns exec C0001-01 wg set wg0 peer {peer} remove",
        )
        assert not conftest.run_cmd_shell(HOST, wg).strip()
        conftest.wait_until(
            lambda: conftest.run_cmd_shell(HOST, wg).strip() == peer,
            timeout=DRIFT_TIMEOUT,
            message="WireGuard peer to be restored",
        )

    def test_killed_vpncmangle(self) -> None:
        """A killed vpncmangle process is restarted."""
        pgrep = "pgrep -f bin/vpncmangle || true"
        before = conftest.run_cmd_shell(HOST, pgrep).split()
        assert before, "vpncmangle not running"
        conftest.run_cmd_shell(HOST, "pkill -f bin/vpncmangle")
        conftest.wait_until(
            lambda: (
                (pids := conftest.run_cmd_shell(HOST, pgrep).split())
                and not set(pids) & set(before)
            ),
            timeout=DRIFT_TIMEOUT,
            message="vpncmangle to be restarted",
        )
        conftest.wait_until(
            lambda: dns_answer() == DNS_ANSWER,
            timeout=APPLY_TIMEOUT,
            message="DNS answers to be translated again",
        )


# A one-shot DNS server on cli00: it replies with the query's id and the rest
# given (hex). It binds before its address exists (freebind), as named takes any
# new address.
RESPONDER = """
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.IPPROTO_IP, 15, 1)
s.bind((sys.argv[1], 53))
s.settimeout(30)
query, peer = s.recvfrom(512)
s.sendto(query[:2] + bytes.fromhex(sys.argv[2]), peer)
"""
RESPONDER_ADDRESS = "172.16.31.55"
# mgt00 asks it, through hub00's C0001-00, and prints the reply (hex) or none.
CLIENT = """
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(bytes.fromhex(sys.argv[2]), (sys.argv[1], 53))
try:
    print(s.recvfrom(512)[0].hex())
except TimeoutError:
    print("none")
"""
# qr.example.com, A.
QUESTION = (b"\x02qr\x07example\x03com\x00" + b"\x00\x01\x00\x01").hex()
QUERY = f"1234 0100 0001000000000000 {QUESTION}"
# An A record of the question's name (a pointer to it).
A_RECORD = "c00c000100010000003c00040a000001"
# Replies after the id: flags, counts, question and records.
REPLIES = {
    # A query (QR 0) with an address, and one without.
    "query with an address": f"0000 0001000100000000 {QUESTION} {A_RECORD}",
    "query": f"0000 0001000000000000 {QUESTION}",
    # A response with a label over 63 bytes, which a lenient client reads as one,
    # with an A record behind it.
    "long label": f"8180 0001000000000001 {QUESTION} 40{'00' * 65}"
    " 000100010000003c00040a000001",
}


def dns_reply(reply: str) -> str:
    """Return what mgt00 gets (hex, or none) from a DNS server that replies so."""
    container = f"{conftest.CONTAINER_PREFIX}cli00"
    subprocess.run(  # noqa: S603
        ["podman", "exec", "-d", container, "python3", "-c", RESPONDER,  # noqa: S607
         RESPONDER_ADDRESS, reply.replace(" ", "")],
        check=True,
    )  # fmt: skip
    address = f"{RESPONDER_ADDRESS}/32 dev lo"
    time.sleep(1)
    conftest.run_cmd("cli00", f"ip address add {address}")
    try:
        return subprocess.run(  # noqa: S603
            ["podman", "exec", f"{conftest.CONTAINER_PREFIX}mgt00", "python3", "-c",  # noqa: S607
             CLIENT, f"fdcc:0:c:1::{RESPONDER_ADDRESS}", QUERY.replace(" ", "")],
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()  # fmt: skip
    finally:
        conftest.run_cmd("cli00", f"ip address del {address}")


class TestDnsTranslation:
    """DNS answers follow the configuration."""

    @pytest.mark.parametrize(
        ("reply", "reason"),
        [("query with an address", "QUERY_WITH_ADDRESSES"), ("long label", "NOT_DNS")],
    )
    def test_reply_with_untranslated_address_dropped(
        self, reply: str, reason: str
    ) -> None:
        """A reply a client may read an untranslated address from is dropped."""
        dropped = dns_dropped(reason)
        assert dns_reply(REPLIES[reply]) == "none"
        conftest.wait_until(
            lambda: dns_dropped(reason) > dropped,
            timeout=COUNTERS_TIMEOUT,
            message="the dropped reply to be counted",
        )

    def test_query_from_dns_server(self) -> None:
        """A query from port 53 (e.g. of a forwarder) passes as it is."""
        expected = "1234" + REPLIES["query"].replace(" ", "")
        assert dns_reply(REPLIES["query"]) == expected

    def test_follows_nptv6_setting(self) -> None:
        """Without NPTv6 for a route, its addresses are answered untranslated."""
        path = "/opt/ncubed/config/vpnc/active/C0001.yaml"
        # mgt00 is answered through either hub.
        original = {hub: conftest.run_cmd(hub, f"cat {path}") for hub in HUBS}
        # The server is behind the SSH tunnel, which an earlier test may have reset.
        conftest.wait_until(
            lambda: dns_answer() == DNS_ANSWER,
            timeout=DRIFT_TIMEOUT,
            message="the translated DNS answer before the test",
        )
        try:
            for hub, text in original.items():
                tenant = yaml.safe_load(text)
                # YAML reads an unquoted 00 as 0.
                network_instances = {
                    f"{key:02d}" if isinstance(key, int) else key: ni
                    for key, ni in tenant["network_instances"].items()
                }
                connections = network_instances[DRIFT_NI_KEY]["connections"]
                for connection in connections.values():
                    for route in (connection.get("routes") or {}).get("ipv6") or []:
                        if route["to"] == DNS_ROUTE:
                            route.update(nptv6=False, nptv6_prefix=None)
                conftest.write_file(hub, path, yaml.safe_dump(tenant))
            conftest.wait_until(
                lambda: dns_answer() == DNS_ANSWER_WITHOUT_NPTV6,
                timeout=APPLY_TIMEOUT,
                message="the untranslated DNS answer",
            )
        finally:
            for hub, text in original.items():
                conftest.write_file(hub, path, text)
            conftest.wait_until(
                lambda: dns_answer() == DNS_ANSWER,
                timeout=APPLY_TIMEOUT,
                message="the translated DNS answer",
            )


CONFIG_DIR = "/opt/ncubed/config/vpnc"
# Tenants of the WireGuard port tests; B0001 sorts before the others.
PORT_TENANTS = ("B0001", "C0003", "C0004")


def wireguard_tenant(tenant_id: str, port: int, route: str = "10.210.0.0/24") -> str:
    """Return a tenant with one WireGuard connection to a peer that doesn't exist."""
    tenant = {
        "version": "0.1.6",
        "id": tenant_id,
        "name": "WireGuard port test",
        "network_instances": {
            "00": {
                "type": "downlink",
                "connections": {
                    0: {
                        "routes": {"ipv4": [{"to": route}]},
                        "config": {
                            "type": "wireguard",
                            "local_port": port,
                            "remote_addrs": ["192.0.2.99"],
                            "private_key": (
                                "aCIwvWZ7aknX9Lpyk40zEu2HhneHyWSxgl6NVJRU50s="
                            ),
                            "public_key": (
                                "9xdzIRK5ARFePwKZUKZAMwXPddTRtQTlQ00J3aUEeGc="
                            ),
                        },
                    },
                },
            },
        },
    }
    return yaml.safe_dump(tenant)


def stage(tenant_id: str, port: int) -> None:
    """Stage a WireGuard tenant."""
    path = f"{CONFIG_DIR}/candidate/{tenant_id}.yaml"
    conftest.write_file(HOST, path, wireguard_tenant(tenant_id, port))


def listen_port(tenant_id: str) -> int | None:
    """Return the port of a tenant's WireGuard interface (None: no interface)."""
    ni = f"{tenant_id}-00"
    try:
        output = conftest.run_cmd(
            HOST,
            f"ip netns exec {ni} wg show wg0 listen-port",
        )
    except subprocess.CalledProcessError:
        return None
    return int(output)


def wait_for_ports(ports: dict[str, int | None]) -> None:
    """Wait until the tenants' WireGuard interfaces listen on these ports."""
    conftest.wait_until(
        lambda: {tenant_id: listen_port(tenant_id) for tenant_id in ports} == ports,
        timeout=APPLY_TIMEOUT,
        message=f"WireGuard ports {ports}",
    )


@pytest.fixture
def port_tenants() -> Iterator[None]:
    """Remove the tenants of the WireGuard port tests afterwards."""
    yield
    for tenant_id in PORT_TENANTS:
        conftest.run_cmd(
            HOST,
            f"rm -rf {CONFIG_DIR}/active/{tenant_id}.yaml"
            f" {CONFIG_DIR}/candidate/{tenant_id}.yaml"
            f" {CONFIG_DIR}/history/{tenant_id}",
        )
    conftest.wait_until(
        lambda: not {f"{tenant_id}-00" for tenant_id in PORT_TENANTS} & netns_list(),
        timeout=APPLY_TIMEOUT,
        message="the WireGuard port tenants to be removed",
    )


@pytest.mark.usefixtures("port_tenants")
class TestWireGuardPorts:
    """Only one WireGuard connection uses a local port."""

    def test_port_in_use_is_refused(self) -> None:
        """A commit with the port of another tenant's connection is refused."""
        # C0001-01-0 uses the default port.
        stage("C0003", 51820)
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl("config commit C0003")

        assert "WireGuard port 51820 is used by" in err.value.stderr
        assert "C0003" not in tenant_ids()

        stage("C0003", 51900)
        vpnctl("config commit C0003")
        wait_for_ports({"C0003": 51900})

    def test_duplicate_port_in_commit_all_commits_nothing(self) -> None:
        """Two staged tenants with the same port stop the commit of all."""
        stage("C0003", 51900)
        stage("C0004", 51900)
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl("config commit --all")

        assert "WireGuard port 51900 is used by" in err.value.stderr
        time.sleep(5)
        assert not {"C0003", "C0004"} & set(tenant_ids())

    def test_port_moves_between_tenants(self) -> None:
        """A port moves to another tenant, in a commit of all and in two commits."""
        stage("C0003", 51900)
        stage("C0004", 51901)
        vpnctl("config commit --all")
        wait_for_ports({"C0003": 51900, "C0004": 51901})

        stage("C0003", 51902)
        stage("C0004", 51900)
        vpnctl("config commit --all")
        wait_for_ports({"C0003": 51902, "C0004": 51900})

        # Committed right after each other: the first isn't applied yet.
        stage("C0003", 51903)
        stage("C0004", 51902)
        conftest.run_cmd_shell(
            HOST,
            f"bash -c '{VPNCTL} config commit C0003 && {VPNCTL} config commit C0004'",
        )
        wait_for_ports({"C0003": 51903, "C0004": 51902})

    def test_connection_with_the_port_keeps_it(self) -> None:
        """A duplicate added outside vpnctl isn't applied; the port stays in use."""
        stage("C0004", 51900)
        vpnctl("config commit C0004")
        wait_for_ports({"C0004": 51900})

        conftest.write_file(
            HOST,
            f"{CONFIG_DIR}/active/B0001.yaml",
            wireguard_tenant("B0001", 51900),
        )
        conftest.wait_until(
            lambda: listed("B0001")["error"],
            timeout=APPLY_TIMEOUT,
            message="B0001 to be refused",
        )
        assert "WireGuard port 51900 is used by" in listed("B0001")["error"]
        assert "B0001-00" not in netns_list()
        # Changes of the connection that has the port are still applied.
        conftest.write_file(
            HOST,
            f"{CONFIG_DIR}/active/C0004.yaml",
            wireguard_tenant("C0004", 51900, "10.211.0.0/24"),
        )
        conftest.wait_until(
            lambda: "10.211.0.0/24" in route_destinations("C0004-00"),
            timeout=APPLY_TIMEOUT,
            message="the route of C0004 to be applied",
        )
        assert listen_port("C0004") == 51900  # noqa: PLR2004


@pytest.mark.usefixtures("port_tenants")
class TestRefusedConfiguration:
    """Configuration that would let a tenant's traffic go elsewhere is refused."""

    def test_tenant_network_instance_is_a_downlink(self) -> None:
        """A tenant's network instance of another type than DOWNLINK is refused."""
        stage("C0003", 51900)
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl("config set C0003 network_instances.00.type CORE")

        assert "DOWNLINK" in err.value.stderr

    def test_route_that_overlaps_management_is_refused(self) -> None:
        """A commit with a route without NPTv6 inside an uplink's route is refused."""
        stage("C0003", 51900)
        routes = "network_instances.00.connections.0.routes.ipv6"
        # C0001's routes without NPTv6 don't overlap, so they aren't in the way.
        vpnctl(f'config set C0003 {routes} [{{"to":"fd00:5::/64","nptv6":false}}]')
        with pytest.raises(subprocess.CalledProcessError) as err:
            vpnctl("config commit C0003")

        assert "Route fd00:5::/64 of C0003-00-0 overlaps fd00::/16" in err.value.stderr
        assert "C0003" not in tenant_ids()

        vpnctl(f'config set C0003 {routes} [{{"to":"fd00:5::/64"}}]')
        vpnctl("config commit C0003")
        wait_for_ports({"C0003": 51900})
