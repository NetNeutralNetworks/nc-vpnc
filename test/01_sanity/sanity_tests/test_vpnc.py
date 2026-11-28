"""Test that vpnc runs on every node."""

from __future__ import annotations

import json
import subprocess

import pytest

from . import conftest

VPNC_NODES = ["hub00", "hub01", "end00", "end01"]


@pytest.mark.parametrize("host", VPNC_NODES)
def test_vpnc_running_without_restarts(host: str) -> None:
    """Vpnc is running and systemd never had to restart it."""
    show = "systemctl show ncubed-vpnc.service -P"
    assert conftest.run_cmd(host, f"{show} ActiveState").strip() == "active"
    restarts = conftest.run_cmd(host, f"{show} NRestarts").strip()
    assert restarts == "0", f"vpnc on {host} restarted {restarts} times"


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_ssh_is_unprivileged(host: str) -> None:
    """The ssh of an SSH connection isn't root and has no capabilities."""
    users = conftest.run_cmd(host, "ps -C ssh -o user:32=").split()

    assert set(users) == {"vpnc-ssh"}
    assert conftest.capabilities(host, "ssh") == set()


# A connection's configured host key, and running a command as ssh's account.
HOST_KEY = "/opt/ncubed/config/vpnc/host_keys/C0001-00-1"
AS_SSH = "setpriv --reuid vpnc-ssh --regid vpnc-ssh --clear-groups"


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_ssh_cannot_change_host_key(host: str) -> None:
    """The account of ssh reads a connection's host key, but can't change it."""

    def host_key() -> str:
        return conftest.run_cmd(host, f"{AS_SSH} cat {HOST_KEY}")

    before = conftest.wait_until(host_key, timeout=60, message="the host key")
    for command in (f"tee -a {HOST_KEY}", f"rm -f {HOST_KEY}", f"touch {HOST_KEY}.new"):
        with pytest.raises(subprocess.CalledProcessError):
            conftest.run_cmd(host, f"{AS_SSH} {command}")

    assert host_key() == before


# A connection's key: root's, in the configuration directory.
SSH_KEY = "/opt/ncubed/config/vpnc/ssh_keys/C0001-00-1"


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_ssh_cannot_change_its_key(host: str) -> None:
    """The account of ssh reads a connection's key but can't change it; others can't."""
    assert "PRIVATE KEY" in conftest.run_cmd(host, f"{AS_SSH} cat {SSH_KEY}")
    for command in (
        f"{AS_SSH} tee -a {SSH_KEY}",
        f"{AS_SSH} rm -f {SSH_KEY}",
        f"{AS_MANGLE} cat {SSH_KEY}",
    ):
        with pytest.raises(subprocess.CalledProcessError):
            conftest.run_cmd(host, command)


SECRET_DIRS = (
    "/opt/ncubed/config/vpnc/active /opt/ncubed/config/vpnc/history"  # noqa: S105
    " /etc/swanctl/conf.d /etc/wireguard"
)


@pytest.mark.parametrize("host", VPNC_NODES)
def test_secrets_only_for_root(host: str) -> None:
    """Pre-shared and private keys and their directories are root's."""
    entries = conftest.run_cmd_shell(
        host,
        f"find {SECRET_DIRS} -printf '%u %m %y %p\\n'",
    ).splitlines()
    assert entries
    wrong = [
        entry
        for entry in entries
        if entry.split()[:3] not in (["root", "700", "d"], ["root", "600", "f"])
    ]
    assert not wrong

    # charon's user (vpnc-swan) can't replace the directory vpnc writes in.
    owners = conftest.run_cmd_shell(host, "stat -c '%U %a' /etc/swanctl")
    assert owners.split() == ["root", "755"]


# Running a command as FRR's account, and what root runs to start FRR.
AS_FRR = "setpriv --reuid frr --regid frr --init-groups"
FRR_DAEMONS = "/etc/frr/daemons"


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_frr_cannot_change_what_root_runs(host: str) -> None:
    """The account of FRR can't change or replace the files root starts it with."""
    for command in (
        f"tee -a {FRR_DAEMONS}",
        f"rm -f {FRR_DAEMONS}",
        f"touch {FRR_DAEMONS}.conf",
        "rm -f /etc/frr/frr.conf",
    ):
        with pytest.raises(subprocess.CalledProcessError):
            conftest.run_cmd(host, f"{AS_FRR} {command}")


# vpncmangle's counters, in its account's directory, and a file only root reads.
STATS = "/run/vpncmangle/stats.json"
ROOT_ONLY = "/run/vpnc/counters.json"
AS_MANGLE = "setpriv --reuid vpnc-mangle --regid vpnc-mangle --clear-groups"


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_status_follows_no_link_as_counters(host: str) -> None:
    """Status doesn't show another file's content as vpncmangle's counters."""
    conftest.write_file(host, ROOT_ONLY, '{"translated": 424242}')
    # The counters are kept: vpncmangle only writes them every 30 seconds.
    link = f"cp -p {STATS} {STATS}.kept && {AS_MANGLE} ln -sf {ROOT_ONLY} {STATS}"
    clean = (
        f"rm -f {ROOT_ONLY}; [ ! -L {STATS} ] || mv -f {STATS}.kept {STATS}; "
        f"rm -f {STATS}.kept"
    )
    try:
        # Right away: vpncmangle replaces the link with its counters.
        status = conftest.run_cmd_shell(
            host,
            f"bash -c '{link} && vpnctl -o json status'",
        )
    finally:
        conftest.run_cmd_shell(host, f"bash -c '{clean}'")

    assert json.loads(status)["vpncmangle"]["answers_translated"] != 424242  # noqa: PLR2004


# As root under vpnc's profile.
CONFINED = "aa-exec -p ncubed-vpnc --"


@pytest.mark.parametrize("host", VPNC_NODES)
def test_vpnc_cannot_answer_account_lookups(host: str) -> None:
    """Vpnc can't add a socket where systemd answers the host's account lookups."""
    with pytest.raises(subprocess.CalledProcessError):
        conftest.run_cmd(host, f"{CONFINED} touch /run/systemd/userdb/io.systemd.Test")
    # What its profile allows does work this way.
    conftest.run_cmd(host, f"{CONFINED} cat /etc/passwd")


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_vpnc_cannot_write_for_ssh(host: str) -> None:
    """Vpnc and its ssh can't write in the directory of ssh's account."""
    with pytest.raises(subprocess.CalledProcessError):
        conftest.run_cmd(host, f"{CONFINED} touch /var/lib/vpnc-ssh/.ssh/config")


@pytest.mark.parametrize("host", ["hub00", "hub01"])
@pytest.mark.parametrize("process", ["zebra", "mgmtd", "ssh"])
def test_own_profile_on_top_of_vpnc(host: str, process: str) -> None:
    """Zebra, mgmtd and ssh are confined by a profile of their own and by vpnc's."""
    labels = conftest.run_cmd(host, f"ps -C {process} -o label=").splitlines()

    assert {label.strip() for label in labels} == {
        f"ncubed-vpnc//&ncubed-vpnc-{process} (enforce)",
    }


@pytest.mark.parametrize("host", ["hub00", "hub01"])
def test_frr_only_in_its_namespaces(host: str) -> None:
    """FRR is in the namespaces it routes in, not in a tenant's."""
    vrfs = conftest.run_cmd_vtysh(host, "show vrf")
    namespaces = {line.split()[1] for line in vrfs.splitlines()[1:] if line.strip()}

    assert namespaces == {"CORE", "EXTERNAL"}
