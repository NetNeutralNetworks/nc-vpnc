"""Helpers shared by the lab test suites.

Run commands in the containerlab containers and wait for the lab to reach a state.
"""

from __future__ import annotations

import contextlib
import ipaddress
import itertools
import json
import os
import re
import subprocess
import time
from typing import TYPE_CHECKING, TypeVar

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

T = TypeVar("T")

# The lab the tests run in: vpnc (the base lab) or vpnc-fuzz.
LAB = os.environ.get("VPNC_LAB", "vpnc")
CONTAINER_PREFIX = f"clab-{LAB}-"

# Server of the hubs' SSH tunnels.
SSH_SERVER = "cli00"
# Behind the SSH server; C0001-00 routes it via the SSH tunnel.
SSH_TUNNEL_TARGET = "172.16.31.1/22"
SSH_REJECT_NEW = (
    "INPUT -i eth1 -p tcp --dport 22 -m conntrack --ctstate NEW"
    " -j REJECT --reject-with tcp-reset"
)

# Polls the nodes with SNMP over the management network, like a monitoring system.
SNMP_POLLER = "mgt00"
SNMP_IF_NAME = "1.3.6.1.2.1.31.1.1.1.1"
SNMP_ROUTE_TYPE = "1.3.6.1.2.1.10.166.11.1.4.1.1.8"


def run_cmd(host: str, command: str) -> str:
    """Run a command in the container and return its output.

    The command is split on whitespace; use run_cmd_shell for quoting, pipes, etc.
    """
    cmd = ["podman", "exec", f"{CONTAINER_PREFIX}{host}"]
    cmd.extend(command.split())

    return subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def run_cmd_shell(host: str, command: str) -> str:
    """Run a shell command line in the container and return its output.

    The host shell interprets the command line, so pipes and redirects run on the
    host; wrap them in "bash -c '...'" to run them in the container.
    """
    cmd = f"podman exec {CONTAINER_PREFIX}{host} {command}"

    return subprocess.run(  # noqa: S602
        cmd,
        capture_output=True,
        text=True,
        check=True,
        shell=True,
    ).stdout


def capabilities(host: str, process: str) -> set[str]:
    """Return the capabilities a process holds (the oldest of that name)."""
    pid = run_cmd(host, f"pgrep -o -x {process}").strip()
    status = run_cmd(host, f"cat /proc/{pid}/status")
    mask = re.search(r"^CapPrm:\s*(\S+)", status, re.MULTILINE).group(1)
    names = run_cmd(host, f"capsh --decode={mask}").strip().partition("=")[2]
    return set(filter(None, names.split(",")))


def write_file(host: str, path: str, content: str) -> None:
    """Write a file in the container."""
    subprocess.run(  # noqa: S603
        ["podman", "exec", "-i", f"{CONTAINER_PREFIX}{host}", "tee", path],  # noqa: S607
        input=content,
        capture_output=True,
        text=True,
        check=True,
    )


def run_cmd_vtysh(host: str, command: str) -> str:
    """Run a vtysh command in the container and return its output."""
    cmd = ["podman", "exec", f"{CONTAINER_PREFIX}{host}", "vtysh", "-c", command]

    return subprocess.run(  # noqa: S603
        cmd,
        capture_output=True,
        text=True,
        check=True,
    ).stdout


def bgp_paths(router: str, prefix: str) -> dict[str, tuple[int, int | None]]:
    """Return a router's BGP paths to a prefix: per neighbor, AS path length and MED."""
    output = json.loads(run_cmd_vtysh(router, f"show bgp ipv6 unicast {prefix} json"))
    return {
        path["peer"]["hostname"]: (path["aspath"]["length"], path.get("metric"))
        for path in output.get("paths", [])
    }


def wait_until(
    func: Callable[[], T],
    timeout: float,
    interval: float = 1,
    message: str = "condition",
) -> T:
    """Poll func until it returns a truthy value and return that value.

    Exceptions raised by func count as "not yet". Raises TimeoutError with the last
    result or exception after timeout seconds.
    """
    deadline = time.monotonic() + timeout
    last: object = None
    while True:
        try:
            if result := func():
                return result
            last = result
        except Exception as exc:  # noqa: BLE001
            last = exc
        if time.monotonic() >= deadline:
            msg = f"Timed out after {timeout}s waiting for {message}. Last: {last!r}"
            raise TimeoutError(msg)
        time.sleep(interval)


def _key_exchange(algorithms: str) -> str:
    """Return the key exchanges of an SA's algorithms, e.g. ECP_384/KE1_ML_KEM_768.

    Without the encryption, integrity and PRF algorithms; /PPK if one was used.
    """
    skip = ("AES_", "CHACHA20", "HMAC_", "PRF_", "ESN", "NO_EXT_SEQ")
    return "/".join(p for p in algorithms.split("/") if not p.startswith(skip))


def key_exchanges(host: str) -> dict[str, dict[str, set[str]]]:
    """Return per connection the key exchanges of its established SAs.

    {"ike": ..., "child": ...}; a child SA has none ("") until it's rekeyed.
    """
    output = run_cmd_shell(host, "swanctl --list-sas 2>/dev/null")
    result: dict[str, dict[str, set[str]]] = {}
    name = ""
    established = False
    for line in output.splitlines():
        if line[:1].isalnum():
            name = line.split(":")[0]
            established = ", ESTABLISHED, " in line
            continue
        if not established:
            continue
        sas = result.setdefault(name, {"ike": set(), "child": set()})
        if "PRF_" in line and "'" not in line:
            sas["ike"].add(_key_exchange(line.strip()))
        elif ", INSTALLED, " in line and "ESP:" in line:
            sas["child"].add(_key_exchange(line.split("ESP:")[1].strip()))
    return result


def ssh_tunnel_works(host: str) -> bool:
    """Return whether a TCP connection through the hub's SSH tunnel succeeds."""
    try:
        run_cmd_shell(
            host,
            f"ip netns exec C0001-00 timeout 2 bash -c '</dev/tcp/{SSH_TUNNEL_TARGET}'",
        )
    except subprocess.CalledProcessError:
        return False
    return True


def close_ssh_sessions() -> None:
    """Close all SSH sessions on the SSH server, as a server restart would."""
    # OpenSSH 10 names session processes "sshd-session", older ones "sshd".
    closed = run_cmd_shell(
        SSH_SERVER,
        "pkill -c -f '^sshd(-session)?: vpnc' || true",
    ).strip()
    assert closed not in ("", "0"), "No SSH sessions to close"


@contextlib.contextmanager
def ssh_server_down() -> Iterator[None]:
    """Close the SSH sessions and reject new ones until the context exits."""
    run_cmd_shell(SSH_SERVER, f"iptables -I {SSH_REJECT_NEW}")
    try:
        close_ssh_sessions()
        yield
    finally:
        run_cmd_shell(SSH_SERVER, f"iptables -D {SSH_REJECT_NEW}")


@contextlib.contextmanager
def route(host: str, route: str, netns: str = "") -> Iterator[None]:
    """Give a lab node a route (as for "ip route") until the context exits."""
    ip = f"{netns}ip route"
    run_cmd(host, f"{ip} add {route}")
    try:
        yield
    finally:
        run_cmd(host, f"{ip} del {route}")


_nft_tables = itertools.count()


@contextlib.contextmanager
def nft_drop(host: str, netns: str, *matches: str) -> Iterator[None]:
    """Drop incoming packets matching nft expressions in a network namespace.

    Uses its own nftables table, which vpnc's iptables management leaves alone.
    """
    table = f"vpnc_test_{next(_nft_tables)}"
    nft = f"ip netns exec {netns} nft"
    rules = "; ".join(f"add rule inet {table} input {m} drop" for m in matches)
    run_cmd_shell(
        host,
        f"{nft} 'add table inet {table}; add chain inet {table} input"
        f" {{ type filter hook input priority -10; }}; {rules}'",
    )
    try:
        yield
    finally:
        run_cmd_shell(host, f"{nft} delete table inet {table} || true")


# Sends an IKEv2 IKE_SA_INIT with a proposal vpnc doesn't use (AES-CBC, a PRF:
# SHA-256 by default, ECP-256) from an ephemeral port. charon answers it with
# NO_PROPOSAL_CHOSEN.
IKE_PROBE = """\
import os, socket, struct, sys


def payload(next_type, body):
    return struct.pack("!BBH", next_type, 0, 4 + len(body)) + body


def transform(last, kind, transform_id, attributes=b""):
    more, length = (0 if last else 3), 8 + len(attributes)
    return struct.pack("!BBHBBH", more, 0, length, kind, 0, transform_id) + attributes


transforms = (
    transform(False, 1, 12, struct.pack("!HH", 0x800E, 128))
    + transform(False, 2, int(sys.argv[2]))
    + transform(False, 3, 12)
    + transform(True, 4, 19)
)
proposal = struct.pack("!BBHBBBB", 0, 0, 8 + len(transforms), 1, 1, 0, 4)
# SA, KE (ECP-256) and nonce.
body = (
    payload(34, proposal + transforms)
    + payload(40, struct.pack("!HH", 19, 0) + os.urandom(64))
    + payload(0, os.urandom(32))
)
# Initiator SPI, responder SPI 0, IKEv2, IKE_SA_INIT request, message id 0.
header = os.urandom(8) + bytes(8)
header += struct.pack("!BBBBII", 33, 0x20, 34, 0x08, 0, 28 + len(body))
address = sys.argv[1]
family = socket.AF_INET6 if ":" in address else socket.AF_INET
with socket.socket(family, socket.SOCK_DGRAM) as sock:
    sock.settimeout(3)
    sock.sendto(header + body, (address, 500))
    try:
        sock.recv(65535)
    except TimeoutError:
        print("dropped")
    else:
        print("answered")
"""


def ike_answered(host: str, netns: str, address: str, prf: int = 5) -> bool:
    """Return whether IKE to address, from a network namespace of host, is answered.

    charon answers any IKE_SA_INIT it receives, so no answer means it was dropped.
    """
    path = "/tmp/ike_probe.py"  # noqa: S108
    write_file(host, path, IKE_PROBE)
    output = run_cmd(host, f"ip netns exec {netns} python3 {path} {address} {prf}")
    return output.strip() == "answered"


# Sends an ICMP echo request for every ICMP id Jool (NAT64) maps to, from a
# source address to an address, and counts the echo replies from it.
ECHO_SWEEP = """\
import socket, struct, sys, time


def checksum(data):
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


source, address = sys.argv[1:3]
sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
sock.bind((source, 0))
for ident in range(61001, 65536):
    header = struct.pack("!BBHHH", 8, 0, 0, ident, 1)
    sock.sendto(struct.pack("!BBHHH", 8, 0, checksum(header), ident, 1), (address, 0))
    if not ident % 100:
        time.sleep(0.01)
sock.settimeout(0.2)
replies = 0
deadline = time.monotonic() + 2
while time.monotonic() < deadline:
    try:
        data, peer = sock.recvfrom(1500)
    except TimeoutError:
        continue
    if peer[0] == address:
        replies += data[(data[0] & 0x0F) * 4] == 0
print(replies)
"""


def echo_sweep(host: str, source: str, address: str) -> int:
    """Ping every NAT64 ICMP mapping of address from a lab node's source address.

    A mapping exists while a host behind the NAT64 pings through it. Returns the
    number of echo replies.
    """
    path = "/tmp/echo_sweep.py"  # noqa: S108
    write_file(host, path, ECHO_SWEEP)
    return int(run_cmd(host, f"python3 {path} {source} {address}"))


@contextlib.contextmanager
def captured(host: str, pcap_filter: str) -> Iterator[list[str]]:
    """Capture packets on a lab node's interfaces; the list gets tcpdump's lines."""
    pcap = "/tmp/captured.pcap"  # noqa: S108
    run_cmd(host, f"rm -f {pcap}")
    run_cmd_shell(
        host,
        f"bash -c 'tcpdump -n -i any -U -w {pcap} {pcap_filter} > /dev/null 2>&1 &"
        " echo $! > /tmp/captured.pid'",
    )
    lines: list[str] = []
    try:
        wait_until(lambda: run_cmd(host, f"test -s {pcap}") == "", timeout=10)
        yield lines
    finally:
        run_cmd_shell(
            host,
            "bash -c 'pid=$(cat /tmp/captured.pid); kill -INT $pid;"
            " while kill -0 $pid 2> /dev/null; do sleep 0.1; done'",
        )
    lines.extend(run_cmd(host, f"tcpdump -n -r {pcap}").splitlines())


# Sends a router advertisement that makes the sender the default router for 5
# seconds: type, code, checksum (the kernel's), hop limit, flags, lifetime, timers.
ROUTER_ADVERTISEMENT = """\
import socket, struct, sys

sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255)
advertisement = struct.pack("!BBHBBHII", 134, 0, 0, 64, 0, 5, 0, 0)
sock.sendto(advertisement, ("ff02::1", 0, 0, socket.if_nametoindex(sys.argv[1])))
"""


def advertise_router(host: str, netns: str, ifname: str) -> None:
    """Send a router advertisement from a network namespace of host."""
    path = "/tmp/router_advertisement.py"  # noqa: S108
    write_file(host, path, ROUTER_ADVERTISEMENT)
    run_cmd(host, f"ip netns exec {netns} python3 {path} {ifname}")


# Sends an ICMPv6 packet too big about an ESP packet (SPI) from source to
# destination, to source: as a router between them would.
PACKET_TOO_BIG = """\
import socket, struct, sys

source, destination, spi, mtu = sys.argv[1:5]
esp = struct.pack("!II", int(spi, 16), 1) + bytes(32)
quoted = struct.pack("!IHBB", 6 << 28, len(esp), 50, 63)
quoted += socket.inet_pton(socket.AF_INET6, source)
quoted += socket.inet_pton(socket.AF_INET6, destination)
sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
sock.sendto(struct.pack("!BBHI", 2, 0, 0, int(mtu)) + quoted + esp, (source, 0))
"""


def packet_too_big(  # noqa: PLR0913, PLR0917
    host: str,
    netns: str,
    source: str,
    destination: str,
    spi: str,
    mtu: int,
) -> None:
    """Tell source, from a network namespace of host, its ESP packet was too big."""
    path = "/tmp/packet_too_big.py"  # noqa: S108
    write_file(host, path, PACKET_TOO_BIG)
    run_cmd(
        host,
        f"ip netns exec {netns} python3 {path} {source} {destination} {spi} {mtu}",
    )


def snmp_walk(host: str, oid: str) -> dict[tuple[int, ...], str]:
    """Walk a column of a node with SNMP and return its values by index."""
    output = run_cmd(
        SNMP_POLLER,
        f"snmpbulkwalk -v2c -c public -Oqn udp6:{host} {oid}",
    )
    values = {}
    for line in output.splitlines():
        name, _, value = line.partition(" ")
        if name.startswith(f".{oid}."):
            index = name.removeprefix(f".{oid}.").split(".")
            values[tuple(int(number) for number in index)] = value.strip('"')
    return values


def snmp_interfaces(host: str) -> dict[str, tuple[int, ...]]:
    """Return the SNMP index of every interface of a node by its name."""
    return {name: index for index, name in snmp_walk(host, SNMP_IF_NAME).items()}


def snmp_route(index: tuple[int, ...]) -> tuple[str, str, str | None]:
    """Return the network instance, destination and next hop of a route's index."""
    numbers = list(index)

    def take() -> bytes:
        length = numbers.pop(0)
        value = bytes(numbers[:length])
        del numbers[:length]
        return value

    name = take().decode()
    del numbers[:1]
    address = ipaddress.ip_address(take())
    prefix_length = numbers.pop(0)
    take()
    del numbers[:1]
    # Without a gateway the zero address.
    gateway = ipaddress.ip_address(take())
    return (name, f"{address}/{prefix_length}", str(gateway) if int(gateway) else None)


def snmp_routes(host: str) -> set[tuple[str, str, str | None]]:
    """Return the routes of a node's network instances as SNMP has them."""
    return {snmp_route(index) for index in snmp_walk(host, SNMP_ROUTE_TYPE)}
