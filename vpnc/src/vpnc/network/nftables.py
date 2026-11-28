"""nftables in a namespace, through the nft program.

Not libnftables: it waits on its netlink socket with select(), and glibc aborts
the process when that socket's file descriptor is 1024 or higher, which vpnc
reaches with about 200 network instances. nft starts with only a few open.

vpnc keeps its rules in its own table (TABLE) per namespace and replaces it in
one transaction, so there's no moment without rules.
"""

from __future__ import annotations

import json
import logging
import subprocess
from typing import Any

from vpnc.network import namespace

logger = logging.getLogger("vpnc")

FAMILY = "inet"
NAME = "vpnc"
TABLE = f"{FAMILY} {NAME}"
# The tables of iptables-nft: vpnc has no rules there, and drops them.
IPTABLES_TABLES = ("ip filter", "ip6 filter", "ip nat", "ip6 nat")

NFT = "/usr/sbin/nft"
TIMEOUT = 30


class NftablesError(Exception):
    """An nftables command failed."""


def _run(commands: str, *, json_output: bool) -> str:
    """Run nft commands in the calling thread's namespace."""
    # With -j, nft also reads JSON from a file, so JSON listings go as arguments.
    args = [NFT, "-j", *commands.split()] if json_output else [NFT, "-f", "-"]
    proc = subprocess.run(  # noqa: S603
        args,
        input=None if json_output else commands.encode(),
        capture_output=True,
        timeout=TIMEOUT,
        check=False,
    )
    if proc.returncode:
        error = proc.stderr.decode(errors="replace").strip()
        raise NftablesError(error or f"nft failed ({proc.returncode})")
    return proc.stdout.decode(errors="replace")


def run(netns: str, commands: str, *, json_output: bool = False) -> str:
    """Run nft commands (as in an nft -f file) in a namespace."""
    return namespace.call(netns, lambda: _run(commands, json_output=json_output))


def _comparable(value: Any) -> Any:  # noqa: ANN401
    """Return a JSON listing without handles and counter values, which change."""
    if isinstance(value, dict):
        return {
            k: {} if k == "counter" else _comparable(v)
            for k, v in value.items()
            if k != "handle"
        }
    if isinstance(value, list):
        return [_comparable(v) for v in value]
    return value


def _in_table(item: dict[str, Any]) -> bool:
    """Return whether a JSON listing item is (in) vpnc's table."""
    kind, value = next(iter(item.items()))
    if kind == "metainfo":
        return False
    if kind == "table":
        return value["family"] == FAMILY and value["name"] == NAME
    return value.get("family") == FAMILY and value.get("table") == NAME


def ruleset(netns: str) -> dict[str, Any]:
    """Return vpnc's table and which iptables tables exist, comparable as is."""

    def read() -> dict[str, Any]:
        # One nft run: the whole ruleset, filtered to vpnc's table.
        listing = json.loads(_run("list ruleset", json_output=True))["nftables"]
        names = {
            f"{t['table']['family']} {t['table']['name']}"
            for t in listing
            if "table" in t
        }
        return {
            "table": _comparable([x for x in listing if _in_table(x)]),
            "iptables": sorted(names & set(IPTABLES_TABLES)),
        }

    return namespace.call(netns, read)


def replace(netns: str, table: str) -> None:
    """Replace vpnc's table with table (its body) and drop the iptables tables.

    Everything happens in one transaction.
    """
    commands = [
        f"table {TABLE}",
        f"delete table {TABLE}",
        *(f"destroy table {name}" for name in IPTABLES_TABLES),
        f"table {TABLE} {{\n{table}\n}}",
    ]
    run(netns, "\n".join(commands) + "\n")


def _element(value: Any) -> str:  # noqa: ANN401
    """Return a JSON listing's set element as nft text, e.g. "192.0.2.8 . 51820"."""
    if isinstance(value, dict) and "elem" in value:
        # With its counter.
        return _element(value["elem"]["val"])
    if isinstance(value, dict) and "concat" in value:
        return " . ".join(_element(part) for part in value["concat"])
    return str(value)


def _sets(netns: str) -> dict[str, list[Any]]:
    """Return the elements of the sets in vpnc's table, as nft lists them."""
    listing = json.loads(run(netns, f"list table {TABLE}", json_output=True))
    return {
        item["set"]["name"]: item["set"].get("elem", [])
        for item in listing["nftables"]
        if "set" in item
    }


def set_elements(netns: str) -> dict[str, list[str]]:
    """Return the elements of the sets in vpnc's table, as nft text."""
    return {name: [_element(e) for e in items] for name, items in _sets(netns).items()}


def set_counters(netns: str) -> dict[str, dict[str, int]]:
    """Return per set that counts, the packets each element matched."""
    return {
        name: counted
        for name, items in _sets(netns).items()
        if (
            counted := {
                _element(item): item["elem"]["counter"]["packets"]
                for item in items
                if isinstance(item, dict) and "counter" in item.get("elem", {})
            }
        )
    }


def replace_elements(netns: str, sets: dict[str, list[str]]) -> None:
    """Make sets in vpnc's table hold exactly their elements, in one transaction."""
    commands: list[str] = []
    for name, elements in sets.items():
        commands.append(f"flush set {TABLE} {name}")
        if elements:
            commands.append(f"add element {TABLE} {name} {{ {', '.join(elements)} }}")
    run(netns, "\n".join(commands) + "\n")
