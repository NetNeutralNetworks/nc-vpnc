"""An IPsec connection is reauthenticated while it stays up (end00 and hub00)."""

from __future__ import annotations

import datetime as dt
import json
from typing import Any

from . import conftest

VPNCTL = "/opt/ncubed/vpnc/bin/vpnctl"
# The two sides of one IPsec connection: end00 initiates, hub00 responds.
INITIATOR = ("end00", "CORE-0")
RESPONDER = ("hub00", "C0001-00-0")
REAUTH_PATH = "network_instances.CORE.connections.0.config.ike_reauth_time"
# Seconds: long before the lab's IKE rekey (300).
REAUTH_TIME = 40
# A changed time sets the connection up again.
APPLY_TIMEOUT = 60


def vpnctl(host: str, args: str) -> Any:  # noqa: ANN401
    """Run vpnctl and return its JSON."""
    return json.loads(conftest.run_cmd(host, f"{VPNCTL} -o json {args}"))


def show(side: tuple[str, str]) -> dict[str, Any]:
    """Return a connection's state."""
    return vpnctl(side[0], f"connections show {side[1]}")


def now(host: str) -> dt.datetime:
    """Return the time on a host, as vpnctl has it."""
    return dt.datetime.fromisoformat(conftest.run_cmd(host, "date -Iseconds").strip())


def up_with_time(*, short: bool) -> dict[str, Any] | None:
    """Return the initiator's state once it's up with the short time, or without."""
    state = show(INITIATOR)
    tunnel = state["tunnel"]
    if state["oper_status"] != "UP" or not (tunnel and tunnel["reauth"]):
        return None
    left = dt.datetime.fromisoformat(tunnel["reauth"]) - now(INITIATOR[0])
    return state if (left <= dt.timedelta(seconds=REAUTH_TIME)) == short else None


def events_since(side: tuple[str, str], start: dt.datetime) -> list[str]:
    """Return the names of a connection's events since a time."""
    return [
        event["event"]
        for event in vpnctl(side[0], f"connections events {side[1]} -n 200")
        if dt.datetime.fromisoformat(event["time"]) >= start
    ]


def responder_address() -> str:
    """Return the responder's IPv6 address on the tunnel: it answers pings to it."""
    links = json.loads(
        conftest.run_cmd(RESPONDER[0], "ip -n C0001-00 -j -6 addr show dev xfrm0"),
    )
    return next(
        address["local"]
        for address in links[0]["addr_info"]
        if address.get("scope") == "global"
    )


class TestReauthentication:
    """The side that sets a connection up reauthenticates it."""

    def test_reauthenticated_while_up(self) -> None:
        """A new session in time, without loss or events; the responder starts none."""
        host = INITIATOR[0]
        conftest.run_cmd(
            host, f"{VPNCTL} config set DEFAULT {REAUTH_PATH} {REAUTH_TIME}"
        )
        conftest.run_cmd(host, f"{VPNCTL} config commit DEFAULT")
        try:
            before = conftest.wait_until(
                lambda: up_with_time(short=True),
                timeout=APPLY_TIMEOUT,
                message=f"{INITIATOR[1]} to be up with the reauthentication time",
            )
            transitions = show(RESPONDER)["interface_transitions"]
            start = now(host)
            ping = conftest.run_cmd(
                host,
                f"ip netns exec CORE ping -i 0.2 -w {REAUTH_TIME + 5} -I xfrm0 "
                f"{responder_address()}",
            )
            assert " 0% packet loss" in ping
            after = show(INITIATOR)
            assert after["tunnel"]["session_id"] != before["tunnel"]["session_id"]
            assert after["tunnel"]["reauth"] > before["tunnel"]["reauth"]
            assert after["interface_transitions"] == before["interface_transitions"]
            responder = show(RESPONDER)
            assert responder["oper_status"] == "UP"
            assert responder["interface_transitions"] == transitions
            assert responder["tunnel"]["reauth"] is None
            for side in (INITIATOR, RESPONDER):
                assert not events_since(side, start), side
        finally:
            conftest.run_cmd(host, f"{VPNCTL} config delete DEFAULT {REAUTH_PATH}")
            conftest.run_cmd(host, f"{VPNCTL} config commit DEFAULT")
        # Set up again: the next test finds no session that's being replaced.
        conftest.wait_until(
            lambda: up_with_time(short=False),
            timeout=APPLY_TIMEOUT,
            message=f"{INITIATOR[1]} to be up without the reauthentication time",
        )
