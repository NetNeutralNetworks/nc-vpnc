"""Manage the strongswan service."""

from __future__ import annotations

import contextlib
import logging
import re
import threading
import time
from typing import TYPE_CHECKING, Any, TypeAlias

from pyroute2.netlink.exceptions import NetlinkError

from vpnc import config, helpers, shared
from vpnc.models import enums
from vpnc.network import namespace, state
from vpnc.services import charon, failures
from vpnc.services.strongswan import strongswan
from vpnc.services.strongswan.classifier import Classifier, Result

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Iterator

    import vici

logger = logging.getLogger("vpnc")


POLICY_DIR_RE = re.compile(r"^\s+dir (\w+)")
POLICY_IF_ID_RE = re.compile(r"^\s+if_id (0x[0-9a-f]+)")

# Tries to connect to charon, which may be (re)starting.
CONNECT_TRIES = 10
# An XFRM policy: (selector, direction, if_id).
XfrmPolicy: TypeAlias = tuple[str, str, int]


def xfrm_policies() -> set[XfrmPolicy]:
    """Return the XFRM policies with an if_id in the EXTERNAL network instance."""
    result = namespace.run(
        config.EXTERNAL_NI,
        ["/usr/sbin/ip", "xfrm", "policy", "list", "nosock"],
        timeout=10,
    )
    if result.returncode:
        msg = f"Listing the XFRM policies failed: {result.stderr.strip()}"
        raise RuntimeError(msg)
    output = result.stdout
    policies: set[XfrmPolicy] = set()
    selector = direction = ""
    for line in output.splitlines():
        if not line[:1].isspace():
            selector, direction = line.strip(), ""
        elif match := POLICY_DIR_RE.match(line):
            direction = match.group(1)
        elif (match := POLICY_IF_ID_RE.match(line)) and selector and direction:
            policies.add((selector, direction, int(match.group(1), 16)))
    return policies


def delete_xfrm_policy(policy: XfrmPolicy) -> None:
    """Delete an XFRM policy in the EXTERNAL network instance."""
    selector, direction, if_id = policy
    namespace.run(
        config.EXTERNAL_NI,
        [
            "/usr/sbin/ip",
            "xfrm",
            "policy",
            "delete",
            "dir",
            direction,
            *selector.split(),
            "if_id",
            hex(if_id),
        ],
        timeout=10,
    )


def ipsec_connections(peer: str | None = "") -> list[str]:
    """Return the enabled IPsec connections; with a peer, those to its address."""
    return [
        connection.name(ni)
        for ni in helpers.network_instances().values()
        for connection in ni.connections.values()
        if connection.enabled
        and connection.config.type == enums.ConnectionType.IPSEC
        and (peer == "" or peer in map(str, connection.config.remote_addrs))
    ]


def traffic_selectors(ike_sa: dict[str, Any]) -> set[tuple[bytes, bytes]]:
    """Return the (local, remote) traffic selectors of an IKE SA's child SAs."""
    return {
        (local, remote)
        for child in ike_sa.get("child-sas", {}).values()
        if child.get("state") == b"INSTALLED"
        for local in child.get("local-ts", [])
        for remote in child.get("remote-ts", [])
    }


def charon_up(names: list[str]) -> set[str]:
    """Return the connections with an established IKE SA with a child SA."""
    with charon.session() as vcs:
        return {
            name
            for name in names
            if any(charon.sa_up(sa.get(name, {})) for sa in vcs.list_sas({"ike": name}))
        }


class Monitor:
    """Monitor the strongswan service and components."""

    # Policies without a child SA at the previous check.
    stale_policies: frozenset[XfrmPolicy] = frozenset()

    def __init__(self) -> None:
        """Start without having asked for missing IPsec SAs."""
        # Per connection: the IKE SA they were asked of, and which.
        self.children_asked: dict[str, tuple[bytes, set[str]]] = {}

    def start(self) -> None:
        """Start the event listeners, each in a thread of its own."""
        # They restart themselves, so they're started only once.
        for name, func in (
            ("duplicate SA monitor", self.watch_duplicate_sas),
            ("interface state monitor", self.watch_xfrm_interfaces),
            ("failure monitor", self.watch_failures),
        ):
            logger.info("Starting %s.", name)
            threading.Thread(
                target=self.supervise,
                args=(name, func),
                daemon=True,
            ).start()

    def reconcile_connections(self) -> list[dict[str, Any]]:
        """Sync connections, initiate missing initiator SAs, remove unknown SAs.

        Also corrects the XFRM interface states (missed events). The SAs are
        listed once, and returned for the checks that follow.
        """
        with charon.session(tries=CONNECT_TRIES) as vcs:
            strongswan.sync(vcs)

            conns: dict[str, dict[str, Any]] = {
                name: details
                for conn in vcs.list_conns()
                for name, details in conn.items()
            }
            listing: list[dict[str, Any]] = list(vcs.list_sas())
            # Right away: an event may change a state after the listing.
            self.resync_xfrm_interface_states(conns, listing)
            sas: set[str] = {name for sa in listing for name in sa}
            logger.debug("Configured connections: %s", list(conns))
            logger.debug("Active connections: %s", sas)

            for con, details in conns.items():
                if con in sas:
                    if charon.is_initiator(details):
                        self.complete_children(
                            vcs,
                            con,
                            details,
                            [sa[con] for sa in listing if con in sa],
                        )
                    continue
                if not charon.is_initiator(details):
                    logger.debug("Waiting for the peer of connection '%s'.", con)
                    continue
                logger.info("Initiating connection '%s'", con)
                charon.initiate(vcs, con, details.get("children", {}))

            for sa in sas - conns.keys():
                logger.info("Terminating connection '%s'", sa)
                charon.terminate(vcs, ike=sa)

        self.remove_stale_policies(listing)
        return listing

    def remove_stale_policies(self, listing: list[dict[str, Any]]) -> None:
        """Delete XFRM policies whose if_id has had no child SA for two checks.

        Policies don't expire, so they stay when charon dies and the SA doesn't
        come back. Waiting a check avoids racing an SA that is being set up.
        """
        active: set[int] = set()
        for sa in listing:
            for ike in sa.values():
                for child in ike.get("child-sas", {}).values():
                    for key in ("if-id-in", "if-id-out"):
                        with contextlib.suppress(KeyError, ValueError):
                            active.add(int(child[key], 16))

        stale = {p for p in xfrm_policies() if p[2] not in active}
        for policy in stale & self.stale_policies:
            logger.warning("Deleting stale XFRM policy %s.", policy)
            delete_xfrm_policy(policy)
        self.stale_policies = frozenset(stale - self.stale_policies)

    def supervise(self, name: str, func: Callable[[], None]) -> None:
        """Run func until stopped, restarting it if it fails or returns.

        The listeners depend on the VICI socket. When charon restarts or the socket
        breaks, they raise; without a restart their state would never update again.
        """
        while not shared.STOP_EVENT.is_set():
            try:
                func()
            except Exception:
                logger.warning("The %s failed. Restarting.", name, exc_info=True)
            if not shared.STOP_EVENT.is_set():
                time.sleep(1)

    def ike_events(self, timeout: float) -> Iterator[str]:
        """Yield the connection of each IKE/child up/down event, until stopped.

        The timeout (seconds) is how often it checks whether to stop.
        """
        with charon.session(None, tries=CONNECT_TRIES) as vcs:
            for event_type, event_data in vcs.listen(
                event_types=["ike-updown", "child-updown"],
                timeout=timeout,
            ):
                if shared.STOP_EVENT.is_set():
                    return
                if event_type is None or event_data is None:
                    continue
                keys = list(event_data)
                yield keys[1] if len(keys) == 2 else keys[0]  # noqa: PLR2004

    def watch_failures(self) -> None:
        """Note why connections fail and when they're set up, from charon's log."""
        classifier = Classifier()
        with charon.session(None, tries=CONNECT_TRIES) as vcs:
            for _, event in vcs.listen(event_types=["log"], timeout=1):
                if shared.STOP_EVENT.is_set():
                    return
                # The other subsystems (e.g. NET, ENC) say what's sent, not why.
                if event is None or event.get("group") not in (b"IKE", b"CFG"):
                    continue
                line = charon.decode(event)
                result = classifier.feed(
                    line.get("ikesa-name"),
                    line.get("ikesa-uniqueid"),
                    helpers.printable(line.get("msg", "")),
                )
                if result is not None:
                    self.note(result)

    @staticmethod
    def note(result: Result) -> None:
        """Note a failure, or that it's over, for the connections it's about."""
        names = [result.name] if result.name else ipsec_connections(result.peer)
        # Not the peer's connections that work. An IKE SA the peer closed is its
        # old one, when another is up: it rekeyed or reauthenticated.
        if (result.name is None and len(names) > 1) or (
            result.reason == "CLOSED_BY_PEER"
        ):
            up = charon_up(names)
            names = [name for name in names if name not in up]
        for name in names:
            if result.reason is None:
                failures.clear(name)
            elif name not in ipsec_connections():
                continue
            elif result.update:
                failures.update(name, result.reason, result.lines, **result.details)
            else:
                failures.note(name, result.reason, result.lines, **result.details)

    def watch_duplicate_sas(self) -> None:
        """Resolve duplicate SAs of the connections with IKE/child up/down events."""
        for ike_name in self.ike_events(timeout=0.1):
            self.resolve_duplicate_sas(ike_name)

    def watch_xfrm_interfaces(self) -> None:
        """Monitor VPN tunnel state and set interface state accordingly.

        Acts on IKE/child up/down events. Events missed while it wasn't listening
        are corrected when it starts, others by the full check.
        """
        with charon.session(tries=CONNECT_TRIES) as vcs:
            self.resync_xfrm_interface_states(
                charon.loaded_connections(vcs),
                list(vcs.list_sas()),
            )
        for ike_name in self.ike_events(timeout=1):
            self.set_xfrm_interface_state(ike_name)

    def resync_xfrm_interface_states(
        self,
        names: Iterable[str],
        listing: list[dict[str, Any]],
    ) -> None:
        """Set the XFRM interface state of the connections (names), from the SAs.

        With one read per network instance.
        """
        up = {
            name
            for sa in listing
            for name, ike_data in sa.items()
            if charon.sa_up(ike_data)
        }
        interfaces: dict[str, list[tuple[str, str]]] = {}
        for name in names:
            if (interface := self.xfrm_interface(name)) is not None:
                interfaces.setdefault(interface[0], []).append((name, interface[1]))
        for network_instance_name, connections in interfaces.items():
            try:
                with state.session(), state.netns(network_instance_name) as netns:
                    for name, ifname in connections:
                        state.ensure_link_state(
                            netns.ipr,
                            netns.state,
                            ifname,
                            up=name in up,
                        )
            except (OSError, NetlinkError) as err:
                # E.g. a network instance that is being removed.
                logger.debug(
                    "Setting the interface states in %s failed: %s",
                    network_instance_name,
                    err,
                )

    def xfrm_interface(self, ike_name: str) -> tuple[str, str] | None:
        """Return the network instance and XFRM interface of a connection.

        None if its tenant has no configuration (anymore), or it isn't vpnc's: an
        IKE SA that failed before a connection was selected is "(unnamed)".
        """
        if ike_name.startswith(config.CORE_NI):
            number = helpers.split_connection_name(ike_name)[1]
            return config.CORE_NI, helpers.xfrm_interface_name(number)
        if not (tenant_id := helpers.downlink_tenant(ike_name)):
            logger.debug("Ignoring IKE SA '%s': not a vpnc connection.", ike_name)
            return None
        network_instance, connection_id = helpers.split_connection_name(ike_name)
        # A deleted connection's SA is terminated by the reconciler. Until then
        # it can still rekey or change state.
        if not helpers.tenant_file(tenant_id).exists():
            logger.info("No configuration file found for '%s'", tenant_id)
            return None
        return network_instance, helpers.xfrm_interface_name(connection_id)

    def set_xfrm_interface_state(self, ike_name: str) -> None:
        """Set a connection's XFRM interface up if its tunnel is up, down otherwise.

        The routes service reacts to the interface state, so a wrong state leaves
        routes blackholed or advertised.
        """
        if (interface := self.xfrm_interface(ike_name)) is None:
            return
        network_instance_name, ifname = interface

        with charon.session(tries=CONNECT_TRIES) as vcs:
            tunnel_up = any(
                charon.sa_up(ike_sa.get(ike_name, {}))
                for ike_sa in vcs.list_sas({"ike": ike_name})
            )
        # Only this interface is read, not the whole namespace.
        snapshot = state.NetnsState(name=network_instance_name)
        with namespace.IPRoute(network_instance_name) as ipr:
            if state.refresh_link(ipr, snapshot, ifname) is None:
                logger.warning(
                    "Network instance %s interface %s doesn't exist.",
                    network_instance_name,
                    ifname,
                )
                return
            state.ensure_link_state(ipr, snapshot, ifname, up=tunnel_up)

    def resolve_duplicate_sas(self, ike_name: str) -> None:
        """Terminate an initiator connection's duplicate IKE and CHILD SAs.

        An IKE SA charon initiated is a duplicate when the peer's, or newer ones
        of its own, have child SAs with all its traffic selectors. The peer's are
        left to the peer: it may set up an IKE SA per traffic selector, or set up
        again what's closed. Only initiators resolve, so both peers don't delete
        different SAs.
        """
        with charon.session(tries=CONNECT_TRIES) as vcs:
            conns = [
                c[ike_name] for c in vcs.list_conns({"ike": ike_name}) if ike_name in c
            ]
            if not conns or not charon.is_initiator(conns[0]):
                return

            ike_sas: list[dict[str, Any]] = [
                sa[ike_name] for sa in vcs.list_sas({"ike": ike_name}) if ike_name in sa
            ]
            # The peer's first, then charon's newest first ("established" is the
            # seconds since).
            established = sorted(
                (sa for sa in ike_sas if sa.get("state") == b"ESTABLISHED"),
                key=lambda sa: (
                    sa.get("initiator") == b"yes",
                    int(sa.get("established", 0)),
                    sa.get("initiator-spi"),
                ),
            )
            covered: set[tuple[bytes, bytes]] = set()
            for ike_sa in established:
                selectors = traffic_selectors(ike_sa)
                # One without child SAs may be between two: kept.
                if (
                    ike_sa.get("initiator") == b"yes"
                    and selectors
                    and selectors <= covered
                ):
                    logger.info("Terminating duplicate IKE SA of '%s'.", ike_name)
                    charon.terminate(vcs, ike_id=ike_sa["uniqueid"])
                    continue
                covered |= selectors
                self.resolve_duplicate_child_sas(vcs, ike_name, ike_sa)

    def complete_children(
        self,
        vcs: vici.Session,
        name: str,
        conn: dict[str, Any],
        ike_sas: list[dict[str, Any]],
    ) -> None:
        """Initiate an initiator's missing IPsec SAs, each once per IKE SA.

        E.g. one the peer refused: a family or pair it lacks (PER_AFI, PER_PAIR).
        It's asked again with the next IKE SA (rekey). Only while another is up:
        an IKE SA without any is stuck, and reset. Of a connection (conn,
        list-conns) and its IKE SAs.
        """
        established = [sa for sa in ike_sas if sa.get("state") == b"ESTABLISHED"]
        if not established:
            return
        present = {
            child.get("name", b"").decode()
            for sa in ike_sas
            for child in sa.get("child-sas", {}).values()
        }
        configured = set(conn.get("children", {}))
        if not configured & present:
            return
        missing = configured - present
        newest = min(established, key=lambda sa: int(sa.get("established", 0)))
        ike_id, asked = self.children_asked.get(name, (b"", set()))
        if ike_id != newest["uniqueid"]:
            asked = set()
        if not (todo := sorted(missing - asked)):
            return
        self.children_asked[name] = (newest["uniqueid"], asked | set(todo))
        logger.info("Initiating missing IPsec SAs of '%s': %s", name, ", ".join(todo))
        charon.initiate(vcs, name, todo)

    def resolve_duplicate_child_sas(
        self,
        vcs: vici.Session,
        ike_name: str,
        ike_sa: dict[str, Any],
    ) -> None:
        """Terminate all but the most recent CHILD SA per traffic selector pair."""
        per_ts: dict[str, list[dict[str, Any]]] = {}
        for child in ike_sa.get("child-sas", {}).values():
            if child.get("state") != b"INSTALLED":
                continue
            ts_key = str((child.get("local-ts"), child.get("remote-ts")))
            per_ts.setdefault(ts_key, []).append(child)
        for children in per_ts.values():
            if len(children) <= 1:
                continue
            keep = min(
                children,
                key=lambda c: (
                    int(c.get("install-time", 0)),
                    sorted((c.get("spi-in", b""), c.get("spi-out", b""))),
                ),
            )
            for child in children:
                if child is keep:
                    continue
                logger.info("Terminating duplicate CHILD SA of '%s'.", ike_name)
                charon.terminate(vcs, child_id=child["uniqueid"])
