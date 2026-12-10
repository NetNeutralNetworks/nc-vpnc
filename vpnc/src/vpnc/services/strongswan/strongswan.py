"""Load IPsec connections into charon over vici, and write them for operators."""

from __future__ import annotations

import atexit
import json
import logging
import pathlib
import sys
import time
from typing import TYPE_CHECKING, Any

import vici
import vici.exception

from vpnc import config, eventlog, files, helpers
from vpnc.models import enums
from vpnc.models.ipsec import Initiation, IPsecSAs
from vpnc.models.post_quantum import STRONGSWAN_KE, ppk_bytes
from vpnc.network import namespace
from vpnc.services import charon, failures

if TYPE_CHECKING:
    from vpnc.models.ipsec import ConnectionConfigIPsec
    from vpnc.models.network_instance import NetworkInstance

logger = logging.getLogger("vpnc")

# A connection as vici messages: the connection and its keys (PSK, PPK).
Connection = tuple[dict[str, Any], list[dict[str, Any]]]

# A failed vici request: no answer in time, a broken session or a refusal.
VICI_ERRORS = (
    OSError,
    vici.exception.SessionException,
    vici.exception.CommandException,
)

# Per connection, what vpnc last loaded into charon.
LOADED: dict[str, str] = {}
# Seconds to wait for the peer to confirm a terminated IKE SA; then it's removed.
TERMINATE_TIMEOUT = 5
# The key exchange methods charon supports; read once it's running.
KEY_EXCHANGES: frozenset[str] | None = None
# The algorithms charon has (by get-algorithms group); read once it's running.
ALGORITHMS: dict[str, frozenset[str]] | None = None
# Connections refused for a missing ML-KEM, logged once.
REFUSED: set[str] = set()


def _key_id(name: str) -> str:
    """Return the id of a connection's pre-shared key in charon."""
    return f"ike-{name}"


def _ppk_id(name: str) -> str:
    """Return the id of a connection's postquantum preshared key in charon."""
    return f"ppk-{name}"


def supported_key_exchanges() -> frozenset[str] | None:
    """Return the key exchange methods charon supports, None if unknown."""
    global KEY_EXCHANGES  # noqa: PLW0603
    if KEY_EXCHANGES is None:
        try:
            with charon.session() as vcs:
                KEY_EXCHANGES = charon.key_exchanges(vcs)
        except VICI_ERRORS:
            logger.warning("Reading charon's key exchanges failed.", exc_info=True)
    return KEY_EXCHANGES


def supported_algorithms() -> dict[str, frozenset[str]] | None:
    """Return the algorithms charon has by group, None if unknown."""
    global ALGORITHMS  # noqa: PLW0603
    if ALGORITHMS is None:
        try:
            with charon.session() as vcs:
                ALGORITHMS = charon.algorithms(vcs)
        except VICI_ERRORS:
            logger.warning("Reading charon's algorithms failed.", exc_info=True)
    return ALGORITHMS


def _path(ni_id: str) -> pathlib.Path:
    """Return the file with a network instance's connections."""
    return config.IPSEC_CONFIG_DIR.joinpath(f"{ni_id}.conf")


def proposals(cfg: ConnectionConfigIPsec) -> tuple[str, str]:
    """Return a connection's IKE and ESP proposal as charon gets them."""
    # Hybrid: ML-KEM as additional key exchange after the classical one.
    ml_kem = cfg.post_quantum.key_exchange
    ke = f"-ke1_{STRONGSWAN_KE[ml_kem]}" if ml_kem else ""
    return (
        cfg.ike_proposal.replace("ike-", "") + ke,
        cfg.ipsec_proposal.replace("ipsec-", "") + ke,
    )


# A route-based connection's traffic selector per address family.
ANY_TS = {"ipv4": "0.0.0.0/0", "ipv6": "::/0"}


def _family(ts: str) -> str:
    """Return a traffic selector's address family, as in ANY_TS."""
    return "ipv6" if ":" in ts else "ipv4"


def _label(ts: str) -> str:
    """Return a traffic selector as part of a name: swanctl.conf takes no . or :."""
    return ts.replace(".", "_").replace(":", "_")


def _children(
    name: str,
    cfg: ConnectionConfigIPsec,
    child: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    """Return a connection's IPsec SAs (vici children), named after what they carry.

    SINGLE: one with all traffic selectors, named as the connection. PER_AFI: one
    per family, e.g. C0001-00-0-ipv4. PER_PAIR: one per local and remote network
    of the same family, e.g. C0001-00-0-10_1_0_0/16-10_2_0_0/16.
    """
    local = [str(x) for x in cfg.traffic_selectors.local]
    remote = [str(x) for x in cfg.traffic_selectors.remote]
    if not (local and remote):
        local = remote = list(ANY_TS.values())
    if cfg.ipsec_sas == IPsecSAs.SINGLE:
        sas = {name: (local, remote)}
    elif cfg.ipsec_sas == IPsecSAs.PER_AFI:
        sas = {
            f"{name}-{family}": (lo, re)
            for family in ANY_TS
            if (lo := [ts for ts in local if _family(ts) == family])
            and (re := [ts for ts in remote if _family(ts) == family])
        }
    else:
        sas = {
            f"{name}-{_label(lo)}-{_label(re)}": ([lo], [re])
            for lo in local
            for re in remote
            if _family(lo) == _family(re)
        }
    return {
        child_name: {**child, "local_ts": lo, "remote_ts": re}
        for child_name, (lo, re) in sas.items()
    }


# A connection that can't be used: only to check what charon accepts.
CHECK_CONN = "vpnc-proposal-check"


def refused_proposals(cfg: ConnectionConfigIPsec) -> str | None:
    """Return the proposal setting charon refuses (e.g. ike_proposal), or None.

    Raises a VICI error when charon can't be asked.
    """
    ike_proposal, esp_proposal = proposals(cfg)
    conn = {
        "version": str(cfg.ike_version),
        "local_addrs": ["%any"],
        # TEST-NET-3, without keys and never started: no peer can use it.
        "remote_addrs": ["203.0.113.255"],
        "local": {"auth": "psk"},
        "remote": {"auth": "psk"},
        "proposals": [ike_proposal],
        "children": {
            CHECK_CONN: {"esp_proposals": [esp_proposal], "start_action": "none"},
        },
    }
    with charon.session() as vcs:
        try:
            vcs.load_conn({CHECK_CONN: conn})
        except vici.exception.CommandException as err:
            # E.g. "invalid value for: esp_proposals, config discarded".
            return "ipsec_proposal" if "esp_proposals" in str(err) else "ike_proposal"
        vcs.unload_conn({"name": CHECK_CONN})
    return None


def ids(cfg: ConnectionConfigIPsec) -> tuple[str, str]:
    """Return a connection's local and remote id as charon gets them."""
    local_id = cfg.local_id or helpers.get_default_tenant().local_id
    return local_id, cfg.remote_id or str(cfg.remote_addrs[0])


def connections(network_instance: NetworkInstance) -> dict[str, Connection]:
    """Return the IPsec connections of a network instance by name."""
    result: dict[str, Connection] = {}
    for connection in network_instance.connections.values():
        cfg = connection.config
        if cfg.type != enums.ConnectionType.IPSEC:
            continue
        name = connection.name(network_instance)
        if not connection.enabled:
            continue
        pq = cfg.post_quantum
        # Never without ML-KEM; a later sync retries when charon was unreachable.
        if pq.key_exchange and pq.ml_kem.value not in (
            supported := supported_key_exchanges() or ()
        ):
            if supported and name not in REFUSED:
                logger.error(
                    "Not loading IPsec connection %s: charon lacks %s"
                    " (strongSwan 6, Ubuntu 26.04, is required).",
                    name,
                    pq.ml_kem.value,
                )
                REFUSED.add(name)
            continue
        REFUSED.discard(name)
        ike_proposal, esp_proposal = proposals(cfg)
        local_id, remote_id = ids(cfg)
        xfrm_id = hex(cfg.if_id(network_instance, connection))
        initiator = cfg.initiation == Initiation.INITIATOR
        # Only the side that sets the connection up reauthenticates it. A
        # responder would have to initiate, and two that do at once close each
        # other's new IKE SA.
        reauth_time = cfg.ike_reauth_time if initiator else 0
        # How long before its time an IKE SA is renewed (at random), and how long
        # after it it's kept: a tenth of the shortest time, as for the child SA.
        # charon's own is a tenth of the longest: hours of the reauthentication.
        ike_times = [t for t in (cfg.ike_rekey_time, reauth_time) if t]
        margin = min(ike_times, default=0) // 10
        child = {
            "life_time": f"{int(cfg.ipsec_rekey_time * 1.1 + 0.5)}s",
            "rekey_time": f"{cfg.ipsec_rekey_time}s",
            "rekey_bytes": "1024000000",
            "esp_proposals": [esp_proposal],
            "hw_offload": "auto",
            # A responder waits for the peer to (re)establish the connection.
            "start_action": "start" if initiator else "none",
            "dpd_action": "restart" if initiator else "clear",
            "close_action": "start" if initiator else "none",
        }
        conn = {
            "version": str(cfg.ike_version),
            "local_addrs": ["%any"],
            "remote_addrs": [str(x) for x in cfg.remote_addrs],
            "aggressive": "no",
            "dpd_delay": "30s",
            # Keep trying instead of giving up.
            "keyingtries": "0",
            # A peer may set up an IKE SA per traffic selector (Palo Alto: IPv4
            # and IPv6). Old ones go with INITIAL_CONTACT, DPD or the duplicate
            # check of the monitor.
            "unique": "no",
            "if_id_in": xfrm_id,
            "if_id_out": xfrm_id,
            "local": {"id": local_id, "auth": "psk"},
            "remote": {"id": remote_id, "auth": "psk"},
            "proposals": [ike_proposal],
            "rekey_time": f"{cfg.ike_rekey_time}s",
            "reauth_time": f"{reauth_time}s",
            "over_time": f"{margin}s",
            "rand_time": f"{margin}s",
            "children": _children(name, cfg, child),
        }
        keys = [
            {
                "id": _key_id(name),
                "type": "IKE",
                "data": cfg.psk.get_secret_value(),
                "owners": [remote_id],
            },
        ]
        if ppk_id := cfg.ppk_id(network_instance, connection):
            conn["ppk_id"] = ppk_id
            # A PPK that's optional could be left out by an attacker.
            conn["ppk_required"] = "yes"
            keys.append(
                {
                    "id": _ppk_id(name),
                    "type": "PPK",
                    "data": pq.ppk.key.get_secret_value(),
                    "owners": [ppk_id],
                },
            )
        result[name] = (conn, keys)
    return result


def _section(name: str, value: dict[str, Any], depth: int) -> list[str]:
    pad = "    " * depth
    lines = [f"{pad}{name} {{"]
    for key, item in value.items():
        if isinstance(item, dict):
            lines += _section(key, item, depth + 1)
        else:
            text = ",".join(item) if isinstance(item, list) else item
            lines.append(f"{pad}    {key} = {text}")
    lines.append(f"{pad}}}")
    return lines


def render(conns: dict[str, Connection]) -> str:
    """Return connections in swanctl.conf format."""
    lines = ["connections {"]
    for name, (conn, _) in conns.items():
        lines += _section(name, conn, 1)
    lines += ["}", "", "secrets {"]
    for name, (_, keys) in conns.items():
        for key in keys:
            lines += _section(
                key["id"],
                {f"id-{name}": key["owners"][0], "secret": key["data"]},
                1,
            )
    lines.append("}")
    return "\n".join(lines) + "\n"


def _write(ni_id: str, conns: dict[str, Connection]) -> None:
    """Write the connections for operators; charon gets them over vici."""
    path = _path(ni_id)
    if not conns:
        path.unlink(missing_ok=True)
        return
    files.ensure_file(path, render(conns), secret=True)


def _pending(
    conns: dict[str, Connection],
    loaded: set[str] | None = None,
) -> dict[str, str]:
    """Return the fingerprints of the connections to load.

    Those that changed, or that charon lacks (loaded: its names).
    """
    pending: dict[str, str] = {}
    for name, (conn, keys) in conns.items():
        fingerprint = json.dumps([conn, keys], sort_keys=True)
        if LOADED.get(name) != fingerprint or (
            loaded is not None and name not in loaded
        ):
            pending[name] = fingerprint
    return pending


def _selectors(conn: dict[str, Any]) -> dict[str, tuple[list[str], list[str]]]:
    """Return a connection's traffic selectors per IPsec SA (child)."""
    return {
        name: (child["local_ts"], child["remote_ts"])
        for name, child in conn["children"].items()
    }


def _all_selectors(
    selectors: dict[str, tuple[list[str], list[str]]],
) -> tuple[set[str], set[str]]:
    """Return the local and remote traffic selectors of all IPsec SAs."""
    return (
        {ts for local, _ in selectors.values() for ts in local},
        {ts for _, remote in selectors.values() for ts in remote},
    )


def _kept(old: str | None, new: Connection) -> list[str]:
    """Return what changed that a connection's SAs keep the old of.

    The keys, ids, IKE version, proposals (ML-KEM included), traffic selectors
    and ipsec_sas: rekeys keep what the SAs were set up with. IPsec SAs that are
    added or removed (PER_AFI, PER_PAIR) aren't: they're set up or closed on
    their own.
    """
    if old is None:
        return []
    (was, was_keys), (conn, keys) = json.loads(old), new

    def data(keys: list[dict[str, Any]], kind: str) -> list[str]:
        return [key["data"] for key in keys if key["type"] == kind]

    changed = [
        field
        for field, kind in (("psk", "IKE"), ("ppk", "PPK"))
        if data(was_keys, kind) != data(keys, kind)
    ]
    if was.get("ppk_id") != conn.get("ppk_id"):
        changed.append("ppk_id")
    changed += [
        f"{side}_id"
        for side in ("local", "remote")
        if was[side]["id"] != conn[side]["id"]
    ]
    if was["version"] != conn["version"]:
        changed.append("ike_version")
    was_child, child = (next(iter(c["children"].values())) for c in (was, conn))
    # The classical part, and ML-KEM (post_quantum) after "-ke1_".
    was_ike, _, was_ke = was["proposals"][0].partition("-ke1_")
    ike, _, ke = conn["proposals"][0].partition("-ke1_")
    was_esp = was_child["esp_proposals"][0].partition("-ke1_")[0]
    esp = child["esp_proposals"][0].partition("-ke1_")[0]
    changed += [
        field
        for field, before, after in (
            ("ike_proposal", was_ike, ike),
            ("ipsec_proposal", was_esp, esp),
            ("post_quantum", was_ke, ke),
        )
        if before != after
    ]
    was_ts, ts = _selectors(was), _selectors(conn)
    # None in common: another ipsec_sas, or all traffic selectors changed.
    shared = was_ts.keys() & ts.keys()
    if any(was_ts[n] != ts[n] for n in shared) or (
        not shared and _all_selectors(was_ts) != _all_selectors(ts)
    ):
        changed.append("traffic_selectors")
    elif not shared:
        changed.append("ipsec_sas")
    return changed


def _load(
    vcs: vici.Session,
    conns: dict[str, Connection],
    loaded: set[str] | None = None,
) -> dict[str, list[str]]:
    """Load connections that changed, or that charon lacks (loaded: its names).

    Returns the ones to reset, with what changed that their SAs keep the old of.
    """
    stale: dict[str, list[str]] = {}
    for name, fingerprint in _pending(conns, loaded).items():
        conn, keys = conns[name]
        if kept := _kept(LOADED.get(name), conns[name]):
            stale[name] = kept
        vcs.load_conn({name: conn})
        if not kept and name in LOADED:
            _close_removed(vcs, json.loads(LOADED[name])[0], conn)
        for key in keys:
            # A PPK is decoded like swanctl does; its decoded length was validated.
            vcs.load_shared(
                {**key, "data": ppk_bytes(key["data"])}
                if key["type"] == "PPK"
                else key,
            )
        if len(keys) == 1 and _ppk_id(name) in LOADED.get(name, ""):
            _unload_key(vcs, _ppk_id(name))
        LOADED[name] = fingerprint
        # Failures of what was configured before are no repeats.
        failures.clear(name)
        logger.info("Loaded IPsec connection %s.", name)
    return stale


def _close_removed(
    vcs: vici.Session, was: dict[str, Any], conn: dict[str, Any]
) -> None:
    """Close the IPsec SAs (PER_AFI, PER_PAIR) that were removed; the others stay.

    charon closes an initiator's itself, and sets up the added ones.
    """
    for child in was["children"].keys() - conn["children"].keys():
        charon.terminate(vcs, child=child, warn=False)


def terminate(name: str) -> None:
    """Terminate a connection's IKE SAs, removed if the peer doesn't confirm in time."""
    with charon.session(charon.VICI_TIMEOUT + TERMINATE_TIMEOUT) as vcs:
        # Fails when there's no SA, or the peer doesn't confirm in time.
        charon.terminate(
            vcs,
            ike=name,
            wait=TERMINATE_TIMEOUT,
            force=True,
            warn=False,
        )


def initiate(name: str) -> None:
    """Set an initiator's connection up, all its IPsec SAs, without waiting."""
    with charon.session() as vcs:
        charon.initiate(vcs, name, warn=False)


def _renew(conns: dict[str, Connection], stale: dict[str, list[str]]) -> None:
    """Reset connections whose SAs have what was configured before."""
    for name, changed in stale.items():
        eventlog.record(
            "CONFIG_RESET",
            f"reset: its {', '.join(changed)} changed",
            connection=name,
            changed=changed,
        )
        try:
            terminate(name)
            # A responder's peer sets it up again.
            children = conns[name][0]["children"].values()
            if next(iter(children))["start_action"] == "start":
                initiate(name)
        except VICI_ERRORS:
            logger.exception("Resetting IPsec connection %s failed.", name)


def _unload_key(vcs: vici.Session, key_id: str) -> None:
    try:
        vcs.unload_shared({"id": key_id})
    except vici.exception.CommandException:
        logger.debug("Key %s wasn't loaded.", key_id)


def _unload(vcs: vici.Session, names: set[str]) -> None:
    for name in sorted(names):
        try:
            vcs.unload_conn({"name": name})
        except vici.exception.CommandException:
            logger.debug("Connection %s wasn't loaded.", name)
        _unload_key(vcs, _key_id(name))
        _unload_key(vcs, _ppk_id(name))
        LOADED.pop(name, None)
        failures.clear(name)
        logger.info("Unloaded IPsec connection %s.", name)


def _own(ni_id: str, names: set[str]) -> set[str]:
    return {name for name in names if helpers.split_connection_name(name)[0] == ni_id}


def apply(network_instance: NetworkInstance) -> None:
    """Make charon's connections of a network instance as configured.

    Only connections that changed are loaded; others, and their SAs, aren't
    touched. A changed key, id, IKE version, proposal or traffic selectors
    resets the connection: its SAs would keep the old. Failures are retried by
    the full check (sync).
    """
    conns = connections(network_instance)
    _write(network_instance.id, conns)
    gone = _own(network_instance.id, set(LOADED)) - conns.keys()
    if not gone and not _pending(conns):
        return
    try:
        with charon.session() as vcs:
            stale = _load(vcs, conns)
            _unload(vcs, gone)
    except VICI_ERRORS:
        logger.exception(
            "Loading the IPsec connections of %s failed.",
            network_instance.id,
        )
        return
    _renew(conns, stale)


def remove(ni_id: str) -> None:
    """Unload the connections of a removed network instance and delete its file."""
    _path(ni_id).unlink(missing_ok=True)
    try:
        with charon.session() as vcs:
            loaded = charon.loaded_connections(vcs)
            _unload(vcs, _own(ni_id, loaded | set(LOADED)))
    except VICI_ERRORS:
        logger.exception("Unloading the IPsec connections of %s failed.", ni_id)


def sync(vcs: vici.Session) -> None:
    """Make charon's connections and keys exactly the configured ones.

    Loads what's missing (e.g. after a charon restart) or changed, and unloads
    what isn't configured.
    """
    conns: dict[str, Connection] = {}
    for network_instance in helpers.network_instances().values():
        conns |= connections(network_instance)
    loaded = charon.loaded_connections(vcs)
    keys = {key.decode() for key in vcs.get_shared()["keys"]}
    # A connection with a missing key is loaded again.
    complete = {
        name
        for name in loaded
        if name in conns and all(key["id"] in keys for key in conns[name][1])
    }
    stale = _load(vcs, conns, complete)
    if unknown := loaded - conns.keys():
        logger.warning("Unloading unknown IPsec connections: %s.", sorted(unknown))
        _unload(vcs, unknown)
    for key in keys - {key["id"] for _, own in conns.values() for key in own}:
        logger.warning("Unloading unknown IPsec key %s.", key)
        vcs.unload_shared({"id": key})
    _renew(conns, stale)


def stop() -> None:
    """Shut down IPsec when terminating the program."""
    logger.info("Stopping Strongswan in network instance %s.", config.EXTERNAL_NI)
    namespace.run(config.EXTERNAL_NI, ["/usr/sbin/ipsec", "stop"])


# Left from an unclean stop, the starter wouldn't start, or not start charon.
PID_FILES = (
    pathlib.Path("/var/run/starter.charon.pid"),
    pathlib.Path("/var/run/charon.pid"),
)


def start() -> None:
    """Start the IPSec service in the EXTERNAL network instance."""
    logger.info("Starting Strongswan process.")
    # Remove old strongswan/swanctl config files
    for file in config.IPSEC_CONFIG_DIR.iterdir():
        file.unlink(missing_ok=True)

    files.remove_stale_pid_files(*PID_FILES)
    logger.info("Starting Strongswan in network instance %s.", config.EXTERNAL_NI)
    result = namespace.run(config.EXTERNAL_NI, ["/usr/sbin/ipsec", "start"])
    if result.returncode != 0:
        logger.critical("Could not start Strongswan\n%s", result.stderr)
        sys.exit(1)

    atexit.register(stop)

    tries = 50
    delay = 0.1
    for i in range(tries):
        try:
            with charon.session():
                break
        except (ConnectionRefusedError, FileNotFoundError):
            if i >= tries - 1:
                logger.critical(
                    "VICI socket not available after %s tries. Exiting.",
                    tries,
                )
                sys.exit(1)
            logger.info("VICI socket is not yet available. Retrying.")
            time.sleep(delay)
