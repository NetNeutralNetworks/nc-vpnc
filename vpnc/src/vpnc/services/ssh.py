"""Manages SSH tunnels."""

from __future__ import annotations

import atexit
import base64
import binascii
import dataclasses
import functools
import hashlib
import logging
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from typing import TYPE_CHECKING

from vpnc import accounts, config, files, helpers
from vpnc.models import enums
from vpnc.models.post_quantum import OPENSSH_KEX
from vpnc.network import namespace
from vpnc.services import failures

if TYPE_CHECKING:
    import pathlib

    import vpnc.models.connections
    import vpnc.models.network_instance
    import vpnc.models.ssh


logger = logging.getLogger("vpnc")

# Seconds before reconnecting, doubled after each failed attempt.
RESTART_DELAY_MIN = 1
RESTART_DELAY_MAX = 30
# A tunnel that stayed up this long (seconds) resets the delay.
STABLE_AFTER = 60
# Characters logged of a line ssh prints.
MAX_LINE = 500
# Seconds a server gets to present its host keys, and characters read of them.
SCAN_TIMEOUT = 5
MAX_SCAN = 16384
# The key types to ask a server for, and their keys: the one ssh prefers first.
SCAN_TYPES = "ed25519,ecdsa,rsa"
KEY_PREFERENCE = ("ssh-ed25519", "ecdsa-", "ssh-rsa")
# What ssh prints (at LogLevel DEBUG1) of each key exchange, also of a rekey.
# Ciphers and MACs are the same both ways: vpnc and the server set one list each.
KEX_LINE = re.compile(
    r"debug1: kex: (?:algorithm: (?P<kex>\S+)"
    r"|client->server cipher: (?P<cipher>\S+) MAC: (?P<mac>\S+) )"
)
# What ssh prints at LogLevel VERBOSE when the session is set up.
AUTHENTICATED = "Authenticated to "
# The MAC of an AEAD cipher.
IMPLICIT_MAC = "<implicit>"
# Why ssh exited, by what it printed.
FAILURES = [
    (re.compile(r"Permission denied"), "PERMISSION_DENIED"),
    (re.compile(r"Host key verification failed|HAS CHANGED"), "HOST_KEY_MISMATCH"),
    (re.compile(r"timed out|not responding"), "NO_RESPONSE"),
    (
        re.compile(r"unreachable|No route to host|Invalid argument|Cannot assign"),
        "UNREACHABLE",
    ),
    (re.compile(r"Connection refused"), "REFUSED"),
    (re.compile(r"no matching .* found"), "NEGOTIATION_FAILED"),
    (re.compile(r"[Tt]unnel .*(?:failed|refused)|prohibited"), "TUNNEL_REFUSED"),
    (re.compile(r"closed by|reset by|Broken pipe"), "CLOSED_BY_PEER"),
]


@dataclasses.dataclass(frozen=True)
class Session:
    """A running ssh and what it negotiated (None: not yet)."""

    pid: int
    # Unix time.
    authenticated: float | None
    key_exchange: str | None
    cipher: str | None
    # None with an AEAD cipher.
    mac: str | None


class SshTunnel(threading.Thread):
    """Run ssh and reconnect whenever it exits, until stopped.

    Replaces autossh, which gives up when ssh exits with 0 (e.g. when the server
    closes the session).
    """

    def __init__(self, name: str, netns: str, command: list[str]) -> None:
        """Create the tunnel thread; call start() to run it."""
        super().__init__(name=f"ssh-{name}", daemon=True)
        self.connection_name = name
        self.netns = netns
        self.command = command
        self._stop_event = threading.Event()
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None
        self._reset()

    def _reset(self) -> None:
        """Forget the session of an ssh that exited."""
        self.authenticated: float | None = None
        self.key_exchange: str | None = None
        self.cipher: str | None = None
        self.mac: str | None = None

    def _parse(self, line: str) -> None:
        """Note the algorithms of a key exchange."""
        if not (match := KEX_LINE.match(line)):
            return
        if kex := match["kex"]:
            self.key_exchange = helpers.printable(kex)
        else:
            self.cipher = helpers.printable(match["cipher"])
            mac = match["mac"]
            self.mac = None if mac == IMPLICIT_MAC else helpers.printable(mac)

    def run(self) -> None:
        """Keep ssh running."""
        delay = RESTART_DELAY_MIN
        while True:
            started = time.monotonic()
            with self._lock:
                if self._stop_event.is_set():
                    return
                proc = self._proc = namespace.call(
                    self.netns,
                    lambda: subprocess.Popen(  # noqa: S603
                        self.command,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.DEVNULL,
                        stderr=subprocess.PIPE,
                        text=True,
                        errors="replace",
                    ),
                )
            # Logged with the connection name, so it shows in its logs.
            last = ""
            lines: list[str] = []
            for line in proc.stderr or []:
                if line.startswith("debug"):
                    self._parse(line)
                    continue
                # From the server: no control characters (e.g. terminal escapes).
                if line := helpers.printable(line.strip())[:MAX_LINE]:
                    logger.info("SSH tunnel %s: %s", self.connection_name, line)
                    last = line
                    lines = [*lines[-failures.EVIDENCE + 1 :], line]
                    if line.startswith(AUTHENTICATED):
                        self.authenticated = time.time()
                        failures.clear(self.connection_name)
            proc.wait()
            self._reset()
            if self._stop_event.is_set():
                return
            self._note_failure(lines)
            if time.monotonic() - started > STABLE_AFTER:
                delay = RESTART_DELAY_MIN
            logger.warning(
                "SSH tunnel %s exited (rc=%s), reconnecting in %ss: %s",
                self.connection_name,
                proc.returncode,
                delay,
                last[-500:],
            )
            self._stop_event.wait(delay)
            delay = min(delay * 2, RESTART_DELAY_MAX)

    def _note_failure(self, lines: list[str]) -> None:
        """Note why ssh exited, by the last thing it printed that tells."""
        reason, said = next(
            (
                (reason, line)
                for line in reversed(lines)
                for pattern, reason in FAILURES
                if pattern.search(line)
            ),
            ("EXITED", lines[-1] if lines else "nothing printed"),
        )
        failures.note(self.connection_name, reason, lines, said=said)

    @property
    def pid(self) -> int | None:
        """Return the process id of the running ssh."""
        proc = self._proc
        return proc.pid if proc is not None and proc.poll() is None else None

    def stop(self) -> None:
        """Stop ssh and the thread."""
        with self._lock:
            self._stop_event.set()
            proc = self._proc
        if proc is not None and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        self.join(timeout=10)


SSH_CONNECTIONS: dict[str, vpnc.models.connections.Connection] = {}
SSH_TUNNELS: dict[str, SshTunnel] = {}
# The reconciler and the API start and stop tunnels.
LOCK = threading.RLock()


TEMPLATES_ENV = files.templates(__file__)
# A public key without its comment, e.g. "ssh-ed25519 AAAA...".
PUBLIC_KEY_RE = re.compile(r"[a-z0-9@.-]+ [A-Za-z0-9+/=]+")


class SetupError(Exception):
    """A connection has no remote side to set up for an account."""


class ScanError(Exception):
    """A server presented no host key."""


def key(connection_name: str) -> pathlib.Path:
    """Return the file with a connection's private key."""
    return config.VPNC_SSH_KEYS_DIR.joinpath(connection_name)


def _keygen(*args: str, key: str = "") -> str:
    """Run ssh-keygen, with a key as its input, and return its output."""
    return subprocess.run(  # noqa: S603
        ["/usr/bin/ssh-keygen", *args],
        input=key,
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    ).stdout


def ensure_key(connection_name: str) -> bool:
    """Make a connection's key if it has none; return whether it has one."""
    path = key(connection_name)
    # The reconciler and the API (remote_setup) both ask for it.
    with LOCK:
        if path.exists():
            return True
        _prepare_directories()
        arguments = ("-q", "-t", "ed25519", "-N", "", "-C", connection_name)
        try:
            _keygen(*arguments, "-f", str(path))
        except (OSError, subprocess.SubprocessError):
            logger.exception("Making the SSH key of %s failed.", connection_name)
            return False
    logger.info("Made the SSH key of %s.", connection_name)
    return True


def _grant_key(connection_name: str) -> None:
    """Let ssh's account read a connection's key, through its group."""
    path = key(connection_name)
    os.chown(path, 0, accounts.user(accounts.SSH).pw_gid)
    path.chmod(0o440)


def delete_key(connection_name: str) -> None:
    """Delete a connection's key."""
    path = key(connection_name)
    path.unlink(missing_ok=True)
    path.with_name(f"{path.name}.pub").unlink(missing_ok=True)


def delete_unconfigured_keys() -> None:
    """Delete the keys and host keys of SSH connections that aren't configured.

    The API makes the key of a configured connection, also of one that's removed
    before it's set up. Keeps those of a tenant whose file didn't load.
    """
    key_dir = key("_").parent
    # Under the API's lock: it reads the configuration, then makes the key.
    with LOCK:
        configured = {
            connection.name(ni)
            for ni in helpers.network_instances().values()
            for connection in ni.connections.values()
            if connection.config.type == enums.ConnectionType.SSH
        }
        found = {
            path.name.removesuffix(".pub")
            for directory in (key_dir, config.VPNC_HOST_KEYS_DIR)
            if directory.is_dir()
            for path in directory.iterdir()
        }
        for name in sorted(found - configured):
            index = helpers.split_connection_name(name)[1]
            if not (index.isascii() and index.isdigit()):
                continue  # Not a connection's.
            tenant_id = helpers.downlink_tenant(name) or config.DEFAULT_TENANT
            if (
                tenant_id not in config.VPNC_CONFIG_TENANT
                and helpers.tenant_file(tenant_id).exists()
            ):
                continue
            logger.info("Deleting the SSH key of %s: it isn't configured.", name)
            delete_key(name)
            delete_host_key(name)


def public_key(connection_name: str) -> str | None:
    """Return a connection's public key, made if needed; None if that failed."""
    if not ensure_key(connection_name):
        return None
    try:
        # As input: ssh-keygen refuses root's file that a group reads too.
        private = key(connection_name).read_text(encoding="utf-8")
        text = _keygen("-y", "-f", "/dev/stdin", key=private)
    except (OSError, subprocess.SubprocessError):
        logger.warning("Reading the public key of %s failed.", connection_name)
        return None
    public = " ".join(text.split()[:2])
    return public if PUBLIC_KEY_RE.fullmatch(public) else None


def remote_setup(
    network_instance: vpnc.models.network_instance.NetworkInstance,
    connection: vpnc.models.connections.Connection,
    username: str | None = None,
    interface: str | None = None,
) -> str:
    """Return a script that sets up the remote side for an unprivileged account.

    Root runs it there once; vpnc itself only opens the tunnel. By default for
    the connection's username, with what comes through the tunnel masqueraded
    out of its remote_config_interface.
    """
    cfg = connection.config
    name = connection.name(network_instance)
    if cfg.type != enums.ConnectionType.SSH:
        msg = f"{name} isn't an SSH connection."
        raise SetupError(msg)
    username = username or cfg.username
    if username == "root":
        msg = f"The setup of {name} is for an account other than root."
        raise SetupError(msg)
    if_ipv4, if_ipv6 = connection.calc_interface_ip_addresses(network_instance)
    return TEMPLATES_ENV.get_template("ssh-setup.sh.j2").render(
        connection=name,
        hub=re.sub(r"[^A-Za-z0-9._-]", "", socket.gethostname()),
        username=username,
        tun=f"tun{cfg.remote_tunnel_id}",
        routes=[str(address.network) for address in (*if_ipv4, *if_ipv6)],
        interface=interface or cfg.remote_config_interface,
        key=public_key(name),
        tenant=network_instance.tenant_id,
        host_key_path=(
            f"network_instances.{network_instance.id.rpartition('-')[2]}"
            f".connections.{connection.id}.config.host_key"
        ),
    )


@functools.cache
def key_exchanges() -> frozenset[str]:
    """Return the key exchange methods the local OpenSSH supports."""
    output = subprocess.run(
        ["/usr/bin/ssh", "-Q", "kex"],
        capture_output=True,
        text=True,
        check=True,
    ).stdout
    return frozenset(output.split())


def unsupported_kex(config: vpnc.models.ssh.ConnectionConfigSSH) -> str | None:
    """Return the post-quantum key exchange if the local OpenSSH lacks it."""
    if not config.post_quantum.enabled:
        return None
    kex = OPENSSH_KEX[config.post_quantum.ml_kem]
    try:
        supported = key_exchanges()
    except (OSError, subprocess.CalledProcessError):
        logger.exception("Listing the key exchanges of OpenSSH failed.")
        return kex
    return None if kex in supported else kex


def host_key_file(connection_name: str) -> pathlib.Path:
    """Return the file with a connection's host key."""
    return config.VPNC_HOST_KEYS_DIR.joinpath(connection_name)


def delete_host_key(connection_name: str) -> None:
    """Delete the file with the host key of a connection's server."""
    host_key_file(connection_name).unlink(missing_ok=True)


def _write_host_key(
    connection_name: str,
    config: vpnc.models.ssh.ConnectionConfigSSH,
) -> None:
    """Write a connection's host key for ssh, where its account can't change it."""
    line = f"{config.remote_addrs[0]} {config.host_key}\n"
    files.ensure_file(host_key_file(connection_name), line)


def _keys(text: str) -> list[str]:
    """Return the public keys in known_hosts lines, e.g. ssh-ed25519 AAAA..."""
    keys = []
    for line in text.splitlines():
        # hosts type key [comment]
        fields = line.split()
        if len(fields) < 3 or line.startswith("#"):  # noqa: PLR2004
            continue
        key = f"{fields[1]} {fields[2]}"
        if PUBLIC_KEY_RE.fullmatch(key) and fingerprint(key):
            keys.append(key)
    return keys


def scan_host_key(
    network_instance: vpnc.models.network_instance.NetworkInstance,
    connection: vpnc.models.connections.Connection,
) -> str:
    """Return the host key a connection's server presents, e.g. ssh-ed25519 AAAA...

    Nothing vouches for it: an administrator compares it with the server's.
    """
    name = connection.name(network_instance)
    if connection.config.type != enums.ConnectionType.SSH:
        msg = f"{name} isn't an SSH connection."
        raise SetupError(msg)
    address = str(connection.config.remote_addrs[0])
    command = [
        # It reads what the server sends: as ssh, not as root.
        *accounts.command(accounts.SSH),
        "/usr/bin/ssh-keyscan",
        "-T",
        str(SCAN_TIMEOUT),
        "-t",
        SCAN_TYPES,
        address,
    ]
    try:
        result = namespace.run(network_instance.id, command, SCAN_TIMEOUT * 4)
    except (OSError, subprocess.SubprocessError) as err:
        msg = f"Asking {address} for its host key failed."
        raise ScanError(msg) from err
    keys = _keys(result.stdout[:MAX_SCAN])
    if not keys:
        msg = f"{address} presented no host key."
        raise ScanError(msg)
    return min(
        keys,
        key=lambda key: next(
            (i for i, kind in enumerate(KEY_PREFERENCE) if key.startswith(kind)),
            len(KEY_PREFERENCE),
        ),
    )


def session(connection_name: str) -> Session | None:
    """Return the session of a tunnel's running ssh."""
    tunnel = SSH_TUNNELS.get(connection_name)
    if tunnel is None or (pid := tunnel.pid) is None:
        return None
    return Session(
        pid=pid,
        authenticated=tunnel.authenticated,
        key_exchange=tunnel.key_exchange,
        cipher=tunnel.cipher,
        mac=tunnel.mac,
    )


def fingerprint(key: str) -> str | None:
    """Return a public key's type and fingerprint; None if it isn't base64.

    E.g. ssh-ed25519 SHA256:abc..., as ssh-keygen -l shows it.
    """
    kind, encoded = key.split()
    try:
        digest = hashlib.sha256(base64.b64decode(encoded, validate=True)).digest()
    except binascii.Error:
        return None
    return f"{kind} SHA256:{base64.b64encode(digest).decode().rstrip('=')}"


def host_key(connection_name: str) -> str | None:
    """Return the type and fingerprint of the host key a connection's ssh accepts."""
    applied = SSH_CONNECTIONS.get(connection_name)
    key = applied.config.host_key if applied else None
    return fingerprint(key) if key else None


def _prepare_directories() -> None:
    """Make the directories of the keys and host keys, which ssh only reads."""
    # Not the unit's umask (077).
    for directory in (config.VPNC_HOST_KEYS_DIR, config.VPNC_SSH_KEYS_DIR):
        directory.mkdir(parents=True, exist_ok=True)
        directory.chmod(0o755)
    # Host keys are only in host_keys/: none that ssh accepted itself.
    old = config.VPNC_HOST_KEYS_DIR.with_name("known_hosts")
    shutil.rmtree(old, ignore_errors=True)


def start(
    network_instance: vpnc.models.network_instance.NetworkInstance,
    connection: vpnc.models.connections.Connection,
) -> None:
    """Start an SSH tunnel."""
    if connection.config.type != enums.ConnectionType.SSH:
        logger.warning("Invalid module type specified.")
        return

    with LOCK:
        _start(network_instance, connection)


def _start(
    network_instance: vpnc.models.network_instance.NetworkInstance,
    connection: vpnc.models.connections.Connection,
) -> None:
    connection_name = connection.name(network_instance)
    if not connection.enabled:
        stop(network_instance, connection)
        return

    # Probes don't concern ssh: changing them doesn't restart it.
    connection = connection.model_copy(update={"probes": []})
    tunnel = SSH_TUNNELS.get(connection_name)
    # Without a host key there's none to run.
    runs = connection.config.host_key is None or (
        tunnel is not None and tunnel.is_alive()
    )
    if connection == SSH_CONNECTIONS.get(connection_name) and runs:
        logger.debug("No changes detected in connection '%s'.", connection_name)
        return

    stop(network_instance, connection)

    _prepare_directories()
    if not ensure_key(connection_name):
        return
    if connection.config.host_key is None:
        # ssh only connects to a server whose key an administrator accepted.
        logger.warning(
            "Not starting SSH tunnel %s: it has no host_key.",
            connection_name,
        )
        delete_host_key(connection_name)
        SSH_CONNECTIONS[connection_name] = connection
        return

    if kex := unsupported_kex(connection.config):
        logger.error(
            "Not starting SSH tunnel %s: OpenSSH lacks %s (Ubuntu 26.04 is required).",
            connection_name,
            kex,
        )
        return

    # Also of a key that was put there by hand.
    _grant_key(connection_name)
    _write_host_key(connection_name, connection.config)

    command = [
        # It talks to the tenant's server: not as root, without capabilities.
        *accounts.command(accounts.SSH),
        "/usr/bin/ssh",
        # No configuration file: its account can write its own, and an ssh could
        # so send the others elsewhere or have them run a command.
        "-F",
        "none",
        # The server is set up beforehand (remote_setup): no command to run.
        "-N",
        # The negotiated algorithms: see KEX_LINE.
        "-o",
        "LogLevel=DEBUG1",
        "-o",
        "Tunnel=point-to-point",
        "-o",
        "ExitOnForwardFailure=yes",
        "-o",
        "ConnectTimeout=10",
        "-o",
        "ServerAliveInterval=5",
        "-o",
        "ServerAliveCountMax=5",
        # Only the connection's own key.
        "-o",
        "IdentitiesOnly=yes",
        "-i",
        str(key(connection_name)),
        # Never a prompt, e.g. for a password: nobody can answer it.
        "-o",
        "BatchMode=yes",
        # Only the connection's host key.
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        f"UserKnownHostsFile={host_key_file(connection_name)}",
        *(
            [
                "-o",
                f"KexAlgorithms={OPENSSH_KEX[connection.config.post_quantum.ml_kem]}",
            ]
            if connection.config.post_quantum.enabled
            else []
        ),
        "-w",
        f"{connection.id}:{connection.config.remote_tunnel_id}",
        f"{connection.config.username}@{connection.config.remote_addrs[0]}",
    ]
    tunnel = SshTunnel(connection_name, network_instance.id, command)
    tunnel.start()
    SSH_TUNNELS[connection_name] = tunnel
    # atexit runs the last registered first: ssh closes its session before charon
    # deletes the SAs and the namespace is removed. Else the socket lingers and
    # keeps the old namespace, with its XFRM if_id, after a restart.
    atexit.unregister(stop_all)
    atexit.register(stop_all)
    SSH_CONNECTIONS[connection_name] = connection


def stop(
    network_instance: vpnc.models.network_instance.NetworkInstance,
    connection: vpnc.models.connections.Connection,
) -> None:
    """Stop an SSH tunnel."""
    connection_name = connection.name(network_instance)
    with LOCK:
        SSH_CONNECTIONS.pop(connection_name, None)
        tunnel = SSH_TUNNELS.pop(connection_name, None)
        if tunnel is not None:
            tunnel.stop()


def stop_all() -> None:
    """Stop all SSH tunnels."""
    for name in list(SSH_TUNNELS):
        SSH_CONNECTIONS.pop(name, None)
        SSH_TUNNELS.pop(name).stop()
