"""Convert configuration of earlier versions to the current one.

A file of an earlier version is backed up and converted in place. Only the
last SUPPORTED earlier versions are converted: a new version adds a step to
STEPS, and the steps before those can be removed. Backups of older versions
are deleted.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
import shutil
from typing import TYPE_CHECKING, Any, NamedTuple

import yaml
from packaging.version import InvalidVersion, Version

from vpnc import config, files

if TYPE_CHECKING:
    import pathlib
    from collections.abc import Callable

logger = logging.getLogger("vpnc")

# The configuration version this vpnc reads and writes.
CURRENT = "0.1.6"
# The number of earlier versions that are converted.
SUPPORTED = 2

KEY_RE = re.compile(r"^( *)([^\s#:-][^:]*):")
VERSION_RE = re.compile(r"^version:.*$", re.MULTILINE)


class Step(NamedTuple):
    """The conversion of a version to the next."""

    version: str
    to: str
    # Returns the converted configuration.
    data: Callable[[dict[str, Any]], dict[str, Any]]
    # Optional: returns the converted text of a file, to keep its comments.
    text: Callable[[str, dict[str, Any]], str] | None = None


def _priority(priority: Any) -> dict[str, Any]:  # noqa: ANN401
    """Return a neighbor's priority as local_pref and as_path_prepend."""
    if not isinstance(priority, int) or isinstance(priority, bool):
        # Kept for the model to refuse.
        return {"as_path_prepend": priority}
    return {"local_pref": 100 - 10 * priority, "as_path_prepend": priority}


def _data_0_1_4(data: dict[str, Any]) -> dict[str, Any]:
    """Replace the BGP neighbors' priority by local_pref and as_path_prepend."""
    bgp = data.get("bgp")
    if not isinstance(bgp, dict) or not isinstance(bgp.get("neighbors"), list):
        return data
    neighbors = [
        {
            **{k: v for k, v in neighbor.items() if k != "priority"},
            **_priority(neighbor["priority"]),
        }
        if isinstance(neighbor, dict) and "priority" in neighbor
        else neighbor
        for neighbor in bgp["neighbors"]
    ]
    return {**data, "bgp": {**bgp, "neighbors": neighbors}}


ITEM_KEY_RE = re.compile(r"^( *- +)([^\s#:-][^:]*):")


def _text_0_1_4(text: str, data: dict[str, Any]) -> str:  # noqa: ARG001
    """Do the same line by line, following the keys by their indentation."""
    lines = []
    stack: list[tuple[int, str]] = []
    for line in text.splitlines(keepends=True):
        if not (match := KEY_RE.match(line) or ITEM_KEY_RE.match(line)):
            lines.append(line)
            continue
        indent, key = len(match[1]), match[2].strip("\"' ")
        # A list item ends the keys of the one before.
        top = match[1].find("-") + 1 or indent
        while stack and stack[-1][0] >= top:
            stack.pop()
        stack.append((indent, key))
        if [k for _, k in stack] != ["bgp", "neighbors", "priority"]:
            lines.append(line)
            continue
        # A "- " starts the first line only.
        prefixes = [match[1], " " * indent]
        for index, (k, v) in enumerate(
            _priority(yaml.safe_load(line[match.end() :])).items()
        ):
            lines.append(f"{prefixes[min(index, 1)]}{k}: {v}\n")
    return "".join(lines)


# The IPsec lifetimes are named after what they are: rekey times.
RENAMED_0_1_5 = {
    "ike_lifetime": "ike_rekey_time",
    "ipsec_lifetime": "ipsec_rekey_time",
}
# The IKE lifetime's default, which vpnc wrote into files, and the rekey time's.
IKE_LIFETIME, IKE_REKEY_TIME = 86400, 14400


def _connection_0_1_5(connection: Any) -> Any:  # noqa: ANN401
    if not isinstance(connection, dict) or not isinstance(
        settings := connection.get("config"),
        dict,
    ):
        return connection
    renamed = {RENAMED_0_1_5.get(k, k): v for k, v in settings.items()}
    if settings.get("ike_lifetime") == IKE_LIFETIME:
        renamed["ike_rekey_time"] = IKE_REKEY_TIME
    return {**connection, "config": renamed}


def _data_0_1_5(data: dict[str, Any]) -> dict[str, Any]:
    """Rename the IPsec connections' lifetimes to rekey times.

    An IKE lifetime that's the default becomes the rekey time's default.
    """
    if not isinstance(data.get("network_instances"), dict):
        return data
    network_instances = {}
    for key, value in data["network_instances"].items():
        network_instances[key] = value
        if isinstance(value, dict) and isinstance(
            connections := value.get("connections"),
            dict,
        ):
            network_instances[key] = {
                **value,
                "connections": {
                    k: _connection_0_1_5(c) for k, c in connections.items()
                },
            }
    return {**data, "network_instances": network_instances}


def _text_0_1_5(text: str, data: dict[str, Any]) -> str:  # noqa: ARG001
    """Do the same line by line, following the keys by their indentation."""
    lines = []
    stack: list[tuple[int, str]] = []
    for line in text.splitlines(keepends=True):
        if not (match := KEY_RE.match(line)):
            lines.append(line)
            continue
        indent, key = len(match[1]), match[2].strip("\"' ")
        while stack and stack[-1][0] >= indent:
            stack.pop()
        stack.append((indent, key))
        path = [k for _, k in stack]
        # network_instances, its key, connections, its key, config, the setting.
        if (
            len(path) == 6  # noqa: PLR2004
            and (path[0], path[2], path[4])
            == ("network_instances", "connections", "config")
            and key in RENAMED_0_1_5
        ):
            value = line[match.end() :]
            if key == "ike_lifetime" and yaml.safe_load(value) == IKE_LIFETIME:
                value = value.replace(str(IKE_LIFETIME), str(IKE_REKEY_TIME), 1)
            lines.append(f"{match[1]}{RENAMED_0_1_5[key]}:{value}")
        else:
            lines.append(line)
    return "".join(lines)


# Oldest first; each converts to the version of the next.
STEPS = (
    Step("0.1.4", "0.1.5", _data_0_1_4, _text_0_1_4),
    Step("0.1.5", "0.1.6", _data_0_1_5, _text_0_1_5),
)[-SUPPORTED:]


def unsupported(version: object) -> str:
    """Return the error for a version that isn't the current one."""
    earlier = ", ".join(step.version for step in STEPS)
    return (
        f"configuration version {version} isn't supported: it should be {CURRENT}"
        f" (converted from: {earlier})"
    )


def _steps(data: dict[str, Any]) -> tuple[Step, ...]:
    """Return the steps that convert the configuration to the current version."""
    version = str(data.get("version"))
    for index, step in enumerate(STEPS):
        if step.version == version:
            return STEPS[index:]
    return ()


def upgrade(data: dict[str, Any]) -> dict[str, Any]:
    """Return configuration as the current version.

    Configuration of another version that can't be converted is returned as is.
    """
    for step in _steps(data):
        data = {**step.data(data), "version": step.to}
    return data


def _plain(value: Any) -> Any:  # noqa: ANN401
    """Return data with keys as YAML reads them unquoted: 00 as 0."""
    if isinstance(value, dict):
        return {
            int(k) if isinstance(k, str) and k.isascii() and k.isdigit() else k: _plain(
                v
            )
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_plain(v) for v in value]
    return value


def _upgrade_text(text: str, data: dict[str, Any]) -> str:
    """Return the text of a file as the current version.

    Comments are kept, unless that text doesn't read as the converted data.
    """
    expected = upgrade(data)
    try:
        for step in _steps(data):
            if step.text is None:
                msg = f"no text conversion of {step.version}"
                raise ValueError(msg)  # noqa: TRY301
            text = VERSION_RE.sub(f"version: {step.to}", step.text(text, data), 1)
            data = {**step.data(data), "version": step.to}
        if _plain(yaml.safe_load(text)) == _plain(expected):
            return text
    except (ValueError, TypeError, AttributeError, yaml.YAMLError):
        pass
    return files.to_yaml(expected)


def _backup_path(path: pathlib.Path, version: str, text: str) -> pathlib.Path:
    """Return where to keep a file: backup/<version>/<its directory>/<its name>."""
    backup = config.VPNC_BACKUP_DIR / version / path.parent.name / path.name
    try:
        if backup.read_text(encoding="utf-8") != text:
            # Another file was converted before.
            stamp = dt.datetime.now().astimezone().strftime("%Y%m%dT%H%M%S")
            backup = backup.with_name(f"{backup.name}.{stamp}")
    except FileNotFoundError:
        pass
    return backup


def prune_backups() -> None:
    """Delete the backups of versions older than those converted."""
    oldest = Version(STEPS[0].version)
    for path in config.VPNC_BACKUP_DIR.glob("*"):
        try:
            if path.is_symlink() or not path.is_dir() or Version(path.name) >= oldest:
                continue
        except InvalidVersion:
            continue
        shutil.rmtree(path)
        logger.info("Deleted the backups of version %s.", path.name)


def migrate_file(path: pathlib.Path) -> bool:
    """Back up and convert a file of an earlier version; return whether it was."""
    with files.CONFIG_LOCK:
        try:
            text = path.read_text(encoding="utf-8")
            data = yaml.safe_load(text)
        except (OSError, UnicodeDecodeError, yaml.YAMLError):
            return False
        if not isinstance(data, dict) or not _steps(data):
            return False
        version = str(data["version"])
        try:
            converted = _upgrade_text(text, data)
        except Exception:
            logger.exception("Converting %s from version %s failed.", path, version)
            return False
        backup = _backup_path(path, version, text)
        backup.parent.mkdir(parents=True, exist_ok=True)
        files.ensure_file(backup, text, secret=True)
        files.secure_tree(config.VPNC_BACKUP_DIR)
        files.ensure_file(path, converted, secret=True)
        prune_backups()
    logger.warning(
        "Converted %s from version %s to %s; the original is kept as %s.",
        path,
        version,
        CURRENT,
        backup,
    )
    return True


def migrate_all() -> None:
    """Convert the active, candidate and history files of earlier versions."""
    with files.CONFIG_LOCK:
        prune_backups()
    paths = [
        *config.VPNC_A_CONFIG_DIR.glob("*.yaml"),
        *config.VPNC_C_CONFIG_DIR.glob("*.yaml"),
        *config.VPNC_HISTORY_DIR.glob("*/*.yaml"),
    ]
    for path in sorted(paths):
        migrate_file(path)
