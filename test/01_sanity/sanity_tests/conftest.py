"""Lab helpers used by this suite; see test/lab_helpers.py."""

import sys
from pathlib import Path

# test/ holds lab_helpers.py. Add it explicitly so the suite also works when
# pytest is started from inside the suite directory.
TEST_DIR = str(Path(__file__).resolve().parents[2])
if TEST_DIR not in sys.path:
    sys.path.insert(0, TEST_DIR)

from lab_helpers import (  # noqa: E402
    CONTAINER_PREFIX,
    advertise_router,
    bgp_paths,
    capabilities,
    captured,
    echo_sweep,
    ike_answered,
    key_exchanges,
    packet_too_big,
    route,
    run_cmd,
    run_cmd_shell,
    run_cmd_vtysh,
    snmp_interfaces,
    snmp_route,
    snmp_routes,
    snmp_walk,
    wait_until,
    write_file,
)

__all__ = [
    "CONTAINER_PREFIX",
    "advertise_router",
    "bgp_paths",
    "capabilities",
    "captured",
    "echo_sweep",
    "ike_answered",
    "key_exchanges",
    "packet_too_big",
    "route",
    "run_cmd",
    "run_cmd_shell",
    "run_cmd_vtysh",
    "snmp_interfaces",
    "snmp_route",
    "snmp_routes",
    "snmp_walk",
    "wait_until",
    "write_file",
]
