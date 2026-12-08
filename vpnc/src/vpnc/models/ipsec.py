"""Code to configure IPSEC connections."""

from __future__ import annotations

import logging
import re
import socket
from enum import Enum
from typing import TYPE_CHECKING, Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from vpnc import config, helpers
from vpnc.models import enums
from vpnc.models.post_quantum import PostQuantumIPsec
from vpnc.models.scalars import Address, Int, Network, number
from vpnc.models.secret import Secret
from vpnc.network import state
from vpnc.services import charon

if TYPE_CHECKING:
    from collections.abc import Iterable

    import vpnc.models.network_instance
    from vpnc.models import connections, tenant

logger = logging.getLogger("vpnc")

# ML-KEM and additional key exchanges are set with post_quantum only.
PQ_KEYWORD_RE = re.compile(r"mlkem|(^|-)ke\d_", re.IGNORECASE)
# A classical key exchange: hybrid ML-KEM needs one in each proposal.
CLASSICAL_KE_RE = re.compile(
    r"(^|-)(ecp\d+(bp)?|x25519|x448|curve25519|curve448|modp\d+(s\d+)?)(-|$)",
    re.IGNORECASE,
)


# A PSK of fewer characters can be guessed: whoever answers a connection as its
# peer gets what's needed to try PSKs offline.
PSK_MIN_LENGTH = 32
# Algorithms RFC 8221 and RFC 8247 say not to use (DES, 3DES, no encryption,
# MD5), and what BSI TR-02102-3 and NIST SP 800-131A phase out: SHA-1, and key
# exchanges under 128 bits of security (MODP under 3072 bits, ECP-192/224).
WEAK_ALGORITHM_RE = re.compile(
    r"3?des|null|blowfish\d*|cast128|(prf)?md5(_128)?|(prf)?sha1?(_160)?"
    r"|modp(768|1024|1536|2048)(s\d+)?|ecp(192|224)(bp)?",
    re.IGNORECASE,
)


class Initiation(Enum):
    """Define if the VPN connection automatically starts."""

    INITIATOR = "START"
    RESPONDER = "NONE"


class IPsecSAs(Enum):
    """Define how a connection's traffic selectors are split over IPsec SAs."""

    SINGLE = "SINGLE"
    PER_AFI = "PER_AFI"
    PER_PAIR = "PER_PAIR"


class TrafficSelectors(BaseModel):
    """Define a traffic selector data structure."""

    local: set[Network] = Field(default_factory=set)
    remote: set[Network] = Field(default_factory=set)

    _none_as_default = helpers.none_as_default("local", "remote")


class ConnectionConfigIPsec(BaseModel):
    """Defines an IPsec connection data structure."""

    type: Literal[enums.ConnectionType.IPSEC] = enums.ConnectionType.IPSEC
    # Set a local id for the connection specifically.
    local_id: str | None = None
    remote_addrs: list[Address] = Field(min_length=1)
    remote_id: str | None = None
    ike_version: Literal[1, 2] = 2
    ike_proposal: str = "aes256gcm16-prfsha384-ecp384"
    ike_rekey_time: Int = Field(default=14400, description="seconds")
    ike_reauth_time: Int = Field(default=86400, ge=0, description="seconds; 0: never")
    ipsec_proposal: str = "aes256gcm16-ecp384"
    ipsec_rekey_time: Int = Field(default=3600, description="seconds")
    initiation: Initiation = Field(
        default=Initiation.INITIATOR,
        description="START: set it up; NONE: wait for the peer",
    )
    psk: Secret | None = Field(default=None, description="generated on commit if empty")
    post_quantum: PostQuantumIPsec = Field(default_factory=PostQuantumIPsec)
    traffic_selectors: TrafficSelectors = Field(default_factory=TrafficSelectors)
    ipsec_sas: IPsecSAs = Field(
        default=IPsecSAs.SINGLE,
        description="SINGLE: one for all traffic selectors; PER_AFI: one per address"
        " family; PER_PAIR: one per local and remote network of the same family",
    )

    @field_validator("ike_version", mode="before")
    @classmethod
    def coerce_ike_version(cls, v: object) -> object:
        """Coerces strings to integers."""
        if isinstance(v, str) and v.isascii() and v.isdigit():
            return int(v)
        return number(v)

    @field_validator("ike_proposal", "ipsec_proposal")
    @classmethod
    def no_pq_keywords(cls, v: str) -> str:
        """Hand-written ML-KEM (also without hybrid) and keN_ aren't allowed."""
        if PQ_KEYWORD_RE.search(v):
            msg = "set ML-KEM with post_quantum, not in the proposal"
            raise ValueError(msg)
        return v

    @model_validator(mode="after")
    def check_post_quantum(self) -> ConnectionConfigIPsec:
        """ML-KEM and a PPK need IKEv2; ML-KEM a classical key exchange to add to."""
        if not self.post_quantum.enabled:
            return self
        if self.ike_version != 2:  # noqa: PLR2004
            msg = "post_quantum needs IKEv2"
            raise ValueError(msg)
        if self.post_quantum.key_exchange is None:
            return self
        for name in ("ike_proposal", "ipsec_proposal"):
            if not CLASSICAL_KE_RE.search(getattr(self, name)):
                msg = f"post_quantum needs a classical key exchange in {name}"
                raise ValueError(msg)
        return self

    @model_validator(mode="after")
    def check_split(self) -> ConnectionConfigIPsec:
        """PER_AFI and PER_PAIR need a local and a remote network of a family."""
        local, remote = self.traffic_selectors.local, self.traffic_selectors.remote
        if (
            self.ipsec_sas != IPsecSAs.SINGLE
            and local
            and remote
            and not {n.version for n in local} & {n.version for n in remote}
        ):
            msg = f"{self.ipsec_sas.value} needs local and remote traffic selectors"
            msg += " of the same family"
            raise ValueError(msg)
        return self

    _none_as_default = helpers.none_as_default("traffic_selectors", "post_quantum")
    _upper = helpers.upper("type", "initiation", "ipsec_sas")

    def unset_secrets(self) -> list[str]:
        """Return the secrets that aren't set, e.g. psk: a commit generates them."""
        unset = [] if self.psk else ["psk"]
        ppk = self.post_quantum.ppk
        if self.post_quantum.enabled and ppk is not None and ppk.key is None:
            unset.append("post_quantum.ppk.key")
        return unset

    def weaknesses(self) -> dict[str, tuple[str, object]]:
        """Return what's weak about the connection's cryptography.

        By what it is (e.g. SHORT_PSK): what to tell, and the setting it's about.
        A commit that adds one, or changes its setting, must allow it.
        """
        found: dict[str, tuple[str, object]] = {}
        psk = self.psk.get_secret_value() if self.psk else None
        if psk is not None and len(psk) < PSK_MIN_LENGTH:
            found["SHORT_PSK"] = (
                (
                    f"the PSK has fewer than {PSK_MIN_LENGTH} characters"
                    " (vpnctl generate psk text makes one)"
                ),
                psk,
            )
        if self.ike_version == 1:
            found["IKEV1"] = ("IKEv1", 1)
        proposals = (self.ike_proposal, self.ipsec_proposal)
        weak = sorted(
            {
                algorithm.lower()
                for proposal in proposals
                for algorithm in re.split(r"[-,]", proposal)
                if WEAK_ALGORITHM_RE.fullmatch(algorithm)
            },
        )
        if weak:
            found["WEAK_PROPOSAL"] = (f"weak algorithms: {', '.join(weak)}", proposals)
        # A rekeyed child SA without a key exchange of its own: a stolen IKE SA key
        # decrypts it too.
        if not all(map(CLASSICAL_KE_RE.search, self.ipsec_proposal.split(","))):
            found["NO_PFS"] = (
                "no perfect forward secrecy (ipsec_proposal without a key exchange)",
                self.ipsec_proposal,
            )
        return found

    def add(
        self,
        network_instance: vpnc.models.network_instance.NetworkInstance,
        connection: connections.Connection,
    ) -> str:
        """Create an XFRM interface."""
        xfrm = self.intf_name(network_instance, connection)
        vpn_id = self.if_id(network_instance, connection)

        with (
            state.netns(network_instance.id) as dl,
            state.netns(config.EXTERNAL_NI) as ext,
        ):
            state.ensure_xfrm(dl.ipr, ext.ipr, dl.state, xfrm, vpn_id)
            connection.ensure_mtu_and_addresses(network_instance, dl)

        return xfrm

    def delete(
        self,
        network_instance: vpnc.models.network_instance.NetworkInstance,
        connection: connections.Connection,
    ) -> None:
        """Delete a connection."""
        connection.delete_interface(network_instance)

        name = connection.name(network_instance)
        try:
            with charon.session() as vcs:
                charon.terminate(vcs, ike=name)
        except OSError:
            logger.warning("Terminating the SAs of %s failed.", name, exc_info=True)

    def intf_name(
        self,
        _: vpnc.models.network_instance.NetworkInstance,
        connection: connections.Connection,
    ) -> str:
        """Return the name of the connection interface."""
        return helpers.xfrm_interface_name(connection.id)

    def if_id(
        self,
        network_instance: vpnc.models.network_instance.NetworkInstance,
        connection: connections.Connection,
    ) -> int:
        """Return the XFRM if_id, which the interface and charon's SAs share.

        E.g. 0xC0001001 for C0001-00-1, and 0x10000001 for CORE-1.
        """
        base = 0x10000000
        if network_instance.type == enums.NetworkInstanceType.DOWNLINK:
            base = int(network_instance.id.replace("-", ""), 16) << 4
        return base + connection.id

    def ppk_id(
        self,
        network_instance: vpnc.models.network_instance.NetworkInstance,
        connection: connections.Connection,
    ) -> str | None:
        """Return the PPK id: as configured, or the name and hostname by default.

        E.g. C0001-00-0-hub00. None without a PPK.
        """
        if not (self.post_quantum.enabled and self.post_quantum.ppk):
            return None
        return self.post_quantum.ppk.id or (
            f"{connection.name(network_instance)}-{socket.gethostname()}"
        )


def ppk_id_users(tenants: Iterable[tenant.Tenant]) -> dict[str, list[str]]:
    """Return per PPK id the IPsec connections using it, sorted.

    charon selects a PPK by the id the peer sends, so an id must be unique.
    """
    users: dict[str, list[str]] = {}
    for tenant_config in tenants:
        for network_instance in tenant_config.network_instances.values():
            for connection in network_instance.connections.values():
                cfg = connection.config
                if cfg.type == enums.ConnectionType.IPSEC and (
                    ppk_id := cfg.ppk_id(network_instance, connection)
                ):
                    users.setdefault(ppk_id, []).append(
                        connection.name(network_instance),
                    )
    return {ppk_id: sorted(names) for ppk_id, names in users.items()}
