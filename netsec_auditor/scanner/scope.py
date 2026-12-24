"""Authorization and scope validation — ensures scanning is only performed on authorized targets."""

from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass, field
from ipaddress import IPv4Network, IPv6Network
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml


class ScopeError(Exception):
    """Raised when a target falls outside the authorized scope."""


_LIMITED_BROADCAST = ipaddress.IPv4Address("255.255.255.255")

_TARGET_LIST_FIELDS = (
    "cidr_ranges",
    "domains",
    "ip_addresses",
    "excluded_cidr_ranges",
    "excluded_domains",
    "excluded_ip_addresses",
)


@dataclass
class Scope:
    """Defines the authorized scanning scope."""

    name: str
    description: str = ""
    cidr_ranges: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    ip_addresses: list[str] = field(default_factory=list)
    excluded_cidr_ranges: list[str] = field(default_factory=list)
    excluded_domains: list[str] = field(default_factory=list)
    excluded_ip_addresses: list[str] = field(default_factory=list)
    allowed_ports: list[int] | None = None
    max_scan_rate: int = 100
    authorized_by: str = ""
    authorization_date: str = ""
    authorization_ref: str = ""

    _parsed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list, init=False, repr=False
    )
    _parsed_excluded_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list, init=False, repr=False
    )
    _parsed_ips: set[str] = field(default_factory=set, init=False, repr=False)
    _parsed_excluded_ips: set[str] = field(default_factory=set, init=False, repr=False)
    _excluded_name_ips: set[str] | None = field(default=None, init=False, repr=False)
    _named_ips: set[str] = field(default_factory=set, init=False, repr=False)

    def __post_init__(self) -> None:
        # A YAML scalar where a list is expected would be iterated per character,
        # which silently voids an exclusion such as "excluded_domains: prod.example.com".
        for name in _TARGET_LIST_FIELDS:
            value = getattr(self, name)
            if value is None:
                setattr(self, name, [])
            elif not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ScopeError(f"{name} must be a list of strings")

        try:
            # Strict: "10.0.0.5/16" would otherwise silently authorize the whole /16.
            self._parsed_cidrs = [
                ipaddress.ip_network(cidr, strict=True) for cidr in self.cidr_ranges
            ]
            self._parsed_excluded_cidrs = [
                ipaddress.ip_network(cidr, strict=False) for cidr in self.excluded_cidr_ranges
            ]
            self._parsed_ips = {str(ipaddress.ip_address(ip)) for ip in self.ip_addresses}
            self._parsed_excluded_ips = {
                str(ipaddress.ip_address(ip)) for ip in self.excluded_ip_addresses
            }
        except (TypeError, ValueError) as exc:
            raise ScopeError(f"Invalid IP address or CIDR in scope: {exc}") from None

        if self.allowed_ports is not None:
            if not isinstance(self.allowed_ports, list) or any(
                not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
                for port in self.allowed_ports
            ):
                raise ScopeError("allowed_ports must contain only integers from 1 to 65535")
            self.allowed_ports = sorted(set(self.allowed_ports))
        if not isinstance(self.max_scan_rate, int) or isinstance(self.max_scan_rate, bool):
            raise ScopeError("max_scan_rate must be an integer")
        if self.max_scan_rate < 0:
            raise ScopeError("max_scan_rate cannot be negative")

    def validate_target(self, target: str) -> bool:
        """Check if a target is within authorized scope. Raises ScopeError if not.

        Accepts bare IPs, hostnames, full URLs, and CIDR ranges.
        """
        self.resolve_in_scope(target)
        return True

    def resolve_in_scope(
        self, target: str
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """Validate ``target`` and return its authorized, resolved IP addresses.

        Returns every resolved address for a host/URL target so a caller can pin a
        connection to a validated IP (closing the DNS-rebinding window between the
        scope check and the actual connect), or an empty list for a CIDR target.
        Raises :class:`ScopeError` if the target is out of scope.
        """
        host = self._extract_host(target)

        if "/" in host:
            self._validate_network(host, target)
            return []

        if self._domain_matches(host, self.excluded_domains, include_subdomains=True):
            raise ScopeError(f"Target {target} is an explicitly excluded domain")

        ips = self._resolve_to_ips(host)

        for ip in ips:
            self._refuse_address(ip, target)

        if self._domain_matches(host, self.domains):
            self._named_ips.update(str(ip) for ip in ips)
            return list(ips)

        if all(self._ip_is_authorized(ip) for ip in ips):
            return list(ips)

        raise ScopeError(
            f"Target {target} ({', '.join(str(ip) for ip in ips)}) is NOT in authorized scope. "
            f"Authorized ranges: {self.cidr_ranges}, domains: {self.domains}"
        )

    def validate_scanned_address(self, address: str) -> bool:
        """Check an address that a scan returned. Raises ScopeError if it may not be probed.

        Like :meth:`validate_target`, but an address that an authorized domain resolved
        to counts as in scope: the scan was handed that address, not the name.
        """
        ip = ipaddress.ip_address(address)
        self._refuse_address(ip, address)
        if str(ip) in self._named_ips or self._ip_is_authorized(ip):
            return True
        raise ScopeError(f"Scanned address {address} is NOT in authorized scope")

    def _refuse_address(
        self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, target: str
    ) -> None:
        """Raise for a group address and for anything the scope explicitly excludes."""
        self._refuse_group_address(ip, target)
        for form in self._equivalent_addresses(ip):
            for excluded_cidr in self._parsed_excluded_cidrs:
                if form in excluded_cidr:
                    raise ScopeError(
                        f"Target {target} ({ip}) is in excluded range {excluded_cidr}"
                    )

            if str(form) in self._parsed_excluded_ips:
                raise ScopeError(f"Target {target} ({ip}) is explicitly excluded")

            if str(form) in self._excluded_domain_addresses():
                raise ScopeError(f"Target {target} ({ip}) is an address of an excluded domain")

    def _refuse_group_address(
        self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address, target: str
    ) -> None:
        """Refuse addresses that reach many hosts, or this one, instead of the named host.

        A multicast group, the limited broadcast, a subnet's directed broadcast and
        the unspecified address (a connect to it lands on the local machine) would
        send probes to hosts the scope never listed, even though the address itself
        sits inside an authorized range.
        """
        for form in self._equivalent_addresses(ip):
            if form.is_multicast or form.is_unspecified or form == _LIMITED_BROADCAST:
                raise ScopeError(
                    f"Target {target} ({ip}) is a multicast, broadcast or unspecified address"
                )
            if str(form) in self._parsed_ips:
                continue
            for cidr in self._parsed_cidrs:
                if (
                    isinstance(cidr, IPv4Network)
                    and cidr.prefixlen <= 30
                    and form == cidr.broadcast_address
                ):
                    raise ScopeError(
                        f"Target {target} ({ip}) is the broadcast address of {cidr}"
                    )

    def _ip_is_authorized(self, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
        """Return whether an address is explicitly or range-authorized."""
        return str(ip) in self._parsed_ips or any(ip in cidr for cidr in self._parsed_cidrs)

    @staticmethod
    def _equivalent_addresses(
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    ) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        """Return ``ip`` with the other spellings that reach the same host.

        A connection to ``::ffff:a.b.c.d`` goes out over IPv4 to ``a.b.c.d``, and a
        zone (``fe80::1%eth0``) selects an interface, not a different address.
        """
        forms: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [ip]
        if isinstance(ip, ipaddress.IPv6Address):
            if ip.scope_id is not None:
                forms.append(ipaddress.IPv6Address(int(ip)))
            if ip.ipv4_mapped is not None:
                forms.append(ip.ipv4_mapped)
        return forms

    def _validate_network(self, network_str: str, target: str) -> bool:
        """Validate a CIDR target: authorized only if fully contained in an in-scope range."""
        try:
            network = ipaddress.ip_network(network_str, strict=False)
        except ValueError:
            raise ScopeError(f"Invalid target range: {target}") from None

        for excluded in self._parsed_excluded_cidrs:
            try:
                if network.overlaps(excluded):
                    raise ScopeError(f"Target range {target} overlaps excluded range {excluded}")
            except TypeError:
                continue

        for excluded_ip in self._parsed_excluded_ips | self._excluded_domain_addresses():
            ip = ipaddress.ip_address(excluded_ip)
            try:
                if ip in network:
                    raise ScopeError(
                        f"Target range {target} contains excluded address {excluded_ip}"
                    )
            except TypeError:
                continue

        for cidr in self._parsed_cidrs:
            if self._subnet_of(network, cidr):
                return True

        raise ScopeError(
            f"Target range {target} is NOT within authorized scope. "
            f"Authorized ranges: {self.cidr_ranges}"
        )

    @staticmethod
    def _subnet_of(
        network: IPv4Network | IPv6Network, cidr: IPv4Network | IPv6Network
    ) -> bool:
        """True if ``network`` is a subnet of ``cidr``; mixed IP versions never match."""
        if isinstance(network, IPv4Network) and isinstance(cidr, IPv4Network):
            return network.subnet_of(cidr)
        if isinstance(network, IPv6Network) and isinstance(cidr, IPv6Network):
            return network.subnet_of(cidr)
        return False

    def validate_port(self, port: int) -> bool:
        """Check if a port is within allowed range."""
        if self.allowed_ports is None:
            return True
        if port in self.allowed_ports:
            return True
        raise ScopeError(f"Port {port} is not in allowed ports: {self.allowed_ports}")

    def _excluded_domain_addresses(self) -> set[str]:
        """Addresses of the excluded hostnames, resolved once, so IP and range targets
        cannot reach a host that is excluded by name; wildcards cannot be resolved."""
        if self._excluded_name_ips is None:
            addresses: set[str] = set()
            for domain in self.excluded_domains:
                name = domain.strip().rstrip(".")
                if not name or name.startswith("*."):
                    continue
                try:
                    addresses.update(str(ip) for ip in self._resolve_to_ips(name))
                except ScopeError:
                    continue
            self._excluded_name_ips = addresses
        return self._excluded_name_ips

    @staticmethod
    def _extract_host(target: str) -> str:
        """Strip a URL scheme/path or a trailing :port, returning the bare host (or network)."""
        target = target.strip()
        if "://" in target:
            return urlparse(target).hostname or target
        if target.startswith("[") and "]:" in target:  # [IPv6]:port
            host, _, port = target[1:].partition("]:")
            if port.isdigit():
                return host
        elif target.count(":") == 1:  # host:port (a bare IPv6 address has several colons)
            host, _, port = target.partition(":")
            if host and port.isdigit():
                return host
        return target

    @staticmethod
    def _domain_matches(
        host: str, patterns: list[str], *, include_subdomains: bool = False
    ) -> bool:
        """Match a host against domain patterns, supporting '*.example.com' wildcards.

        ``include_subdomains`` also matches everything beneath a bare pattern. It is
        set for exclusions so that excluding ``prod.example.com`` also excludes
        ``db.prod.example.com`` — an exclusion that silently covered less than the
        operator intended would authorize scanning the host they meant to protect.
        """
        host = host.lower().rstrip(".")
        for pattern in patterns:
            pattern = pattern.lower().rstrip(".")
            if pattern == host:
                return True
            if pattern.startswith("*.") and host.endswith(pattern[1:]):
                return True
            if include_subdomains and host.endswith(f".{pattern}"):
                return True
        return False

    @staticmethod
    def _resolve_to_ips(
        target: str,
    ) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
        """Resolve a host string to every unique IP address returned by DNS."""
        target = target.strip()
        try:
            return (ipaddress.ip_address(target),)
        except ValueError:
            pass

        try:
            resolved = {
                ipaddress.ip_address(info[4][0]) for info in socket.getaddrinfo(target, None)
            }
            if not resolved:
                raise ScopeError(f"Cannot resolve target: {target}")
            return tuple(sorted(resolved, key=lambda ip: (ip.version, int(ip))))
        except (socket.gaierror, IndexError, ValueError):
            raise ScopeError(f"Cannot resolve target: {target}") from None

    @classmethod
    def from_yaml(cls, path: Path) -> Scope:
        """Load scope definition from a YAML file."""
        try:
            with path.open(encoding="utf-8") as f:
                data = yaml.safe_load(f)
        except (OSError, yaml.YAMLError) as exc:
            raise ScopeError(f"Cannot load scope file {path}: {exc}") from None
        if not isinstance(data, dict):
            raise ScopeError("Scope file must contain a YAML mapping")
        try:
            return cls(**data)
        except TypeError as exc:
            raise ScopeError(f"Invalid scope schema: {exc}") from None

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "cidr_ranges": self.cidr_ranges,
            "domains": self.domains,
            "ip_addresses": self.ip_addresses,
            "excluded_cidr_ranges": self.excluded_cidr_ranges,
            "excluded_domains": self.excluded_domains,
            "excluded_ip_addresses": self.excluded_ip_addresses,
            "allowed_ports": self.allowed_ports,
            "max_scan_rate": self.max_scan_rate,
            "authorized_by": self.authorized_by,
            "authorization_date": self.authorization_date,
            "authorization_ref": self.authorization_ref,
        }
