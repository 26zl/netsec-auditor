"""Tests for scope authorization — the tool's core safety control."""

from __future__ import annotations

import pytest

from netsec_auditor.scanner.scope import Scope, ScopeError


def test_ip_in_authorized_cidr() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"])
    assert scope.validate_target("10.0.0.5") is True


def test_ip_outside_scope_is_rejected() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"])
    with pytest.raises(ScopeError):
        scope.validate_target("192.168.1.1")


def test_excluded_cidr_overrides_authorized_range() -> None:
    scope = Scope(
        name="t",
        cidr_ranges=["10.0.0.0/24"],
        excluded_cidr_ranges=["10.0.0.0/28"],
    )
    with pytest.raises(ScopeError):
        scope.validate_target("10.0.0.5")
    assert scope.validate_target("10.0.0.20") is True


def test_explicit_ip_and_excluded_ip() -> None:
    scope = Scope(
        name="t",
        ip_addresses=["203.0.113.10"],
        excluded_ip_addresses=["203.0.113.11"],
    )
    assert scope.validate_target("203.0.113.10") is True
    with pytest.raises(ScopeError):
        scope.validate_target("203.0.113.11")


def test_url_scheme_is_stripped_before_matching() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"])
    assert scope.validate_target("https://10.0.0.5:8443/admin") is True


def test_domain_match_and_exclusion() -> None:
    # localhost resolves offline, so this needs no network.
    scope = Scope(name="t", domains=["localhost"])
    assert scope.validate_target("localhost") is True
    assert scope.validate_target("http://localhost:8080/x") is True

    excluded = Scope(name="t", domains=["localhost"], excluded_domains=["localhost"])
    with pytest.raises(ScopeError):
        excluded.validate_target("localhost")


def test_cidr_target_subnet_containment() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/16"])
    # A subnet fully inside the authorized range is allowed.
    assert scope.validate_target("10.0.1.0/24") is True
    # A range broader than anything authorized is rejected (fail-closed).
    with pytest.raises(ScopeError):
        scope.validate_target("10.0.0.0/8")


def test_cidr_target_overlapping_exclusion_is_rejected() -> None:
    scope = Scope(
        name="t",
        cidr_ranges=["10.0.0.0/16"],
        excluded_cidr_ranges=["10.0.5.0/24"],
    )
    with pytest.raises(ScopeError):
        scope.validate_target("10.0.5.0/25")


def test_cidr_target_containing_excluded_ip_is_rejected() -> None:
    scope = Scope(
        name="t",
        cidr_ranges=["10.0.0.0/24"],
        excluded_ip_addresses=["10.0.0.42"],
    )
    with pytest.raises(ScopeError, match="excluded address"):
        scope.validate_target("10.0.0.0/24")


def test_all_dns_answers_must_be_authorized(monkeypatch: pytest.MonkeyPatch) -> None:
    answers = [
        (2, 1, 6, "", ("10.0.0.10", 0)),
        (2, 1, 6, "", ("192.0.2.10", 0)),
    ]
    monkeypatch.setattr("socket.getaddrinfo", lambda *_args: answers)
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"])
    with pytest.raises(ScopeError):
        scope.validate_target("multi.example")


def test_invalid_scope_limits_are_rejected() -> None:
    with pytest.raises(ScopeError, match="allowed_ports"):
        Scope(name="t", allowed_ports=[0, 443])
    with pytest.raises(ScopeError, match="max_scan_rate"):
        Scope(name="t", max_scan_rate=-1)


def test_unresolvable_target_raises() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"])
    with pytest.raises(ScopeError):
        scope.validate_target("this-host-does-not-exist.invalid")


def _fake_dns(addresses: dict[str, str]):
    def getaddrinfo(host, *_args, **_kwargs):
        return [(2, 1, 6, "", (addresses.get(host, "10.0.0.7"), 0))]

    return getaddrinfo


def test_excluded_domain_covers_subdomains(monkeypatch: pytest.MonkeyPatch) -> None:
    # Excluding a name must also exclude everything beneath it, or an operator who
    # excluded prod would still scan db.prod.
    monkeypatch.setattr("socket.getaddrinfo", _fake_dns({"prod.example.com": "10.0.0.99"}))
    scope = Scope(
        name="t",
        cidr_ranges=["10.0.0.0/24"],
        domains=["*.example.com"],
        excluded_domains=["prod.example.com"],
    )
    assert scope.validate_target("api.example.com") is True
    for excluded in ("prod.example.com", "db.prod.example.com", "a.b.prod.example.com"):
        with pytest.raises(ScopeError):
            scope.validate_target(excluded)


def test_scalar_target_list_is_rejected_instead_of_voiding_an_exclusion(tmp_path) -> None:
    # Iterated per character, "excluded_domains: prod.example.com" excluded nothing.
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "name: t\n"
        "domains: ['*.example.com']\n"
        "excluded_domains: prod.example.com\n",
        encoding="utf-8",
    )
    with pytest.raises(ScopeError, match="excluded_domains must be a list"):
        Scope.from_yaml(scope_file)
    with pytest.raises(ScopeError, match="ip_addresses must be a list"):
        Scope(name="t", ip_addresses=[10])  # type: ignore[list-item]


def test_empty_target_list_key_means_no_entries(tmp_path) -> None:
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        "name: t\ncidr_ranges: ['10.0.0.0/24']\nexcluded_domains:\n", encoding="utf-8"
    )
    scope = Scope.from_yaml(scope_file)
    assert scope.excluded_domains == []
    assert scope.validate_target("10.0.0.5") is True


def test_wildcard_domain_matching() -> None:
    # Scope wildcards authorize all subdomains (broad, matches operator intent).
    match = Scope._domain_matches
    assert match("api.example.com", ["*.example.com"]) is True
    assert match("a.b.example.com", ["*.example.com"]) is True
    assert match("example.com", ["example.com"]) is True
    assert match("example.com", ["*.example.com"]) is False
    assert match("evil.com", ["*.example.com", "example.com"]) is False


def test_validate_port_semantics() -> None:
    unrestricted = Scope(name="t")
    assert unrestricted.validate_port(8080) is True

    restricted = Scope(name="t", allowed_ports=[80, 443])
    assert restricted.validate_port(443) is True
    with pytest.raises(ScopeError):
        restricted.validate_port(8080)


def test_excluded_domain_address_is_excluded_from_ip_and_range_targets(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A host excluded by name stays excluded when reached by its address or a range.
    monkeypatch.setattr("socket.getaddrinfo", _fake_dns({"prod.example.com": "10.0.0.99"}))
    scope = Scope(
        name="t",
        cidr_ranges=["10.0.0.0/24"],
        domains=["*.example.com"],
        excluded_domains=["prod.example.com"],
    )
    with pytest.raises(ScopeError, match="excluded domain"):
        scope.validate_target("10.0.0.99")
    with pytest.raises(ScopeError, match="excluded address 10.0.0.99"):
        scope.validate_target("10.0.0.0/24")
    assert scope.validate_target("10.0.0.0/26") is True


def test_host_port_targets_are_matched_on_the_host() -> None:
    extract = Scope._extract_host
    assert extract("10.0.0.5:8080") == "10.0.0.5"
    assert extract("[fe80::1]:8443") == "fe80::1"
    assert extract("fe80::1") == "fe80::1"
    assert extract("device.local:abc") == "device.local:abc"
    scope = Scope(name="t", ip_addresses=["10.0.0.5"])
    assert scope.validate_target("10.0.0.5:8080") is True


@pytest.mark.parametrize(
    "exclusion",
    [
        {"excluded_ip_addresses": ["10.0.0.5"]},
        {"excluded_cidr_ranges": ["10.0.0.0/28"]},
        {"excluded_domains": ["prod.example.com"]},
    ],
)
def test_ipv4_mapped_dns_answer_cannot_reach_an_excluded_address(
    monkeypatch: pytest.MonkeyPatch, exclusion: dict[str, list[str]]
) -> None:
    # A connection to ::ffff:10.0.0.5 goes out over IPv4, to the excluded host itself.
    answers = {
        "prod.example.com": "10.0.0.5",
        "alias.example.com": "::ffff:10.0.0.5",
        "other.example.com": "::ffff:10.0.0.40",
    }
    monkeypatch.setattr("socket.getaddrinfo", _fake_dns(answers))
    scope = Scope(name="t", domains=["*.example.com"], **exclusion)
    with pytest.raises(ScopeError, match="excluded"):
        scope.validate_target("alias.example.com")
    with pytest.raises(ScopeError, match="excluded"):
        scope.validate_target("https://alias.example.com/login")
    assert scope.validate_target("other.example.com") is True


def test_zoned_address_cannot_reach_an_excluded_address() -> None:
    # The zone selects an interface; fe80::1%eth0 is still the excluded fe80::1.
    scope = Scope(name="t", cidr_ranges=["fe80::/64"], excluded_ip_addresses=["fe80::1"])
    with pytest.raises(ScopeError, match="explicitly excluded"):
        scope.validate_target("fe80::1%eth0")
    assert scope.validate_target("fe80::2%eth0") is True


def test_authorized_range_with_host_bits_is_rejected() -> None:
    with pytest.raises(ScopeError, match="host bits"):
        Scope(name="t", cidr_ranges=["10.0.0.5/16"])


def test_exclusion_with_host_bits_still_covers_its_whole_network() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/16"], excluded_cidr_ranges=["10.0.5.7/24"])
    with pytest.raises(ScopeError):
        scope.validate_target("10.0.5.200")


@pytest.mark.parametrize(
    "target", ["224.0.0.1", "239.255.255.250", "255.255.255.255", "0.0.0.0", "ff02::1", "::"]
)
def test_group_and_unspecified_addresses_are_refused_even_if_listed(target: str) -> None:
    scope = Scope(name="t", ip_addresses=[target])
    with pytest.raises(ScopeError, match="multicast, broadcast or unspecified"):
        scope.validate_target(target)


def test_directed_broadcast_of_an_authorized_range_is_refused() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"])
    with pytest.raises(ScopeError, match="broadcast address"):
        scope.validate_target("10.0.0.255")
    assert scope.validate_target("10.0.0.254") is True


def test_directed_broadcast_can_be_authorized_as_an_explicit_address() -> None:
    scope = Scope(name="t", cidr_ranges=["10.0.0.0/24"], ip_addresses=["10.0.0.255"])
    assert scope.validate_target("10.0.0.255") is True


def test_scanned_address_is_in_scope_only_after_an_authorized_name_resolved_to_it(
    monkeypatch,
) -> None:
    monkeypatch.setattr("socket.getaddrinfo", _fake_dns({"device.example.com": "192.0.2.9"}))
    scope = Scope(name="t", domains=["device.example.com"], cidr_ranges=["10.0.0.0/24"])
    with pytest.raises(ScopeError, match="NOT in authorized scope"):
        scope.validate_scanned_address("192.0.2.9")

    scope.resolve_in_scope("device.example.com")

    assert scope.validate_scanned_address("192.0.2.9") is True
    assert scope.validate_scanned_address("10.0.0.5") is True
    with pytest.raises(ScopeError, match="broadcast address"):
        scope.validate_scanned_address("10.0.0.255")
    # A target typed as an address still needs an address or range in the scope.
    with pytest.raises(ScopeError, match="NOT in authorized scope"):
        scope.validate_target("192.0.2.9")
