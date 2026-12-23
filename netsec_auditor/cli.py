"""CLI entry point for NetSec Auditor — authorized security scanning toolkit."""

from __future__ import annotations

import asyncio
import importlib.resources
import ipaddress
import math
import os
import re
import sys
from collections.abc import Coroutine
from pathlib import Path
from typing import Annotated, Any, TypeVar
from urllib.parse import urlparse

import typer
from rich.console import Console
from rich.markup import escape as _escape_markup
from rich.panel import Panel
from rich.table import Table

from netsec_auditor import __version__
from netsec_auditor.capture.pcap import CaptureFormatError, analyze_pcap
from netsec_auditor.discovery import DEFAULT_PROBE_PORTS, PassiveSniffer, fast_discover
from netsec_auditor.discovery.fast import TargetLimitError
from netsec_auditor.discovery.masscan import masscan_discover
from netsec_auditor.integrations import nse
from netsec_auditor.intel import EpssClient, InternetDbClient, KevCatalog, enrich_cves
from netsec_auditor.profiles import (
    IOT_PORTS,
    OT_PORTS,
    Profile,
    apply_interlock,
    get_profile,
)
from netsec_auditor.protocols import all_specs
from netsec_auditor.protocols.base import ProbeResult
from netsec_auditor.protocols.scan import identify_services
from netsec_auditor.report.generator import ReportGenerator, mask_mac
from netsec_auditor.scanner.engine import (
    COMMON_PORTS,
    TOP_1000_PORTS,
    HostResult,
    NetworkDiscovery,
    PortScanner,
    ScanResult,
    is_privileged,
)
from netsec_auditor.scanner.scope import Scope, ScopeError
from netsec_auditor.utils.logging import configure_logging, get_logger
from netsec_auditor.vuln.detector import CVEQueryClient, VulnerabilityScanner, VulnScanResult
from netsec_auditor.web.scanner import WebScanner, WebScanResult
from netsec_auditor.wireless import WirelessInventory, detect_evil_twins
from netsec_auditor.wireless.ble import scan_ble
from netsec_auditor.wireless.wifi import scan_wifi
from netsec_auditor.wireless.wigle import WardriveFormatError, load_wardrive

app = typer.Typer(
    name="netsec-auditor",
    help="Network Security Auditor — authorized infrastructure security scanning toolkit",
    add_completion=False,
    # Locals in a crash traceback can include API keys and captured data.
    pretty_exceptions_show_locals=False,
)

# Emoji codes are off so a name such as ":lock: Corp" cannot render a fake security cue.
console = Console(emoji=False)
logger = get_logger(__name__)

_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]")


def escape(text: str) -> str:
    """Escape Rich markup and drop control and bidi characters, which device data can
    use to inject ANSI/OSC terminal sequences or reorder displayed text."""
    return _escape_markup(_CONTROL_CHARS.sub("", text))


def _print_banner() -> None:
    """Print the chafa logo + wordmark banner (best-effort; skipped if assets missing)."""
    data = importlib.resources.files("netsec_auditor.data")
    try:
        sys.stdout.write(data.joinpath("logo.ans").read_text(encoding="utf-8"))
        sys.stdout.write("\n")
    except (OSError, ModuleNotFoundError):
        pass
    try:
        wordmark = data.joinpath("wordmark.txt").read_text(encoding="utf-8").rstrip("\n")
    except (OSError, ModuleNotFoundError):
        wordmark = "NetSec Auditor"
    console.print(wordmark, style="bold cyan", markup=False, highlight=False)
    console.print(
        "  [green]authorized network · OT/ICS · web · wireless auditor[/green]    "
        f"[dim]v{__version__}[/dim]",
        highlight=False,
    )


def _version_callback(value: bool) -> None:
    if value:
        _print_banner()
        raise typer.Exit()


T = TypeVar("T")

_PORTS_HELP = (
    "Ports: comma-separated numbers or ranges, 'common', 'top1000' or 'all' "
    "(default: common plus OT/ICS ports, which engages the OT safety interlock)"
)


def _run_async(coro: Coroutine[Any, Any, T]) -> T:
    """Run an async command body, converting scope/limit errors to clean CLI errors.

    Out-of-scope targets and oversized ranges are user-input mistakes; surfacing
    them as ``BadParameter`` gives a tidy message and a non-zero exit instead of a
    traceback from deep in the scan pipeline.
    """
    try:
        return asyncio.run(coro)
    except (ScopeError, TargetLimitError) as exc:
        raise typer.BadParameter(str(exc)) from None


def _scan_ports(spec: str | None) -> list[int]:
    """Ports for scan/vuln/full: by default the common set plus OT/ICS ports, so
    the engine's OT interlock engages; an explicit --ports list is used as given."""
    if spec is None:
        return sorted(set(COMMON_PORTS) | OT_PORTS)
    return _parse_ports(spec)


def _report_generator(output: Path | None) -> ReportGenerator | None:
    """Create the report directory before any scanning, so a bad --output fails fast."""
    if output is None:
        return None
    try:
        return ReportGenerator(output_dir=output)
    except OSError as exc:
        raise typer.BadParameter(f"cannot use {output}: {exc}", param_hint="--output") from None


def _print_report_paths(paths: dict[str, Path]) -> None:
    console.print("\n[green]Reports generated:[/green]")
    for fmt_name, path in paths.items():
        console.print(f"  {fmt_name}: {escape(str(path))}")


_STATE = {"ot_safe": False}


@app.callback(invoke_without_command=True)
def callback(
    ctx: typer.Context,
    version: Annotated[
        bool,
        typer.Option(
            "--version", "-V", callback=_version_callback, is_eager=True,
            help="Show the banner and version, then exit",
        ),
    ] = False,
    verbose: Annotated[
        bool,
        typer.Option("--verbose", "-v", help="Enable verbose logging"),
    ] = False,
    json_logs: Annotated[
        bool,
        typer.Option("--json-logs", help="Output logs in JSON format"),
    ] = False,
    ot_safe: Annotated[
        bool,
        typer.Option("--ot-safe", help="Force the gentle OT-safe profile for all probing"),
    ] = False,
) -> None:
    """NetSec Auditor — authorized security scanning toolkit."""
    level = "DEBUG" if verbose else "INFO"
    configure_logging(level=level, json_output=json_logs)
    _STATE["ot_safe"] = ot_safe
    # Bare invocation: greet with the banner, then the command help.
    if ctx.invoked_subcommand is None:
        _print_banner()
        console.print()
        console.print(ctx.get_help())
        raise typer.Exit()


def _probe_profile(open_ports: set[int]) -> Profile:
    """Pick the identification profile, honouring a forced --ot-safe."""
    if _STATE["ot_safe"]:
        return get_profile("ot")
    return apply_interlock(get_profile("it"), open_ports, forced=False)


def _port_scanner(scope: Scope, profile: Profile | None = None) -> PortScanner:
    """Build a scanner whose nmap timing comes from the active safety profile."""
    prof = profile or get_profile("ot" if _STATE["ot_safe"] else "it")
    return PortScanner(
        scope=scope,
        timing_template=prof.timing_template,
        version_intensity=prof.version_intensity,
        max_retries=1 if prof.scan_delay else 2,
    )


def _note_os_detection_skipped(scope: Scope, ports: list[int]) -> None:
    """Say why -O will not run: the OT safety interlock disables it alongside OT/ICS ports."""
    if set(_allowed_ports(scope, ports)) & OT_PORTS:
        console.print(
            "[yellow]OS detection skipped: the scan includes OT/ICS ports, and the OT "
            "safety interlock disables -O for them.[/yellow]"
        )


def _allowed_ports(scope: Scope, ports: list[int] | set[int]) -> list[int]:
    """Filter probe ports through the engagement's explicit allow-list."""
    unique = sorted(set(ports))
    if scope.allowed_ports is None:
        return unique
    return [port for port in unique if port in scope.allowed_ports]


@app.command()
def scan(
    targets: Annotated[
        list[str],
        typer.Argument(help="Target IPs, CIDR ranges, or hostnames to scan"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option(
            "--scope", "-s",
            exists=True,
            help="Path to scope definition YAML file",
        ),
    ] = None,
    ports: Annotated[
        str | None,
        typer.Option("--ports", "-p", help=_PORTS_HELP),
    ] = None,
    scan_type: Annotated[
        str,
        typer.Option(
            "--scan-type", "-t",
            help="Scan type: syn, connect, udp",
        ),
    ] = "syn",
    service_detection: Annotated[
        bool,
        typer.Option(
            "--service-detection/--no-service-detection",
            help="Enable service version detection",
        ),
    ] = True,
    os_detection: Annotated[
        bool,
        typer.Option("--os-detection/--no-os-detection", help="Enable OS fingerprinting"),
    ] = False,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Max concurrent scans"),
    ] = 10,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for reports"),
    ] = None,
    format: Annotated[
        str | None,
        typer.Option(
            "--format", "-f",
            help="Report format: json, html, pdf, all, none (written to ./reports "
            "when given without --output)",
        ),
    ] = None,
) -> None:
    """Run a network port scan against authorized targets."""
    scope = _load_scope(scope_file, targets)
    port_list = _scan_ports(ports)
    report_format = (format or "all").lower()
    if report_format not in {"json", "html", "pdf", "all", "none"}:
        raise typer.BadParameter("format must be one of: json, html, pdf, all, none")
    if scan_type.lower() not in {"syn", "connect", "udp"}:
        raise typer.BadParameter("scan type must be one of: syn, connect, udp")
    if concurrency < 1:
        raise typer.BadParameter("concurrency must be at least one")
    if os_detection:
        _note_os_detection_skipped(scope, port_list)

    console.print(Panel.fit(
        f"[bold cyan]NetSec Auditor — Network Scan[/bold cyan]\n"
        f"Targets: {len(targets)} | Ports: {len(port_list)} | "
        f"Type: {scan_type} | Service detection: {service_detection}",
        border_style="cyan",
    ))

    write_reports = report_format != "none" and (output is not None or format is not None)
    report_gen = _report_generator(output or Path("reports")) if write_reports else None
    scanner = _port_scanner(scope)

    async def _run() -> bool:
        result = await scanner.scan_network(
            targets=targets,
            ports=port_list,
            scan_type=scan_type,
            service_detection=service_detection,
            os_detection=os_detection,
            concurrency=concurrency,
        )
        _display_scan_results(result)
        incomplete = _warn_failed_scans(result)

        if report_gen:
            _print_report_paths(report_gen.generate_all(
                scan_result=result,
                title="Network Scan Report",
                scope_name=scope.name,
                formats=None if report_format == "all" else {report_format},
            ))
        return incomplete

    if _run_async(_run()):
        raise typer.Exit(1)


@app.command()
def discover(
    cidr: Annotated[
        str,
        typer.Argument(help="CIDR range to discover (e.g., 192.168.1.0/24)"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--scope", "-s", exists=True, help="Scope definition YAML"),
    ] = None,
    method: Annotated[
        str,
        typer.Option("--method", "-m", help="Discovery method: ping, arp, both"),
    ] = "both",
    fast: Annotated[
        bool,
        typer.Option("--fast", help="Fast connect-sweep for large ranges (unprivileged)"),
    ] = False,
) -> None:
    """Discover live hosts on a network."""
    _require_network(cidr)
    scope = _load_scope(scope_file, [cidr])
    method = method.lower()
    if method not in {"ping", "arp", "both"}:
        raise typer.BadParameter("method must be one of: ping, arp, both")

    console.print(f"[cyan]Discovering hosts on {cidr}...[/cyan]")

    discovery = NetworkDiscovery(scope=scope)

    async def _run() -> None:
        if fast:
            scope.validate_target(cidr)
            probe_ports = _allowed_ports(scope, DEFAULT_PROBE_PORTS)
            if not probe_ports:
                console.print("[yellow]No discovery ports are allowed by the scope.[/yellow]")
                return
            masscan_rate = scope.max_scan_rate or 1000
            hosts = (
                await masscan_discover(
                    [cidr], ports=",".join(str(port) for port in probe_ports), rate=masscan_rate
                )
                if is_privileged()
                else None
            )
            source = "masscan"
            if hosts is None:
                try:
                    hosts = await fast_discover(
                        [cidr],
                        ports=probe_ports,
                        rate_per_second=scope.max_scan_rate,
                    )
                except TargetLimitError as exc:
                    raise typer.BadParameter(str(exc)) from None
                source = "connect-sweep"
            console.print(f"[green]Fast discovery ({source}): {len(hosts)} live hosts[/green]")
            if hosts:
                table = Table(title="Discovered Hosts")
                table.add_column("IP Address", style="cyan")
                for host in hosts:
                    table.add_row(host)
                console.print(table)
            else:
                console.print("[yellow]No live hosts discovered.[/yellow]")
            return

        live_hosts: list[str] = []
        arp_results: list[dict[str, str]] = []

        if method in ("ping", "both"):
            hosts = await discovery.ping_sweep(cidr)
            live_hosts.extend(hosts)
            console.print(f"[green]Ping sweep: {len(hosts)} hosts found[/green]")

        if method in ("arp", "both"):
            if is_privileged():
                arp_results = await discovery.arp_scan(cidr)
                for r in arp_results:
                    if r["ip"] not in live_hosts:
                        live_hosts.append(r["ip"])
                console.print(f"[green]ARP scan: {len(arp_results)} hosts found[/green]")
            else:
                console.print("[yellow]ARP scan skipped: it needs root (raw sockets).[/yellow]")

        if live_hosts:
            table = Table(title="Discovered Hosts")
            table.add_column("IP Address", style="cyan")
            table.add_column("MAC Address", style="green")
            for host in sorted(set(live_hosts)):
                mac = next((r["mac"] for r in arp_results if r["ip"] == host), "N/A")
                table.add_row(host, mac)
            console.print(table)
        else:
            console.print("[yellow]No live hosts discovered.[/yellow]")

    _run_async(_run())


@app.command()
def vuln(
    targets: Annotated[
        list[str],
        typer.Argument(help="Target IPs or hostnames to scan for vulnerabilities"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--scope", "-s", exists=True, help="Scope definition YAML"),
    ] = None,
    ports: Annotated[
        str | None,
        typer.Option("--ports", "-p", help=_PORTS_HELP),
    ] = None,
    cve_check: Annotated[
        bool,
        typer.Option("--cve-check/--no-cve-check", help="Query NVD for CVEs"),
    ] = False,
    nvd_api_key: Annotated[
        str | None,
        typer.Option(
            "--nvd-api-key",
            envvar="NVD_API_KEY",
            help="NVD API key for CVE queries (prefer NVD_API_KEY)",
        ),
    ] = None,
    use_nse: Annotated[
        bool,
        typer.Option("--nse", help="Also run curated nmap NSE deep checks (needs nmap)"),
    ] = False,
    nse_ics: Annotated[
        bool,
        typer.Option(
            "--nse-ics",
            help="Add the ICS/OT NSE scripts — these send protocol requests to PLCs",
        ),
    ] = False,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for reports"),
    ] = None,
) -> None:
    """Scan targets for known vulnerabilities and misconfigurations."""
    scope = _load_scope(scope_file, targets)
    port_list = _scan_ports(ports)
    report_gen = _report_generator(output)

    console.print(Panel.fit(
        f"[bold red]NetSec Auditor — Vulnerability Scan[/bold red]\n"
        f"Targets: {len(targets)} | Ports: {len(port_list)} | CVE check: {cve_check}",
        border_style="red",
    ))

    scanner = _port_scanner(scope)
    vuln_scanner = VulnerabilityScanner()
    cve_client = CVEQueryClient(api_key=nvd_api_key or "") if cve_check else None

    async def _run() -> bool:
        scan_type = "syn"
        if not is_privileged():
            console.print(
                "[yellow]Not root — using a TCP connect scan (SYN requires root).[/yellow]"
            )
            scan_type = "connect"
        scan_result = await scanner.scan_network(
            targets=targets,
            ports=port_list,
            scan_type=scan_type,
            service_detection=True,
            concurrency=10,
        )
        incomplete = _warn_failed_scans(scan_result)

        vuln_results = await vuln_scanner.scan_hosts(scan_result.hosts)

        if cve_client:
            for vr in vuln_results:
                for vuln in vr.vulnerabilities:
                    if vuln.cve_id:
                        cve_detail = await cve_client.get_cve(vuln.cve_id)
                        if cve_detail:
                            vuln.cvss_score = cve_detail.get("cvss_score", 0.0)
                            vuln.cvss_vector = cve_detail.get("cvss_vector", "")
                            vuln.references = cve_detail.get("references", [])

        _display_vuln_results(vuln_results)
        await _display_cve_priorities(vuln_results)

        if use_nse:
            # ICS scripts are nmap-"intrusive" and talk to PLCs, so they are opt-in.
            script_sets = ["smb", "snmp", "tls"]
            if nse_ics:
                script_sets.append("ics")
            await _run_nse_checks(scope, scan_result.hosts, script_sets)

        if report_gen:
            _print_report_paths(report_gen.generate_all(
                scan_result=scan_result,
                vuln_results=vuln_results,
                title="Vulnerability Assessment Report",
                scope_name=scope.name,
            ))

        if cve_client:
            await cve_client.close()
        return incomplete

    if _run_async(_run()):
        raise typer.Exit(1)


@app.command()
def web(
    urls: Annotated[
        list[str],
        typer.Argument(help="Device/host URLs to audit (admin panels, embedded web servers)"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--scope", "-s", exists=True, help="Scope definition YAML"),
    ] = None,
    deep: Annotated[
        bool,
        typer.Option("--deep/--quick", help="Deep scan with directory enumeration and crawling"),
    ] = False,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Max concurrent requests"),
    ] = 10,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for reports"),
    ] = None,
) -> None:
    """Audit a host's web interface — device admin panels, embedded servers — for posture."""
    scope = _load_scope(scope_file, urls)
    if concurrency < 1:
        raise typer.BadParameter("concurrency must be at least one")
    report_gen = _report_generator(output)

    console.print(Panel.fit(
        f"[bold magenta]NetSec Auditor — Web Interface Audit[/bold magenta]\n"
        f"URLs: {len(urls)} | Deep scan: {deep}",
        border_style="magenta",
    ))

    web_scanner = WebScanner(scope=scope, concurrency=concurrency)

    async def _run() -> None:
        results = await _scan_web_targets(
            web_scanner, urls, deep=deep, concurrency=concurrency
        )
        for result in results:
            _display_web_result(result)
        if not results:
            console.print(
                "[yellow]No web interfaces could be audited — every target was "
                "unreachable, invalid, or out of scope. Re-run with '-v' for "
                "per-target detail.[/yellow]"
            )

        if report_gen and results:
            _print_report_paths(report_gen.generate_all(
                web_results=results,
                title="Web Interface Security Report",
                scope_name=scope.name,
            ))

        await web_scanner.close()

    _run_async(_run())


@app.command()
def full(
    targets: Annotated[
        list[str],
        typer.Argument(help="Target IPs, CIDR ranges, hostnames, or URLs"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--scope", "-s", exists=True, help="Scope definition YAML"),
    ] = None,
    ports: Annotated[
        str | None,
        typer.Option("--ports", "-p", help=_PORTS_HELP),
    ] = None,
    scan_type: Annotated[
        str,
        typer.Option(
            "--scan-type", "-t",
            help="Scan type: syn, connect, udp (syn/udp need root; auto-connect otherwise)",
        ),
    ] = "syn",
    os_detection: Annotated[
        bool,
        typer.Option(
            "--os-detection/--no-os-detection",
            help="Enable OS fingerprinting (-O; needs root, suppressed on OT-sensitive scans)",
        ),
    ] = False,
    web_scan: Annotated[
        bool,
        typer.Option("--web/--no-web", help="Include the device web-interface audit"),
    ] = True,
    deep_web: Annotated[
        bool,
        typer.Option("--deep-web", help="Deep web-interface scan (directory enumeration)"),
    ] = False,
    cve_check: Annotated[
        bool,
        typer.Option("--cve-check/--no-cve-check", help="Query NVD for CVEs"),
    ] = False,
    nvd_api_key: Annotated[
        str | None,
        typer.Option(
            "--nvd-api-key",
            envvar="NVD_API_KEY",
            help="NVD API key (prefer NVD_API_KEY)",
        ),
    ] = None,
    concurrency: Annotated[
        int,
        typer.Option("--concurrency", "-c", help="Max concurrent operations"),
    ] = 10,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for reports"),
    ] = None,
) -> None:
    """Run a full security audit — network scan, vulnerability assessment, and web scan."""
    scope = _load_scope(scope_file, targets)
    port_list = _scan_ports(ports)
    if concurrency < 1:
        raise typer.BadParameter("concurrency must be at least one")
    if scan_type.lower() not in {"syn", "connect", "udp"}:
        raise typer.BadParameter("scan type must be one of: syn, connect, udp")

    scan_targets: list[str] = []
    explicit_web_urls: list[str] = []
    named_web_targets: list[str] = []
    for target in targets:
        # Only treat an entry as a URL when it actually carries a scheme separator;
        # "host:port" must not be misread as scheme "host" (urlparse quirk).
        if "://" in target:
            parsed = urlparse(target)
            if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
                raise typer.BadParameter(f"Unsupported target URL: {target}")
            scan_targets.append(parsed.hostname)
            explicit_web_urls.append(target)
        else:
            scan_targets.append(target)
            if "/" not in target:
                named_web_targets.append(target)

    console.print(Panel.fit(
        "[bold yellow]NetSec Auditor — Full Security Audit[/bold yellow]\n"
        f"Targets: {len(targets)} | Ports: {len(port_list)} | "
        f"Web: {web_scan} | CVE: {cve_check}",
        border_style="yellow",
    ))

    scanner = _port_scanner(scope)
    vuln_scanner = VulnerabilityScanner()
    cve_client = CVEQueryClient(api_key=nvd_api_key or "") if cve_check else None
    web_scanner = WebScanner(scope=scope, concurrency=concurrency) if web_scan else None
    report_gen = _report_generator(output)

    async def _run() -> bool:
        console.print("\n[bold]Phase 1/4: Network Discovery & Port Scanning[/bold]")
        # SYN/UDP scans and OS detection need root; fall back to a connect scan so
        # the audit still runs unprivileged instead of failing with "requires root".
        effective_scan_type = scan_type.lower()
        os_detect = os_detection and is_privileged()
        if effective_scan_type in ("syn", "udp") and not is_privileged():
            console.print(
                "[yellow]Not root — using a TCP connect scan "
                "(SYN/UDP and OS detection require root).[/yellow]"
            )
            effective_scan_type = "connect"
        if os_detection and not is_privileged():
            console.print(
                "[yellow]OS detection (-O) requires root — continuing without it.[/yellow]"
            )
        elif os_detect:
            _note_os_detection_skipped(scope, port_list)
        scan_result = await scanner.scan_network(
            targets=scan_targets,
            ports=port_list,
            scan_type=effective_scan_type,
            service_detection=True,
            os_detection=os_detect,
            concurrency=concurrency,
        )
        _display_scan_results(scan_result)
        incomplete = _warn_failed_scans(scan_result)

        console.print("\n[bold]Phase 2/4: Vulnerability Assessment[/bold]")
        vuln_results = await vuln_scanner.scan_hosts(scan_result.hosts)

        if cve_client:
            console.print("  Querying NVD for CVE details...")
            for vr in vuln_results:
                for vuln in vr.vulnerabilities:
                    if vuln.cve_id:
                        cve_detail = await cve_client.get_cve(vuln.cve_id)
                        if cve_detail:
                            vuln.cvss_score = cve_detail.get("cvss_score", 0.0)
                            vuln.cvss_vector = cve_detail.get("cvss_vector", "")
                            vuln.references = cve_detail.get("references", [])

        _display_vuln_results(vuln_results)
        cve_priorities = await _display_cve_priorities(vuln_results)

        web_results = []
        if web_scanner:
            console.print("\n[bold]Phase 3/4: Web Interface Audit[/bold]")
            candidates = [*explicit_web_urls, *named_web_targets]
            candidates.extend(
                host.ip for host in scan_result.hosts if host.status == "up"
            )
            web_results = await _scan_web_targets(
                web_scanner,
                list(dict.fromkeys(candidates)),
                deep=deep_web,
                concurrency=concurrency,
            )
            for result in web_results:
                _display_web_result(result)
            if not web_results:
                console.print("[yellow]No web interfaces responded.[/yellow]")

        console.print("\n[bold]Phase 4/4: OT/IoT Device Identification[/bold]")
        identified = await _identify_scanned_hosts(scope, scan_result.hosts)
        for probe in identified:
            info = ", ".join(f"{k}={v}" for k, v in list(probe.device_info.items())[:3])
            console.print(
                f"  [green]{escape(str(probe.extra.get('host')))}[/green] "
                f"{escape(probe.protocol)} {probe.port}/{probe.transport} "
                f"— {escape(info)}"
            )

        if report_gen:
            _print_report_paths(report_gen.generate_all(
                scan_result=scan_result,
                vuln_results=vuln_results,
                web_results=web_results if web_results else None,
                identified_services=identified or None,
                cve_priorities=cve_priorities or None,
                title="Full Security Audit Report",
                scope_name=scope.name,
            ))

        if cve_client:
            await cve_client.close()
        if web_scanner:
            await web_scanner.close()
        return incomplete

    if _run_async(_run()):
        raise typer.Exit(1)


@app.command()
def scope(
    action: Annotated[
        str,
        typer.Argument(help="Action: create, validate, show"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--file", "-f", help="Scope YAML file"),
    ] = None,
    target: Annotated[
        str | None,
        typer.Option("--target", "-t", help="Target to validate against scope"),
    ] = None,
) -> None:
    """Manage and validate scanning scopes."""
    if action == "create":
        _create_scope(scope_file)
    elif action == "validate":
        if not scope_file or not target:
            console.print("[red]--file and --target are required for validation[/red]")
            raise typer.Exit(1)
        # Exit non-zero on a failed check so callers can gate a scan on this command.
        try:
            Scope.from_yaml(scope_file).validate_target(target)
        except ScopeError as e:
            console.print(f"[red]{escape(str(e))}[/red]")
            raise typer.Exit(1) from None
        console.print(f"[green]Target {escape(target)} is within authorized scope.[/green]")
    elif action == "show":
        if not scope_file:
            console.print("[red]--file is required[/red]")
            raise typer.Exit(1)
        try:
            scope = Scope.from_yaml(scope_file)
        except ScopeError as e:
            console.print(f"[red]{escape(str(e))}[/red]")
            raise typer.Exit(1) from None
        console.print_json(data=scope.to_dict())
    else:
        console.print(f"[red]Unknown action: {escape(action)}[/red]")
        raise typer.Exit(1)


@app.command()
def cve(
    query: Annotated[
        str,
        typer.Argument(help="CVE ID or search keyword"),
    ],
    api_key: Annotated[
        str | None,
        typer.Option(
            "--api-key",
            envvar="NVD_API_KEY",
            help="NVD API key (prefer NVD_API_KEY)",
        ),
    ] = None,
    limit: Annotated[
        int,
        typer.Option("--limit", "-l", help="Max results"),
    ] = 10,
) -> None:
    """Query the NVD for CVE information."""
    client = CVEQueryClient(api_key=api_key or "")

    async def _run() -> None:
        if query.upper().startswith("CVE-"):
            result = await client.get_cve(query.upper())
            if result:
                console.print_json(data=result)
            else:
                console.print(f"[yellow]CVE {escape(query)} not found.[/yellow]")
        else:
            results = await client.search_cve(query, limit=limit)
            if results:
                table = Table(title=escape(f"CVEs matching '{query}'"))
                table.add_column("CVE ID", style="cyan")
                table.add_column("Severity", style="red")
                table.add_column("Score")
                table.add_column("Description")
                for r in results:
                    description = r["description"]
                    if len(description) > 100:
                        description = description[:100] + "..."
                    table.add_row(
                        escape(r["cve_id"]),
                        escape(r["severity"].upper()),
                        str(r["cvss_score"]),
                        escape(description),
                    )
                console.print(table)
            else:
                console.print(f"[yellow]No CVEs found for '{escape(query)}'.[/yellow]")

        await client.close()

    _run_async(_run())


@app.command()
def identify(
    targets: Annotated[
        list[str],
        typer.Argument(help="Target IPs or hostnames to identify"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--scope", "-s", exists=True, help="Scope definition YAML"),
    ] = None,
    protocols: Annotated[
        str,
        typer.Option("--protocols", help="Which probes to run: ot, iot, all"),
    ] = "all",
    profile: Annotated[
        str,
        typer.Option("--profile", help="Safety profile: auto, it, ot, iot"),
    ] = "auto",
    timeout: Annotated[
        float,
        typer.Option("--timeout", help="Per-probe timeout in seconds"),
    ] = 5.0,
) -> None:
    """Identify OT/ICS and IoT devices via read-only protocol probes (safe by default)."""
    scope = _load_scope(scope_file, targets)
    protocols = protocols.lower()
    profile = profile.lower()
    if protocols not in {"ot", "iot", "all"}:
        raise typer.BadParameter("protocols must be one of: ot, iot, all")
    if profile not in {"auto", "it", "ot", "iot"}:
        raise typer.BadParameter("profile must be one of: auto, it, ot, iot")
    if timeout <= 0:
        raise typer.BadParameter("timeout must be greater than zero")

    if protocols == "ot":
        ports = sorted(OT_PORTS)
    elif protocols == "iot":
        ports = sorted(IOT_PORTS)
    else:
        ports = sorted({spec.default_port for spec in all_specs()})
    ports = _allowed_ports(scope, ports)
    if not ports:
        raise typer.BadParameter("none of the requested protocol ports are allowed by the scope")
    # UDP probes follow the same protocol selection and scope allow-list as TCP ones.
    udp_spec_ports = set(ports) & {s.default_port for s in all_specs() if s.transport == "udp"}

    forced = profile != "auto"
    base_profile = get_profile(profile if forced else "it")
    # Probing industrial ports defaults to the gentle OT profile unless overridden.
    prof = apply_interlock(base_profile, set(ports), forced=forced)
    if _STATE["ot_safe"]:
        prof = get_profile("ot")

    console.print(Panel.fit(
        "[bold cyan]NetSec Auditor — Device Identification[/bold cyan]\n"
        f"Targets: {len(targets)} | Probes: {len(ports)} | "
        f"Profile: [bold]{prof.name}[/bold] "
        f"(concurrency {prof.max_concurrency}, delay {prof.scan_delay}s)",
        border_style="cyan",
    ))
    if prof.name == "ot":
        console.print("[yellow]OT-safe mode: read-only probes only, gentle timing.[/yellow]")

    async def _run() -> None:
        table = Table(title="Identified Services")
        table.add_column("Host", style="cyan")
        table.add_column("Protocol", style="green")
        table.add_column("Port")
        table.add_column("Type")
        table.add_column("Device Info")

        found = False
        for target in targets:
            try:
                ips = scope.resolve_in_scope(target)
            except Exception as e:
                console.print(f"[red]{escape(str(e))}[/red]")
                continue
            if not ips:
                console.print(
                    f"[yellow]{escape(target)} is a range — identify probes single hosts; "
                    "use 'full' or 'walk' for ranges.[/yellow]"
                )
                continue
            # Probe the validated address so a later DNS answer cannot redirect the probes.
            host = str(ips[0])
            label = target if host == target else f"{target} ({host})"
            results = await identify_services(
                host,
                ports,
                prof,
                timeout=timeout,
                rate_per_second=scope.max_scan_rate,
                udp_ports=udp_spec_ports,
            )
            for r in results:
                found = True
                info = ", ".join(f"{k}={v}" for k, v in list(r.device_info.items())[:4])
                table.add_row(
                    escape(label), escape(r.protocol), f"{r.port}/{r.transport}",
                    "OT" if r.is_ot else "IoT",
                    escape(info or r.banner[:60]) or "—",
                )

        if found:
            console.print(table)
        else:
            console.print("[yellow]No OT/IoT services identified.[/yellow]")

    _run_async(_run())


@app.command()
def enrich(
    items: Annotated[
        list[str],
        typer.Argument(help="CVE IDs (CVE-YYYY-NNNN) and/or IP addresses"),
    ],
    nvd_api_key: Annotated[
        str | None,
        typer.Option(
            "--nvd-api-key",
            envvar="NVD_API_KEY",
            help="NVD API key for CVSS lookup (prefer NVD_API_KEY)",
        ),
    ] = None,
) -> None:
    """Enrich CVEs with EPSS + CISA KEV priority, or look up an IP's passive exposure."""
    cves = [x.upper() for x in items if x.upper().startswith("CVE-")]
    ips = [x for x in items if not x.upper().startswith("CVE-")]

    async def _run() -> None:
        if ips:
            idb = InternetDbClient()
            table = Table(title="Passive Exposure — Shodan InternetDB (no packets sent to target)")
            table.add_column("IP", style="cyan")
            table.add_column("Open Ports")
            table.add_column("Tags")
            table.add_column("Known Vulns", style="red")
            for ip in ips:
                data = await idb.lookup(ip)
                if data:
                    ports = ", ".join(str(p) for p in data.get("ports", [])[:15])
                    tags = ", ".join(data.get("tags", [])[:6])
                    vulns = ", ".join(data.get("vulns", [])[:6]) or "—"
                    table.add_row(
                        escape(ip), ports or "—", escape(tags) or "—", escape(vulns)
                    )
                else:
                    table.add_row(escape(ip), "[dim]no data[/dim]", "—", "—")
            console.print(table)
            await idb.close()

        if cves:
            cve_client = CVEQueryClient(api_key=nvd_api_key or "")
            cvss_by_cve: dict[str, float] = {}
            for cve_id in cves:
                detail = await cve_client.get_cve(cve_id)
                cvss_by_cve[cve_id] = detail.get("cvss_score", 0.0) if detail else 0.0
            await cve_client.close()

            epss_client = EpssClient()
            kev_catalog = KevCatalog()
            enriched = await enrich_cves(cves, cvss_by_cve, epss_client, kev_catalog)
            await epss_client.close()
            await kev_catalog.close()

            order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
            rows = sorted(enriched.values(), key=lambda r: order.get(r["priority"], 9))

            table = Table(title="CVE Prioritization (CVSS + EPSS + CISA KEV)")
            table.add_column("CVE", style="cyan")
            table.add_column("Priority")
            table.add_column("CVSS")
            table.add_column("EPSS %ile")
            table.add_column("KEV")
            colors = {"critical": "red", "high": "orange3", "medium": "yellow", "low": "blue"}
            for r in rows:
                color = colors.get(r["priority"], "white")
                table.add_row(
                    escape(r["cve_id"]),
                    f"[{color}]{r['priority'].upper()}[/{color}]",
                    f"{r['cvss']:.1f}",
                    f"{r['percentile'] * 100:.0f}%",
                    "[red]YES[/red]" if r["in_kev"] else "no",
                )
            console.print(table)

    _run_async(_run())


@app.command()
def passive(
    seconds: Annotated[
        float,
        typer.Option("--seconds", "-t", help="Capture duration in seconds"),
    ] = 30.0,
    iface: Annotated[
        str | None,
        typer.Option("--iface", "-i", help="Network interface to sniff"),
    ] = None,
    bpf: Annotated[
        str | None,
        typer.Option("--filter", help="BPF capture filter"),
    ] = None,
) -> None:
    """Passively inventory hosts by sniffing traffic — zero packets sent (requires root)."""
    _require_duration(seconds, "seconds")
    console.print(Panel.fit(
        "[bold green]NetSec Auditor — Passive Discovery[/bold green]\n"
        f"Capturing {seconds}s | Interface: {escape(iface or 'default')} | Zero packets sent",
        border_style="green",
    ))

    sniffer = PassiveSniffer(bpf_filter=bpf)

    async def _run() -> None:
        inventory = await sniffer.sniff_for(seconds, iface=iface)
        hosts = inventory.hosts()
        if not hosts:
            console.print(
                "[yellow]No hosts observed. Passive capture needs root + scapy; "
                "check the interface.[/yellow]"
            )
            return

        table = Table(title=f"Passive Inventory ({len(hosts)} hosts)")
        table.add_column("IP", style="cyan")
        table.add_column("MAC")
        table.add_column("Ports")
        table.add_column("Protocols")
        table.add_column("Class")
        table.add_column("Device")
        for host in hosts:
            cls = "OT" if host["is_ot"] else ("IoT" if host["is_iot"] else "IT")
            table.add_row(
                escape(host["ip"]) or "[dim](layer 2)[/dim]",
                escape(host["mac"]) or "—",
                ", ".join(str(p) for p in host["ports"][:10]) or "—",
                escape(", ".join(host["protocols"][:6])) or "—",
                cls,
                _device_summary(host.get("device")),
            )
        console.print(table)

    _run_async(_run())


@app.command()
def wifi(
    iface: Annotated[
        str | None,
        typer.Option("--iface", "-i", help="Wireless interface (monitor mode for full capture)"),
    ] = None,
    duration: Annotated[
        float,
        typer.Option("--duration", "-t", help="Scan duration in seconds"),
    ] = 15.0,
    redact: Annotated[
        bool,
        typer.Option(
            "--redact/--no-redact",
            help="Truncate BSSIDs and client MACs to their vendor OUI on screen and in reports",
        ),
    ] = True,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for a report"),
    ] = None,
) -> None:
    """Wi-Fi recon — enumerate APs, encryption, WPS and clients (read-only).

    A scan catalogs every network in range, including bystanders', so BSSIDs and
    client MACs are redacted on screen and in reports unless --no-redact is given.
    """
    _require_duration(duration, "duration")
    report_gen = _report_generator(output)
    console.print(Panel.fit(
        "[bold magenta]NetSec Auditor — Wi-Fi Recon[/bold magenta]\n"
        f"Interface: {escape(iface or 'auto')} | Duration: {duration}s | "
        "Read-only (no attack frames)",
        border_style="magenta",
    ))

    async def _run() -> None:
        inventory = await scan_wifi(iface=iface, duration=duration)
        detect_evil_twins(inventory.aps())
        _display_wifi(inventory, redact=redact)
        if report_gen:
            _print_report_paths(report_gen.generate_all(
                wireless=inventory,
                title="Wi-Fi Recon Report",
                redact_wireless=redact,
            ))

    _run_async(_run())


@app.command()
def ble(
    duration: Annotated[
        float,
        typer.Option("--duration", "-t", help="Scan duration in seconds"),
    ] = 10.0,
    adapter: Annotated[
        str | None,
        typer.Option("--adapter", help="Bluetooth adapter (e.g. hci0)"),
    ] = None,
    redact: Annotated[
        bool,
        typer.Option(
            "--redact/--no-redact",
            help="Truncate device addresses to their vendor OUI on screen",
        ),
    ] = True,
) -> None:
    """BLE recon — enumerate advertising IoT devices (read-only; the OS sends scan requests)."""
    _require_duration(duration, "duration")
    console.print(Panel.fit(
        "[bold blue]NetSec Auditor — BLE Recon[/bold blue]\n"
        f"Duration: {duration}s | Advertisement scan",
        border_style="blue",
    ))

    async def _run() -> None:
        inventory = WirelessInventory()
        for device in await scan_ble(duration=duration, adapter=adapter):
            inventory.add_ble(device)
        _display_ble(inventory, redact=redact)

    _run_async(_run())


@app.command()
def wardrive(
    file: Annotated[
        Path,
        typer.Argument(exists=True, help="WiGLE CSV / GPX / Kismet netxml export"),
    ],
    ssid_filter: Annotated[
        str | None,
        typer.Option(
            "--ssid",
            help="Only import APs whose SSID contains this text (case-insensitive)",
        ),
    ] = None,
    redact: Annotated[
        bool,
        typer.Option(
            "--redact/--no-redact",
            help="Truncate BSSIDs to their vendor OUI and coarsen GPS on screen and in reports",
        ),
    ] = True,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for a report"),
    ] = None,
) -> None:
    """Import and audit wardriving data exported by ESP32/Flipper/Kismet gadgets.

    A wardrive export covers every network in range, most of which belong to third
    parties, so imports are redacted by default and can be narrowed with --ssid.
    """
    report_gen = _report_generator(output)
    try:
        access_points = load_wardrive(file)
    except WardriveFormatError as exc:
        console.print(f"[red]Cannot import {escape(file.name)}: {escape(str(exc))}[/red]")
        raise typer.Exit(1) from None
    inventory = WirelessInventory()
    kept = 0
    for ap in access_points:
        if ssid_filter and ssid_filter.lower() not in (ap.ssid or "").lower():
            continue
        inventory.add_ap(ap)
        kept += 1
    detect_evil_twins(inventory.aps())
    if not kept:
        console.print(
            "[yellow]No access points imported"
            f"{' matching --ssid' if ssid_filter else ''}.[/yellow]"
        )

    console.print(Panel.fit(
        "[bold magenta]NetSec Auditor — Wardrive Import[/bold magenta]\n"
        f"Source: {escape(file.name)} | Access points: {len(inventory.aps())}",
        border_style="magenta",
    ))
    _display_wifi(inventory, redact=redact)
    if report_gen:
        _print_report_paths(report_gen.generate_all(
            wireless=inventory,
            title="Wardrive Audit Report",
            redact_wireless=redact,
        ))


@app.command()
def walk(
    cidr: Annotated[
        str,
        typer.Argument(help="Local network CIDR to sweep (e.g. 192.168.1.0/24)"),
    ],
    scope_file: Annotated[
        Path | None,
        typer.Option("--scope", "-s", exists=True, help="Scope definition YAML"),
    ] = None,
    wifi_scan: Annotated[
        bool,
        typer.Option("--wifi", help="Include Wi-Fi recon"),
    ] = False,
    ble_scan: Annotated[
        bool,
        typer.Option("--ble", help="Include BLE recon"),
    ] = False,
    iface: Annotated[
        str | None,
        typer.Option("--iface", "-i", help="Wireless interface for Wi-Fi recon"),
    ] = None,
    duration: Annotated[
        float,
        typer.Option("--duration", "-t", help="Wireless scan duration in seconds"),
    ] = 15.0,
    redact: Annotated[
        bool,
        typer.Option(
            "--redact/--no-redact",
            help="Truncate BSSIDs, client MACs and BLE addresses to their vendor OUI on screen "
            "and in reports",
        ),
    ] = True,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Output directory for the combined report"),
    ] = None,
) -> None:
    """Walk-around audit: discover, scan, identify OT/IoT, and optionally Wi-Fi/BLE."""
    _require_duration(duration, "duration")
    _require_network(cidr)
    scope = _load_scope(scope_file, [cidr])
    report_gen = _report_generator(output)
    console.print(Panel.fit(
        "[bold yellow]NetSec Auditor — Walk-Around Audit[/bold yellow]\n"
        f"Network: {cidr} | Wi-Fi: {wifi_scan} | BLE: {ble_scan}",
        border_style="yellow",
    ))

    async def _run() -> bool:
        scope.validate_target(cidr)
        console.print("\n[bold]Discovering live hosts...[/bold]")
        discovery_ports = _allowed_ports(scope, DEFAULT_PROBE_PORTS)
        if not discovery_ports:
            raise typer.BadParameter("no discovery ports are allowed by the scope")
        try:
            hosts = await fast_discover(
                [cidr],
                ports=discovery_ports,
                rate_per_second=scope.max_scan_rate,
            )
        except TargetLimitError as exc:
            raise typer.BadParameter(str(exc)) from None
        console.print(f"[green]{len(hosts)} live hosts[/green]")

        scan_result = None
        incomplete = False
        vuln_results: list[VulnScanResult] = []
        identified: list[ProbeResult] = []
        cve_priorities: list[dict[str, Any]] = []
        if hosts:
            scanner = _port_scanner(scope)
            tcp_probe_ports = {
                spec.default_port for spec in all_specs() if spec.transport == "tcp"
            }
            scan_ports = _allowed_ports(scope, set(COMMON_PORTS) | tcp_probe_ports)
            scan_result = await scanner.scan_network(
                targets=hosts, ports=scan_ports, scan_type="connect", concurrency=20
            )
            _display_scan_results(scan_result)
            incomplete = _warn_failed_scans(scan_result)

            vuln_scanner = VulnerabilityScanner()
            vuln_results = await vuln_scanner.scan_hosts(scan_result.hosts)
            _display_vuln_results(vuln_results)
            cve_priorities = await _display_cve_priorities(vuln_results)
            identified = await _identify_scanned_hosts(scope, scan_result.hosts)

        inventory = WirelessInventory()
        if wifi_scan:
            console.print("\n[bold]Wi-Fi recon...[/bold]")
            inventory = await scan_wifi(iface=iface, duration=duration)
            detect_evil_twins(inventory.aps())
            _display_wifi(inventory, redact=redact)
        if ble_scan:
            console.print("\n[bold]BLE recon...[/bold]")
            for device in await scan_ble(duration=duration):
                inventory.add_ble(device)
            _display_ble(inventory, redact=redact)

        if report_gen:
            _print_report_paths(report_gen.generate_all(
                scan_result=scan_result,
                vuln_results=vuln_results or None,
                identified_services=identified or None,
                wireless=inventory,
                cve_priorities=cve_priorities or None,
                title="Walk-Around Audit Report",
                scope_name=scope.name,
                redact_wireless=redact,
            ))
        return incomplete

    if _run_async(_run()):
        raise typer.Exit(1)


def _weasyprint_status() -> tuple[bool | None, str, str]:
    """Return doctor's (ok, detail, enables) for weasyprint.

    weasyprint fails to import without its GObject/Pango native libraries, so the
    base library is probed directly instead of importing weasyprint — which prints
    a banner to a saved stderr handle that cannot be silenced.
    """
    import ctypes.util

    enables = "PDF reports"
    if ctypes.util.find_library("gobject-2.0") is None:
        return None, "needs Pango/HarfBuzz libs", enables
    return True, "available", enables


@app.command()
def doctor() -> None:
    """Check the runtime environment and which capabilities are available."""
    import importlib.util
    import platform
    import shutil

    table = Table(title="NetSec Auditor — Environment")
    table.add_column("Capability", style="cyan")
    table.add_column("Status")
    table.add_column("Enables")

    marks = {True: "[green]✓[/green]", None: "[yellow]—[/yellow]", False: "[red]✗[/red]"}

    def row(name: str, ok: bool | None, detail: str, enables: str) -> None:
        table.add_row(f"{marks[ok]} {name}", detail, enables)

    version = platform.python_version_tuple()
    py_ok = (int(version[0]), int(version[1])) >= (3, 11)
    row("Python 3.11+", py_ok, platform.python_version(), "core")
    row("Platform", True, f"{platform.system()} {platform.machine()}", "—")
    has_nmap = shutil.which("nmap")
    row("nmap", has_nmap is not None, has_nmap or "missing", "scan / vuln / full")
    priv = is_privileged()
    row("Root/privileged", priv or None, "yes" if priv else "no", "privileged scans, sniff")

    for module, enables in (
        ("scapy", "Wi-Fi monitor, ARP, passive"),
        ("bleak", "BLE recon"),
        ("cryptography", "TLS certificate analysis"),
    ):
        present = importlib.util.find_spec(module) is not None
        row(module, present, "available" if present else "not installed", enables)

    # weasyprint loads its Pango/HarfBuzz native libs at import, so a findable
    # module can still be unusable; report what it can actually do.
    if importlib.util.find_spec("weasyprint") is None:
        row("weasyprint", False, "not installed", "PDF reports")
    else:
        row("weasyprint", *_weasyprint_status())

    wifi_tool = next(
        (t for t in ("nmcli", "iw", "system_profiler") if shutil.which(t)), None
    )
    row("Wi-Fi scan tool", wifi_tool is not None, wifi_tool or "none", "wifi fallback")

    for tool, enables in (("masscan", "line-rate discovery (discover --fast)"),):
        present = shutil.which(tool) is not None
        row(tool, present or None, "available" if present else "optional", enables)

    is_wsl = "microsoft" in platform.release().lower()
    if is_wsl:
        row("WSL", None, "detected", "Linux-level scanning; USB passthrough for radios")

    console.print(table)


def _display_wifi(inventory: WirelessInventory, *, redact: bool = True) -> None:
    """Display Wi-Fi access points and their security findings."""
    aps = inventory.aps()
    if not aps:
        console.print(
            "[yellow]No access points found (Wi-Fi recon needs a capable adapter).[/yellow]"
        )
        return
    table = Table(title=f"Wi-Fi Access Points ({len(aps)})")
    table.add_column("SSID", style="cyan")
    table.add_column("BSSID")
    table.add_column("Ch")
    table.add_column("Encryption")
    table.add_column("Signal")
    table.add_column("Issues", style="red")
    for ap in aps:
        enc = ap.encryption.upper() + (" +WPS" if ap.wps else "")
        table.add_row(
            escape(ap.ssid) if ap.ssid else "[dim](hidden)[/dim]",
            escape(mask_mac(ap.bssid) if redact else ap.bssid), str(ap.channel or "—"),
            escape(enc), f"{ap.signal_dbm} dBm" if ap.signal_dbm else "—",
            escape("; ".join(ap.issues)) or "—",
        )
    console.print(table)


def _display_ble(inventory: WirelessInventory, *, redact: bool = True) -> None:
    """Display BLE devices and their security findings."""
    devices = inventory.ble()
    if not devices:
        console.print(
            "[yellow]No BLE devices found (needs bleak, a Bluetooth adapter, and OS "
            "Bluetooth permission — on macOS grant it in Privacy settings).[/yellow]"
        )
        return
    table = Table(title=f"BLE Devices ({len(devices)})")
    table.add_column("Name", style="cyan")
    table.add_column("Address")
    table.add_column("RSSI")
    table.add_column("Vendor")
    table.add_column("Issues", style="red")
    for device in devices:
        table.add_row(
            escape(device.name) if device.name else "[dim](unnamed)[/dim]",
            escape(mask_mac(device.address) if redact else device.address), str(device.rssi),
            escape(device.vendor) or "—", escape("; ".join(device.issues)) or "—",
        )
    console.print(table)


@app.command()
def pcap(
    file: Annotated[
        Path,
        typer.Argument(exists=True, help="PCAP/PCAPNG capture (e.g. a gadget export)"),
    ],
) -> None:
    """Analyze an offline capture — host inventory and cleartext credentials."""
    try:
        result = analyze_pcap(file)
    except CaptureFormatError as exc:
        console.print(f"[red]Cannot analyze {escape(file.name)}: {escape(str(exc))}[/red]")
        raise typer.Exit(1) from None
    hosts = result["hosts"]
    creds = result["credentials"]
    console.print(Panel.fit(
        "[bold green]NetSec Auditor — PCAP Analysis[/bold green]\n"
        f"File: {escape(file.name)} | Packets: {result['packet_count']} | "
        f"Hosts: {len(hosts)} | Cleartext creds: {len(creds)}",
        border_style="green",
    ))

    if hosts:
        table = Table(title="Hosts")
        table.add_column("IP", style="cyan")
        table.add_column("MAC")
        table.add_column("Ports")
        table.add_column("Protocols")
        table.add_column("Device")
        for host in hosts[:50]:
            table.add_row(
                escape(host["ip"]) or "[dim](layer 2)[/dim]", escape(host.get("mac", "")) or "—",
                ", ".join(str(p) for p in host.get("ports", [])[:8]) or "—",
                escape(", ".join(host.get("protocols", [])[:6])) or "—",
                _device_summary(host.get("device")),
            )
        console.print(table)

    if creds:
        ctable = Table(title="Cleartext Credentials (passwords redacted)")
        ctable.add_column("Protocol", style="red")
        ctable.add_column("Host")
        ctable.add_column("Port")
        ctable.add_column("Evidence")
        for cred in creds[:50]:
            ctable.add_row(
                escape(cred["protocol"]), escape(cred["host"]),
                str(cred["port"]), escape(cred["evidence"]),
            )
        console.print(ctable)
    else:
        console.print("[green]No cleartext credentials found.[/green]")


# Polite nmap settings for NSE runs that touch OT devices.
_NSE_OT_PACING = ["-T2", "--scan-delay=500ms", "--max-retries=1", "--max-parallelism=1"]


async def _run_nse_checks(
    scope: Scope, hosts: list[HostResult], script_sets: list[str]
) -> None:
    """Run curated NSE sets on the open ports the scan found and show the findings.

    Each set only probes its relevant ports, at the scope's rate, with polite timing
    whenever OT is involved, so NSE cannot bypass the scan's OT safety interlock.
    """
    if not nse.nse_available():
        console.print("[yellow]nmap not found — NSE deep checks skipped.[/yellow]")
        return
    udp = is_privileged()
    if not udp and any(nse.SET_PORTS.get(name, (None, frozenset()))[1] for name in script_sets):
        console.print(
            "[yellow]NSE UDP checks (SNMP, BACnet) skipped: UDP scanning needs root.[/yellow]"
        )
    console.print("\n[bold]Running nmap NSE deep checks...[/bold]")
    findings: list[dict[str, Any]] = []
    for host in hosts:
        if host.status != "up":
            continue
        try:
            scope.validate_scanned_address(host.ip)
        except ScopeError as exc:
            console.print(f"[yellow]NSE: skipping {escape(host.ip)} — {escape(str(exc))}[/yellow]")
            continue
        open_tcp = {p.port for p in host.open_ports if p.protocol == "tcp"}
        for set_name in script_sets:
            ports = nse.port_spec(set_name, open_tcp, udp=udp, allowed=scope.allowed_ports)
            if not ports:
                continue
            pacing = [f"--max-rate={scope.max_scan_rate}"] if scope.max_scan_rate > 0 else []
            if _STATE["ot_safe"] or set_name == "ics" or open_tcp & OT_PORTS:
                pacing += _NSE_OT_PACING
            raw = await nse.run_nse(
                host.ip, nse.SCRIPT_SETS.get(set_name, []), ports=ports, extra_args=pacing
            )
            findings.extend(nse.summarize_findings(raw))
    if not findings:
        console.print("[green]NSE checks found nothing notable.[/green]")
        return
    table = Table(title="NSE Findings")
    table.add_column("Severity")
    table.add_column("Host", style="cyan")
    table.add_column("Finding")
    colors = {"critical": "red", "high": "orange3", "medium": "yellow", "low": "blue"}
    for f in findings:
        color = colors.get(f.get("severity", ""), "white")
        table.add_row(
            f"[{color}]{escape(str(f.get('severity', '')).upper())}[/{color}]",
            escape(str(f.get("host", ""))),
            escape(str(f.get("name", ""))),
        )
    console.print(table)


async def _identify_scanned_hosts(scope: Scope, hosts: list[HostResult]) -> list[ProbeResult]:
    """Identify OT/IoT services on scanned hosts without exposing OT devices to IT timing.

    UDP-only controllers (BACnet) never show up in a TCP scan, so the OT UDP probes run
    first under the OT profile, and any OT answer selects the OT profile for the rest.
    """
    specs = all_specs()
    tcp_probe = {s.default_port for s in specs if s.transport == "tcp"}
    udp_specs = [s for s in specs if s.transport == "udp"]
    ot_udp = _allowed_ports(scope, {s.default_port for s in udp_specs if s.is_ot})
    other_udp = [
        port
        for port in _allowed_ports(scope, {s.default_port for s in udp_specs})
        if port not in ot_udp
    ]
    identified: list[ProbeResult] = []
    for host in hosts:
        try:
            ipaddress.ip_address(host.ip)
        except ValueError:
            continue  # a failed range unit has no single address to probe
        if host.status == "error":
            continue
        try:
            scope.validate_scanned_address(host.ip)
        except ScopeError as exc:
            logger.warning("identify_skipped", host=host.ip, error=str(exc))
            continue
        open_ports = {p.port for p in host.open_ports}
        results: list[ProbeResult] = []
        if ot_udp:
            results = await identify_services(
                host.ip, [], get_profile("ot"),
                rate_per_second=scope.max_scan_rate, udp_ports=ot_udp,
            )
        profile = _probe_profile(open_ports | {r.port for r in results if r.is_ot})
        results += await identify_services(
            host.ip,
            _allowed_ports(scope, [port for port in open_ports if port in tcp_probe]),
            profile,
            rate_per_second=scope.max_scan_rate,
            udp_ports=other_udp,
        )
        for probe in results:
            probe.extra["host"] = host.ip
        identified.extend(results)
    return identified


async def _scan_web_targets(
    scanner: WebScanner, targets: list[str], *, deep: bool, concurrency: int
) -> list[Any]:
    """Scan URLs or bare hosts concurrently, trying https then http per bare host.

    Each HTTPS target costs ~11 connections (TLS version probes, certificate,
    GET/OPTIONS), so scanning hosts one at a time makes a /24 take hours.
    """
    semaphore = asyncio.Semaphore(concurrency)

    async def _one(target: str) -> Any | None:
        schemes = ("",) if "://" in target else ("https://", "http://")
        result = None
        async with semaphore:
            for scheme in schemes:
                try:
                    result = await scanner.scan(f"{scheme}{target}", deep=deep)
                    if result.reachable or scheme != "https://":
                        return result
                except (ScopeError, ValueError) as exc:
                    logger.debug("web_scan_skipped", target=target, error=str(exc))
                except Exception as exc:  # one hostile device must not abort the whole run
                    logger.warning(
                        "web_scan_failed", target=f"{scheme}{target}", error=repr(exc)[:200]
                    )
        return result

    return [r for r in await asyncio.gather(*(_one(t) for t in targets)) if r is not None]


def _require_network(value: str) -> None:
    """Reject anything but an IP address or CIDR range, since a hostname cannot be swept."""
    try:
        ipaddress.ip_network(value.strip(), strict=False)
    except ValueError:
        raise typer.BadParameter(f"expected an IP address or CIDR range, got {value!r}") from None


def _require_duration(seconds: float, name: str) -> None:
    if not math.isfinite(seconds) or seconds <= 0:
        raise typer.BadParameter(f"{name} must be a finite number greater than zero")


def _load_scope(scope_file: Path | None, targets: list[str]) -> Scope:
    """Load scope from file or build a default ad-hoc scope from CLI targets."""
    if scope_file:
        try:
            return Scope.from_yaml(scope_file)
        except ScopeError as exc:
            raise typer.BadParameter(str(exc), param_hint="--scope") from None

    cidrs: list[str] = []
    ips: list[str] = []
    domains: list[str] = []
    for raw in targets:
        host = Scope._extract_host(raw)
        if "/" in host:
            try:
                cidrs.append(str(ipaddress.ip_network(host, strict=False)))
                continue
            except ValueError:
                pass
        try:
            ipaddress.ip_address(host)
            ips.append(host)
            continue
        except ValueError:
            pass
        domains.append(host)

    try:
        return Scope(
            name="ad-hoc-scan",
            description=f"Ad-hoc scan of {', '.join(targets[:3])}",
            cidr_ranges=cidrs,
            domains=domains,
            ip_addresses=ips,
            authorized_by="CLI operator",
            authorization_date="",
        )
    except ScopeError as exc:
        raise typer.BadParameter(str(exc)) from None


def _parse_ports(ports: str) -> list[int]:
    """Parse port specification string."""
    ports = ports.lower().strip()
    if ports == "common":
        return COMMON_PORTS
    if ports == "top1000":
        return TOP_1000_PORTS
    if ports == "all":
        return list(range(1, 65536))
    try:
        result: list[int] = []
        for part in ports.split(","):
            part = part.strip()
            if not part:
                raise ValueError
            if "-" in part:
                start, end = part.split("-", 1)
                first, last = int(start), int(end)
                if not 1 <= first <= last <= 65535:
                    raise ValueError
                result.extend(range(first, last + 1))
            else:
                port = int(part)
                if not 1 <= port <= 65535:
                    raise ValueError
                result.append(port)
        return list(dict.fromkeys(result))
    except ValueError:
        raise typer.BadParameter(
            f"not a valid port specification: {ports}", param_hint="--ports"
        ) from None


def _display_scan_results(result: ScanResult) -> None:
    """Display scan results in a rich table."""
    table = Table(title="Scan Results")
    table.add_column("Host", style="cyan")
    table.add_column("Hostname")
    table.add_column("OS")
    table.add_column("Open Ports")
    table.add_column("Status")
    table.add_column("Duration")

    for host in result.hosts:
        ports_str = ", ".join(
            f"{p.port}/{p.protocol}"
            for p in host.open_ports[:10]
        )
        if len(host.open_ports) > 10:
            ports_str += f" ... (+{len(host.open_ports) - 10})"

        status_color = "green" if host.status == "up" else "red"
        table.add_row(
            escape(host.ip),
            escape(host.hostname) if host.hostname else "N/A",
            escape(host.os) if host.os else "Unknown",
            ports_str or "None",
            f"[{status_color}]{host.status}[/{status_color}]",
            f"{host.scan_duration:.1f}s",
        )

    console.print(table)
    console.print(
        f"\n[bold]Summary:[/bold] {result.hosts_up} up, "
        f"{result.hosts_down} down | Duration: {result.duration:.1f}s"
    )

    open_ports = {p.port for h in result.hosts for p in h.open_ports}
    if open_ports & OT_PORTS:
        console.print(
            "[yellow]OT/ICS ports detected — run 'identify --profile ot' for "
            "safe read-only device identification.[/yellow]"
        )
    elif open_ports & IOT_PORTS:
        console.print(
            "[cyan]IoT ports detected — run 'identify --protocols iot' to "
            "fingerprint devices.[/cyan]"
        )


def _device_summary(device: dict[str, str] | None) -> str:
    """One escaped cell for a passively observed identity (e.g. PROFINET DCP)."""
    if not device:
        return "—"
    return escape(", ".join(f"{key}={value}" for key, value in device.items()))


def _warn_failed_scans(result: ScanResult) -> bool:
    """Flag targets nmap could not scan, so an empty finding list is not read as clean.

    Returns True when results are incomplete; the command then exits with status 1.
    """
    failed = [host.ip for host in result.hosts if host.status == "error"]
    if failed:
        shown = ", ".join(failed[:5]) + (" …" if len(failed) > 5 else "")
        console.print(
            f"[yellow]nmap could not scan {len(failed)} target(s): {escape(shown)} — "
            "their results are missing; re-run with -v for the nmap error.[/yellow]"
        )
    return bool(failed)


def _display_vuln_results(vuln_results: list[VulnScanResult]) -> None:
    """Display vulnerability results."""
    total_vulns = sum(len(vr.vulnerabilities) for vr in vuln_results)
    total_critical = sum(vr.critical_count for vr in vuln_results)
    total_high = sum(vr.high_count for vr in vuln_results)
    total_medium = sum(vr.medium_count for vr in vuln_results)
    total_low = sum(vr.low_count for vr in vuln_results)

    table = Table(title="Vulnerability Summary")
    table.add_column("Host", style="cyan")
    table.add_column("Critical", style="red")
    table.add_column("High", style="orange3")
    table.add_column("Medium", style="yellow")
    table.add_column("Low", style="blue")
    table.add_column("Risk Score")

    for vr in vuln_results:
        table.add_row(
            escape(vr.host),
            str(vr.critical_count),
            str(vr.high_count),
            str(vr.medium_count),
            str(vr.low_count),
            f"{vr.risk_score:.1f}",
        )

    console.print(table)
    console.print(
        f"\n[bold]Total:[/bold] {total_vulns} vulnerabilities "
        f"([red]{total_critical} critical[/red], "
        f"[orange3]{total_high} high[/orange3], "
        f"[yellow]{total_medium} medium[/yellow], "
        f"[blue]{total_low} low[/blue])"
    )

    if total_vulns > 0:
        console.print("\n[bold]Top Findings:[/bold]")
        all_vulns = []
        for vr in vuln_results:
            all_vulns.extend(vr.vulnerabilities)
        all_vulns.sort(key=lambda v: v.severity.to_score(), reverse=True)

        for vuln in all_vulns[:10]:
            severity_color = {
                "critical": "red",
                "high": "orange3",
                "medium": "yellow",
                "low": "blue",
                "info": "dim",
            }.get(vuln.severity.value, "white")

            console.print(
                f"  [{severity_color}]{vuln.severity.value.upper():8}[/{severity_color}] "
                f"{escape(vuln.name)} "
                f"({escape(vuln.affected_host)}:{vuln.affected_port})"
            )


async def _display_cve_priorities(vuln_results: list[VulnScanResult]) -> list[dict[str, Any]]:
    """Enrich CVE-bearing findings with EPSS + CISA KEV and display priorities."""
    cvss_by_cve: dict[str, float] = {}
    for vr in vuln_results:
        for vuln in vr.vulnerabilities:
            if vuln.cve_id:
                cvss_by_cve[vuln.cve_id] = max(
                    cvss_by_cve.get(vuln.cve_id, 0.0), vuln.cvss_score
                )
    if not cvss_by_cve:
        return []

    epss_client = EpssClient()
    kev_catalog = KevCatalog()
    enriched = await enrich_cves(list(cvss_by_cve), cvss_by_cve, epss_client, kev_catalog)
    await epss_client.close()
    await kev_catalog.close()

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    rows = sorted(enriched.values(), key=lambda r: order.get(r["priority"], 9))

    table = Table(title="CVE Prioritization (CVSS + EPSS + CISA KEV)")
    table.add_column("CVE", style="cyan")
    table.add_column("Priority")
    table.add_column("EPSS %ile")
    table.add_column("KEV")
    colors = {"critical": "red", "high": "orange3", "medium": "yellow", "low": "blue"}
    for r in rows:
        color = colors.get(r["priority"], "white")
        table.add_row(
            escape(r["cve_id"]),
            f"[{color}]{r['priority'].upper()}[/{color}]",
            f"{r['percentile'] * 100:.0f}%",
            "[red]YES[/red]" if r["in_kev"] else "no",
        )
    console.print(table)
    return rows


def _display_web_result(result: WebScanResult) -> None:
    """Display web scan result."""
    console.print(f"\n[bold magenta]{escape(result.url)}[/bold magenta]")
    if not result.reachable:
        console.print("  [yellow]No response — host down or port closed.[/yellow]")
        return
    console.print(f"  Server: {escape(result.server) if result.server else 'Unknown'}")
    console.print(
        f"  Technologies: {escape(', '.join(result.technologies)) or 'None detected'}"
    )

    if result.ssl_certificate:
        ssl = result.ssl_certificate
        if ssl.is_expired:
            console.print("  [red]SSL: EXPIRED[/red]")
        elif ssl.days_until_expiry < 30:
            console.print(f"  [yellow]SSL: {ssl.days_until_expiry} days until expiry[/yellow]")
        else:
            console.print(f"  [green]SSL: Valid ({ssl.days_until_expiry} days)[/green]")
        if ssl.issues:
            for issue in ssl.issues:
                console.print(f"    [yellow]- {escape(issue)}[/yellow]")

    if result.vulnerabilities:
        console.print(f"  [red]Vulnerabilities: {len(result.vulnerabilities)}[/red]")
        colors = {"critical": "red", "high": "orange3", "medium": "yellow", "low": "blue"}
        for vuln in result.vulnerabilities[:5]:
            color = colors.get(vuln.severity, "dim")
            console.print(f"    [{color}]{escape(vuln.name)}[/{color}]")

    if result.discovered_directories:
        console.print(f"  [cyan]Directories found: {len(result.discovered_directories)}[/cyan]")


def _write_scope_file(scope: Scope, output_path: Path) -> None:
    """Write a scope YAML privately: mode 0600, never overwriting or following a symlink.

    ``O_EXCL`` refuses to clobber an existing file and ``O_NOFOLLOW`` refuses to
    write through a symlink, so a privileged run cannot be redirected onto an
    attacker-planted path.
    """
    import yaml

    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(output_path, flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            yaml.safe_dump(scope.to_dict(), f, default_flow_style=False, sort_keys=False)
    except FileExistsError:
        raise typer.BadParameter(f"scope file already exists: {output_path}") from None
    except OSError as exc:
        raise typer.BadParameter(f"cannot write scope file {output_path}: {exc}") from None


def _create_scope(scope_file: Path | None) -> None:
    """Interactive scope creation."""
    console.print("[bold]Create New Scan Scope[/bold]\n")

    name = typer.prompt("Scope name")
    description = typer.prompt("Description", default="")
    cidr_ranges = typer.prompt("CIDR ranges (comma-separated)", default="").split(",")
    cidr_ranges = [c.strip() for c in cidr_ranges if c.strip()]
    domains = typer.prompt("Domains (comma-separated)", default="").split(",")
    domains = [d.strip() for d in domains if d.strip()]
    ip_addresses = typer.prompt("Individual IPs (comma-separated)", default="").split(",")
    ip_addresses = [i.strip() for i in ip_addresses if i.strip()]
    excluded = typer.prompt("Excluded CIDR ranges (comma-separated)", default="").split(",")
    excluded = [e.strip() for e in excluded if e.strip()]
    authorized_by = typer.prompt("Authorized by (name/email)", default="")
    authorization_ref = typer.prompt("Authorization reference (ticket/contract #)", default="")

    try:
        scope = Scope(
            name=name,
            description=description,
            cidr_ranges=cidr_ranges,
            domains=domains,
            ip_addresses=ip_addresses,
            excluded_cidr_ranges=excluded,
            authorized_by=authorized_by,
            authorization_ref=authorization_ref,
        )
    except ScopeError as exc:
        raise typer.BadParameter(str(exc)) from None

    safe_name = re.sub(r"[^a-z0-9_-]+", "_", name.lower()).strip("_-") or "scope"
    output_path = scope_file or Path(f"{safe_name}-scope.yaml")
    _write_scope_file(scope, output_path)

    console.print(f"\n[green]Scope saved to {escape(str(output_path))}[/green]")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
