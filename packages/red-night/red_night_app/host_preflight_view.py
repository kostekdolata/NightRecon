"""Bounded, read-only desktop presentation of local host preflight results.

Only approved inventory fields reach the widget: no executable paths, tokens,
raw errors, untrusted process output or automatically authorised scan targets.
"""
from __future__ import annotations

from datetime import datetime
import ipaddress
import re


def _label(value: object, limit: int = 64) -> str:
    if isinstance(value, str) and re.fullmatch(r"[\w .()+-]+", value[:limit]):
        return value[:limit]
    return "unknown"


def _timestamp(value: object) -> str:
    if isinstance(value, str) and len(value) <= 48 and value[10:11] == "T":
        try:
            return datetime.fromisoformat(value).isoformat()
        except ValueError:
            pass
    return "unknown"


def describe_host_preflight(report: dict) -> str:
    """Create a compact human-readable host snapshot without launching tools."""
    if not isinstance(report, dict) or type(report.get("schema")) is not int or report["schema"] != 1:
        return "Host preflight unavailable (unsupported result)."
    for field in ("addresses", "routes", "tools", "errors"):
        if not isinstance(report.get(field, []), (list, tuple)):
            return "Host preflight unavailable (invalid inventory data)."
    lines = [
        "PASSIVE LOCAL HOST PREFLIGHT",
        f"OS: {_label(report.get('os'))}  /  "
        f"Architecture: {_label(report.get('architecture'))}",
        f"Collected: {_timestamp(report.get('collected_at'))}",
        "Interface addresses (discovered, not approved targets):",
    ]
    for record in (report.get("addresses") or [])[:16]:
        if not isinstance(record, dict):
            continue
        try:
            raw = record.get("address")
            if not isinstance(raw, str) or len(raw) > 256:
                continue
            # Interface labels are displayed separately from IPv6 zone IDs.
            address = str(ipaddress.ip_address(raw)).partition("%")[0]
        except ValueError:
            continue
        family = "IPv6" if ":" in address else "IPv4"
        label = _label(record.get("interface"), 48)
        lines.append(f"  {label}: {family} {address}")
    if len(lines) == 4:
        lines.append("  No interface IP addresses available")
    lines.append("Local routes:")
    route_count = 0
    for record in (report.get("routes") or [])[:10]:
        if not isinstance(record, dict):
            continue
        try:
            destination = record.get("destination")
            if not isinstance(destination, str) or len(destination) > 128 or "%" in destination:
                continue
            network = str(ipaddress.ip_network(destination, strict=False))
        except ValueError:
            continue
        route_count += 1
        lines.append(f"  {network}")
    if route_count == 0:
        lines.append("  No usable route data")
    lines.append("Installed tool candidates (not execution-approved):")
    for tool in (report.get("tools") or [])[:10]:
        if not isinstance(tool, dict) or tool.get("tool") not in ("nmap", "tshark", "nuclei"):
            continue
        state = tool.get("state")
        lines.append(f"  {tool['tool']}: {state if state in ('missing', 'unverified-present') else 'unknown'}")
    warnings = report.get("errors") or []
    lines.append(f"Collection warnings: {min(len(warnings), 128)}")
    lines.append("No network scan performed. Detected addresses do not grant scope.")
    return "\n".join(lines)
