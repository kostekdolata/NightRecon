"""Read-only host inventory and explicitly selected loopback HTTP diagnostics."""
from __future__ import annotations

import ctypes
from http.client import HTTPConnection, HTTPException
import ipaddress
import json
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
from threading import Timer
from urllib.parse import urlsplit

_LIMIT = 200
_INVENTORY = r"""
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$tcp = $null
$udp = $null
$fw = $null
try {
  $tcp = @(Get-NetTCPConnection -ErrorAction Stop | Where-Object State -eq Listen |
    Select-Object -First 201 LocalAddress,LocalPort)
} catch {}
try {
  $udp = @(Get-NetUDPEndpoint -ErrorAction Stop | Select-Object -First 201 LocalAddress,LocalPort)
} catch {}
try {
  $fw = @(Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop |
    ForEach-Object { @{ Name = [string]$_.Name; Enabled = [string]$_.Enabled } })
} catch {}
@{ tcp = $tcp; udp = $udp; firewall = $fw } | ConvertTo-Json -Compress -Depth 4
"""


def format_inventory(data: dict) -> str:
    lines = ["Windows Firewall (effective profile settings):"]
    firewall = data.get("firewall")
    states = {
        entry.get("Name"): {"True": "On", "False": "Off"}.get(entry.get("Enabled"), "Unknown")
        for entry in firewall if isinstance(entry, dict) and entry.get("Name") in ("Domain", "Private", "Public")
    } if isinstance(firewall, list) else {}
    lines.extend(f"  {profile}: {states.get(profile, 'Unavailable')}" for profile in ("Domain", "Private", "Public"))
    lines += ["", "Local TCP listeners and UDP bindings:"]
    for protocol in ("tcp", "udp"):
        records = data.get(protocol)
        if not isinstance(records, list):
            lines.append(f"  {protocol.upper()}: unavailable")
            continue
        endpoints = set()
        for row in records[:_LIMIT]:
            if not isinstance(row, dict):
                continue
            try:
                address = ipaddress.ip_address(str(row.get("LocalAddress")).split("%", 1)[0])
            except ValueError:
                continue
            port = row.get("LocalPort")
            if type(port) is not int or not 1 <= port <= 65535:
                continue
            bound = getattr(address, "ipv4_mapped", None) or address
            scope = "All interfaces" if bound.is_unspecified else "Loopback only" if bound.is_loopback else "Non-loopback interface"
            endpoints.add((port, address.version, str(address), scope))
        if not endpoints:
            lines.append(f"  {protocol.upper()}: {'no endpoints returned' if not records else 'no valid endpoints returned'}")
        for port, version, address, scope in sorted(endpoints):
            label = f"[{address}]" if version == 6 else address
            lines.append(f"  {protocol.upper()}  {label}:{port}  ({scope})")
        if len(records) > _LIMIT:
            lines.append(f"  {protocol.upper()}: limited to the first {_LIMIT} entries")
    lines += ["", "Bindings are not proof of network reachability. No scan or settings changes were performed."]
    return "\n".join(lines)


def windows_inventory() -> str:
    if sys.platform != "win32":
        return "Windows host inventory is available only on Windows."
    try:
        root = ctypes.create_unicode_buffer(32768)
        length = ctypes.windll.kernel32.GetSystemDirectoryW(root, len(root))
        if length == 0 or length >= len(root):
            return "Windows host inventory unavailable."
        powershell = Path(root.value) / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        result = subprocess.run(
            [str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", _INVENTORY],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            timeout=20, check=True, creationflags=subprocess.CREATE_NO_WINDOW,
        )
        data = json.loads(result.stdout.decode("utf-8-sig"))
        if isinstance(data, dict):
            return format_inventory(data)
    except (OSError, ValueError, subprocess.SubprocessError):
        pass
    return "Windows host inventory unavailable. No settings were changed."


_HEADERS = (
    "Content-Security-Policy", "X-Content-Type-Options", "Referrer-Policy", "Strict-Transport-Security",
)
_LOCAL = {"127.0.0.1": "127.0.0.1", "::1": "::1", "localhost": "127.0.0.1"}


def loopback_endpoint(url: str) -> tuple[str, str, int, str]:
    """Accept only explicit HTTP(S) loopback hosts without credentials or queries."""
    if not isinstance(url, str) or len(url) > 512 or any(not 33 <= ord(c) <= 126 for c in url):
        raise ValueError("Enter a local HTTP(S) URL without spaces, credentials, query, or fragment.")
    parts = urlsplit(url)
    if (
        parts.scheme not in ("http", "https")
        or not re.fullmatch(r"(?:localhost|127\.0\.0\.1|\[::1\])(?::[0-9]{1,5})?", parts.netloc, re.IGNORECASE)
        or "?" in url or "#" in url
        or not re.fullmatch(r"/[A-Za-z0-9._~/%-]*", parts.path or "/")
    ):
        raise ValueError("Use localhost, 127.0.0.1, or [::1], with an optional port and simple path.")
    port = parts.port
    if port == 0:
        raise ValueError("Choose a port from 1 to 65535.")
    return parts.scheme, parts.hostname, port or (443 if parts.scheme == "https" else 80), parts.path or "/"


def check_loopback_http(url: str) -> str:
    scheme, hostname, port, path = loopback_endpoint(url)
    connection = HTTPConnection(_LOCAL[hostname], port, timeout=3)
    raw = None
    watchdog = None
    try:
        # Pin the transport to the literal loopback address. Retain the typed name
        # for HTTP Host and TLS identity validation without resolving the name.
        raw = socket.create_connection((_LOCAL[hostname], port), timeout=3)
        protocol = None
        if scheme == "https":
            wrapped = ssl.create_default_context().wrap_socket(raw, server_hostname=hostname)
            connection.sock = wrapped
            protocol = wrapped.version()
        else:
            connection.sock = raw
        active_socket = connection.sock

        def expire():
            try:
                active_socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        # Socket timeouts bound each read. This also bounds a trickle response
        # that keeps individual reads alive.
        watchdog = Timer(5, expire)
        watchdog.daemon = True
        watchdog.start()
        host = "[::1]" if hostname == "::1" else hostname
        connection.request("HEAD", path, headers={"Host": f"{host}:{port}", "Connection": "close"})
        response = connection.getresponse()
        lines = [f"HTTP status: {response.status}"]
        lines.append(f"TLS: {protocol}, certificate verified" if protocol else "TLS: not used (HTTP)")
        for header in _HEADERS:
            if header == "Strict-Transport-Security" and not protocol:
                continue
            lines.append(f"{header}: {'present' if response.getheader(header) else 'not observed'}")
        if 300 <= response.status < 400:
            lines.append("Redirect not followed.")
        if response.status in (405, 501):
            lines.append("This endpoint does not support HEAD; header results may not describe normal responses.")
        lines.append("Only the selected local endpoint was contacted. No credentials or body were collected.")
        return "\n".join(lines)
    except ssl.SSLCertVerificationError:
        return "TLS certificate could not be verified. No HTTP request was sent."
    except (HTTPException, OSError):
        return "The local endpoint did not return a usable response."
    finally:
        if watchdog is not None:
            watchdog.cancel()
        connection.close()
        if raw is not None:
            raw.close()
