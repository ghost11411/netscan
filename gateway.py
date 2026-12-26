"""Check the network's gateway (router): its services, and what to do to secure it.

Everything here only reads what the router offers. It never tries a password
and never changes a setting.
"""

import os
import re
import socket
import ssl
import struct
import subprocess
import sys
from dataclasses import dataclass, field
from datetime import datetime
from urllib.parse import urljoin

import announcements
from announcements import printable
from probes import CONNECT_TIMEOUT, PORTS

SEVERITIES = ("high", "medium", "low")


@dataclass
class Service:
    port: int
    name: str
    detail: str = ""
    recognised: bool = True  # False when only the port number suggests what it is
    encrypted: bool = False


@dataclass
class Finding:
    severity: str
    title: str
    why: str
    fix: str


@dataclass
class Gateway:
    ip: str
    ports_checked: int
    mac: str | None = None
    manufacturer: str | None = None
    services: list[Service] = field(default_factory=list)
    upnp: bool = False
    port_mappings: list[str] = field(default_factory=list)
    nat_pmp: bool = False
    findings: list[Finding] = field(default_factory=list)
    passed: list[str] = field(default_factory=list)


# --- Finding the gateway -----------------------------------------------------

def parse_windows_routes(text):
    """Return the default gateway with the lowest metric from 'route print' output."""
    routes = re.findall(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+(?:\.\d+){3})\s+\S+\s+(\d+)\s*$",
                        text, re.MULTILINE)
    return min(routes, key=lambda route: int(route[1]))[0] if routes else None


def parse_linux_routes(text):
    for line in text.splitlines()[1:]:
        columns = line.split()
        if len(columns) > 3 and columns[1] == "00000000" and int(columns[3], 16) & 2:
            return socket.inet_ntoa(struct.pack("<I", int(columns[2], 16)))
    return None


def find_gateway():
    """Return the address of this computer's default gateway, or None."""
    try:
        if os.name == "nt":
            return parse_windows_routes(subprocess.run(
                ["route", "print", "-4", "0.0.0.0"], capture_output=True, text=True,
                errors="replace", timeout=10).stdout)
        if sys.platform == "darwin":
            output = subprocess.run(["route", "-n", "get", "default"], capture_output=True,
                                    text=True, timeout=10).stdout
            match = re.search(r"gateway: (\d+(?:\.\d+){3})", output)
            return match.group(1) if match else None
        with open("/proc/net/route") as file:
            return parse_linux_routes(file.read())
    except (OSError, subprocess.TimeoutExpired):
        return None


# --- Identifying services ----------------------------------------------------

def http_details(sock, ip):
    """Ask for the front page. Return a description, or None if this is not HTTP."""
    sock.sendall(f"GET / HTTP/1.0\r\nHost: {ip}\r\n\r\n".encode())
    reply = b""
    try:
        while len(reply) < 16384:
            chunk = sock.recv(4096)
            if not chunk:
                break
            reply += chunk
    except OSError:
        pass  # keep what arrived
    text = reply.decode("utf-8", "replace")
    if not text.startswith("HTTP/"):
        return None
    head, _, body = text.partition("\r\n\r\n")
    details = []
    for label, pattern, source in (
            ("title", r"<title>\s*([^<]{1,200})", body),
            ("server", r"^server:[ \t]*([^\r\n]{1,200})", head),
            ("redirects to", r"^location:[ \t]*([^\r\n]{1,200})", head)):
        match = re.search(pattern, source, re.IGNORECASE | re.MULTILINE)
        if match and printable(match.group(1)):
            details.append(f"{label}: {printable(match.group(1))}")
    return "; ".join(details)


def connect(ip, port):
    sock = socket.create_connection((ip, port), CONNECT_TIMEOUT * 2)
    sock.settimeout(1.5)
    return sock


def tls_context():
    """Accept any certificate and old versions: the aim is to see what the router offers."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("ALL:@SECLEVEL=0")
    context.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    return context


def identify_service(ip, port):
    """Work out what listens on an open port from how it answers."""
    try:
        with connect(ip, port) as sock:
            try:
                banner = sock.recv(256)
            except TimeoutError:
                banner = b""
        if banner:
            first_line = printable(banner.split(b"\n")[0].decode("utf-8", "replace"))
            if banner.startswith(b"SSH-"):
                return Service(port, "ssh", first_line, encrypted=True)
            if banner.startswith(b"\xff"):  # telnet option negotiation
                return Service(port, "telnet")
            if banner.startswith(b"220") and "ftp" in first_line.lower():
                return Service(port, "ftp", first_line)
            return Service(port, PORTS.get(port, "unknown"), first_line, recognised=False)
    except OSError:
        pass
    try:
        with connect(ip, port) as raw, tls_context().wrap_socket(raw) as sock:
            version = sock.version()
            details = http_details(sock, ip)
            name = "tls" if details is None else "https"
            return Service(port, name, "; ".join(filter(None, [version, details])),
                           encrypted=True)
    except ssl.SSLError as error:
        if "ALERT" in (error.reason or ""):  # it speaks TLS, but turned this connection down
            return Service(port, "https", "refused the test connection", encrypted=True)
    except (OSError, ValueError):
        pass
    try:
        with connect(ip, port) as sock:
            details = http_details(sock, ip)
            if details is not None:
                return Service(port, "upnp" if "upnp/" in details.lower() else "http", details)
    except OSError:
        pass
    return Service(port, PORTS.get(port, "unknown"), recognised=False)


# --- UPnP and NAT-PMP --------------------------------------------------------

def port_mapping_control(xml):
    """Return (service type, control URL) of the router's port forwarding, or None."""
    for block in re.findall(r"<service>(.*?)</service>", xml, re.DOTALL):
        kind = re.search(r"<serviceType>\s*([\w:.-]*:WAN(?:IP|PPP)Connection:\d+)\s*<", block)
        control = re.search(r"<controlURL>\s*([^<\s]+)\s*<", block)
        if kind and control:
            return kind.group(1), control.group(1)
    return None


def list_port_mappings(url, kind, ip):
    """Read the forwarding rules that programs created through UPnP."""
    mappings = []
    for index in range(50):
        body = ('<?xml version="1.0"?><s:Envelope '
                'xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                f'<u:GetGenericPortMappingEntry xmlns:u="{kind}">'
                f"<NewPortMappingIndex>{index}</NewPortMappingIndex>"
                "</u:GetGenericPortMappingEntry></s:Body></s:Envelope>")
        reply = announcements.fetch(url, ip, body, {
            "Content-Type": 'text/xml; charset="utf-8"',
            "SOAPAction": f'"{kind}#GetGenericPortMappingEntry"'})
        values = {tag: printable(value) for tag, value in
                  re.findall(r"<New(\w+)[^>]*>([^<]*)</New\1>", reply)}
        if "ExternalPort" not in values:
            break
        mappings.append(f"internet port {values['ExternalPort']}/{values.get('Protocol', '?')}"
                        f" to {values.get('InternalClient', '?')}:"
                        f"{values.get('InternalPort', '?')}"
                        f" ({values.get('PortMappingDescription') or 'no description'})")
    return mappings


def check_upnp(ip, local_ip):
    """Return (whether the router lets devices open ports, current forwarding rules)."""
    replies = announcements.ask(announcements.SSDP_SEARCH, announcements.SSDP, [ip],
                                local_ip, multicast=True)[ip]
    for url in sorted({url for url in map(announcements.parse_location, replies) if url})[:5]:
        control = port_mapping_control(announcements.fetch(url, ip))
        if control:
            return True, list_port_mappings(urljoin(url, control[1]), control[0], ip)
    return False, []


def check_nat_pmp(ip, port=5351):
    """True if the router answers NAT-PMP, another way for devices to open ports."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(1)
        for _ in range(2):
            try:
                sock.sendto(b"\x00\x00", (ip, port))  # only asks for the public address
                reply, sender = sock.recvfrom(64)
            except OSError:
                continue
            if sender[0] == ip and reply[1:2] == b"\x80":
                return True
    return False


# --- Advice ------------------------------------------------------------------

UPDATE = "Install the latest firmware from the router's admin page. If the maker no longer " \
         "releases updates for this model, plan to replace it."

# Services a home router should not offer, by the port they normally use.
PORT_ADVICE = {
    139: ("medium", "File sharing is on", "Files on a USB drive in the router may be open to "
          "everyone on the network.", "Turn off USB or Samba sharing if you don't use it, or "
          "set a password for it."),
    1723: ("medium", "An old PPTP VPN is on", "PPTP's encryption has been broken for years.",
           "Turn off the PPTP VPN server. Use WireGuard or OpenVPN if you need a VPN."),
    2375: ("high", "The Docker API is open", "Anyone on the network can take full control of "
           "the router through it.", "Turn it off, or limit it to the router itself."),
    3389: ("medium", "Remote Desktop is open", "It is a common target for password guessing.",
           "Turn it off if you don't use it."),
    5555: ("high", "Android debugging (adb) is open", "It can give full control without a "
           "password.", "Turn off USB and network debugging on the device."),
    5900: ("medium", "Screen sharing (VNC) is open", "VNC often has weak or no password.",
           "Turn it off if you don't use it, or set a strong password."),
    7547: ("medium", "Remote management by the internet provider (TR-069) is open",
           "Attackers have used flaws in this service to take over routers.",
           "Turn off TR-069 or CWMP if the router is your own. If your internet provider "
           "supplied it, ask them whether it is needed."),
    8291: ("medium", "MikroTik WinBox is open", "Old versions let attackers read passwords.",
           "Limit WinBox to one trusted computer, or turn it off."),
    32764: ("high", "Port 32764 is open", "Some routers had a hidden backdoor on this port.",
            "Check whether your model is affected. " + UPDATE),
}
PORT_ADVICE[445] = PORT_ADVICE[139]

CHECK_YOURSELF = (
    "Admin password: use a long, unique one, and never the one printed on the router.",
    "Wi-Fi: use WPA3, or WPA2 with AES, and a long password. Never use WEP, WPA or TKIP.",
    "WPS: turn it off, because its PIN can be guessed.",
    "Remote management: turn off access to the admin page from the internet.",
    "Firmware: turn on automatic updates if the router has them.",
    "Port forwarding and DMZ: remove every rule you don't recognise or need.",
    "DNS servers: make sure they are your provider's or ones you chose.",
    "Guest network: put smart bulbs, plugs, speakers and visitors on it, away from your "
    "computers.",
)
LIMITS = (
    "This checks the router from inside your network. It can't show what is open to the internet.",
    "Only TCP ports are scanned, plus UPnP and NAT-PMP.",
    "No passwords were tried and no settings were changed.",
)


def plural(items):
    return "" if len(items) == 1 else "s"


def port_list(services):
    return f"port{plural(services)} " + ", ".join(str(s.port) for s in services)


def software_age(banner, year):
    """Return a sentence if the SSH software is known to be old, else None."""
    match = re.search(r"dropbear_(20\d\d)\.", banner, re.IGNORECASE)
    if match and year - int(match.group(1)) >= 3:
        return f"The router's SSH software (Dropbear) is from {match.group(1)}."
    match = re.search(r"OpenSSH_(\d+)\.(\d+)", banner)
    if match and (int(match.group(1)), int(match.group(2))) < (9, 8):
        return ("The router's SSH software is older than OpenSSH 9.8, which fixed a serious "
                "flaw. The maker may have patched it without changing the version.")
    return None


def assess(gateway, year=None):
    """Fill in the findings and the checks that passed."""
    year = year or datetime.now().year
    findings, passed = [], []

    def named(name):
        return [s for s in gateway.services if s.name == name]

    def add(severity, title, why, fix):
        findings.append(Finding(severity, title, why, fix))

    if telnet := named("telnet"):
        add("high", f"Telnet is on ({port_list(telnet)})",
            "Telnet sends the router's password unencrypted, so another device on the network "
            "could read it.",
            "Turn off Telnet in the router's settings, usually under System or Administration. "
            "If there is no such setting, update the firmware or ask the maker.")
    elif gateway.ports_checked == 65535:
        passed.append("No Telnet service was found.")

    if ftp := named("ftp"):
        add("medium", f"FTP is on ({port_list(ftp)})", "FTP sends passwords and files "
            "unencrypted.", "Turn off FTP or USB file sharing if you don't use it.")

    http = [s for s in named("http") if "redirects to: https://" not in s.detail]
    https = named("https")
    if http:
        add("low" if https else "medium",
            f"The router has an unencrypted web page ({port_list(http)})",
            "If this is the admin page, the password and settings could be read by another "
            "device on the network.",
            f"Use https://{gateway.ip} instead, and turn on \"HTTPS only\" if the router has it."
            if https else "Turn on HTTPS for local management if the router has it. Until then, "
            "only sign in over a cable or your own Wi-Fi.")
    elif https:
        passed.append("The router's web page uses encryption.")

    if ssh := named("ssh"):
        add("low", f"SSH is on ({port_list(ssh)})",
            "SSH is encrypted, but it is one more way to sign in to the router.",
            "Turn it off if you don't use it. Some routers need it for their phone app and "
            "offer no switch.")
        if age := next(filter(None, (software_age(s.detail, year) for s in ssh)), None):
            add("medium", "The router's software looks outdated",
                age + " Old software can have known security holes.", UPDATE)

    if any(re.match(r"SSLv|TLSv1(\.1)?(;|$)", s.detail) for s in gateway.services):
        add("low", "The router's encryption is outdated",
            "It uses a TLS version that is no longer considered safe.", UPDATE)

    advised = set()
    for service in gateway.services:
        advice = PORT_ADVICE.get(service.port)
        if advice and advice[1] not in advised:
            advised.add(advice[1])
            add(advice[0], f"{advice[1]} (port {service.port})", *advice[2:])

    if gateway.upnp:
        add("medium", "UPnP is on",
            "Any device or program on the network can open a port to the internet without asking.",
            "Turn off UPnP. If a game or app stops working, forward only the port it needs.")
        if gateway.port_mappings:
            count = len(gateway.port_mappings)
            add("medium", f"{count} port{plural(gateway.port_mappings)} opened to the internet "
                "through UPnP", "Open now: " + "; ".join(gateway.port_mappings) + ".",
                "Remove any you don't recognise, and check the device each one points to.")
    elif server := named("upnp"):
        add("medium", f"UPnP may be on ({port_list(server)})",
            "The router runs a UPnP server but didn't say whether it is in use. If it is, any "
            "device or program on the network can open a port to the internet without asking.",
            "Look for UPnP in the router's settings, often under NAT forwarding, and turn it off.")
    else:
        passed.append("No UPnP service was found.")
    if gateway.nat_pmp:
        add("medium", "NAT-PMP is on",
            "Like UPnP, it lets devices open ports to the internet without asking.",
            "Turn off NAT-PMP or PCP in the router's settings.")
    else:
        passed.append("The router didn't answer NAT-PMP requests to open ports.")

    unknown = [s for s in gateway.services if not s.recognised and s.port not in PORT_ADVICE
               and s.port != 53]
    if unknown:
        add("low", f"Unidentified service{plural(unknown)} on {port_list(unknown)}",
            "The router didn't say what this is, so it can't be judged.",
            "Search for the port number together with your router's model.")
    if any(s.port == 53 for s in gateway.services):
        passed.append("Port 53 (DNS) is open, which is normal for a router.")

    gateway.findings = sorted(findings, key=lambda f: SEVERITIES.index(f.severity))
    gateway.passed = passed
    return gateway


# --- Text report -------------------------------------------------------------

def summary(gateway):
    counts = [f"{n} {s}" for s in SEVERITIES
              if (n := sum(f.severity == s for f in gateway.findings))]
    return "Problems found: " + (", ".join(counts) if counts else "none")


def format_report(gateway):
    lines = [f"Gateway: {gateway.ip}, {gateway.manufacturer or 'unknown manufacturer'}, "
             f"MAC {gateway.mac or 'unknown'}",
             f"{len(gateway.services)} of {gateway.ports_checked} TCP ports open",
             summary(gateway), "", "OPEN PORTS"]
    for service in gateway.services:
        guess = "" if service.recognised else " (guessed from the port number)"
        lines.append(f"  {service.port:<6} {service.name}{guess}  {service.detail}".rstrip())
    if gateway.findings:
        lines += ["", "WHAT TO FIX, MOST IMPORTANT FIRST"]
    for number, finding in enumerate(gateway.findings, 1):
        lines += [f"  {number}. [{finding.severity.upper()}] {finding.title}",
                  f"     Why: {finding.why}", f"     Fix: {finding.fix}"]
    for title, items in (("WHAT LOOKS GOOD", gateway.passed),
                         ("CHECK THESE YOURSELF IN THE ROUTER'S SETTINGS", CHECK_YOURSELF),
                         ("WHAT THIS CHECK CAN'T TELL YOU", LIMITS)):
        lines += ["", title] + [f"  - {item}" for item in items]
    return "\n".join(lines)
