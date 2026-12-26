"""Ask devices to introduce themselves over mDNS (Bonjour) and SSDP (UPnP)."""

import html
import http.client
import re
import socket
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlsplit

MDNS = ("224.0.0.251", 5353)
SSDP = ("239.255.255.250", 1900)
LISTEN_SECONDS = 3
PTR, TXT = 12, 16

# Services to ask about, those with the friendliest names first.
SERVICES = (
    "_airplay._tcp", "_googlecast._tcp", "_androidtvremote2._tcp", "_raop._tcp",
    "_ipp._tcp", "_printer._tcp", "_hap._tcp", "_companion-link._tcp",
    "_amzn-wplay._tcp", "_sonos._tcp", "_hue._tcp", "_smb._tcp",
    "_workstation._tcp", "_ssh._tcp", "_http._tcp", "_spotify-connect._tcp",
)
MODEL_KEYS = ("model", "md", "am", "ty", "usb_mdl")
SSDP_SEARCH = (b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
               b'MAN: "ssdp:discover"\r\nMX: 2\r\nST: upnp:rootdevice\r\n\r\n')


def printable(text):
    """Drop control characters, so text from a device cannot drive the terminal."""
    return "".join(c for c in text if c.isprintable()).strip()


# --- mDNS --------------------------------------------------------------------

def mdns_query():
    questions = b""
    for service in SERVICES:
        for label in (service + ".local").split("."):
            questions += bytes([len(label)]) + label.encode()
        questions += struct.pack(">BHH", 0, PTR, 1)
    return struct.pack(">6H", 0, 0, len(SERVICES), 0, 0, 0) + questions


def read_name(data, position):
    """Return (labels, position after the name), following compression pointers."""
    labels, after, jumps = [], None, 0
    while True:
        length = data[position]
        if length >= 0xC0:
            after = position + 2 if after is None else after
            position = struct.unpack_from(">H", data, position)[0] & 0x3FFF
            jumps += 1
            if jumps > 20:
                raise ValueError("name points at itself")
        elif length == 0:
            return labels, position + 1 if after is None else after
        else:
            labels.append(data[position + 1:position + 1 + length].decode("utf-8", "replace"))
            position += 1 + length


def parse_mdns(data):
    """Return [(owner labels, PTR target labels or TXT dictionary)]; [] if malformed."""
    records = []
    try:
        _, _, questions, *counts = struct.unpack_from(">6H", data)
        position = 12
        for _ in range(questions):
            position = read_name(data, position)[1] + 4
        for _ in range(sum(counts)):
            owner, position = read_name(data, position)
            kind, _, _, size = struct.unpack_from(">HHIH", data, position)
            position += 10
            if kind == PTR:
                records.append((owner, read_name(data, position)[0]))
            elif kind == TXT:
                values, rest = {}, data[position:position + size]
                while rest:
                    entry, rest = rest[1:1 + rest[0]], rest[1 + rest[0]:]
                    key, _, value = entry.decode("utf-8", "replace").partition("=")
                    values[key.lower()] = printable(value)
                records.append((owner, values))
            position += size
    except (IndexError, struct.error, ValueError):
        return []
    return records


def describe_mdns(records):
    """Return (name, model) from all of one device's records; either may be None."""
    names, model, cast_name = {}, None, None
    for owner, value in records:
        if isinstance(value, dict):
            cast_name = cast_name or ("_googlecast" in owner and value.get("fn")) or None
            model = model or next((value[key] for key in MODEL_KEYS if value.get(key)), None)
        elif len(value) > 1:
            names.setdefault(".".join(owner[:2]).lower(), value[0])
    if cast_name:
        return cast_name, model
    for service in SERVICES:
        if service in names and service not in ("_googlecast._tcp", "_spotify-connect._tcp"):
            name = names[service]
            if service == "_raop._tcp":
                name = name.partition("@")[2] or name  # AABBCCDDEEFF@Living Room
            elif service == "_workstation._tcp":
                name = name.partition(" [")[0]  # laptop [aa:bb:cc:dd:ee:ff]
            return printable(name) or None, model
    return None, model


# --- SSDP --------------------------------------------------------------------

def parse_location(reply):
    match = re.search(rb"^location:\s*(\S+)", reply, re.IGNORECASE | re.MULTILINE)
    return match.group(1).decode("ascii", "replace") if match else None


def fetch(url, ip, body=None, headers=None):
    """Fetch a page, or post to it, but only on the device that announced it."""
    try:
        parts = urlsplit(url)
        if parts.scheme != "http" or parts.hostname != ip:
            return ""
        connection = http.client.HTTPConnection(ip, parts.port or 80, timeout=2)
        try:
            connection.request("POST" if body else "GET", (parts.path or "/")
                               + ("?" + parts.query if parts.query else ""),
                               body, headers or {})
            response = connection.getresponse()
            page, deadline = b"", time.monotonic() + 5
            while len(page) < 65536 and time.monotonic() < deadline:
                chunk = response.read1(8192)
                if not chunk:
                    break
                page += chunk
            return page.decode("utf-8", "replace")
        finally:
            connection.close()
    except (OSError, ValueError, http.client.HTTPException):
        return ""


def describe_upnp(xml):
    """Return (name, model) from a UPnP device description."""
    def text(tag):
        match = re.search(rf"<{tag}>([^<]*)</{tag}>", xml)
        return printable(html.unescape(match.group(1))) if match else ""

    model, number = text("modelName"), text("modelNumber")
    if number and number not in model:
        model = f"{model} {number}".strip()
    return text("friendlyName") or None, model or None


# --- Asking everyone at once -------------------------------------------------

def ask(message, group, ips, local_ip, multicast):
    """Send a query to every device and return {ip: [replies]}."""
    replies = {ip: [] for ip in ips}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if multicast:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF,
                            socket.inet_aton(local_ip))
        for target in ([group[0]] if multicast else []) + list(ips):
            try:
                sock.sendto(message, (target, group[1]))
            except OSError:
                continue
        deadline = time.monotonic() + LISTEN_SECONDS
        while (left := deadline - time.monotonic()) > 0:
            sock.settimeout(left)
            try:
                data, (sender, _) = sock.recvfrom(9000)
            except TimeoutError:
                break
            except OSError:  # Windows reports a closed port on some other device here
                continue
            if sender in replies and len(replies[sender]) < 50:
                replies[sender].append(data)
    return replies


def collect(ips, local_ip, multicast):
    """Return {ip: ((mDNS name, model), (UPnP name, model))} for each device.

    They are kept apart because UPnP often names a program and not the device.
    """
    if not ips:
        return {}
    with ThreadPoolExecutor(2) as pool:
        mdns = pool.submit(ask, mdns_query(), MDNS, ips, local_ip, multicast)
        ssdp = pool.submit(ask, SSDP_SEARCH, SSDP, ips, local_ip, multicast)
        mdns, ssdp = mdns.result(), ssdp.result()

    def describe(ip):
        name, model = describe_mdns([r for data in mdns[ip] for r in parse_mdns(data)])
        upnp = (None, None)
        for url in sorted({url for url in map(parse_location, ssdp[ip]) if url})[:3]:
            upnp = describe_upnp(fetch(url, ip))
            if any(upnp):
                break
        return (name, model), upnp

    with ThreadPoolExecutor(16) as pool:
        return {ip: found for ip, found in zip(ips, pool.map(describe, ips))}
