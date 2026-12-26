"""Sweep a network for live hosts and work out each one's operating system.

Uses only the Python standard library and needs no administrator rights.
"""

import argparse
import csv
import ctypes
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime

import announcements
import history
import report
from announcements import printable

MAX_HOSTS = 4096
SWEEP_WORKERS = 128
FINGERPRINT_WORKERS = 16
PORT_WORKERS = 64  # per host
CONNECT_TIMEOUT = 1.0
# Windows retries a refused connection for about two seconds before reporting it.
REFUSED_TIMEOUT = 3.0
VENDOR_URL = "https://www.wireshark.org/download/automated/data/manuf"
VENDOR_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mac_vendors.txt")

PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 135: "msrpc",
    139: "netbios", 443: "https", 445: "smb", 515: "lpd", 548: "afp",
    554: "rtsp", 631: "ipp", 1883: "mqtt", 2375: "docker", 3306: "mysql",
    3389: "rdp", 5000: "http-alt", 5432: "postgresql", 5555: "adb", 5900: "vnc",
    6379: "redis", 7000: "airplay", 8009: "cast", 8080: "http-proxy",
    8443: "https-alt", 9100: "jetdirect", 9200: "elasticsearch", 27017: "mongodb",
    62078: "ios-sync",
}
QUICK_PORTS = (22, 80, 135, 443, 445, 62078)
FULL_PORTS = sorted({*range(1, 1025), *PORTS})
RISKY_PORTS = {
    21: "FTP sends passwords unencrypted; use SFTP instead",
    23: "Telnet sends passwords unencrypted; turn it off or use SSH",
    1883: "MQTT here is unencrypted; check that it needs a password",
    2375: "the Docker API here is unencrypted and usually gives full control; close it",
    3389: "Remote Desktop is on; turn it off if you don't use it",
    5555: "Android debugging (adb) is on; turn it off when not in use",
    5900: "VNC screen sharing is on; check that it needs a strong password",
    6379: "Redis is reachable; check that it needs a password",
    9200: "Elasticsearch is reachable; check that it needs a password",
    27017: "MongoDB is reachable; check that it needs a password",
}
LIVENESS_PORTS = (22, 80, 443, 445)
HTTP_PORTS = (80, 5000, 7000, 8080)


@dataclass
class Host:
    ip: str
    found_by: str
    ttl: int | None = None
    mac: str | None = None
    manufacturer: str | None = None
    name: str | None = None
    model: str | None = None
    ports: list[int] = field(default_factory=list)
    ssh_banner: str | None = None
    http_server: str | None = None
    smb_version: tuple[int, int, int] | None = None
    os: str = "Unknown"
    confidence: str = "none"
    evidence: str = ""


# --- Targets -----------------------------------------------------------------

def parse_target(text):
    """Turn '10.0.0.0/24', '10.0.0.5-20', '10.0.0.5-10.0.1.9' or one IP into addresses."""
    text = text.strip()
    if "/" in text:
        network = ipaddress.IPv4Network(text, strict=False)
        first, last = int(network[0]), int(network[-1])
        if network.prefixlen < 31:  # leave out the network and broadcast addresses
            first, last = first + 1, last - 1
    elif "-" in text:
        start, end = (part.strip() for part in text.split("-", 1))
        if "." not in end:
            end = start.rsplit(".", 1)[0] + "." + end
        first, last = int(ipaddress.IPv4Address(start)), int(ipaddress.IPv4Address(end))
    else:
        first = last = int(ipaddress.IPv4Address(text))
    if last < first:
        raise ValueError(f"range ends before it starts: {text}")
    if last - first + 1 > MAX_HOSTS:
        raise ValueError(f"{text} has more than {MAX_HOSTS} addresses; use a smaller range")
    return [str(ipaddress.IPv4Address(n)) for n in range(first, last + 1)]


def parse_ports(text):
    """Turn '22,80,8000-8100' into a sorted list of ports."""
    ports = set()
    for part in text.split(","):
        first, _, last = part.strip().partition("-")
        first, last = int(first), int(last or first)
        if not 1 <= first <= last <= 65535:
            raise ValueError(f"bad port or range: {part.strip()}")
        ports.update(range(first, last + 1))
    return sorted(ports)


def local_address():
    """This computer's main address."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("192.0.2.1", 9))  # picks a route; UDP connect sends nothing
        return sock.getsockname()[0]


# --- Finding live hosts ------------------------------------------------------

def parse_ttl(ping_output):
    match = re.search(r"\bttl=(\d+)", ping_output, re.IGNORECASE)
    return int(match.group(1)) if match else None


def ping(ip):
    """Return the reply's TTL, or None when there is no reply."""
    if os.name == "nt":
        command = ["ping", "-n", "1", "-w", "1000", ip]
    elif sys.platform == "darwin":
        command = ["ping", "-c", "1", "-W", "1000", ip]
    else:
        command = ["ping", "-c", "1", "-W", "1", ip]
    try:
        result = subprocess.run(command, capture_output=True, text=True,
                                errors="replace", timeout=10)
    except subprocess.TimeoutExpired:
        return None
    return parse_ttl(result.stdout)


def arp_lookup(ip):
    """Return the MAC address of a host on the local network, or None."""
    if os.name == "nt":
        mac = (ctypes.c_ubyte * 8)()
        length = ctypes.c_ulong(len(mac))
        destination = struct.unpack("=I", socket.inet_aton(ip))[0]
        error = ctypes.windll.iphlpapi.SendARP(
            ctypes.c_ulong(destination), ctypes.c_ulong(0), mac, ctypes.byref(length))
        raw = bytes(mac[:6])
        if error or length.value != 6 or not any(raw):
            return None
        return ":".join(f"{byte:02x}" for byte in raw)
    try:
        with open("/proc/net/arp") as table:
            for line in table.readlines()[1:]:
                columns = line.split()
                if columns[0] == ip and columns[3] != "00:00:00:00:00:00":
                    return columns[3]
    except OSError:
        pass
    return None


def answers_tcp(ip, port):
    """True if the host accepts or actively refuses a connection: both prove it is up."""
    try:
        socket.create_connection((ip, port), REFUSED_TIMEOUT).close()
        return True
    except ConnectionRefusedError:
        return True
    except OSError:
        return False


def discover(ip):
    """Return a Host if anything answers at this address, else None."""
    for attempt in range(2):  # sleeping phones and smart devices often miss the first try
        ttl = ping(ip)
        mac = arp_lookup(ip)
        if ttl is None and mac:
            ttl = ping(ip)
        if ttl is not None:
            return Host(ip, "ping", ttl=ttl, mac=mac)
        if mac:
            return Host(ip, "arp", mac=mac)
        if attempt == 0:
            with ThreadPoolExecutor(len(LIVENESS_PORTS)) as pool:
                if any(pool.map(lambda port: answers_tcp(ip, port), LIVENESS_PORTS)):
                    return Host(ip, "tcp")
    return None


# --- Collecting evidence -----------------------------------------------------

def is_open(ip, port):
    try:
        socket.create_connection((ip, port), CONNECT_TIMEOUT).close()
        return True
    except OSError:
        return False


def read_ssh_banner(ip, port=22):
    try:
        with socket.create_connection((ip, port), CONNECT_TIMEOUT) as sock:
            sock.settimeout(3)
            first_line = sock.recv(256).split(b"\n")[0]
    except OSError:
        return None
    banner = printable(first_line.decode("ascii", "replace"))
    return banner if banner.startswith("SSH-") else None


def read_http_server(ip, port):
    request = f"HEAD / HTTP/1.1\r\nHost: {ip}\r\nConnection: close\r\n\r\n".encode()
    try:
        with socket.create_connection((ip, port), CONNECT_TIMEOUT) as sock:
            sock.settimeout(3)
            sock.sendall(request)
            reply = sock.recv(4096).decode("latin-1")
    except OSError:
        return None
    match = re.search(r"^server:(.*)$", reply, re.IGNORECASE | re.MULTILINE)
    return (printable(match.group(1)) or None) if match else None


def _der(tag, body):
    return bytes([tag, len(body)]) + body  # every body here is under 128 bytes


def _smb2_packet(command, message_id, body):
    header = struct.pack("<4sHHIHHIIQIIQ16s", b"\xfeSMB", 64, 0, 0, command, 1,
                         0, 0, message_id, 0, 0, 0, b"")
    return struct.pack(">I", len(header) + len(body)) + header + body


def _recv_exact(sock, size):
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise ConnectionError("connection closed early")
        data += chunk
    return data


def _recv_smb(sock):
    size = struct.unpack(">I", _recv_exact(sock, 4))[0] & 0xFFFFFF
    return _recv_exact(sock, min(size, 65536))


def parse_ntlm_challenge(data):
    """Return ((major, minor, build), computer name) from an NTLM challenge, or None."""
    start = data.find(b"NTLMSSP\x00\x02\x00\x00\x00")
    if start < 0 or len(data) < start + 56:
        return None
    message = data[start:]
    flags = struct.unpack_from("<I", message, 20)[0]
    if not flags & 0x02000000:  # the version field is not filled in
        return None
    version = struct.unpack_from("<BBH", message, 48)
    size, _, position = struct.unpack_from("<HHI", message, 40)
    info = message[position:position + size]
    name = None
    while len(info) >= 4:
        kind, length = struct.unpack_from("<HH", info)
        if kind == 0:
            break
        if kind == 1:
            name = printable(info[4:4 + length].decode("utf-16-le", "replace")) or None
        info = info[4 + length:]
    return version, name


def read_smb(ip, port=445):
    """Start an SMB login, which makes the server state its version, then hang up.

    No user name or password is sent.
    """
    negotiate = struct.pack("<HHHHI16sQ4H", 36, 4, 1, 0, 0, os.urandom(16), 0,
                            0x0202, 0x0210, 0x0300, 0x0302)
    ntlm = struct.pack("<8sII16s8s", b"NTLMSSP\x00", 1, 0xA2888207, b"",
                       bytes([10, 0, 0, 0, 0, 0, 0, 15]))
    mechanism = _der(0xA0, _der(0x30, bytes.fromhex("060a2b06010401823702020a")))
    token = _der(0xA2, _der(0x04, ntlm))
    spnego = _der(0x60, bytes.fromhex("06062b0601050502")
                  + _der(0xA0, _der(0x30, mechanism + token)))
    login = struct.pack("<HBBIIHHQ", 25, 0, 1, 0, 0, 88, len(spnego), 0) + spnego
    try:
        with socket.create_connection((ip, port), CONNECT_TIMEOUT) as sock:
            sock.settimeout(3)
            sock.sendall(_smb2_packet(0, 0, negotiate))
            _recv_smb(sock)
            sock.sendall(_smb2_packet(1, 1, login))
            return parse_ntlm_challenge(_recv_smb(sock))
    except OSError:
        return None


def reverse_name(ip):
    try:
        return printable(socket.gethostbyaddr(ip)[0]) or None
    except OSError:
        return None


# --- Manufacturers -----------------------------------------------------------

def parse_vendors(text):
    """Read Wireshark's list into {(prefix length in bits, prefix): manufacturer}."""
    vendors = {}
    for line in text.splitlines():
        columns = [column.strip() for column in line.split("\t")]
        if line.startswith("#") or len(columns) < 2:
            continue
        prefix, _, bits = columns[0].partition("/")
        digits = prefix.replace(":", "").replace("-", "")
        try:
            size = int(bits) if bits else len(digits) * 4
            value = int(digits.ljust(12, "0"), 16) >> (48 - size)
        except ValueError:
            continue
        vendors[size, value] = printable(columns[-1])
    return vendors


def load_vendors():
    try:
        with open(VENDOR_FILE, encoding="utf-8") as file:
            return parse_vendors(file.read())
    except FileNotFoundError:
        return {}


def update_vendors():
    """Download the manufacturer list and return how many entries it has."""
    request = urllib.request.Request(VENDOR_URL, headers={"User-Agent": "network-scanner"})
    with urllib.request.urlopen(request, timeout=60) as response:
        text = response.read().decode("utf-8")
    count = len(parse_vendors(text))
    if count < 10000:  # an error page or a cut-off file must not replace a good list
        raise ValueError("the downloaded manufacturer list looks incomplete")
    partial = VENDOR_FILE + ".part"
    with open(partial, "w", encoding="utf-8") as file:
        file.write(text)
    os.replace(partial, VENDOR_FILE)
    return count


def find_manufacturer(mac, vendors):
    if not mac:
        return None
    value = int(mac.replace(":", ""), 16)
    if value >> 40 & 2:  # made up by the device, as phones do for privacy
        return "Private (randomized MAC)"
    for size in (36, 28, 24):  # small makers share a 24-bit prefix, so try longest first
        if (size, value >> (48 - size)) in vendors:
            return vendors[size, value >> (48 - size)]
    return None


# --- Working out the OS ------------------------------------------------------

def windows_name(version):
    """Name a Windows version. Some builds are shared by a desktop and a server release."""
    major, minor, build = version
    if major == 10:
        shared = {14393: "Windows 10 1607 / Server 2016",
                  17763: "Windows 10 1809 / Server 2019",
                  20348: "Windows Server 2022",
                  # Later Windows 11 updates still report this base build over SMB.
                  26100: "Windows 11 24H2 or later / Server 2025"}
        name = shared.get(build) or ("Windows 11" if build >= 22000 else "Windows 10")
    else:
        name = {(6, 0): "Windows Vista / Server 2008",
                (6, 1): "Windows 7 / Server 2008 R2",
                (6, 2): "Windows 8 / Server 2012",
                (6, 3): "Windows 8.1 / Server 2012 R2"}.get((major, minor), "Windows")
    return f"{name} (build {build})"


def port_label(port):
    return f"{port}/{PORTS[port]}" if port in PORTS else str(port)


BANNER_RULES = (
    ("for_windows", "Windows"), ("microsoft-iis", "Windows"),
    ("microsoft-httpapi", "Windows"), ("ubuntu", "Linux (Ubuntu)"),
    ("raspbian", "Linux (Raspberry Pi OS)"), ("debian", "Linux (Debian)"),
    ("freebsd", "FreeBSD"), ("rosssh", "MikroTik RouterOS"),
    ("cisco", "Cisco IOS"), ("dropbear", "Linux (embedded)"),
    ("airtunes", "Apple (macOS, iOS or tvOS)"),
)


# Text in the manufacturer's name, the OS it suggests, and the confidence.
MANUFACTURER_RULES = (
    ("apple", "Apple (macOS, iOS or tvOS)", "medium"),
    ("raspberry pi", "Linux (Raspberry Pi)", "medium"),
    ("amazon tech", "Amazon Echo, Fire or Kindle", "medium"),
    ("tuya", "Smart-home device (embedded)", "medium"),
    ("espressif", "Smart-home device (embedded)", "medium"),
    ("sonos", "Sonos speaker (Linux)", "medium"),
    ("nintendo", "Nintendo console", "medium"),
    ("sony interactive", "PlayStation", "medium"),
    ("seiko epson", "Printer", "low"),
    ("canon inc", "Printer", "low"),
    ("brother industries", "Printer", "low"),
    ("samsung elec", "Android or Samsung TV", "low"),
    ("google", "Android or Google device", "low"),
    ("xiaomi", "Android or Linux", "low"),
    ("oneplus", "Android", "low"),
    ("vivo mobile", "Android", "low"),
    ("oppo mobile", "Android", "low"),
    ("motorola mobility", "Android", "low"),
    ("tp-link", "Network or smart-home device", "low"),
    ("netgear", "Network or smart-home device", "low"),
    ("ubiquiti", "Network or smart-home device", "low"),
)


def guess_os(host):
    """Return (os, confidence, evidence), using the most specific evidence available."""
    ports = set(host.ports)
    if host.smb_version and host.smb_version[2]:
        return windows_name(host.smb_version), "high", "SMB version"

    for source, banner in (("SSH", host.ssh_banner), ("HTTP", host.http_server)):
        for text, name in BANNER_RULES:
            if banner and text in banner.lower():
                return name, "high", f"{source} banner: {banner}"

    if 62078 in ports:
        return "Apple iOS / iPadOS", "medium", "port 62078"
    if 548 in ports:
        return "macOS or a NAS", "low", "port 548 (Apple file sharing)"
    if ports & {515, 9100}:
        return "Printer", "medium", "printer port"
    if ports & {135, 3389} and (host.ttl is None or 64 < host.ttl <= 128):
        return "Windows", "medium", "Windows ports"
    if host.smb_version:  # Samba reports build 0
        return "Linux / Unix (Samba)", "medium", "SMB version"
    if 8009 in ports:
        return "Android TV / Chromecast", "medium", "port 8009"
    if 5555 in ports:
        return "Android", "medium", "port 5555 (adb)"

    if host.manufacturer and not (host.ttl and 64 < host.ttl <= 128):  # not a Windows TTL
        for text, name, confidence in MANUFACTURER_RULES:
            if host.manufacturer.lower().startswith(text):
                return name, confidence, f"Manufacturer: {host.manufacturer}"

    if host.ttl is not None:
        evidence = f"TTL {host.ttl}"
        if host.ttl <= 64:
            return "Linux, Android or Apple", "low", evidence
        if host.ttl <= 128:
            return "Windows", "low", evidence
        return "Network or smart-home device", "low", evidence
    return "Unknown", "none", "no OS evidence"


def fingerprint(host, ports, introduction=((None, None), (None, None))):
    """Fill in a live host's ports, banners, name and OS."""
    (mdns_name, mdns_model), (upnp_name, upnp_model) = introduction
    with ThreadPoolExecutor(min(PORT_WORKERS, len(ports))) as pool:
        states = pool.map(lambda port: is_open(host.ip, port), ports)
        host.ports = [port for port, state in zip(ports, states) if state]
    if 22 in host.ports:
        host.ssh_banner = read_ssh_banner(host.ip)
    for port in HTTP_PORTS:
        if port in host.ports and not host.http_server:
            host.http_server = read_http_server(host.ip, port)
    smb_name = None
    if 445 in host.ports:
        smb = read_smb(host.ip)
        if smb:
            host.smb_version, smb_name = smb
    host.os, host.confidence, host.evidence = guess_os(host)
    if host.os.startswith("Windows"):
        upnp_model = None  # on a PC this describes some program, not the computer
    host.name = mdns_name or reverse_name(host.ip) or smb_name or upnp_name
    host.model = mdns_model or upnp_model
    return host


# --- Sweep and output --------------------------------------------------------

def show_progress(label, done, total):
    if sys.stderr.isatty():
        end = "\n" if done == total else ""
        print(f"\r{label}: {done}/{total}", end=end, file=sys.stderr, flush=True)


def run_all(label, function, items, workers):
    results = []
    with ThreadPoolExecutor(workers) as pool:
        jobs = [pool.submit(function, item) for item in items]
        for done, job in enumerate(as_completed(jobs), 1):
            results.append(job.result())
            show_progress(label, done, len(jobs))
    return results


def fill_missing_macs(hosts):
    """Ask again for MAC addresses that got lost while the sweep kept the network busy."""
    missing = [host for host in hosts if not host.mac]
    with ThreadPoolExecutor(FINGERPRINT_WORKERS) as pool:
        for host, mac in zip(missing, pool.map(arp_lookup, [host.ip for host in missing])):
            host.mac = mac


def sweep(addresses, vendors, ports, ask_names=True):
    found = run_all("Looking for hosts", discover, addresses, SWEEP_WORKERS)
    live = [host for host in found if host]
    introduced = {}
    if ask_names:
        introduced = announcements.collect([host.ip for host in live], local_address(),
                                           multicast=any(host.mac for host in live))
    fill_missing_macs(live)
    for host in live:
        host.manufacturer = find_manufacturer(host.mac, vendors)
    hosts = run_all("Detecting OS", lambda host: fingerprint(
        host, ports, *filter(None, [introduced.get(host.ip)])), live, FINGERPRINT_WORKERS)
    return sorted(hosts, key=lambda host: ipaddress.IPv4Address(host.ip))


def find_warnings(hosts):
    return [f"{host.name or host.manufacturer or 'Unknown device'} ({host.ip}) "
            f"port {port}: {RISKY_PORTS[port]}"
            for host in hosts for port in host.ports if port in RISKY_PORTS]


HEADINGS = ("IP", "Name", "MAC", "Manufacturer", "Model", "OS", "Confidence",
            "Open ports", "Evidence")


def table_rows(hosts):
    return [(host.ip, host.name or "-", host.mac or "-", host.manufacturer or "-",
             host.model or "-", host.os, host.confidence,
             ", ".join(map(port_label, host.ports)) or "-", host.evidence)
            for host in hosts]


def shorten(text, limit=32):
    return text if len(text) <= limit else text[:limit - 3] + "..."


def format_table(hosts):
    rows = [tuple(heading.upper() for heading in HEADINGS)]
    for ip, name, mac, maker, model, *rest in table_rows(hosts):
        rows.append((ip, shorten(name), mac, shorten(maker), shorten(model), *rest))
    widths = [max(len(row[i]) for row in rows) for i in range(len(HEADINGS))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
                     for row in rows)


def save(hosts, path, targets=(), changes=(), warnings=()):
    records = [asdict(host) for host in hosts]
    extension = os.path.splitext(path)[1].lower()
    if extension == ".html":
        page = report.build(HEADINGS, table_rows(hosts), targets,
                            datetime.now().strftime("%Y-%m-%d %H:%M"), changes, warnings)
        with open(path, "w", encoding="utf-8") as file:
            file.write(page)
        return
    if extension == ".json":
        with open(path, "w", encoding="utf-8") as file:
            json.dump(records, file, indent=2)
        return
    with open(path, "w", encoding="utf-8", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=list(Host.__dataclass_fields__))
        writer.writeheader()
        for record in records:
            record["ports"] = " ".join(map(str, record["ports"]))
            record["smb_version"] = ".".join(map(str, record["smb_version"] or ()))
            # Names and banners come from other machines: stop a spreadsheet
            # from running one as a formula.
            writer.writerow({key: "'" + value if isinstance(value, str)
                             and value.startswith(("=", "+", "-", "@")) else value
                             for key, value in record.items()})


def update_history(targets, hosts, ports):
    """Compare with the last scan of the same targets, print and return the changes."""
    path = history.history_path(targets)
    try:
        devices = history.load(path)
        changes, updated = history.compare(devices, hosts, ports)
    except (ValueError, KeyError, TypeError, AttributeError):
        print(f"\nCould not read the scan history in {path}. "
              "Move or delete that file to start a new one.")
        return []
    if not devices:
        print("\nFirst scan of these addresses. The next one will show what changed.")
    elif changes:
        print_list("Changes since the last scan", changes)
    else:
        print("\nNo changes since the last scan.")
    if updated:
        history.save(path, updated)
    return changes


def print_list(title, items):
    if items:
        print(f"\n{title}:")
        for item in items:
            print(f"  {item}")


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(errors="replace")  # device names may not fit the console
    parser = argparse.ArgumentParser(
        description="Find live hosts on a network and detect their operating systems.",
        epilog="Only scan networks you own or have permission to scan.")
    parser.add_argument("targets", nargs="*", metavar="target",
                        help="CIDR (192.168.1.0/24), range (192.168.1.10-50) or single IP; "
                             "default: the /24 network this computer is on")
    parser.add_argument("-o", "--output", help="also save results to a .html, .csv or .json file")
    depth = parser.add_mutually_exclusive_group()
    depth.add_argument("--quick", action="store_true",
                       help="check only a few ports and skip asking devices for their names")
    depth.add_argument("--full", action="store_true",
                       help="check ports 1-1024 as well as the usual ones")
    depth.add_argument("--ports", help="check only these ports, for example 22,80,8000-8100")
    parser.add_argument("--no-history", action="store_true",
                        help="don't compare with the last scan or remember this one")
    parser.add_argument("--update-vendors", action="store_true",
                        help="download the list of MAC address manufacturers, then exit")
    args = parser.parse_args(argv)
    if args.update_vendors:
        try:
            print(f"Saved {update_vendors()} manufacturers to {VENDOR_FILE}")
        except (OSError, ValueError) as error:
            sys.exit(f"Could not update the manufacturer list: {error}")
        return
    if args.output and not args.output.lower().endswith((".html", ".csv", ".json")):
        parser.error("--output must end in .html, .csv or .json")

    try:
        targets = args.targets or [
            str(ipaddress.IPv4Network(local_address() + "/24", strict=False))]
        addresses = list(dict.fromkeys(ip for target in targets for ip in parse_target(target)))
        ports = (parse_ports(args.ports) if args.ports else QUICK_PORTS if args.quick
                 else FULL_PORTS if args.full else list(PORTS))
    except (ValueError, OSError) as error:
        parser.error(str(error))

    print(f"Scanning {', '.join(targets)} ({len(addresses)} addresses, "
          f"{len(ports)} ports on each live host)")
    vendors = load_vendors()
    if not vendors:
        print("Manufacturers are not shown yet. Run once with --update-vendors to get the list.")
    started = time.monotonic()
    hosts = sweep(addresses, vendors, ports, ask_names=not args.quick)
    if hosts:
        print(format_table(hosts))
    print(f"{len(hosts)} live hosts found in {time.monotonic() - started:.1f} seconds")
    warnings = find_warnings(hosts)
    print_list("Warnings", warnings)
    changes = [] if args.no_history else update_history(targets, hosts, ports)
    if args.output:
        save(hosts, args.output, targets, changes, warnings)
        print(f"Saved to {args.output}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        # Skip the wait for worker threads that are still probing.
        print("\nStopped.", file=sys.stderr, flush=True)
        os._exit(130)
