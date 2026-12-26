"""Sweep a network for live hosts and work out each one's operating system.

Uses only the Python standard library and needs no administrator rights.
"""

import argparse
import csv
import ctypes
import http.client
import ipaddress
import json
import os
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime
from email.utils import formatdate, parsedate_to_datetime

import announcements
import gateway
import history
import report
from announcements import printable
from probes import PORTS, is_open, read_http_server, read_smb, read_ssh_banner

MAX_HOSTS = 4096
SWEEP_WORKERS = 128
FINGERPRINT_WORKERS = 16
PORT_WORKERS = 64  # per host
GATEWAY_WORKERS = 256
GATEWAY_TIMEOUT = 0.5  # plenty for a device one hop away
# Windows retries a refused connection for about two seconds before reporting it.
REFUSED_TIMEOUT = 3.0
VENDOR_URL = "https://www.wireshark.org/download/automated/data/manuf"
VENDOR_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "mac_vendors.txt")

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


def parse_arp_table(text, ip):
    match = re.search(rf"(?<![\d.]){re.escape(ip)}(?![\d.])\)?\s+(?:at\s+)?"
                      r"([0-9a-f]{1,2}(?:[:-][0-9a-f]{1,2}){5})", text, re.IGNORECASE)
    if not match:
        return None
    return ":".join(part.zfill(2) for part in re.split("[:-]", match.group(1).lower()))


def remembered_mac(ip):
    """The MAC address the system noted for a device. Use it only for one that just answered."""
    command = ["arp", "-a", ip] if os.name == "nt" else ["arp", "-n", ip]
    try:
        return parse_arp_table(subprocess.run(
            command, capture_output=True, text=True, errors="replace", timeout=10).stdout, ip)
    except (OSError, subprocess.TimeoutExpired):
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
    """Download the manufacturer list if it is missing or a newer one is out.

    Return True if a list was downloaded.
    """
    headers = {"User-Agent": "network-scanner"}
    if os.path.exists(VENDOR_FILE):
        # The file carries the date of the online copy, so this asks "anything newer?".
        headers["If-Modified-Since"] = formatdate(os.path.getmtime(VENDOR_FILE), usegmt=True)
    try:
        request = urllib.request.Request(VENDOR_URL, headers=headers)
        with urllib.request.urlopen(request, timeout=10) as response:
            text = response.read().decode("utf-8")
            modified = response.headers.get("Last-Modified")
    except urllib.error.HTTPError as error:
        if error.code == 304:
            return False
        raise
    if len(parse_vendors(text)) < 10000:
        # An error page or a cut-off file must not replace a good list.
        raise ValueError("the downloaded list looks incomplete")
    partial = VENDOR_FILE + ".part"
    with open(partial, "w", encoding="utf-8") as file:
        file.write(text)
    if modified:
        date = parsedate_to_datetime(modified).timestamp()
        os.utime(partial, (date, date))
    os.replace(partial, VENDOR_FILE)
    return True


def current_vendors():
    """Bring the manufacturer list up to date, then load it. Works offline too."""
    try:
        if update_vendors():
            print("Downloaded the latest manufacturer list.")
    except (OSError, ValueError, http.client.HTTPException) as error:
        fallback = "Using the saved one." if os.path.exists(VENDOR_FILE) \
            else "Manufacturers won't be shown."
        print(f"Could not update the manufacturer list ({error}). {fallback}")
    return load_vendors()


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
        for host, mac in zip(missing, pool.map(
                lambda host: arp_lookup(host.ip) or remembered_mac(host.ip), missing)):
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


def discover_devices(addresses, vendors):
    """Find live devices and their manufacturers, without checking ports or the OS."""
    found = run_all("Looking for devices", discover, addresses, SWEEP_WORKERS)
    live = sorted((host for host in found if host),
                  key=lambda host: ipaddress.IPv4Address(host.ip))
    fill_missing_macs(live)
    for host in live:
        host.manufacturer = find_manufacturer(host.mac, vendors)
    return live


def check_gateway(ip, ports, vendors):
    """Scan the gateway, identify its services and work out what to fix."""
    # The common ports get the usual patient check, and the rest a quicker one.
    states = run_all("Checking ports", lambda port: (port, is_open(
        ip, port, 1.0 if port in PORTS else GATEWAY_TIMEOUT)), ports, GATEWAY_WORKERS)
    open_ports = sorted(port for port, state in states if state)
    mac = arp_lookup(ip)
    router = gateway.Gateway(ip, len(ports), mac, find_manufacturer(mac, vendors))
    router.services = sorted(run_all(
        "Identifying services", lambda port: gateway.identify_service(ip, port),
        open_ports, 8), key=lambda service: service.port)
    router.upnp, router.port_mappings = gateway.check_upnp(ip, local_address())
    router.nat_pmp = gateway.check_nat_pmp(ip)
    return gateway.assess(router)


def find_warnings(hosts):
    return [f"{host.name or host.manufacturer or 'Unknown device'} ({host.ip}) "
            f"port {port}: {RISKY_PORTS[port]}"
            for host in hosts for port in host.ports if port in RISKY_PORTS]


HEADINGS = ("IP", "Name", "MAC", "Manufacturer", "Model", "OS", "Confidence",
            "Open ports", "Evidence")


DISCOVER_HEADINGS = ("IP", "MAC", "Manufacturer")


def discover_rows(hosts):
    return [(host.ip, host.mac or "-", host.manufacturer or "-") for host in hosts]


def table_rows(hosts):
    return [(host.ip, host.name or "-", host.mac or "-", host.manufacturer or "-",
             host.model or "-", host.os, host.confidence,
             ", ".join(map(port_label, host.ports)) or "-", host.evidence)
            for host in hosts]


def shorten(text, limit=32):
    return text if len(text) <= limit else text[:limit - 3] + "..."


def align(rows):
    widths = [max(len(row[i]) for row in rows) for i in range(len(rows[0]))]
    return "\n".join("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip()
                     for row in rows)


def format_table(hosts):
    rows = [tuple(heading.upper() for heading in HEADINGS)]
    for ip, name, mac, maker, model, *rest in table_rows(hosts):
        rows.append((ip, shorten(name), mac, shorten(maker), shorten(model), *rest))
    return align(rows)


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


def save_discovery(hosts, path, targets):
    rows = discover_rows(hosts)
    extension = os.path.splitext(path)[1].lower()
    with open(path, "w", encoding="utf-8", newline="" if extension == ".csv" else None) as file:
        if extension == ".html":
            file.write(report.build(DISCOVER_HEADINGS, rows, targets,
                                    datetime.now().strftime("%Y-%m-%d %H:%M"), (), ()))
        elif extension == ".json":
            json.dump([{"ip": h.ip, "mac": h.mac, "manufacturer": h.manufacturer}
                       for h in hosts], file, indent=2)
        else:
            csv.writer(file).writerows([[h.lower() for h in DISCOVER_HEADINGS], *rows])


def save_gateway(router, path):
    with open(path, "w", encoding="utf-8") as file:
        if path.lower().endswith(".json"):
            json.dump(asdict(router), file, indent=2)
        else:
            file.write(report.build_gateway(router, gateway.summary(router),
                                            datetime.now().strftime("%Y-%m-%d %H:%M"),
                                            gateway.CHECK_YOURSELF, gateway.LIMITS))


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


def run_discover(targets, addresses, vendors, output):
    print(f"Looking for devices on {', '.join(targets)} ({len(addresses)} addresses)")
    started = time.monotonic()
    hosts = discover_devices(addresses, vendors)
    if hosts:
        print(align([tuple(h.upper() for h in DISCOVER_HEADINGS), *discover_rows(hosts)]))
    print(f"{len(hosts)} devices found in {time.monotonic() - started:.1f} seconds")
    if output:
        save_discovery(hosts, output, targets)
        print(f"Saved to {output}")


def run_gateway(ip, ports, vendors, output):
    print(f"Checking {len(ports)} ports on the gateway {ip}. "
          "All 65535 can take a few minutes.")
    started = time.monotonic()
    router = check_gateway(ip, ports, vendors)
    print("\n" + gateway.format_report(router))
    print(f"\nFinished in {time.monotonic() - started:.0f} seconds")
    if output:
        save_gateway(router, output)
        print(f"Saved to {output}")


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
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--discover", action="store_true",
                      help="only list live devices with their MAC address and manufacturer")
    mode.add_argument("--gateway", action="store_true",
                      help="check every TCP port and service on the gateway (router) and report "
                           "what to fix; give its address as the target if it isn't found")
    args = parser.parse_args(argv)
    if args.output and not args.output.lower().endswith((".html", ".csv", ".json")):
        parser.error("--output must end in .html, .csv or .json")

    if args.discover and (args.quick or args.full or args.ports):
        parser.error("--discover doesn't check ports, so it can't be used with "
                     "--quick, --full or --ports")
    if args.gateway and args.output and args.output.lower().endswith(".csv"):
        parser.error("a gateway report can be saved as .html or .json")

    try:
        if args.gateway and not args.targets:
            args.targets = [gateway.find_gateway() or parser.error(
                "no gateway found; give its address, for example --gateway 192.168.1.1")]
        targets = args.targets or [
            str(ipaddress.IPv4Network(local_address() + "/24", strict=False))]
        addresses = list(dict.fromkeys(ip for target in targets for ip in parse_target(target)))
        ports = (parse_ports(args.ports) if args.ports else QUICK_PORTS if args.quick
                 else FULL_PORTS if args.full
                 else range(1, 65536) if args.gateway else list(PORTS))
    except (ValueError, OSError) as error:
        parser.error(str(error))

    if args.gateway and len(addresses) != 1:
        parser.error("--gateway checks one address")

    vendors = current_vendors()
    if args.gateway:
        run_gateway(addresses[0], ports, vendors, args.output)
        return
    if args.discover:
        run_discover(targets, addresses, vendors, args.output)
        return
    print(f"Scanning {', '.join(targets)} ({len(addresses)} addresses, "
          f"{len(ports)} ports on each live host)")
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
