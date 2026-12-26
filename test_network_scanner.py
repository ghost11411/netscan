import dataclasses
import json
import os
import socket
import ssl
import struct
import tempfile
import threading
import unittest
import urllib.error
from unittest import mock

import announcements
import gateway
import history
import network_scanner as ns
import probes
import report


def host(**values):
    return ns.Host("10.0.0.1", "ping", **values)


def ntlm_challenge(version, name, flags=0x02000000):
    raw = name.encode("utf-16-le")
    info = struct.pack("<HH", 1, len(raw)) + raw + struct.pack("<HH", 0, 0)
    return (b"wrapper" + b"NTLMSSP\x00" + struct.pack("<IHHIIQQHHI", 2, 0, 0, 56, flags,
            0, 0, len(info), len(info), 56) + struct.pack("<BBHI", *version, 0) + info)


def serve_once(reply, connections=1, wait_for_request=False):
    """Listen on a free local port and answer with the same reply every time."""
    server = socket.create_server(("127.0.0.1", 0))

    def run():
        with server:
            for _ in range(connections):
                with server.accept()[0] as client:
                    client.settimeout(2)
                    try:
                        if not wait_for_request:
                            client.sendall(reply)
                        request = client.recv(1024)
                        if wait_for_request and request.startswith(b"GET"):
                            client.sendall(reply)
                    except OSError:
                        pass

    threading.Thread(target=run, daemon=True).start()
    return server.getsockname()[1]


class Targets(unittest.TestCase):
    def test_cidr_leaves_out_network_and_broadcast(self):
        self.assertEqual(ns.parse_target("10.0.0.0/30"), ["10.0.0.1", "10.0.0.2"])

    def test_small_networks_keep_every_address(self):
        self.assertEqual(ns.parse_target("10.0.0.4/32"), ["10.0.0.4"])
        self.assertEqual(ns.parse_target("10.0.0.4/31"), ["10.0.0.4", "10.0.0.5"])

    def test_ranges(self):
        self.assertEqual(ns.parse_target("10.0.0.5-7"), ["10.0.0.5", "10.0.0.6", "10.0.0.7"])
        self.assertEqual(ns.parse_target("10.0.0.255-10.0.1.0"), ["10.0.0.255", "10.0.1.0"])

    def test_bad_targets(self):
        for text in ("hello", "10.0.0.300", "10.0.0.9-3", "10.0.0.0/8", "10.0.0.1-999", ""):
            with self.subTest(text), self.assertRaises(ValueError):
                ns.parse_target(text)


class Ports(unittest.TestCase):
    def test_lists_and_ranges(self):
        self.assertEqual(ns.parse_ports("443, 22,80-82"), [22, 80, 81, 82, 443])

    def test_bad_ports(self):
        for text in ("", "http", "0", "70000", "90-80", "22,"):
            with self.subTest(text), self.assertRaises(ValueError):
                ns.parse_ports(text)

    def test_warnings(self):
        found = ns.find_warnings([host(name="router", ports=[22, 23])])
        self.assertEqual(len(found), 1)
        self.assertIn("router (10.0.0.1) port 23", found[0])

    def test_every_risky_port_is_scanned_by_default(self):
        self.assertLessEqual(set(ns.RISKY_PORTS), set(ns.PORTS))


class Parsing(unittest.TestCase):
    def test_ttl(self):
        self.assertEqual(ns.parse_ttl("Reply from 10.0.0.1: bytes=32 time<1ms TTL=128"), 128)
        self.assertEqual(ns.parse_ttl("64 bytes from 10.0.0.1: icmp_seq=1 ttl=64 time=1 ms"), 64)

    def test_unreachable_is_not_a_reply(self):
        self.assertIsNone(ns.parse_ttl("Reply from 10.0.0.9: Destination host unreachable."))
        self.assertIsNone(ns.parse_ttl("Reply from 10.0.0.9: TTL expired in transit."))

    def test_ntlm_challenge(self):
        data = ntlm_challenge((10, 0, 19045), "DESK")
        self.assertEqual(probes.parse_ntlm_challenge(data), ((10, 0, 19045), "DESK"))

    def test_ntlm_challenge_missing_or_without_version(self):
        self.assertIsNone(probes.parse_ntlm_challenge(b"nothing here"))
        self.assertIsNone(probes.parse_ntlm_challenge(b"NTLMSSP\x00\x02\x00\x00\x00cut"))
        self.assertIsNone(probes.parse_ntlm_challenge(ntlm_challenge((10, 0, 1), "A", flags=0)))


VENDOR_LIST = """# comment
00:00:0C\tCisco\tCisco Systems, Inc
B8:27:EB\tRaspberryPiF\tRaspberry Pi Foundation
00:1B:C5\tIEEERegistra\tIEEE Registration Authority
00:1B:C5:00:10:00/36\tSmallMaker\tSmall Maker Ltd
not a prefix\tx\ty
"""


class Manufacturers(unittest.TestCase):
    def find(self, mac):
        return ns.find_manufacturer(mac, ns.parse_vendors(VENDOR_LIST))

    def test_lookup(self):
        self.assertEqual(self.find("b8:27:eb:00:00:01"), "Raspberry Pi Foundation")
        self.assertIsNone(self.find("00:00:0d:00:00:01"))
        self.assertIsNone(self.find(None))

    def test_longest_prefix_wins(self):
        self.assertEqual(self.find("00:1b:c5:00:1f:ff"), "Small Maker Ltd")
        self.assertEqual(self.find("00:1b:c5:00:2f:ff"), "IEEE Registration Authority")

    def test_randomized_mac(self):
        self.assertIn("Private", self.find("da:a1:19:00:00:01"))

    def update(self, reply, saved=True):
        """Run an update against a fake server. Return (the request, result, list size)."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "vendors.txt")
            if saved:
                with open(path, "w") as file:
                    file.write(VENDOR_LIST)
            if isinstance(reply, str):
                response = mock.MagicMock()
                response.__enter__.return_value.read.return_value = reply.encode()
                response.__enter__.return_value.headers = {
                    "Last-Modified": "Fri, 25 Dec 2026 10:40:04 GMT"}
                reply = [response]
            with mock.patch.object(ns, "VENDOR_FILE", path), mock.patch("builtins.print"), \
                    mock.patch.object(ns.urllib.request, "urlopen", side_effect=reply) as opened:
                vendors = ns.current_vendors()
                self.modified = os.path.getmtime(path) if os.path.exists(path) else None
                return opened.call_args.args[0], len(vendors)

    ROWS = "".join(f"00:{n >> 8:02X}:{n & 255:02X}\tA\tMaker {n}\n" for n in range(12000))

    def test_missing_list_is_downloaded(self):
        request, size = self.update(self.ROWS, saved=False)
        self.assertEqual(size, 12000)
        self.assertFalse(request.has_header("If-modified-since"))
        self.assertEqual(self.modified, 1798195204)

    def test_newer_list_replaces_the_old_one(self):
        request, size = self.update(self.ROWS)
        self.assertEqual(size, 12000)
        self.assertTrue(request.has_header("If-modified-since"))

    def test_old_list_is_kept_when_nothing_newer_is_available(self):
        unchanged = urllib.error.HTTPError("", 304, "Not Modified", {}, None)
        for reply in (unchanged, OSError("offline"), "<html>Error</html>"):
            with self.subTest(reply):
                self.assertEqual(self.update(reply)[1], 4)

    def test_no_list_and_no_internet(self):
        self.assertEqual(self.update(OSError("offline"), saved=False)[1], 0)


class GuessOs(unittest.TestCase):
    def check(self, expected, confidence, **values):
        name, actual, _ = ns.guess_os(host(**values))
        self.assertIn(expected, name)
        self.assertEqual(actual, confidence)

    def test_smb_version(self):
        self.check("Windows 11", "high", smb_version=(10, 0, 22631))
        self.check("Windows 10 (", "high", smb_version=(10, 0, 19045))
        self.check("Server 2022", "high", smb_version=(10, 0, 20348))
        self.check("Samba", "medium", ttl=64, smb_version=(6, 1, 0))

    def test_banners_beat_ttl(self):
        self.check("Ubuntu", "high", ttl=128, ssh_banner="SSH-2.0-OpenSSH_9.6p1 Ubuntu-3")
        self.check("Windows", "high", ttl=64, ssh_banner="SSH-2.0-OpenSSH_for_Windows_9.5")
        self.check("Windows", "high", http_server="Microsoft-IIS/10.0")

    def test_ports(self):
        self.check("iOS", "medium", ttl=64, ports=[62078])
        self.check("Windows", "medium", ttl=128, ports=[135])
        self.check("Printer", "medium", ttl=64, ports=[9100])

    def test_remote_desktop_on_linux_is_not_windows(self):
        self.check("Linux", "low", ttl=64, ports=[3389])

    def test_ttl_only_counts_hops(self):
        self.check("Linux", "low", ttl=57)
        self.check("Windows", "low", ttl=120)
        self.check("Network or smart-home", "low", ttl=254)

    def test_manufacturer_beats_ttl_alone(self):
        self.check("Apple", "medium", ttl=64, manufacturer="Apple, Inc.")
        self.check("Raspberry Pi", "medium", manufacturer="Raspberry Pi Foundation")

    def test_manufacturer_does_not_beat_stronger_evidence(self):
        self.check("Debian", "high", ttl=64, manufacturer="Raspberry Pi Foundation",
                   ssh_banner="SSH-2.0-OpenSSH_10.0p2 Debian-7")
        self.check("Windows", "low", ttl=128, manufacturer="Samsung Electronics Co.,Ltd")

    def test_no_evidence(self):
        self.check("Unknown", "none")


class Discover(unittest.TestCase):
    def discover(self, pings, macs, tcp=False):
        with mock.patch.object(ns, "ping", side_effect=pings), \
                mock.patch.object(ns, "arp_lookup", side_effect=macs), \
                mock.patch.object(ns, "answers_tcp", return_value=tcp):
            return ns.discover("10.0.0.1")

    def test_ping_blocked_but_arp_answers(self):
        self.assertEqual(self.discover([None, None], ["aa:bb"]).found_by, "arp")

    def test_only_tcp_answers(self):
        self.assertEqual(self.discover([None], [None], tcp=True).found_by, "tcp")

    def test_device_that_wakes_up_for_the_second_try(self):
        self.assertEqual(self.discover([None, 64], [None, None]).ttl, 64)

    def test_missed_mac_is_asked_for_again(self):
        hosts = [host(), host(mac="cc:dd")]
        with mock.patch.object(ns, "arp_lookup", return_value="aa:bb"):
            ns.fill_missing_macs(hosts)
        self.assertEqual([h.mac for h in hosts], ["aa:bb", "cc:dd"])

    def test_mac_the_system_remembers(self):
        windows = ("Interface: 10.0.0.50 --- 0x4\n  Internet Address  Physical Address  Type\n"
                   "  10.0.0.63         84-e3-42-00-00-01     dynamic\n")
        self.assertEqual(ns.parse_arp_table(windows, "10.0.0.63"), "84:e3:42:00:00:01")
        self.assertIsNone(ns.parse_arp_table(windows, "10.0.0.6"))
        self.assertEqual(ns.parse_arp_table("? (10.0.0.6) at 4:e3:42:00:00:01 on en0",
                                            "10.0.0.6"), "04:e3:42:00:00:01")
        self.assertIsNone(ns.parse_arp_table("No ARP Entries Found.", "10.0.0.6"))

    def test_nothing_answers(self):
        self.assertIsNone(self.discover([None, None], [None, None]))


class Probes(unittest.TestCase):
    def test_ssh_banner(self):
        port = serve_once(b"SSH-2.0-OpenSSH_9.6\r\n")
        self.assertEqual(ns.read_ssh_banner("127.0.0.1", port), "SSH-2.0-OpenSSH_9.6")

    def test_http_server_loses_control_characters(self):
        port = serve_once(b"HTTP/1.1 200 OK\r\nServer: ngi\x1b[31mnx\r\n\r\n")
        self.assertEqual(ns.read_http_server("127.0.0.1", port), "ngi[31mnx")

    def test_smb_survives_garbage(self):
        port = serve_once(b"\x00\x00\x00\x04junk")
        self.assertIsNone(ns.read_smb("127.0.0.1", port))

    def test_refused_connection_proves_host_is_up(self):
        with socket.create_server(("127.0.0.1", 0)) as server:
            port = server.getsockname()[1]
        self.assertFalse(ns.is_open("127.0.0.1", port))
        self.assertTrue(ns.answers_tcp("127.0.0.1", port))


def dns_name(*labels):
    return b"".join(bytes([len(x.encode())]) + x.encode() for x in labels) + b"\0"


def dns_record(owner, kind, data):
    return owner + struct.pack(">HHIH", kind, 1, 120, len(data)) + data


def dns_reply(*records):
    return struct.pack(">6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


class Announcements(unittest.TestCase):
    def describe(self, *records):
        return announcements.describe_mdns(announcements.parse_mdns(dns_reply(*records)))

    def test_cast_device_uses_its_friendly_name(self):
        service = dns_name("_googlecast", "_tcp", "local")
        instance = dns_name("Chromecast-1a2b", "_googlecast", "_tcp", "local")
        text = b"".join(bytes([len(x)]) + x for x in (b"fn=Bedroom TV", b"md=Chromecast"))
        self.assertEqual(self.describe(dns_record(service, 12, instance),
                                       dns_record(instance, 16, text)),
                         ("Bedroom TV", "Chromecast"))

    def test_compressed_names_and_raop_prefix(self):
        service = dns_name("_raop", "_tcp", "local")
        pointer = b"\x0cAABB@Kitchen\xc0\x0c"
        self.assertEqual(self.describe(dns_record(service, 12, pointer)), ("Kitchen", None))

    def test_malformed_replies(self):
        looping = dns_reply(dns_record(b"\xc0\x0c", 12, b"\xc0\x0c"))
        for data in (b"", b"junk", looping, dns_reply(b"\x05ab")):
            with self.subTest(data):
                self.assertEqual(announcements.parse_mdns(data), [])

    def test_query_asks_about_every_service(self):
        query = announcements.mdns_query()
        self.assertEqual(struct.unpack_from(">H", query, 4)[0], len(announcements.SERVICES))
        self.assertEqual(announcements.parse_mdns(query), [])

    def test_upnp_description(self):
        xml = ("<friendlyName>Tom &amp; Jo TV</friendlyName>"
               "<modelName>Bravia</modelName><modelNumber>X90</modelNumber>")
        self.assertEqual(announcements.describe_upnp(xml), ("Tom & Jo TV", "Bravia X90"))
        self.assertEqual(announcements.describe_upnp("<html>"), (None, None))

    def test_location(self):
        reply = b"HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.1:80/d.xml\r\n\r\n"
        self.assertEqual(announcements.parse_location(reply), "http://10.0.0.1:80/d.xml")

    def test_description_only_comes_from_the_device_itself(self):
        with mock.patch.object(announcements.http.client, "HTTPConnection") as connection:
            for url in ("http://10.0.0.2/", "https://10.0.0.1/", "file:///x", "http://[bad"):
                self.assertEqual(announcements.fetch(url, "10.0.0.1"), "")
            connection.assert_not_called()

    def test_fetch(self):
        port = serve_once(b"HTTP/1.0 200 OK\r\n\r\n<x/>")
        self.assertEqual(announcements.fetch(f"http://127.0.0.1:{port}/", "127.0.0.1"), "<x/>")


class History(unittest.TestCase):
    def setUp(self):
        self.router = ns.Host("10.0.0.1", "ping", mac="aa", name="router", ports=[80],
                              os="Linux", confidence="high")
        _, self.known = history.compare({}, [self.router], [22, 80], "day 1")

    def changes(self, *hosts, ports=(22, 80)):
        return history.compare(self.known, hosts, ports, "day 2")[0]

    def changed_router(self, **values):
        return dataclasses.replace(self.router, **values)

    def test_first_scan_reports_nothing(self):
        self.assertEqual(history.compare({}, [self.router], [80])[0], [])

    def test_same_again(self):
        self.assertEqual(self.changes(self.router), [])

    def test_new_device(self):
        found = self.changes(self.router, ns.Host("10.0.0.9", "ping", mac="bb"))
        self.assertEqual(len(found), 1)
        self.assertTrue(found[0].startswith("NEW DEVICE: Unknown device (10.0.0.9)"))

    def test_missing_then_back(self):
        changes, gone = history.compare(self.known, [], [80], "day 2")
        self.assertIn("Not seen this time: router", changes[0])
        self.assertEqual(history.compare(gone, [], [80], "day 3")[0], [])
        back, now = history.compare(gone, [self.router], [80], "day 4")
        self.assertIn("Back: router (10.0.0.1), last seen day 1", back[0])
        self.assertEqual(now["aa"]["first_seen"], "day 1")

    def test_new_address_is_the_same_device(self):
        found = self.changes(self.changed_router(ip="10.0.0.7"))
        self.assertEqual(found, ["New address: router (10.0.0.7) was 10.0.0.1"])

    def test_missing_mac_is_not_a_new_device(self):
        self.assertEqual(self.changes(self.changed_router(mac=None)), [])

    def test_mac_found_later_is_not_a_new_device(self):
        _, known = history.compare({}, [self.changed_router(mac=None)], [22, 80], "day 1")
        changes, now = history.compare(known, [self.router], [22, 80], "day 2")
        self.assertEqual(changes, [])
        self.assertEqual(list(now), ["aa"])

    def test_ports_and_os(self):
        found = self.changes(self.changed_router(ports=[22], os="FreeBSD"))
        self.assertEqual([line.split(":")[0] for line in found],
                         ["Ports opened", "Ports closed", "OS changed"])

    def test_a_quick_scan_does_not_close_ports_it_skipped(self):
        changes, now = history.compare(self.known, [self.changed_router(ports=[])], [22], "x")
        self.assertEqual(changes, [])
        self.assertEqual(now["aa"]["ports"], [80])

    def test_a_deeper_scan_does_not_report_ports_as_newly_opened(self):
        self.assertEqual(self.changes(self.changed_router(ports=[80, 9000]),
                                      ports=(22, 80, 9000)), [])

    def test_one_mac_with_two_addresses(self):
        both = [self.router, self.changed_router(ip="10.0.0.2")]
        self.assertEqual(len(history.compare({}, both, [80])[1]), 2)

    def test_save_and_load(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(history, "FOLDER", os.path.join(folder, "history")):
            path = history.history_path(["10.0.0.0/24"])
            self.assertEqual(history.load(path), {})
            history.save(path, self.known)
            self.assertEqual(history.load(path), self.known)

    def test_damaged_file_is_left_alone(self):
        with tempfile.TemporaryDirectory() as folder, \
                mock.patch.object(history, "FOLDER", folder), mock.patch("builtins.print"):
            path = history.history_path(["10.0.0.1"])
            for content in ("{cut", "[]", '{"a": 1}'):
                with open(path, "w") as file:
                    file.write(content)
                self.assertEqual(ns.update_history(["10.0.0.1"], [self.router], [80]), [])
                with open(path) as file:
                    self.assertEqual(file.read(), content)


SERVICE = gateway.Service


class GatewayChecks(unittest.TestCase):
    def assess(self, *services, **values):
        router = gateway.Gateway("10.0.0.1", 65535, services=list(services), **values)
        return gateway.assess(router, year=2026)

    def titles(self, *services, **values):
        return [f"{f.severity}: {f.title}" for f in self.assess(*services, **values).findings]

    def test_default_route_on_windows(self):
        text = ("  Network Destination  Netmask  Gateway  Interface  Metric\n"
                "          0.0.0.0          0.0.0.0      10.8.0.1     10.8.0.2     90\n"
                "          0.0.0.0          0.0.0.0      192.168.0.1  192.168.0.50 25\n")
        self.assertEqual(gateway.parse_windows_routes(text), "192.168.0.1")
        self.assertIsNone(gateway.parse_windows_routes("nothing"))

    def test_default_route_on_linux(self):
        text = ("Iface Destination Gateway Flags\neth0 0000A8C0 00000000 0001\n"
                "eth0 00000000 0100A8C0 0003\n")
        self.assertEqual(gateway.parse_linux_routes(text), "192.168.0.1")

    def test_identify_by_banner(self):
        for reply, name in ((b"SSH-2.0-dropbear_2020.80\r\n", "ssh"),
                            (b"\xff\xfd\x01", "telnet"), (b"220 FTP ready\r\n", "ftp")):
            with self.subTest(name):
                service = gateway.identify_service("127.0.0.1", serve_once(reply))
                self.assertEqual((service.name, service.recognised), (name, True))

    def test_identify_web_page(self):
        port = serve_once(b"HTTP/1.1 200 OK\r\nServer: tiny\r\n\r\n<title>My\x1b Router</title>",
                          3, wait_for_request=True)
        service = gateway.identify_service("127.0.0.1", port)
        self.assertEqual((service.name, service.detail), ("http", "title: My Router; server: tiny"))

    def test_identify_https_that_refuses_the_handshake(self):
        error = ssl.SSLError(1, "refused")
        error.reason = "SSLV3_ALERT_HANDSHAKE_FAILURE"
        with mock.patch.object(gateway, "tls_context") as context:
            context.return_value.wrap_socket.side_effect = error
            service = gateway.identify_service("127.0.0.1", serve_once(b"", 2))
        self.assertEqual((service.name, service.encrypted), ("https", True))

    def test_identify_silent_service(self):
        port = serve_once(b"", 3)
        self.assertFalse(gateway.identify_service("127.0.0.1", port).recognised)

    def test_findings_are_sorted_by_severity(self):
        found = self.titles(SERVICE(22, "ssh", "SSH-2.0-dropbear_2020.80"),
                            SERVICE(80, "http"), SERVICE(2323, "telnet"))
        self.assertEqual(found[0], "high: Telnet is on (port 2323)")
        self.assertEqual([t.split(":")[0] for t in found], ["high", "medium", "medium", "low"])

    def test_web_page_that_redirects_to_https_is_fine(self):
        router = self.assess(SERVICE(80, "http", "redirects to: https://10.0.0.1/"),
                             SERVICE(443, "https", "TLSv1.3"))
        self.assertEqual(router.findings, [])
        self.assertIn("The router's web page uses encryption.", router.passed)

    def test_old_tls(self):
        self.assertEqual(self.titles(SERVICE(443, "https", "TLSv1.2; title: x")), [])
        for version in ("TLSv1", "TLSv1.1; title: x"):
            self.assertEqual(len(self.titles(SERVICE(443, "https", version))), 1)

    def test_software_age(self):
        for banner, old in (("SSH-2.0-dropbear_2020.80", True), ("dropbear_2025.88", False),
                            ("SSH-2.0-dropbear", False), ("SSH-2.0-OpenSSH_8.9", True),
                            ("SSH-2.0-OpenSSH_9.8p1", False), ("SSH-2.0-OpenSSH_10.0", False)):
            with self.subTest(banner):
                self.assertEqual(bool(gateway.software_age(banner, 2026)), old)

    def test_upnp_and_nat_pmp(self):
        found = self.titles(upnp=True, nat_pmp=True, port_mappings=["a", "b"])
        self.assertEqual(found, ["medium: UPnP is on",
                                 "medium: 2 ports opened to the internet through UPnP",
                                 "medium: NAT-PMP is on"])

    def test_upnp_server_that_ignores_discovery_is_not_called_good(self):
        reply = b"HTTP/1.1 404 Not Found\r\nServer: Linux/4.4, UPnP/1.0\r\n\r\n"
        port = serve_once(reply, 3, wait_for_request=True)
        service = gateway.identify_service("127.0.0.1", port)
        router = self.assess(service)
        self.assertEqual([f.title for f in router.findings], [f"UPnP may be on (port {port})"])
        self.assertFalse(any("UPnP" in line for line in router.passed))

    def test_unidentified_and_dns(self):
        router = self.assess(SERVICE(53, "dns", recognised=False),
                             SERVICE(20001, "unknown", recognised=False))
        self.assertEqual([f.title for f in router.findings],
                         ["Unidentified service on port 20001"])

    def test_file_sharing_is_reported_once(self):
        self.assertEqual(len(self.titles(SERVICE(139, "netbios"), SERVICE(445, "smb"))), 1)

    def test_port_mappings(self):
        xml = ("<service><serviceType>urn:x:service:WANIPConnection:1</serviceType>"
               "<controlURL>/ctl</controlURL></service>")
        self.assertEqual(gateway.port_mapping_control(xml),
                         ("urn:x:service:WANIPConnection:1", "/ctl"))
        self.assertIsNone(gateway.port_mapping_control("<service></service>"))
        entry = ("<NewExternalPort>8080</NewExternalPort><NewProtocol>TCP</NewProtocol>"
                 "<NewInternalPort>80</NewInternalPort><NewInternalClient>10.0.0.5"
                 "</NewInternalClient><NewPortMappingDescription>cam</NewPortMappingDescription>")
        with mock.patch.object(announcements, "fetch", side_effect=[entry, ""]):
            self.assertEqual(gateway.list_port_mappings("http://10.0.0.1/ctl", "k", "10.0.0.1"),
                             ["internet port 8080/TCP to 10.0.0.5:80 (cam)"])

    def test_nat_pmp(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
            server.bind(("127.0.0.1", 0))

            def run():
                _, client = server.recvfrom(64)
                server.sendto(b"\x00\x80\x00\x00" + bytes(8), client)

            thread = threading.Thread(target=run, daemon=True)
            thread.start()
            self.assertTrue(gateway.check_nat_pmp("127.0.0.1", server.getsockname()[1]))
            thread.join(2)

    def test_reports(self):
        router = self.assess(SERVICE(80, "http", "title: <script>x</script>"))
        text = gateway.format_report(router)
        self.assertIn("1. [MEDIUM] The router has an unencrypted web page (port 80)", text)
        page = report.build_gateway(router, gateway.summary(router), "now",
                                    gateway.CHECK_YOURSELF, gateway.LIMITS)
        self.assertNotIn("<script>", page)
        self.assertIn("&lt;script&gt;x", page)


class Output(unittest.TestCase):
    def save(self, extension, item):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "out" + extension)
            ns.save([item], path)
            with open(path, encoding="utf-8") as file:
                return file.read()

    def test_json(self):
        self.assertEqual(json.loads(self.save(".json", host(ports=[22])))[0]["ports"], [22])

    def test_csv_disarms_formulas(self):
        self.assertIn("'=cmd", self.save(".csv", host(name="=cmd", ports=[22, 80])))

    def test_discovery(self):
        for extension, expected in ((".csv", "10.0.0.1,aa:bb,Acme"), (".html", "<td>Acme</td>"),
                                    (".json", '"manufacturer": "Acme"')):
            with tempfile.TemporaryDirectory() as folder, self.subTest(extension):
                path = os.path.join(folder, "out" + extension)
                ns.save_discovery([host(mac="aa:bb", manufacturer="Acme")], path, ["10.0.0.1"])
                with open(path, encoding="utf-8") as file:
                    self.assertIn(expected, file.read())

    def test_html_escapes_text_from_devices(self):
        page = self.save(".html", host(name="<script>alert(1)</script>"))
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert", page)

    def test_table_with_missing_fields(self):
        self.assertIn("10.0.0.1", ns.format_table([host()]))


if __name__ == "__main__":
    unittest.main()
