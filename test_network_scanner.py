import dataclasses
import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

import announcements
import history
import network_scanner as ns


def host(**values):
    return ns.Host("10.0.0.1", "ping", **values)


def ntlm_challenge(version, name, flags=0x02000000):
    raw = name.encode("utf-16-le")
    info = struct.pack("<HH", 1, len(raw)) + raw + struct.pack("<HH", 0, 0)
    return (b"wrapper" + b"NTLMSSP\x00" + struct.pack("<IHHIIQQHHI", 2, 0, 0, 56, flags,
            0, 0, len(info), len(info), 56) + struct.pack("<BBHI", *version, 0) + info)


def serve_once(reply):
    """Listen on a free local port and send one reply to the first connection."""
    server = socket.create_server(("127.0.0.1", 0))

    def run():
        with server, server.accept()[0] as client:
            client.sendall(reply)
            client.settimeout(2)
            try:
                client.recv(1024)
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
        self.assertEqual(ns.parse_ntlm_challenge(data), ((10, 0, 19045), "DESK"))

    def test_ntlm_challenge_missing_or_without_version(self):
        self.assertIsNone(ns.parse_ntlm_challenge(b"nothing here"))
        self.assertIsNone(ns.parse_ntlm_challenge(b"NTLMSSP\x00\x02\x00\x00\x00cut"))
        self.assertIsNone(ns.parse_ntlm_challenge(ntlm_challenge((10, 0, 1), "A", flags=0)))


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

    def update(self, content):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "vendors.txt")
            with open(path, "w") as file:
                file.write(VENDOR_LIST)
            response = mock.MagicMock()
            response.__enter__.return_value.read.return_value = content.encode()
            with mock.patch.object(ns, "VENDOR_FILE", path), \
                    mock.patch.object(ns.urllib.request, "urlopen", return_value=response):
                try:
                    ns.update_vendors()
                except ValueError:
                    pass
                return len(ns.load_vendors())

    def test_update_replaces_the_list(self):
        rows = "".join(f"00:{n >> 8:02X}:{n & 255:02X}\tA\tMaker {n}\n" for n in range(12000))
        self.assertEqual(self.update(rows), 12000)

    def test_bad_download_keeps_the_old_list(self):
        self.assertEqual(self.update("<html>Error</html>"), 4)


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

    def test_html_escapes_text_from_devices(self):
        page = self.save(".html", host(name="<script>alert(1)</script>"))
        self.assertNotIn("<script>alert", page)
        self.assertIn("&lt;script&gt;alert", page)

    def test_table_with_missing_fields(self):
        self.assertIn("10.0.0.1", ns.format_table([host()]))


if __name__ == "__main__":
    unittest.main()
