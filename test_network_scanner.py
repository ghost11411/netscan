import json
import os
import socket
import struct
import tempfile
import threading
import unittest
from unittest import mock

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
        self.assertIn("'=cmd", self.save(".csv", host(hostname="=cmd", ports=[22, 80])))

    def test_table_with_missing_fields(self):
        self.assertIn("10.0.0.1", ns.format_table([host()]))


if __name__ == "__main__":
    unittest.main()
