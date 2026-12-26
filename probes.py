"""Small network checks that ask one service on one device about itself."""

import os
import re
import socket
import struct

from announcements import printable

CONNECT_TIMEOUT = 1.0

PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 53: "dns", 80: "http", 135: "msrpc",
    139: "netbios", 443: "https", 445: "smb", 515: "lpd", 548: "afp",
    554: "rtsp", 631: "ipp", 1883: "mqtt", 2375: "docker", 3306: "mysql",
    3389: "rdp", 5000: "http-alt", 5432: "postgresql", 5555: "adb", 5900: "vnc",
    6379: "redis", 7000: "airplay", 8009: "cast", 8080: "http-proxy",
    8443: "https-alt", 9100: "jetdirect", 9200: "elasticsearch", 27017: "mongodb",
    62078: "ios-sync",
}


def is_open(ip, port, timeout=CONNECT_TIMEOUT):
    try:
        socket.create_connection((ip, port), timeout).close()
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
