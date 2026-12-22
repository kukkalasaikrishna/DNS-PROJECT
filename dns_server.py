"""SOXTA GROUPS | Simple DNS Server — local authoritative DNS learning project."""
from __future__ import annotations

import argparse
import ipaddress
import json
import logging
import socket
import socketserver
import struct
import threading
from pathlib import Path

HEADER = struct.Struct("!HHHHHH")
TYPES = {"A": 1, "AAAA": 28}
IN = 1
AA, TC, RD, QR = 0x0400, 0x0200, 0x0100, 0x8000

class BadPacket(ValueError):
    pass

def encode_name(name: str) -> bytes:
    chunks = name.rstrip(".").split(".") if name.strip(".") else []
    labels = [part.encode("ascii") for part in chunks]
    if any(not 1 <= len(label) <= 63 for label in labels):
        raise BadPacket("Invalid label length")
    out = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    if len(out) > 255:
        raise BadPacket("Name too long")
    return out

def decode_name(packet: bytes, start: int) -> tuple[str, int]:
    labels, seen = [], set()
    pos, end, total = start, None, 1
    while True:
        if pos >= len(packet) or pos in seen:
            raise BadPacket("Truncated name or compression cycle")
        seen.add(pos)
        n = packet[pos]
        if n & 0xC0 == 0xC0:
            if pos + 1 >= len(packet):
                raise BadPacket("Truncated pointer")
            target = ((n & 63) << 8) | packet[pos + 1]
            if target >= pos or target < HEADER.size:
                raise BadPacket("Invalid compression target")
            if end is None:
                end = pos + 2
            pos = target
        elif n & 0xC0:
            raise BadPacket("Reserved label encoding")
        elif n == 0:
            return ".".join(labels), end if end is not None else pos + 1
        else:
            if pos + 1 + n > len(packet):
                raise BadPacket("Truncated label")
            total += n + 1
            if total > 255:
                raise BadPacket("Name too long")
            try:
                label = packet[pos + 1:pos + 1 + n].decode("ascii")
            except UnicodeDecodeError as exc:
                raise BadPacket("Only ASCII wire labels supported") from exc
            if "." in label or any(ord(c) < 33 or ord(c) > 126 for c in label):
                raise BadPacket("Invalid ASCII label")
            labels.append(label)
            pos += n + 1

class Zone:
    def __init__(self, data: dict):
        self.name = data["zone"].rstrip(".").lower()
        encode_name(self.name)
        self.ttl = int(data.get("ttl", 60))
        if not self.name or not 0 <= self.ttl <= 86400:
            raise ValueError("Invalid zone or TTL")
        self.records = {}
        for raw_name, rrset in data["records"].items():
            name = raw_name.rstrip(".").lower()
            encode_name(name)
            if not self.contains(name):
                raise ValueError(f"Record outside zone: {name}")
            records = self.records.setdefault(name, {})
            for kind, addresses in rrset.items():
                if kind not in TYPES or not isinstance(addresses, list) or len(addresses) > 32:
                    raise ValueError("Only A/AAAA lists with at most 32 entries supported")
                packed = []
                for address in addresses:
                    ip = ipaddress.ip_address(address)
                    if ip.version != (4 if kind == "A" else 6):
                        raise ValueError(f"Wrong address type for {kind}: {address}")
                    packed.append(ip.packed)
                records[TYPES[kind]] = packed
        self.records.setdefault(self.name, {})
        self.existing = set(self.records)
        for name in self.records:
            while name != self.name and "." in name:
                name = name.split(".", 1)[1]
                self.existing.add(name)

    def contains(self, name):
        return name == self.name or name.endswith("." + self.name)

    @classmethod
    def from_file(cls, path):
        return cls(json.loads(Path(path).read_text(encoding="utf-8")))

def respond(packet: bytes, zone: Zone, *, tcp=False) -> bytes | None:
    """Parse one standard query and construct a bounded DNS reply."""
    if len(packet) < HEADER.size:
        return None
    tid, flags, qd, an, ns, ar = HEADER.unpack_from(packet)
    if flags & QR:
        return None
    base = QR | (flags & RD) | (flags & 0x7800)
    def reply(rcode, question=b"", answers=(), authoritative=False):
        extra = AA if authoritative else 0
        header = HEADER.pack(tid, base | extra | rcode, bool(question), len(answers), 0, 0)
        body = header + question + b"".join(answers)
        if not tcp and len(body) > 512:
            return HEADER.pack(tid, base | extra | TC | rcode, bool(question), 0, 0, 0) + question
        if tcp and len(body) > 65535:
            return HEADER.pack(tid, base | 2, bool(question), 0, 0, 0) + question
        return body
    if flags & 0x7800:
        return reply(4)  # NOTIMP
    if qd != 1 or an or ns:
        return reply(1)  # FORMERR
    try:
        name, pos = decode_name(packet, HEADER.size)
        if pos + 4 > len(packet):
            raise BadPacket("Missing QTYPE or QCLASS")
        qtype, qclass = struct.unpack_from("!HH", packet, pos)
        question = encode_name(name) + struct.pack("!HH", qtype, qclass)
        # Optional additional RRs (e.g. EDNS OPT) are parsed, not used.
        cursor = pos + 4
        for _ in range(ar):
            _, cursor = decode_name(packet, cursor)
            if cursor + 10 > len(packet):
                raise BadPacket("Truncated additional RR")
            rdlen = struct.unpack_from("!H", packet, cursor + 8)[0]
            cursor += 10 + rdlen
            if cursor > len(packet):
                raise BadPacket("Truncated RDATA")
        if cursor != len(packet):
            raise BadPacket("Unexpected trailing bytes")
    except (BadPacket, struct.error, UnicodeError):
        return reply(1)
    name = name.lower()
    if qclass != IN or not zone.contains(name):
        return reply(5, question)  # REFUSED, not a recursive resolver
    if name not in zone.existing:
        return reply(3, question, authoritative=True)  # NXDOMAIN
    if qtype not in TYPES.values():
        return reply(0, question, authoritative=True)  # NODATA
    answers = [
        b"\xc0\x0c" + struct.pack("!HHIH", qtype, IN, zone.ttl, len(value)) + value
        for value in zone.records.get(name, {}).get(qtype, [])
    ]
    return reply(0, question, answers, authoritative=True)

def recv_exact(sock: socket.socket, n: int) -> bytes | None:
    result = bytearray()
    while len(result) < n:
        chunk = sock.recv(n - len(result))
        if not chunk:
            return None
        result.extend(chunk)
    return bytes(result)

class UDPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        packet, sock = self.request
        answer = respond(packet, self.server.zone)
        if answer is not None:
            sock.sendto(answer, self.client_address)

class TCPHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(3)
        try:
            for _ in range(32):
                prefix = recv_exact(self.request, 2)
                if prefix is None:
                    break
                size = struct.unpack("!H", prefix)[0]
                if not size:
                    break
                packet = recv_exact(self.request, size)
                if packet is None:
                    break
                answer = respond(packet, self.server.zone, tcp=True)
                if answer is None:
                    break
                self.request.sendall(struct.pack("!H", len(answer)) + answer)
        except (OSError, TimeoutError):
            return

class UDPServer(socketserver.UDPServer):
    allow_reuse_address = True

class TCPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

def main():
    ap = argparse.ArgumentParser(description="SOXTA GROUPS local DNS laboratory")
    ap.add_argument("--port", type=int, default=5353, help="Loopback UDP/TCP port")
    ap.add_argument("--zone", type=Path, default=Path(__file__).with_name("zone.json"))
    args = ap.parse_args()
    if not 1024 <= args.port <= 65535:
        ap.error("Choose a non-privileged port from 1024 to 65535")
    zone = Zone.from_file(args.zone)
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    with UDPServer(("127.0.0.1", args.port), UDPHandler) as udp:
        with TCPServer(("127.0.0.1", args.port), TCPHandler) as tcp:
            udp.zone = tcp.zone = zone
            thread = threading.Thread(target=tcp.serve_forever, daemon=True)
            thread.start()
            logging.info("SOXTA GROUPS DNS | UDP + TCP 127.0.0.1:%d | Zone: %s", args.port, zone.name)
            try:
                udp.serve_forever()
            except KeyboardInterrupt:
                logging.info("SOXTA DNS stopped.")
            finally:
                tcp.shutdown()
                thread.join()

if __name__ == "__main__":
    main()
