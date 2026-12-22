"""Command-line DNS client for the SOXTA GROUPS local laboratory."""
import argparse
import ipaddress
import secrets
import socket
import struct

from dns_server import HEADER, TYPES, QR, decode_name, encode_name, recv_exact

def build_query(name, kind, tid):
    return HEADER.pack(tid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", TYPES[kind], 1)

def parse_response(packet, tid):
    if len(packet) < 12:
        raise ValueError("Short response")
    ident, flags, qd, an, ns, ar = HEADER.unpack_from(packet)
    if ident != tid or not flags & QR:
        raise ValueError("Unexpected response")
    pos = 12
    for _ in range(qd):
        _, pos = decode_name(packet, pos)
        pos += 4
    answers = []
    for _ in range(an):
        name, pos = decode_name(packet, pos)
        kind, cls, ttl, size = struct.unpack_from("!HHIH", packet, pos)
        pos += 10
        rdata = packet[pos:pos+size]
        if len(rdata) != size:
            raise ValueError("Truncated answer")
        pos += size
        if cls == 1 and (kind, size) in ((1, 4), (28, 16)):
            answers.append((name, "A" if kind == 1 else "AAAA", ttl, str(ipaddress.ip_address(rdata))))
    return flags, answers

def query(name, kind, port=5353, tcp=False):
    tid = secrets.randbelow(65536)
    packet = build_query(name, kind, tid)
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as sock:
            sock.sendall(struct.pack("!H", len(packet)) + packet)
            prefix = recv_exact(sock, 2)
            if not prefix:
                raise ValueError("Missing TCP length")
            result = recv_exact(sock, struct.unpack("!H", prefix)[0])
            if not result:
                raise ValueError("Missing TCP response")
    else:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(3)
            sock.connect(("127.0.0.1", port))
            sock.send(packet)
            result = sock.recv(65535)
    return parse_response(result, tid)

def main():
    ap = argparse.ArgumentParser(description="SOXTA DNS query client")
    ap.add_argument("name")
    ap.add_argument("--type", choices=TYPES, default="A")
    ap.add_argument("--port", type=int, default=5353)
    ap.add_argument("--tcp", action="store_true")
    args = ap.parse_args()
    flags, answers = query(args.name, args.type, args.port, args.tcp)
    rcode = flags & 15
    print("SOXTA GROUPS |", "TCP" if args.tcp else "UDP")
    print("Status:", {0: "NOERROR", 1: "FORMERR", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}.get(rcode, rcode))
    if flags & 0x0200:
        print("Truncated; retry with --tcp.")
    for name, kind, ttl, address in answers:
        print(f"{name}.  {ttl}  IN  {kind}  {address}")
    if not answers:
        print("No address records returned.")

if __name__ == "__main__":
    main()
