import socket
import struct
import threading
import unittest
from pathlib import Path
from dns_server import *
from query import build_query, parse_response, query

ZONE = Zone.from_file(Path(__file__).parents[1] / "zone.json")

class ProtocolTests(unittest.TestCase):
    def lookup(self, name, kind="A", tcp=False):
        return parse_response(respond(build_query(name, kind, 1234), ZONE, tcp=tcp), 1234)

    def test_ipv4(self):
        flags, ans = self.lookup("www.soxta.test")
        self.assertTrue(flags & AA)
        self.assertFalse(flags & 0x80)
        self.assertEqual(ans[0][-1], "192.0.2.11")

    def test_ipv6(self):
        self.assertEqual(self.lookup("insider.soxta.test", "AAAA")[1][0][-1], "2001:db8::12")

    def test_case_insensitive(self):
        self.assertEqual(self.lookup("WWW.SOXTA.TEST.")[1][0][-1], "192.0.2.11")

    def test_nxdomain(self):
        self.assertEqual(self.lookup("missing.soxta.test")[0] & 15, 3)

    def test_nodata(self):
        flags, ans = self.lookup("www.soxta.test", "AAAA")
        self.assertEqual(flags & 15, 0)
        self.assertEqual(ans, [])

    def test_outside_zone(self):
        flags, ans = self.lookup("example.com")
        self.assertEqual(flags & 15, 5)
        self.assertFalse(flags & AA)
        self.assertEqual(ans, [])

    def test_short_packet(self):
        self.assertIsNone(respond(b"short", ZONE))

    def test_bad_pointer(self):
        packet = HEADER.pack(1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
        self.assertEqual(HEADER.unpack_from(respond(packet, ZONE))[1] & 15, 1)

    def test_edns_opt(self):
        packet = build_query("www.soxta.test", "A", 77)
        packet = packet[:10] + b"\x00\x01" + packet[12:] + b"\x00" + struct.pack("!HHIH", 41, 1232, 0, 0)
        self.assertEqual(parse_response(respond(packet, ZONE), 77)[1][0][-1], "192.0.2.11")

    def test_udp_truncation_tcp_full(self):
        zone = Zone({"zone":"soxta.test","records":{"large.soxta.test":{"AAAA":[f"2001:db8::{i:x}" for i in range(1,33)]}}})
        packet = build_query("large.soxta.test", "AAAA", 6)
        flags, answers = parse_response(respond(packet, zone), 6)
        self.assertTrue(flags & TC)
        self.assertEqual(answers, [])
        self.assertEqual(len(parse_response(respond(packet, zone, tcp=True), 6)[1]), 32)

    def test_random_malformed_packets(self):
        import random
        rand = random.Random(8)
        for _ in range(500):
            packet = bytes(rand.randrange(256) for _ in range(rand.randrange(1, 100)))
            respond(packet, ZONE)

class NetworkTests(unittest.TestCase):
    def test_actual_udp_tcp(self):
        with TCPServer(("127.0.0.1", 0), TCPHandler) as tcp:
            port = tcp.server_address[1]
            with UDPServer(("127.0.0.1", port), UDPHandler) as udp:
                tcp.zone = udp.zone = ZONE
                threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (tcp,udp)]
                for thread in threads:
                    thread.start()
                try:
                    self.assertEqual(query("www.soxta.test", "A", port)[1][0][-1], "192.0.2.11")
                    self.assertEqual(query("insider.soxta.test", "AAAA", port, True)[1][0][-1], "2001:db8::12")
                    self.assertEqual(query("example.com", "A", port)[0] & 15, 5)
                finally:
                    tcp.shutdown()
                    udp.shutdown()
                    for thread in threads:
                        thread.join()

if __name__ == "__main__":
    unittest.main()
