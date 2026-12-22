# SOXTA GROUPS — Simple DNS Server
**First development project | Original concept announced March 9, 2026 | v1.0 prototype**

A working, zero-dependency Python DNS laboratory that accepts DNS queries over UDP and TCP, parses wire-format packets, and maps names in a configurable local test zone to IPv4 and IPv6 addresses.

## What is included
- DNS binary header parsing, question decoding and compressed-name handling.
- A and AAAA records, matching transaction IDs, TTLs, and authoritative responses.
- NXDOMAIN for absent names, NODATA for absent address types, and REFUSED for names outside the configured zone.
- Two-byte TCP message framing, multiple TCP messages per connection, and UDP truncation for replies over 512 bytes.
- JSON configuration, a command-line client, and automated unit and real socket integration tests.
- Loopback-only binding. No external forwarding, public recursion, credentials, or cloud service required.

This is a learning prototype, not a production-complete DNS implementation. It deliberately supports only a local authoritative A/AAAA subset: no delegation, DNSSEC, SOA/NS negative caching, recursive lookups, EDNS negotiation, or zone transfer. The example addresses and .test names are reserved for documentation and tests; they are not real SOXTA hosting addresses.

## Quick start
Install Python 3.10+ and open a terminal in this directory. No pip installs required.

Terminal 1:
```sh
python dns_server.py
```

Terminal 2:
```sh
python query.py www.soxta.test
python query.py insider.soxta.test --type AAAA --tcp
python query.py missing.soxta.test
python query.py example.com
```

Expected results: 192.0.2.11, 2001:db8::12, NXDOMAIN, REFUSED.

Use a different port if 5353 is occupied: `python dns_server.py --port 8053`; pass `--port 8053` to the client too. Stop the server with Ctrl+C.

Optional standard tools:
```sh
dig @127.0.0.1 -p 5353 www.soxta.test A
dig @127.0.0.1 -p 5353 insider.soxta.test AAAA +tcp
```

## Tests
```sh
python -m unittest discover -s tests -v
```

## Architecture
```text
DNS client -> UDP/TCP loopback listener
           -> binary query parser
           -> local JSON zone lookup
           -> DNS response encoder
           -> client
```
The transport and protocol parser are separated so the team can extend the prototype safely. Edit zone.json to add lab-only names; restart the server to load them.

## Project attribution
Project: SOXTA GROUPS — Simple DNS Server.
Original project concept and organization leadership: SOXTA GROUPS.
Implementation: AI-assisted prototype developed for SOXTA GROUPS, December 2026.
No individual team member's implementation contribution is asserted.

## Technical reference
- RFC 1035 (DNS implementation and specification): https://www.rfc-editor.org/rfc/rfc1035
- RFC 7766 (DNS over TCP): https://www.rfc-editor.org/rfc/rfc7766
- RFC 2606 and RFC 5737 (reserved test names and IPv4 documentation addresses).
- RFC 3849 (IPv6 documentation prefix).

Keep this server local. It is intentionally not exposed as a public resolver.

## Official SOXTA GROUPS website

Explore our engineering portfolio and services at [SOXTA Groups Insider](https://soxta-groups-insider.web.app/).
