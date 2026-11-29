"""Minimal DNS stub client (stdlib only) used by the enricher.

The enricher container has no system resolver (dns: 127.0.0.1), so every lookup goes through this
client to an explicitly configured resolver (ENRICH_DNS) that the egress firewall allows.  Responses
are untrusted: parsing is bounded (label / pointer / record limits) and malformed packets raise
DNSError instead of being half-used.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct

A, PTR, TXT, AAAA = 1, 12, 16, 28
MAX_RECORDS = 64


class DNSError(Exception):
    pass


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if label else b""
        if not raw or len(raw) > 63:
            raise DNSError("bad name")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def _read_name(msg: bytes, off: int) -> tuple[str, int]:
    labels, jumped, end, hops = [], False, off, 0
    while True:
        if off >= len(msg):
            raise DNSError("truncated name")
        n = msg[off]
        if n & 0xC0 == 0xC0:
            if off + 1 >= len(msg):
                raise DNSError("truncated pointer")
            hops += 1
            if hops > 20:
                raise DNSError("pointer loop")
            if not jumped:
                end = off + 2
            off = ((n & 0x3F) << 8) | msg[off + 1]
            jumped = True
            continue
        if n & 0xC0:
            raise DNSError("bad label")
        off += 1
        if n == 0:
            break
        labels.append(msg[off:off + n].decode("ascii", "replace"))
        off += n
        if len(labels) > 127:
            raise DNSError("name too long")
    return ".".join(labels), (end if jumped else off)


def build_query(qid: int, name: str, qtype: int) -> bytes:
    return struct.pack(">HHHHHH", qid, 0x0100, 1, 0, 0, 0) + _encode_name(name) + struct.pack(">HH", qtype, 1)


def parse_response(msg: bytes, qid: int, qtype: int) -> tuple[int, list]:
    """(rcode, [answers of qtype]) - A/AAAA as address strings, PTR as names, TXT as joined strings."""
    if len(msg) < 12:
        raise DNSError("short response")
    rid, flags, qd, an, _, _ = struct.unpack(">HHHHHH", msg[:12])
    if rid != qid or not flags & 0x8000:
        raise DNSError("id mismatch")
    off = 12
    for _ in range(qd):
        _, off = _read_name(msg, off)
        off += 4
    out = []
    for _ in range(min(an, MAX_RECORDS)):
        _, off = _read_name(msg, off)
        if off + 10 > len(msg):
            raise DNSError("truncated record")
        rtype, _, _, rdlen = struct.unpack(">HHIH", msg[off:off + 10])
        off += 10
        rdata = msg[off:off + rdlen]
        if len(rdata) != rdlen:
            raise DNSError("truncated rdata")
        if rtype == qtype:
            if rtype == A and rdlen == 4:
                out.append(str(ipaddress.IPv4Address(rdata)))
            elif rtype == AAAA and rdlen == 16:
                out.append(str(ipaddress.IPv6Address(rdata)))
            elif rtype == PTR:
                out.append(_read_name(msg, off)[0])
            elif rtype == TXT:
                parts, i = [], 0
                while i < rdlen:
                    n = rdata[i]
                    parts.append(rdata[i + 1:i + 1 + n].decode("utf-8", "replace"))
                    i += 1 + n
                out.append("".join(parts))
        off += rdlen
    return flags & 0x000F, out


class Resolver:
    def __init__(self, servers: list[str] | None = None, timeout: float = 4.0) -> None:
        if servers is None:
            servers = [s.strip() for s in os.environ.get("ENRICH_DNS", "1.1.1.1,9.9.9.9").split(",") if s.strip()]
        self.servers = [str(ipaddress.ip_address(s)) for s in servers]  # IP literals only
        self.timeout = timeout

    def _udp(self, server: str, q: bytes) -> bytes:
        fam = socket.AF_INET6 if ":" in server else socket.AF_INET
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.sendto(q, (server, 53))
            return s.recvfrom(4096)[0]

    def _tcp(self, server: str, q: bytes) -> bytes:
        with socket.create_connection((server, 53), timeout=self.timeout) as s:
            s.sendall(struct.pack(">H", len(q)) + q)
            hdr = s.recv(2)
            n = struct.unpack(">H", hdr)[0] if len(hdr) == 2 else 0
            buf = b""
            while len(buf) < n:
                chunk = s.recv(n - len(buf))
                if not chunk:
                    break
                buf += chunk
            return buf

    def query(self, name: str, qtype: int) -> list:
        """Answers, [] for NXDOMAIN / no data, DNSError if no server answered."""
        last: Exception | None = None
        for server in self.servers:
            qid = int.from_bytes(os.urandom(2), "big")
            q = build_query(qid, name, qtype)
            try:
                msg = self._udp(server, q)
                if len(msg) >= 4 and msg[2] & 0x02:  # TC: retry over TCP
                    msg = self._tcp(server, q)
                rcode, ans = parse_response(msg, qid, qtype)
            except (OSError, DNSError, struct.error) as exc:
                last = exc
                continue
            if rcode in (0, 3):  # NOERROR / NXDOMAIN
                return ans
            last = DNSError(f"rcode {rcode}")
        raise DNSError(f"no answer: {last}")


def reverse_name(ip: str) -> str:
    return ipaddress.ip_address(ip).reverse_pointer
