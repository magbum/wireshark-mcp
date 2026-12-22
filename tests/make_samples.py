"""Builds the capture files used by the tests. All addresses and data are invented."""

from __future__ import annotations

import sys
from pathlib import Path

sys.modules.setdefault("_wmi", None)

from scapy.all import (  # noqa: E402
    ARP, BOOTP, DHCP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap,
)

C, S = "192.168.1.10", "93.184.216.34"
MC, MS = "02:00:00:00:00:10", "02:00:00:00:00:01"
T0 = 1_700_000_000.0


class Clock:
    def __init__(self) -> None:
        self.now = T0
        self.packets = []

    def add(self, pkt, gap: float = 0.01) -> None:
        self.now += gap
        pkt.time = self.now
        self.packets.append(pkt)


def eth(src=MC, dst=MS):
    return Ether(src=src, dst=dst)


def tcp_talk(clock, client, server, sport, dport, turns, close=True):
    """turns: list of (from_client, bytes)."""
    a, b = 1000, 5000

    def send(from_client, flags, data=b""):
        nonlocal a, b
        if from_client:
            pkt = eth() / IP(src=client, dst=server) / TCP(
                sport=sport, dport=dport, flags=flags, seq=a, ack=b if "A" in flags else 0)
            a += len(data) + ("S" in flags) + ("F" in flags)
        else:
            pkt = eth(MS, MC) / IP(src=server, dst=client) / TCP(
                sport=dport, dport=sport, flags=flags, seq=b, ack=a)
            b += len(data) + ("S" in flags) + ("F" in flags)
        clock.add(pkt / Raw(data) if data else pkt)

    send(True, "S"); send(False, "SA"); send(True, "A")
    for from_client, data in turns:
        for i in range(0, len(data), 1400):
            send(from_client, "PA", data[i:i + 1400])
        send(not from_client, "A")
    if close:
        send(True, "FA"); send(False, "FA"); send(True, "A")


def dns(clock, name, answer, qid, qtype="A", rcode=0):
    q = DNSQR(qname=name, qtype=qtype)
    clock.add(eth() / IP(src=C, dst="8.8.8.8") / UDP(sport=50000 + qid, dport=53) / DNS(id=qid, rd=1, qd=q))
    an = DNSRR(rrname=name, type=qtype, ttl=60, rdata=answer) if answer else None
    clock.add(eth(MS, MC) / IP(src="8.8.8.8", dst=C) / UDP(sport=53, dport=50000 + qid)
              / DNS(id=qid, qr=1, rd=1, ra=1, rcode=rcode, qd=q, an=an), 0.02)


def web(clock):
    dns(clock, "example.test", S, 1)
    dns(clock, "missing.example.test", None, 2, rcode=3)
    body = b"<html><body>" + "Привет, Wireshark!".encode() + b"</body></html>"
    tcp_talk(clock, C, S, 40001, 80, [
        (True, b"GET /index.html HTTP/1.1\r\nHost: example.test\r\nUser-Agent: curl/8.0\r\n"
               b"Authorization: Basic dXNlcjpzM2NyZXQ=\r\n\r\n"),
        (False, b"HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: text/html; charset=utf-8\r\n"
                b"Content-Length: %d\r\n\r\n" % len(body) + body),
    ])
    blob = bytes(range(256)) * 20
    tcp_talk(clock, C, S, 40002, 80, [
        (True, b"GET /files/data.bin HTTP/1.1\r\nHost: example.test\r\n\r\n"),
        (False, b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                b"Content-Length: %d\r\n\r\n" % len(blob) + blob),
    ])
    tcp_talk(clock, C, S, 40003, 80, [
        (True, b"GET /nope HTTP/1.1\r\nHost: example.test\r\n\r\n"),
        (False, b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"),
    ])


def client_hello(host: bytes) -> bytes:
    """A TLS 1.0 ClientHello with server name, offering an RC4 suite."""
    name = b"\x00" + len(host).to_bytes(2, "big") + host
    names = len(name).to_bytes(2, "big") + name
    ext = b"\x00\x00" + len(names).to_bytes(2, "big") + names
    suites = b"\x00\x05\x00\x2f"
    hello = (b"\x03\x01" + b"\x11" * 32 + b"\x00" + len(suites).to_bytes(2, "big") + suites
             + b"\x01\x00" + len(ext).to_bytes(2, "big") + ext)
    shake = b"\x01" + len(hello).to_bytes(3, "big") + hello
    return b"\x16\x03\x01" + len(shake).to_bytes(2, "big") + shake


def suspicious(clock):
    tcp_talk(clock, C, "192.168.1.20", 41000, 21, [
        (False, b"220 FTP ready\r\n"), (True, b"USER alice\r\n"),
        (False, b"331 Password required\r\n"), (True, b"PASS hunter2\r\n"),
        (False, b"230 Logged in\r\n"),
    ])
    for i, port in enumerate(range(1, 121)):  # port scan: SYN answered by RST
        clock.add(eth() / IP(src="192.168.1.66", dst="192.168.1.20")
                  / TCP(sport=55555, dport=port, flags="S", seq=i), 0.001)
        clock.add(eth(MS, MC) / IP(src="192.168.1.20", dst="192.168.1.66")
                  / TCP(sport=port, dport=55555, flags="RA", ack=i + 1), 0.001)
    for mac in ("02:00:00:00:00:01", "02:00:00:00:00:66"):  # one IP, two MACs
        clock.add(Ether(src=mac, dst="ff:ff:ff:ff:ff:ff")
                  / ARP(op=2, hwsrc=mac, psrc="192.168.1.1", hwdst=MC, pdst=C))
    for i in range(40):  # long random labels under one domain
        label = "".join(chr(97 + (i * 7 + j * 11) % 26) for j in range(50))
        dns(clock, f"{label}.{i:02d}.tunnel.test", None, 100 + i, "TXT", rcode=3)
    tcp_talk(clock, C, "203.0.113.5", 42000, 443, [(True, client_hello(b"old.example.test"))])


def misc(clock):
    for i in range(5):
        clock.add(eth() / IP(src=C, dst="1.1.1.1") / ICMP(id=7, seq=i) / Raw(b"ping" * 8), 1.0)
        clock.add(eth(MS, MC) / IP(src="1.1.1.1", dst=C) / ICMP(type=0, id=7, seq=i) / Raw(b"ping" * 8))
    clock.add(Ether(src=MC, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
              / UDP(sport=68, dport=67) / BOOTP(chaddr=bytes.fromhex("020000000010"))
              / DHCP(options=[("message-type", "discover"), ("hostname", "laptop"), "end"]))
    first = len(clock.packets)
    tcp_talk(clock, C, S, 43000, 9000, [(True, b"A" * 3000), (False, b"B" * 500)], close=False)
    for pkt in clock.packets[first + 3:first + 5]:  # retransmissions
        clock.add(pkt.copy(), 0.3)


def build(folder: Path) -> dict[str, Path]:
    folder.mkdir(parents=True, exist_ok=True)
    made = {}
    for name, maker in {"web": web, "suspicious": suspicious, "misc": misc}.items():
        clock = Clock()
        maker(clock)
        made[name] = folder / f"{name}.pcap"
        wrpcap(str(made[name]), clock.packets)
    made["cut"] = folder / "cut.pcap"  # ends in the middle of a packet
    made["cut"].write_bytes(made["web"].read_bytes()[:-20])
    return made


if __name__ == "__main__":
    for path in build(Path(sys.argv[1])).values():
        print(path, path.stat().st_size)
