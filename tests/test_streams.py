import json
import ssl

import pytest
from conftest import ToolFailed
from make_samples import MC, MS, Clock, client_hello, eth, tcp_talk
from scapy.all import DNS, DNSQR, ICMP, IP, TCP, UDP, ICMPv6DestUnreach, IPv6, Raw, wrpcap
from scapy.layers.vxlan import VXLAN

from wireshark_mcp import config
from wireshark_mcp.tools import streams

A6, B6 = "fe80::1", "2001:db8::2"


def save(folder, clock):
    path = folder / "extra.pcap"
    wrpcap(str(path), clock.packets)
    return str(path)


def v6(clock, from_client, flags, seq, ack, data=b"", window=8192):
    a, b = (A6, B6) if from_client else (B6, A6)
    ports = (5000, 8443) if from_client else (8443, 5000)
    pkt = eth(*((MC, MS) if from_client else (MS, MC))) / IPv6(src=a, dst=b)
    pkt /= TCP(sport=ports[0], dport=ports[1], flags=flags, seq=seq, ack=ack, window=window)
    clock.add(pkt / Raw(data) if data else pkt)


@pytest.fixture
def troubled(tmp_path):
    """IPv6 stream with a hole, a zero window and a reset; an unanswered SYN; an ICMP error; UDP."""
    clock = Clock()
    v6(clock, True, "S", 100, 0)
    v6(clock, False, "SA", 500, 101)
    v6(clock, True, "A", 101, 501)
    seq = 501
    for i in range(20):
        if i == 7:
            seq += 1000  # never captured
        v6(clock, False, "PA", seq, 101, b"x" * 1000)
        seq += 1000
    v6(clock, True, "A", 101, seq, window=0)
    v6(clock, False, "RA", seq, 101)
    syn = IP(src="10.0.0.1", dst="10.0.0.9") / TCP(sport=6000, dport=81, flags="S", seq=1)
    for _ in range(3):
        clock.add(eth() / syn, 1)
    clock.add(eth(MS, MC) / IP(src="10.0.0.254", dst="10.0.0.1") / ICMP(type=3, code=1) / syn)
    one = IP(src="10.0.0.1", dst="10.0.0.9") / UDP(sport=7000, dport=7001)
    clock.add(eth() / one / Raw("Привет|a\tb\r\n".encode()))
    clock.add(eth() / one / Raw("ещё".encode()))
    clock.add(eth(MS, MC) / IP(src="10.0.0.9", dst="10.0.0.1") / UDP(sport=7001, dport=7000) / Raw(bytes(40)))
    return save(tmp_path, clock)


async def test_list_streams(call, samples):
    data = await call("list_streams", file=samples["web"])
    assert data["total"] == 3 and [s["stream"] for s in data["streams"]] == [0, 1, 2]
    assert data["streams"][1] == {
        "stream": 1, "client": "192.168.1.10", "client_port": 40002, "server": "93.184.216.34",
        "server_port": 80, "application": "http", "packets": 13, "bytes": 5955,
        "bytes_from_client": 376, "bytes_from_server": 5579, "start": 0.16, "duration": 0.12,
    }  # fmt: skip
    udp = await call("list_streams", file=samples["web"], protocol="udp")
    assert [s["application"] for s in udp["streams"]] == ["dns", "dns"]


async def test_list_streams_pages_sort_and_filter(call, samples):
    data = await call("list_streams", file=samples["suspicious"], offset=1, limit=2)
    assert data["total"] == 122 and data["has_more"] and [s["stream"] for s in data["streams"]] == [1, 2]
    assert data["streams"][0]["client"] == "192.168.1.66"
    data = await call("list_streams", file=samples["web"], sort_by="bytes", limit=1)
    assert data["streams"][0]["stream"] == 1
    # The filter picks the stream, the totals still cover all of it.
    data = await call("list_streams", file=samples["web"], display_filter="http.response.code == 404")
    assert [(s["stream"], s["packets"]) for s in data["streams"]] == [(2, 10)]
    assert (await call("list_streams", file=samples["web"], display_filter="arp"))["streams"] == []
    assert (await call("list_streams", file=samples["cut"]))["total"] == 3


async def test_list_streams_ipv6_and_icmp_errors(call, troubled):
    first, second = (await call("list_streams", file=troubled))["streams"]
    assert (first["client"], first["client_port"], first["server"], first["server_port"]) == (A6, 5000, B6, 8443)
    assert second["packets"] == 3 and second["client"] == "10.0.0.1" and second["application"] is None


async def test_follow_text(call, samples):
    data = await call("follow_stream", file=samples["web"], stream_index=0)
    ask, answer = data["segments"]
    assert ask["from"] == "client" and ask["text"].startswith("GET /index.html HTTP/1.1\r\n")
    assert answer["from"] == "server" and "Привет, Wireshark!" in answer["text"] and not answer["binary"]
    assert data["client"] == {"address": "192.168.1.10", "port": 40001}
    assert data["total_bytes"] == 253 and not data["has_more"] and "next_offset" not in data


async def test_follow_server_speaks_first(call, samples):
    data = await call("follow_stream", file=samples["suspicious"], stream_index=0)
    assert [s["from"] for s in data["segments"]] == ["server", "client", "server", "client", "server"]
    assert data["segments"][3]["text"] == "PASS hunter2\r\n" and data["server"]["port"] == 21


async def test_follow_binary_and_http(call, samples):
    for protocol in ("tcp", "http"):
        data = await call("follow_stream", file=samples["web"], stream_index=1, protocol=protocol)
        answer = data["segments"][1]
        assert answer["binary"] and answer["text"].startswith("HTTP/1.1 200 OK\r\n")
        assert "<32 binary bytes>" in answer["text"] and answer["bytes"] == 5201


async def test_follow_pages_give_every_byte(call, samples):
    whole = (await call("follow_stream", file=samples["web"], stream_index=0, format="raw"))["segments"]
    text, raw, offset, pages = "", "", 0, 0
    while True:
        part = await call("follow_stream", file=samples["web"], stream_index=0, offset=offset, limit=15)
        text += "".join(s["text"] for s in part["segments"])
        same = await call(
            "follow_stream", file=samples["web"], stream_index=0, offset=offset, limit=15, format="raw"
        )
        raw += "".join(s["raw"] for s in same["segments"])
        pages += 1
        if not part["has_more"]:
            break
        offset = part["next_offset"]
    assert "Привет, Wireshark!" in text and "binary bytes" not in text and pages > 15
    assert raw == "".join(s["raw"] for s in whole)


async def test_follow_hex(call, samples):
    data = await call("follow_stream", file=samples["web"], stream_index=0, format="hex", limit=20)
    first, second = data["segments"][0]["hex"].splitlines()
    assert first == "00000000  47 45 54 20 2f 69 6e 64 65 78 2e 68 74 6d 6c 20  GET /index.html "
    assert second.startswith("00000010  48 54 54 50") and second.endswith("  HTTP")


async def test_follow_offset_past_end(call, samples):
    data = await call("follow_stream", file=samples["web"], stream_index=0, offset=9999)
    assert data["segments"] == [] and not data["has_more"] and data["total_bytes"] == 253


async def test_follow_udp_keeps_datagrams(call, troubled):
    data = await call("follow_stream", file=troubled, stream_index=0, protocol="udp")
    assert [(s["from"], s["text"]) for s in data["segments"]] == [
        ("client", "Привет|a\tb\r\n"), ("client", "ещё"), ("server", "<40 binary bytes>"),
    ]  # fmt: skip


async def test_follow_marks_missing_data(call, troubled):
    data = await call("follow_stream", file=troubled, stream_index=0, limit=50_000)
    assert [s.get("missing_bytes") or s["bytes"] for s in data["segments"]] == [7000, 1000, 13000]
    assert all(s["from"] == "server" for s in data["segments"]) and data["total_bytes"] == 20_000


async def test_follow_errors(call, samples):
    with pytest.raises(ToolFailed, match="no tcp stream 99"):
        await call("follow_stream", file=samples["web"], stream_index=99)
    with pytest.raises(ToolFailed, match="no udp stream 99"):
        await call("follow_stream", file=samples["web"], stream_index=99, protocol="udp")
    with pytest.raises(ToolFailed, match="quic"):
        await call("follow_stream", file=samples["web"], stream_index=0, protocol="quic")
    with pytest.raises(ToolFailed, match="not recognised as http2.*decode_as"):
        await call("follow_stream", file=samples["web"], stream_index=0, protocol="http2")
    with pytest.raises(ToolFailed, match="substream"):
        await call("follow_stream", file=samples["web"], stream_index=0, substream=1)
    with pytest.raises(ToolFailed, match="decode-as"):
        await call("follow_stream", file=samples["web"], stream_index=0, decode_as=["bad"])


async def test_follow_without_payload_or_keys(call, samples):
    data = await call("follow_stream", file=samples["suspicious"], stream_index=1)
    assert data["segments"] == [] and "no payload" in data["note"]
    data = await call("follow_stream", file=samples["suspicious"], stream_index=121, protocol="tls")
    assert data["segments"] == [] and "keylog_file" in data["note"]


async def test_follow_larger_than_output_limit(call, tmp_path, monkeypatch):
    clock = Clock()
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 40000, 9000, [(False, b"z" * 1_400_000)])
    path = save(tmp_path, clock)
    monkeypatch.setenv("WIRESHARK_MCP_MAX_OUTPUT_MB", "1")
    config.settings.cache_clear()
    data = await call("follow_stream", file=path, stream_index=0, limit=100)
    assert data["segments"][0]["text"] == "z" * 100 and "output limit" in data["note"]


def frame(kind, flags, stream, body):
    return len(body).to_bytes(3, "big") + bytes([kind, flags]) + stream.to_bytes(4, "big") + body


async def test_follow_http2(call, tmp_path):
    def request(stream, path):
        # :method GET, :scheme http, :path as a literal
        return frame(1, 5, stream, b"\x82\x86\x04" + bytes([len(path)]) + path)

    ask = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" + frame(4, 0, 0, b"") + request(1, b"/one") + request(3, b"/two")
    reply = frame(4, 0, 0, b"") + b"".join(
        frame(1, 4, n, b"\x88") + frame(0, 1, n, body) for n, body in ((1, b"first"), (3, b"second"))
    )
    clock = Clock()
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 40000, 8765, [(True, ask), (False, reply)])
    path = save(tmp_path, clock)
    rules = {"file": path, "stream_index": 0, "protocol": "http2", "decode_as": ["tcp.port==8765,http2"]}
    data = await call("follow_stream", **rules)
    assert data["substream"] == 1 and data["substreams"] == [0, 1, 3]
    text = "".join(s["text"] for s in data["segments"])
    assert "/one" in text and "first" in text and "second" not in text
    data = await call("follow_stream", **rules, substream=3)
    assert "second" in "".join(s["text"] for s in data["segments"])
    with pytest.raises(ToolFailed, match="Visible substreams: 0, 1, 3"):
        await call("follow_stream", **rules, substream=9)


@pytest.fixture
def tls_session(tmp_path):
    """Capture and key log of a real TLS 1.2 session, made in memory with a shared key
    instead of a certificate."""
    if not hasattr(ssl.SSLContext, "set_psk_client_callback"):
        pytest.skip("needs Python 3.13")
    keys = tmp_path / "keys.log"
    ends = []
    for kind in (ssl.PROTOCOL_TLS_CLIENT, ssl.PROTOCOL_TLS_SERVER):
        context = ssl.SSLContext(kind)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.maximum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("PSK")
        if kind == ssl.PROTOCOL_TLS_CLIENT:
            context.keylog_filename = str(keys)
            context.set_psk_client_callback(lambda hint: ("me", b"0123456789abcdef"))
        else:
            context.set_psk_server_callback(lambda identity: b"0123456789abcdef")
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        ends.append((context.wrap_bio(incoming, outgoing, kind == ssl.PROTOCOL_TLS_SERVER), incoming, outgoing))
    (client, client_in, client_out), (server, server_in, server_out) = ends
    turns = []

    def step(action, out, to, from_client):
        try:
            action()
        except ssl.SSLWantReadError:
            pass
        if data := out.read():
            turns.append((from_client, data))
            to.write(data)

    for _ in range(3):
        step(client.do_handshake, client_out, server_in, True)
        step(server.do_handshake, server_out, client_in, False)
    step(lambda: client.write(b"GET /secret HTTP/1.1\r\nHost: a.test\r\n\r\n"), client_out, server_in, True)
    body = "тайна".encode()
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(body) + body
    step(lambda: server.write(reply), server_out, client_in, False)
    context = None  # closes the key log
    clock = Clock()
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 40000, 443, turns)
    return save(tmp_path, clock), str(keys)


async def test_follow_decrypted_tls(call, tls_session):
    path, keys = tls_session
    ask = {"file": path, "stream_index": 0, "protocol": "tls"}
    data = await call("follow_stream", **ask)
    assert data["segments"] == [] and "give keylog_file" in data["note"]
    data = await call("follow_stream", **ask, keylog_file=keys)
    assert [s["from"] for s in data["segments"]] == ["client", "server"]
    assert "GET /secret" in data["segments"][0]["text"] and "тайна" in data["segments"][1]["text"]


async def test_wrong_and_updated_keys(call, tls_session, tmp_path):
    path, keys = tls_session
    other = tmp_path / "other.log"
    other.write_text(f"CLIENT_RANDOM {'ab' * 32} {'cd' * 48}\n")
    for protocol in ("tls", "http"):
        data = await call(
            "follow_stream", file=path, stream_index=0, protocol=protocol, keylog_file=str(other)
        )
        assert "do not match this session" in data["note"] and "give keylog_file" not in data["note"]
    with pytest.raises(ToolFailed, match="do not match this session"):
        await call("follow_stream", file=path, stream_index=0, protocol="http2", keylog_file=str(other))
    # A key log that has grown must not be answered from the cache.
    other.write_text(open(keys).read())
    data = await call("follow_stream", file=path, stream_index=0, protocol="tls", keylog_file=str(other))
    assert "GET /secret" in data["segments"][0]["text"]


async def test_statistics_of_decrypted_tls(call, tls_session):
    path, keys = tls_session
    note = (await call("response_times", file=path))["note"]
    assert "keylog_file" in note and "embed_tls_keys" in note
    data = await call("response_times", file=path, keylog_file=keys)
    assert data["count"] == 1 and data["max_ms"] > 0
    assert '"http"' not in str(await call("protocol_hierarchy", file=path)).replace("'", '"')
    data = await call("protocol_hierarchy", file=path, keylog_file=keys)
    assert '"http"' in str(data).replace("'", '"')
    data = await call("tcp_health", file=path, display_filter="http", keylog_file=keys)
    assert data["streams"] == 1
    assert (await call("tcp_health", file=path, display_filter="http"))["streams"] == 0


async def test_tcp_health_retransmissions(call, samples):
    data = await call("tcp_health", file=samples["misc"])
    assert data["totals"]["retransmissions"] == 2 and data["retransmission_percent"] == 18.18
    assert data["handshake_ms"] == {"measured": 1, "average": 20.0, "max": 20.0}
    (worst,) = data["worst_streams"]
    assert worst["example_packets"] == [21, 22] and "sent again" in worst["verdict"]
    assert worst["client"] == "192.168.1.10:43000"


async def test_tcp_health_refused(call, samples):
    data = await call("tcp_health", file=samples["suspicious"], limit=2)
    assert data["totals"]["refused_connections"] == 120 and data["totals"]["resets"] == 120
    assert data["handshake_ms"]["measured"] == 2  # a refusal is not a handshake
    assert len(data["worst_streams"]) == 2 and data["has_more"]
    assert "refused" in data["worst_streams"][0]["verdict"]


async def test_tcp_health_troubled(call, troubled):
    data = await call("tcp_health", file=troubled)
    totals = data["totals"]
    assert totals["unreachable_connections"] == 1 and totals["unanswered_connections"] == 0
    assert totals["lost_segments"] == 1
    assert totals["zero_windows"] == 1 and totals["resets"] == 1
    verdicts = {s["stream"]: s["verdict"] for s in data["worst_streams"]}
    assert "10.0.0.254 answered host unreachable" in verdicts[1]
    assert "missing" in verdicts[0] and "zero window" in verdicts[0] and "reset from the server" in verdicts[0]


async def test_tcp_health_one_stream_and_filter(call, samples):
    data = await call("tcp_health", file=samples["web"], stream_index=0)
    assert data["verdict"].startswith("Healthy") and data["worst_streams"][0]["verdict"] == "Healthy."
    assert (await call("tcp_health", file=samples["web"]))["worst_streams"] == []
    data = await call("tcp_health", file=samples["suspicious"], display_filter="ftp")
    assert data["streams"] == 1 and data["totals"]["resets"] == 0
    data = await call("tcp_health", file=samples["web"], display_filter="arp")
    assert data["streams"] == 0 and "No TCP" in data["verdict"]
    with pytest.raises(ToolFailed, match="no tcp stream 77"):
        await call("tcp_health", file=samples["web"], stream_index=77)


def test_addresses_of_tunnel_layers():
    sep = streams.SEP
    outer, inner = streams.layers("udp", "eth:ip:udp:vxlan:eth:ipv6:udp:dns", "1.1.1.1", "2.2.2.2", "::1", "::2")
    assert (outer.source, outer.target, outer.application) == ("1.1.1.1", "2.2.2.2", "vxlan")
    assert (inner.source, inner.target, inner.application) == ("::1", "::2", "dns")
    (quoted,) = streams.layers("tcp", "eth:ip:icmp:ip:tcp", f"9.9.9.9{sep}1.1.1.1", f"1.1.1.1{sep}2.2.2.2", "", "")
    assert quoted.reporter == "9.9.9.9" and quoted.target == "2.2.2.2"


OUTER = {"src": "172.16.0.1", "dst": "172.16.0.2"}


def tunnel(clock, inner):
    outer = UDP(sport=50000, dport=4789)
    clock.add(eth() / IP(**OUTER) / outer / VXLAN(vni=5) / eth() / inner)


async def test_udp_inside_a_tunnel(call, tmp_path):
    clock = Clock()
    for i in range(4):
        there, back = ("10.0.0.5", "10.0.0.6"), ("10.0.0.6", "10.0.0.5")
        (src, dst), ports = (there, (6000, 7000)) if i % 2 == 0 else (back, (7000, 6000))
        tunnel(clock, IP(src=src, dst=dst) / UDP(sport=ports[0], dport=ports[1]) / Raw(b"msg%d" % i))
    path = save(tmp_path, clock)
    outer, inner = (await call("list_streams", file=path, protocol="udp"))["streams"]
    assert (outer["client"], outer["client_port"], outer["server"], outer["server_port"]) == (
        "172.16.0.1", 50000, "172.16.0.2", 4789,
    )  # fmt: skip
    assert outer["application"] == "vxlan" and outer["bytes_from_server"] == 0 and outer["packets"] == 4
    assert (inner["client"], inner["client_port"], inner["server_port"]) == ("10.0.0.5", 6000, 7000)
    assert inner["bytes_from_client"] == inner["bytes_from_server"] > 0

    data = await call("follow_stream", file=path, stream_index=0, protocol="udp", format="raw")
    assert data["client"] == {"address": "172.16.0.1", "port": 50000} and data["bytes_from_server"] == 0
    assert len(data["segments"]) == 4 and all(len(s["raw"]) > 40 for s in data["segments"])
    data = await call("follow_stream", file=path, stream_index=1, protocol="udp")
    assert [(s["from"], s["text"]) for s in data["segments"]] == [
        ("client", "msg0"), ("server", "msg1"), ("client", "msg2"), ("server", "msg3"),
    ]  # fmt: skip


async def test_tcp_inside_a_tunnel(call, tmp_path):
    clock, inside = Clock(), Clock()
    tcp_talk(inside, "192.168.7.1", "192.168.7.2", 41000, 80, [(True, b"GET / HTTP/1.1\r\n\r\n")])
    for pkt in inside.packets:
        tunnel(clock, pkt[IP])
    path = save(tmp_path, clock)
    (udp,) = (await call("list_streams", file=path, protocol="udp"))["streams"]
    assert (udp["client"], udp["server_port"], udp["bytes_from_server"]) == ("172.16.0.1", 4789, 0)
    assert udp["packets"] == len(inside.packets)
    (tcp,) = (await call("list_streams", file=path))["streams"]
    assert (tcp["client"], tcp["client_port"], tcp["server"]) == ("192.168.7.1", 41000, "192.168.7.2")
    assert (await call("tcp_health", file=path, stream_index=0))["worst_streams"][0]["client"] == "192.168.7.1:41000"


async def test_times_when_packets_are_out_of_order(call, tmp_path):
    clock = Clock()
    for gap in (10, -4, 8, -6):  # relative times 0, -4, 4, -2
        clock.add(eth() / IP(src="10.0.0.5", dst="10.0.0.6") / UDP(sport=6000, dport=7000) / Raw(b"x"), gap)
    path = save(tmp_path, clock)
    (row,) = (await call("list_streams", file=path, protocol="udp"))["streams"]
    assert (row["start"], row["duration"]) == (-4, 8)
    data = await call("conversations", file=path, protocol="udp")
    assert (data["conversations"][0]["start"], data["conversations"][0]["duration"]) == (-4, 8)
    data = await call("follow_stream", file=path, stream_index=0, protocol="udp")
    assert [s["time"] for s in data["segments"]] == [0, -4, 4, -2]


def middle(clock, turns, client_port, server_port):
    """A TCP conversation whose handshake was not captured."""
    whole = Clock()
    tcp_talk(whole, "10.0.0.1", "10.0.0.2", client_port, server_port, turns, close=False)
    for pkt in whole.packets[3:]:
        clock.add(pkt)


async def test_roles_without_handshake(call, tmp_path):
    clock = Clock()
    middle(clock, [(True, b"GET /mid HTTP/1.1\r\n\r\n"), (False, b"HTTP/1.1 200 OK\r\n\r\n")], 1023, 8080)
    middle(clock, [(True, b"\x01\x02\x03"), (False, b"\x04")], 1022, 9999)
    middle(clock, [(True, client_hello(b"a.test"))], 1021, 8443)
    path = save(tmp_path, clock)
    http, unknown, tls = (await call("list_streams", file=path))["streams"]
    assert (http["client_port"], http["server_port"]) == (1023, 8080) and "roles_guessed" not in http
    assert unknown["roles_guessed"] is True
    data = await call("follow_stream", file=path, stream_index=0)
    assert data["client"]["port"] == 1023 and data["segments"][0]["from"] == "client"
    assert "roles_guessed" not in data
    assert (await call("follow_stream", file=path, stream_index=1))["roles_guessed"] is True
    rules = ["tcp.port==8443,tls"]
    data = await call("follow_stream", file=path, stream_index=2, decode_as=rules)
    assert data["client"]["port"] == 1021 and "roles_guessed" not in data
    (row,) = (await call("tcp_health", file=path, stream_index=0))["worst_streams"]
    assert row["client"] == "10.0.0.1:1023" and "roles_guessed" not in row
    (row,) = (await call("tcp_health", file=path, stream_index=1))["worst_streams"]
    assert row["roles_guessed"] is True


async def test_udp_answer_seen_first(call, tmp_path):
    clock = Clock()
    clock.add(eth() / IP(src="8.8.8.8", dst="10.0.0.1") / UDP(sport=53, dport=5353 + 40000)
              / DNS(qr=1, qd=DNSQR(qname="a.test")))  # fmt: skip
    (row,) = (await call("list_streams", file=save(tmp_path, clock), protocol="udp"))["streams"]
    assert row["server"] == "8.8.8.8" and row["roles_guessed"] is True


async def test_silent_hosts_are_not_packet_loss(call, tmp_path):
    clock = Clock()
    for attempt in range(3):
        for host in range(10):
            clock.add(eth() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=3000 + host, dport=81, flags="S", seq=1),
                      0.1 + attempt)  # fmt: skip
    data = await call("tcp_health", file=save(tmp_path, clock))
    assert data["totals"]["retransmissions"] == 0 and data["retransmission_percent"] == 0
    assert data["totals"]["repeated_syns"] == 20 and data["totals"]["unanswered_connections"] == 10
    assert "loss" not in data["verdict"] and "without an answer: 10" in data["verdict"]
    assert "no answer" in data["worst_streams"][0]["verdict"]


async def test_icmpv6_answer_to_a_connection_attempt(call, tmp_path):
    clock = Clock()
    syn = IPv6(src="fd00::1", dst="fd00::9") / TCP(sport=6000, dport=81, flags="S", seq=1)
    clock.add(eth() / syn)
    clock.add(eth(MS, MC) / IPv6(src="fd00::fe", dst="fd00::1") / ICMPv6DestUnreach(code=1) / syn)
    data = await call("tcp_health", file=save(tmp_path, clock))
    assert data["totals"]["unreachable_connections"] == 1
    assert "fd00::fe answered prohibited by a firewall" in data["worst_streams"][0]["verdict"]


async def test_filled_gap_is_not_missing_data(call, tmp_path):
    clock = Clock()
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 40000, 9999, [(True, b"a" * 1400 * 4)], close=False)
    late = clock.packets.pop(4)  # second data packet, comes after the third
    clock.packets.insert(5, late)
    clock.packets[4].time, late.time = late.time, clock.packets[4].time
    data = await call("tcp_health", file=save(tmp_path, clock))
    assert data["totals"]["lost_segments"] == 1 and data["totals"]["acks_of_unseen_data"] == 0
    assert "probably filled later" in data["verdict"] and "missing" not in data["verdict"]


async def test_window_full_alone_does_not_blame_the_application(call, tmp_path):
    clock = Clock()
    v6(clock, True, "S", 100, 0, window=1000)
    v6(clock, False, "SA", 500, 101)
    v6(clock, True, "A", 101, 501, window=1000)
    v6(clock, False, "PA", 501, 101, b"x" * 1000)
    v6(clock, True, "A", 101, 1501, window=1000)
    data = await call("tcp_health", file=save(tmp_path, clock))
    assert data["totals"]["window_full"] == 1 and data["totals"]["zero_windows"] == 0
    assert "limits throughput" in data["verdict"] and "application" not in data["verdict"]
    assert "response_times" in data["hint"]


async def test_health_and_streams_give_every_page(call, samples):
    for tool, name, total in (("tcp_health", "worst_streams", 120), ("list_streams", "streams", 122)):
        seen, offset = [], 0
        while offset is not None:
            data = await call(tool, file=samples["suspicious"], offset=offset, limit=50)
            seen += [s["stream"] for s in data[name]]
            assert data["has_more"] == ("next_offset" in data)
            offset = data.get("next_offset")
        assert len(seen) == len(set(seen)) == total


async def test_answers_stay_small(call, tmp_path):
    clock = Clock()
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 40000, 9000, [(False, b"z" * 120_000)])
    for i in range(1500):
        clock.add(eth() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=7000, dport=7001) / Raw(b"%04d" % i))
    path = save(tmp_path, clock)
    for form in ("text", "raw", "hex"):
        data = await call("follow_stream", file=path, stream_index=0, format=form, limit=90_000)
        assert 40_000 < len(json.dumps(data)) < 100_000 and data["next_offset"] < 120_000
    texts, offset = "", 0
    while offset is not None:
        data = await call(
            "follow_stream", file=path, stream_index=0, protocol="udp", limit=90_000, offset=offset
        )
        assert len(json.dumps(data)) < 100_000
        texts += "".join(s["text"] for s in data["segments"])
        offset = data.get("next_offset")
    assert texts == "".join(f"{i:04d}" for i in range(1500))


def test_readable():
    assert streams.readable("Привет\r\n".encode()) == ("Привет\r\n", False)
    assert streams.readable(b"\x00\xffhello world\x80") == (
        "<2 binary bytes>hello world<1 binary bytes>", True,
    )  # fmt: skip
