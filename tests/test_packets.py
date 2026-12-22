import base64
import json
from dataclasses import replace

import pytest
from conftest import ToolFailed
from make_samples import Clock, tcp_talk
from mcp.client import Client
from scapy.all import IP, UDP, Ether, IPv6, Raw, rdpcap, wrpcap

from wireshark_mcp import config, runner
from wireshark_mcp.server import create_server


def numbers(answer):
    return [p["number"] for p in answer["packets"]]


@pytest.fixture(scope="module")
def odd(tmp_path_factory):
    """Texts in several encodings, IPv6, a tunnel, special characters, an empty frame."""
    clock = Clock()

    def udp(data, ip=None):
        clock.add(Ether() / (ip or IP(src="10.0.0.1", dst="10.0.0.2")) / UDP(sport=5, dport=6) / Raw(data))

    udp("Привет, Ёлка".encode())                                              # 1
    udp("ПРИВЕТ".encode("utf-16-le"), IPv6(src="fe80::1", dst="ff02::1"))     # 2
    udp("привет".encode("cp1251"))                                            # 3
    udp(b'a"b\\c.d\x00e', IP(src="10.0.0.1", dst="10.0.0.2") / IP(src="1.1.1.1", dst="2.2.2.2"))  # 4
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 1000, 80, [
        (True, b"GET /a\tb\\c|d HTTP/1.1\r\nHost: x\r\n\r\n")])               # request is 8
    path = tmp_path_factory.mktemp("пакеты") / "odd.pcap"
    wrpcap(str(path), clock.packets)
    return str(path)


# ---------------------------------------------------------------- list_packets


async def test_list_packets(call, samples):
    answer = await call("list_packets", file=samples["web"], limit=3)
    assert answer["packets"][1] == {
        "number": 2, "time": 0.02, "source": "8.8.8.8", "destination": "192.168.1.10",
        "protocol": "DNS", "length": 100,
        "info": "Standard query response 0x0001 A example.test A 93.184.216.34",
    }
    assert answer["has_more"] and answer["next_offset"] == 3


async def test_list_packets_filter_columns_paging(call, samples):
    answer = await call("list_packets", file=samples["web"], display_filter="http.request",
                        offset=1, limit=1, columns=["http.request.uri", "ip.addr", "dns.qry.name"])
    packet = answer["packets"][0]
    assert packet["number"] == 18 and packet["http.request.uri"] == "/files/data.bin"
    assert packet["ip.addr"] == ["192.168.1.10", "93.184.216.34"] and packet["dns.qry.name"] is None
    assert answer["has_more"] and answer["next_offset"] == 2
    answer = await call("list_packets", file=samples["web"], offset=1000)
    assert answer["packets"] == [] and not answer["has_more"]


async def test_list_packets_decode_as(call, samples):
    answer = await call("list_packets", file=samples["web"], display_filter="ftp",
                        decode_as=["tcp.port==80,ftp"])
    assert 8 in numbers(answer)
    assert not (await call("list_packets", file=samples["web"], display_filter="ftp"))["packets"]


async def test_list_packets_of_cut_file(call, samples):
    assert len((await call("list_packets", file=samples["cut"]))["packets"]) == 36
    answer = await call("list_packets", file=samples["cut"], display_filter="arp")
    assert answer["packets"] == [] and not answer["has_more"]


async def test_list_packets_ipv6(call, odd):
    packet = (await call("list_packets", file=odd, display_filter="ipv6"))["packets"][0]
    assert packet["source"] == "fe80::1" and packet["destination"] == "ff02::1"


async def test_list_packets_errors(call, samples):
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("list_packets", file=samples["web"], display_filter="nosuch.field")
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("list_packets", file=samples["web"], columns=["nosuch.field"])
    with pytest.raises(ToolFailed, match="not a field name"):
        await call("list_packets", file=samples["web"], columns=["-w"])


async def test_large_page_ends_early(call, samples, monkeypatch):
    from wireshark_mcp.tools import packets

    monkeypatch.setattr(packets, "MAX_PAGE", 600)
    seen, offset = [], 0
    while True:
        answer = await call("list_packets", file=samples["web"], offset=offset)
        seen += numbers(answer)
        if not answer["has_more"]:
            break
        offset = answer["next_offset"]
        assert len(answer["packets"]) < 10
    assert seen == list(range(1, 38))


@pytest.fixture(scope="module")
def long(tmp_path_factory):
    """600 packets with 1300 bytes of data each."""
    path = tmp_path_factory.mktemp("long") / "long.pcap"
    packet = Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / UDP(sport=5, dport=6)
    wrpcap(str(path), [packet / Raw(i.to_bytes(2, "big") * 650) for i in range(600)])
    return str(path)


async def test_answers_stay_below_100k(call, long):
    many = {"fields": ["udp.payload", "frame.number"], "limit": 500}
    for name, key, arguments in (
        ("list_packets", "packets", {"limit": 500, "columns": ["udp.payload"]}),
        ("list_packets", "packets", {"limit": 500, "columns": ["ip.id", "ip.addr", "udp.port",
                                                              "eth.addr", "frame.time_utc"]}),
        ("extract_fields", "rows", many),
        ("extract_fields", "rows", many | {"unique": True}),
    ):
        answer = await call(name, file=long, **arguments)
        assert 60_000 < len(json.dumps(answer)) < 100_000
        assert answer["has_more"] and answer["next_offset"] == len(answer[key])
        following = await call(name, file=long, **arguments | {"offset": answer["next_offset"]})
        assert following[key][0] not in answer[key]


# ---------------------------------------------------------------- get_packet


async def test_get_packet_tree(call, samples):
    answer = await call("get_packet", file=samples["web"], packet_number=8)
    assert answer["text"].startswith("Frame 8:") and "Host: example.test" in answer["text"]
    assert not answer["truncated"]
    answer = await call("get_packet", file=samples["web"], packet_number=8, layers=["HTTP"])
    assert "Host: example.test" in answer["text"] and "Window:" not in answer["text"]
    answer = await call("get_packet", file=samples["web"], packet_number=8, max_chars=500)
    assert answer["truncated"] and len(answer["text"]) <= 500


async def test_get_packet_json(call, samples):
    answer = await call("get_packet", file=samples["web"], packet_number=8, detail="json")
    assert answer["layers"]["frame"]["frame.number"] == "8" and not answer["truncated"]
    answer = await call("get_packet", file=samples["web"], packet_number=8, detail="json",
                        layers=["http", "ip"])
    assert set(answer["layers"]) == {"http", "ip"}
    assert answer["layers"]["http"]["http.host"] == "example.test"
    answer = await call("get_packet", file=samples["web"], packet_number=8, detail="json",
                        max_chars=1500)
    assert answer["truncated"] and answer["left_out_layers"]


async def test_get_packet_layers(call, samples, odd):
    answer = await call("get_packet", file=samples["web"], packet_number=10, detail="layers")
    names = [x["name"] for x in answer["layers"]]
    assert names == ["frame", "eth", "ip", "tcp", "http", "data-text-lines"]
    assert answer["layers"][2] == {
        "name": "ip", "offset": 14, "size": 20,
        "summary": "Internet Protocol Version 4, Src: 93.184.216.34, Dst: 192.168.1.10",
    }
    answer = await call("get_packet", file=odd, packet_number=4, detail="layers", layers=["ip"])
    assert len(answer["layers"]) == 2
    answer = await call("get_packet", file=odd, packet_number=4, detail="json", layers=["ip"])
    assert [x["ip.src"] for x in answer["layers"]["ip"]] == ["10.0.0.1", "1.1.1.1"]


@pytest.mark.parametrize("detail", ["tree", "json", "layers"])
async def test_get_packet_errors(call, samples, detail):
    with pytest.raises(ToolFailed, match="no packet 38: the file has 37 packets"):
        await call("get_packet", file=samples["web"], packet_number=38, detail=detail)
    with pytest.raises(ToolFailed, match="no packet 37: the file has 36 packets"):
        await call("get_packet", file=samples["cut"], packet_number=37, detail=detail)
    for layer in ("dns", "nosuch"):
        with pytest.raises(ToolFailed, match=f"no layer {layer}.*eth, ip, tcp, http"):
            await call("get_packet", file=samples["web"], packet_number=8, detail=detail,
                       layers=[layer])
    with pytest.raises(ToolFailed, match="not a protocol name"):
        await call("get_packet", file=samples["web"], packet_number=8, detail=detail,
                   layers=["-w x"])


# ---------------------------------------------------------------- get_packet_bytes


async def test_get_packet_bytes(call, samples):
    raw = bytes(rdpcap(samples["web"])[9])
    answer = await call("get_packet_bytes", file=samples["web"], packet_number=10, format="hex")
    assert answer["data"] == raw.hex() and answer["captured_bytes"] == len(raw)
    assert not answer["truncated"]
    answer = await call("get_packet_bytes", file=samples["web"], packet_number=10,
                        format="base64", offset=5, max_bytes=20)
    assert base64.b64decode(answer["data"]) == raw[5:25] and answer["truncated"]
    answer = await call("get_packet_bytes", file=samples["web"], packet_number=1, offset=16,
                        max_bytes=18)
    first, second = answer["data"].split("\n")
    raw = bytes(rdpcap(samples["web"])[0])
    assert first.startswith("0010  " + raw[16:32].hex(" ")) and second.startswith("0020  ")
    answer = await call("get_packet_bytes", file=samples["web"], packet_number=1, offset=9999)
    assert answer["data"] == "" and not answer["truncated"]
    with pytest.raises(ToolFailed, match="no packet 99"):
        await call("get_packet_bytes", file=samples["web"], packet_number=99)


# ---------------------------------------------------------------- extract_fields


async def test_extract_fields(call, samples):
    answer = await call("extract_fields", file=samples["web"], fields=["http.host", "http.user_agent"])
    assert [r["packet"] for r in answer["rows"]] == [8, 18, 31]
    assert answer["rows"][0] == {
        "packet": 8, "http.host": "example.test", "http.user_agent": "curl/8.0"}
    assert answer["rows"][1]["http.user_agent"] is None
    answer = await call("extract_fields", file=samples["web"], fields=["dns.qry.name"],
                        display_filter="dns.flags.rcode == 3 || arp")
    assert [r["dns.qry.name"] for r in answer["rows"]] == ["missing.example.test"]


async def test_extract_fields_special_characters(call, odd):
    answer = await call("extract_fields", file=odd, fields=["http.request.uri", "ip.src"],
                        display_filter="http || ip.src == 1.1.1.1")
    assert answer["rows"][0]["ip.src"] == ["10.0.0.1", "1.1.1.1"]
    assert answer["rows"][1]["http.request.uri"] == "/a\tb\\c|d"


async def test_extract_fields_unique(call, samples):
    answer = await call("extract_fields", file=samples["web"], fields=["ip.addr"], unique=True)
    counts = {r["ip.addr"]: r["count"] for r in answer["rows"]}
    assert counts == {"192.168.1.10": 37, "93.184.216.34": 33, "8.8.8.8": 4}
    assert answer["rows"][0]["count"] == 37 and answer["distinct"] == 3 and answer["packets"] == 37
    answer = await call("extract_fields", file=samples["web"], fields=["ip.src", "ip.proto"],
                        unique=True, limit=1, offset=1)
    assert answer["distinct"] == 4 and len(answer["rows"]) == 1 and answer["has_more"]


async def test_unique_reads_past_output_limit(call, samples, monkeypatch):
    small = replace(config.Settings(), max_output_bytes=400)
    monkeypatch.setattr(runner, "settings", lambda: small)
    answer = await call("extract_fields", file=samples["suspicious"], fields=["ip.src"], unique=True)
    counts = {r["ip.src"]: r["count"] for r in answer["rows"]}
    packets = [p for p in rdpcap(samples["suspicious"]) if IP in p]
    assert answer["packets"] == len(packets)
    assert counts["192.168.1.66"] == 120
    assert counts["8.8.8.8"] == 40
    answer = await call("count_packets", file=samples["suspicious"], filters=["ip", "tcp || arp"])
    assert answer["counts"][0]["packets"] == len(packets)
    assert answer["counts"][1]["packets"] == len(rdpcap(samples["suspicious"])) - 80


async def test_extract_fields_errors(call, samples):
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("extract_fields", file=samples["web"], fields=["nosuch.field"])
    for bad in ("ip.src || dns", "", "-T"):
        with pytest.raises(ToolFailed, match="not a field name"):
            await call("extract_fields", file=samples["web"], fields=[bad])
    assert (await call("extract_fields", file=samples["cut"], fields=["arp"]))["rows"] == []
    answer = await call("extract_fields", file=samples["cut"], fields=["arp"], unique=True)
    assert answer["rows"] == [] and answer["packets"] == 0


@pytest.mark.parametrize("name, arguments", [
    ("extract_fields", {"fields": ["nosuch.field"]}),
    ("extract_fields", {"fields": ["nosuch.field"], "unique": True}),
    ("list_packets", {"columns": ["nosuch.field"]}),
    ("list_packets", {"display_filter": "nosuch.field == 1"}),
])
async def test_unknown_field_points_to_search_fields(call, samples, name, arguments):
    with pytest.raises(ToolFailed, match=r"(?s)nosuch\.field.*search_fields"):
        await call(name, file=samples["web"], **arguments)


@pytest.mark.parametrize("rule", ["tcp.port==80,nosuch", "nosuch.port==80,http", "tcp.port==80,arp"])
@pytest.mark.parametrize("name, arguments", [
    ("list_packets", {}), ("get_packet", {"packet_number": 1}), ("count_packets", {"filters": ["ip"]}),
])
async def test_wrong_decode_as_is_explained_shortly(call, samples, name, arguments, rule):
    with pytest.raises(ToolFailed, match="nosuch|arp") as failed:
        await call(name, file=samples["web"], decode_as=[rule], **arguments)
    assert "list_decode_as" in str(failed.value) and len(str(failed.value)) < 300


# ---------------------------------------------------------------- fields asked for twice


async def test_list_packets_with_its_own_fields_as_columns(call, samples):
    plain = (await call("list_packets", file=samples["web"], limit=5))["packets"]
    same = {
        "frame.number": "number", "frame.time_relative": "time", "frame.len": "length",
        "_ws.col.def_src": "source", "_ws.col.def_dst": "destination",
        "_ws.col.protocol": "protocol", "_ws.col.info": "info",
        "_ws.col.Protocol": "protocol", "_ws.col.Info": "info", "_ws.col.Source": "source",
    }
    for columns in (*([name] for name in same), [*same, *same]):
        answer = await call("list_packets", file=samples["web"], limit=5, columns=columns)
        for packet, expected in zip(answer["packets"], plain, strict=True):
            assert {key: packet[key] for key in expected} == expected
            for name in columns:
                value = packet[name]
                assert (value if isinstance(expected[same[name]], str) else float(value)) == \
                    expected[same[name]]


@pytest.mark.parametrize("fields", [
    ["frame.number"],
    ["udp.dstport", "frame.number"],
    ["frame.number", "udp.dstport", "frame.number", " udp.dstport "],
])
async def test_extract_fields_named_twice(call, samples, fields):
    expected = {"frame.number": "3", "udp.dstport": "53"}
    expected = {name.strip(): expected[name.strip()] for name in fields}
    arguments = {"file": samples["web"], "fields": fields, "display_filter": "frame.number == 3"}
    assert (await call("extract_fields", **arguments))["rows"] == [{"packet": 3, **expected}]
    answer = await call("extract_fields", **arguments, unique=True)
    assert answer["rows"] == [{"count": 1, **expected}] and answer["distinct"] == 1


@pytest.mark.parametrize("unique", [False, True])
async def test_extract_fields_by_old_and_new_name(call, samples, unique):
    for sample, fields in (
        ("misc", ["bootp.type", "dhcp.type"]),
        ("suspicious", ["tls.record.version", "ssl.record.version"]),
        ("web", ["_ws.col.Info", "_ws.col.info"]),
    ):
        answer = await call("extract_fields", file=samples[sample], fields=fields, unique=unique)
        assert answer["rows"]
        assert all(row[fields[0]] and row[fields[0]] == row[fields[1]] for row in answer["rows"])


async def test_other_tools_with_repeated_names(call, samples):
    answer = await call("find_in_packets", file=samples["web"], search="get /", scope="info",
                        display_filter="frame.number == 8 && _ws.col.info && frame.len > 0")
    assert numbers(answer) == [8] and answer["packets"][0]["length"] == 163
    assert answer["packets"][0]["info"].startswith("GET /index.html")
    for detail in ("tree", "json", "layers"):
        once = await call("get_packet", file=samples["web"], packet_number=8, detail=detail,
                          layers=["frame", "http"])
        assert once == await call("get_packet", file=samples["web"], packet_number=8, detail=detail,
                                  layers=["frame", "http", "HTTP", "frame"])
    answer = await call("count_packets", file=samples["web"], filters=["dns", "dns"])
    assert [c["packets"] for c in answer["counts"]] == [4]


# ---------------------------------------------------------------- count_packets


async def test_count_packets(call, samples):
    answer = await call("count_packets", file=samples["web"], filters={
        "dns": "dns", "ports": "tcp.port in {40001, 40002}", "all": "", "none": "arp", "bad": "dns =="})
    counts = {c["name"]: c.get("packets") for c in answer["counts"]}
    assert counts == {"dns": 4, "ports": 23, "all": 37, "none": 0, "bad": None}
    assert answer["counts"][4]["error"] and answer["total_packets"] == 37
    answer = await call("count_packets", file=samples["cut"], filters=["arp", "tcp"])
    assert [c["packets"] for c in answer["counts"]] == [0, 32]
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("count_packets", file=samples["web"], filters=["nosuch.field"])


async def test_count_packets_limits_are_in_the_schema(call, samples):
    async with Client(create_server()) as client:
        tools = {tool.name: tool for tool in (await client.list_tools()).tools}
    schema = tools["count_packets"].input_schema["properties"]["filters"]
    limits = {branch["type"]: branch for branch in schema["anyOf"]}
    assert (limits["object"]["minProperties"], limits["object"]["maxProperties"]) == (1, 50)
    assert (limits["array"]["minItems"], limits["array"]["maxItems"]) == (1, 50)
    assert not {"minLength", "maxLength"} & set(schema) and schema["description"]
    for filters in ({}, [], ["ip"] * 51):
        with pytest.raises(ToolFailed, match="at (least|most)"):
            await call("count_packets", file=samples["web"], filters=filters)


# ---------------------------------------------------------------- find_in_packets


@pytest.mark.parametrize("arguments, expected", [
    ({"search": "example.test", "scope": "info"}, [1, 2, 3, 4]),
    ({"search": "Привет"}, [10]),
    ({"search": "ПРИВЕТ, wireshark"}, [10]),
    ({"search": "ПРИВЕТ", "case_sensitive": True}, []),
    ({"search": "привет", "scope": "http_body"}, [10]),
    ({"search": "get /"}, [8, 18, 31]),
    ({"search": "get /", "case_sensitive": True}, []),
    ({"search": "GET /", "case_sensitive": True, "scope": "payload"}, [8, 18, 31]),
    ({"search": "get /nope", "scope": "info"}, [31]),
    ({"search": "0x47 45:54-20,2f", "kind": "hex"}, [8, 18, 31]),
    ({"search": r"GET /\w+\.html", "kind": "regex"}, [8]),
    ({"search": r"get /\w+\.html", "kind": "regex", "case_sensitive": True}, []),
    ({"search": "п(р|х)ив.+wire", "kind": "regex"}, [10]),
    ({"search": "п(р|х)ив.+Wire", "kind": "regex", "case_sensitive": True}, []),
    ({"search": "GET", "display_filter": "tcp.port == 40002 || arp"}, [18]),
])
async def test_find(call, samples, arguments, expected):
    assert numbers(await call("find_in_packets", file=samples["web"], **arguments)) == expected


@pytest.mark.parametrize("arguments, expected", [
    ({"search": "ёлка"}, [1]),
    ({"search": "привет", "encoding": "utf-16-le"}, [2]),
    ({"search": "ПРИВЕТ", "encoding": "cp1251"}, [3]),
    ({"search": 'A"B\\c.D'}, [4]),
    ({"search": 'a"b\\c.d', "case_sensitive": True}, [4]),
    ({"search": 'a"b\\cxd'}, []),
    ({"search": r'a"b\\c\.d\x00E', "kind": "regex"}, [4]),
    ({"search": "00 65", "kind": "hex", "scope": "payload"}, [4]),
    ({"search": '" || frame || "'}, []),
])
async def test_find_special_characters(call, odd, arguments, expected):
    assert numbers(await call("find_in_packets", file=odd, **arguments)) == expected


async def test_find_filter_can_be_reused_and_paged(call, samples):
    answer = await call("find_in_packets", file=samples["web"], search="get /", limit=2)
    assert numbers(answer) == [8, 18] and answer["next_offset"] == 2
    assert answer["display_filter"].startswith('(frame matches "get')
    again = await call("list_packets", file=samples["web"], display_filter=answer["display_filter"])
    assert numbers(again) == [8, 18, 31]


async def test_find_errors(call, samples):
    for arguments, message in (
        ({"search": "xyz", "kind": "hex"}, "not hex"),
        ({"search": "(", "kind": "regex"}, "parenthesis"),
        ({"search": "[а-я]", "kind": "regex"}, "alternatives"),
        ({"search": "漢", "encoding": "cp1251"}, "cannot be written"),
    ):
        with pytest.raises(ToolFailed, match=message):
            await call("find_in_packets", file=samples["web"], **arguments)
