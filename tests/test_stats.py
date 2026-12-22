import json
import struct

import pytest
from conftest import ToolFailed
from make_samples import Clock, tcp_talk
from scapy.all import wrpcap

from wireshark_mcp import config
from wireshark_mcp.tools import stats


def find(nodes, name):
    for node in nodes:
        if node["protocol"] == name:
            return node
        if hit := find(node.get("children", []), name):
            return hit
    return None


async def test_protocol_hierarchy(call, samples):
    data = await call("protocol_hierarchy", file=samples["web"])
    assert (data["packets"], data["bytes"]) == (37, 7707)
    tcp = find(data["protocols"], "tcp")
    assert (tcp["packets"], tcp["bytes"]) == (33, 7375)
    assert tcp["children"][0]["protocol"] == "http" and tcp["children"][0]["packets"] == 6
    assert find(data["protocols"], "dns")["packets"] == 4


async def test_protocol_hierarchy_filter(call, samples):
    data = await call("protocol_hierarchy", file=samples["web"], display_filter="tcp.port in {40001, 40003}")
    assert data["packets"] == 20
    assert await call("protocol_hierarchy", file=samples["web"], display_filter="arp") == {
        "packets": 0, "bytes": 0, "protocols": [],
    }  # fmt: skip


async def test_conversations_tcp(call, samples):
    data = await call("conversations", file=samples["web"])
    assert data["total"] == 3 and not data["has_more"]
    first = data["conversations"][0]
    assert (first["address_a"], first["port_a"]) == ("192.168.1.10", 40002)
    assert (first["address_b"], first["port_b"]) == ("93.184.216.34", 80)
    assert (first["packets"], first["bytes"]) == (13, 5955)
    assert (first["packets_a_to_b"], first["bytes_a_to_b"]) == (6, 376)
    assert (first["packets_b_to_a"], first["bytes_b_to_a"]) == (7, 5579)
    assert first["start"] == 0.16 and first["duration"] == 0.12


async def test_conversations_sort_limit_and_types(call, samples):
    data = await call("conversations", file=samples["web"], sort_by="start", limit=1)
    assert data["conversations"][0]["port_a"] == 40001 and data["total"] == 3 and data["has_more"]
    data = await call("conversations", file=samples["web"], protocol="ip")
    assert {c["address_b"] for c in data["conversations"]} == {"93.184.216.34", "8.8.8.8"}
    assert "port_a" not in data["conversations"][0]
    data = await call("conversations", file=samples["web"], protocol="eth")
    assert data["conversations"][0]["address_a"] == "02:00:00:00:00:10"
    assert (await call("conversations", file=samples["web"], protocol="ipv6"))["conversations"] == []


async def test_conversations_of_cut_file(call, samples):
    assert (await call("conversations", file=samples["cut"], protocol="eth"))["conversations"][0]["packets"] == 36


async def test_bad_filter_is_explained(call, samples):
    for tool in ("conversations", "protocol_hierarchy", "packet_lengths", "expert_info", "traffic_over_time"):
        with pytest.raises(ToolFailed, match="nosuch"):
            await call(tool, file=samples["web"], display_filter="nosuch.field")


async def test_endpoints(call, samples):
    data = await call("endpoints", file=samples["web"])
    top = data["endpoints"][0]
    assert top == {
        "address": "192.168.1.10", "packets": 37, "bytes": 7707, "packets_sent": 20,
        "bytes_sent": 1327, "packets_received": 17, "bytes_received": 6380,
    }  # fmt: skip
    data = await call("endpoints", file=samples["web"], protocol="tcp", sort_by="bytes_sent", limit=1)
    assert (data["endpoints"][0]["address"], data["endpoints"][0]["port"]) == ("93.184.216.34", 80)
    assert data["total"] == 4 and data["has_more"]


def test_tables_with_units_ipv6_and_decimal_comma():
    """Older versions round to units; the decimal sign follows the system locale."""
    line = ("fe80::1:5000               <-> 2001:db8::2:8443              2002 2548 kB         3 222 bytes"
            "    2005 2548 kB       0,000000000        20,0400")  # fmt: skip
    (row,) = stats.parse_conversations(line, True)
    assert (row["address_a"], row["port_a"]) == ("fe80::1", 5000)
    assert (row["address_b"], row["port_b"]) == ("2001:db8::2", 8443)
    assert row["bytes"] == 2_548_000 and row["bytes_a_to_b"] == 222 and row["duration"] == 20.04
    line = "2001:db8::2                8443         2005   2548 kB          2002      2548 kB              3      222 bytes   "
    (row,) = stats.parse_endpoints(line, True)
    assert row["port"] == 8443 and row["bytes_sent"] == 2_548_000 and row["bytes_received"] == 222


async def test_traffic_over_time(call, samples):
    data = await call(
        "traffic_over_time", file=samples["misc"], interval=1, filters={"icmp": "icmp", "arp": "arp"}
    )
    assert data["packets"] == 22 and data["bytes"] == 7928
    assert [i["packets"] for i in data["intervals"]] == [2, 2, 2, 2, 14]
    assert data["busiest"]["start"] == 4 and data["busiest"]["bytes"] == 7336
    assert data["intervals"][1]["filters"] == {
        "icmp": {"packets": 2, "bytes": 148}, "arp": {"packets": 0, "bytes": 0},
    }  # fmt: skip
    assert not data["has_more"]


async def test_traffic_automatic_interval_pages_and_filter(call, samples):
    data = await call("traffic_over_time", file=samples["misc"], limit=5, offset=20)
    assert data["interval"] == 0.2 and data["total_intervals"] == 24
    assert len(data["intervals"]) == 4 and not data["has_more"]
    data = await call("traffic_over_time", file=samples["misc"], limit=5)
    assert len(data["intervals"]) == 5 and data["has_more"]
    data = await call("traffic_over_time", file=samples["misc"], interval=0.5, display_filter="tcp")
    assert [i["start"] for i in data["intervals"]] == [4.0, 4.5]
    assert (await call("traffic_over_time", file=samples["misc"], display_filter="arp"))["intervals"] == []
    with pytest.raises(ToolFailed, match="empty"):
        await call("traffic_over_time", file=samples["misc"], filters={"x": " "})


async def test_output_limit_is_reported(call, tmp_path, monkeypatch):
    frame = b"\xff" * 12 + b"\x08\x06" + bytes(46)
    records = (struct.pack("<IIII", 1000 + i // 100, i % 100, 60, 60) + frame for i in range(90_000))
    path = tmp_path / "many.pcap"
    path.write_bytes(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"".join(records))
    monkeypatch.setenv("WIRESHARK_MCP_MAX_OUTPUT_MB", "1")
    config.settings.cache_clear()
    data = await call("traffic_over_time", file=str(path), limit=1)
    assert 0 < data["packets"] < 90_000 and "output limit" in data["note"]


@pytest.mark.parametrize(
    ("duration", "expected"), [(0, 1), (4.75, 0.2), (30, 1), (3600, 200), (0.0001, 0.001)]
)
def test_nice_interval(duration, expected):
    assert stats.nice_interval(duration) == expected


async def test_expert_info(call, samples):
    data = await call("expert_info", file=samples["misc"])
    assert data["counts"] == {"note": 4}
    assert {m["message"] for m in data["messages"]} == {
        "This frame is a (suspected) retransmission",
        "This frame is a (suspected) spurious retransmission",
    }
    assert all(m["count"] == 2 and m["example_packets"] == [21, 22] for m in data["messages"])
    assert data["messages"][0]["group"] == "sequence"


async def test_expert_info_severity_and_limit(call, samples):
    data = await call("expert_info", file=samples["suspicious"], min_severity="warning")
    assert data["counts"] == {"warning": 121}
    assert data["messages"][0]["message"].startswith("Connection reset") and data["messages"][0]["count"] == 120
    assert len(data["messages"][0]["example_packets"]) == 5
    data = await call("expert_info", file=samples["suspicious"], min_severity="chat", limit=2)
    assert data["total_messages"] > 100 and len(data["messages"]) == 2 and data["has_more"]
    assert (await call("expert_info", file=samples["web"], min_severity="error"))["messages"] == []


async def test_response_times(call, samples):
    data = await call("response_times", file=samples["web"], slowest=1)
    assert (data["count"], data["min_ms"], data["median_ms"], data["max_ms"]) == (3, 20, 20, 50)
    assert data["average_ms"] == 30 and data["p95_ms"] == 50
    (slow,) = data["slowest"]
    assert slow["packet"] == 23 and slow["from"] == "93.184.216.34"
    assert slow["http.request.full_uri"] == "http://example.test/files/data.bin"


async def test_response_times_other_protocols(call, samples):
    dns = await call("response_times", file=samples["web"], protocol="dns")
    assert dns["count"] == 2 and dns["max_ms"] == 20
    icmp = await call("response_times", file=samples["misc"], protocol="icmp", slowest=0)
    assert icmp["count"] == 5 and icmp["average_ms"] == 10 and icmp["slowest"] == []
    assert (await call("response_times", file=samples["web"], protocol="tcp"))["count"] > 0
    nothing = await call("response_times", file=samples["misc"], protocol="smb2")
    assert nothing["count"] == 0 and "smb2" in nothing["note"]


@pytest.mark.parametrize("protocol", stats.RESPONSE_FIELDS)
async def test_response_fields_exist(call, samples, protocol):
    await call("response_times", file=samples["misc"], protocol=protocol)


async def test_packet_lengths(call, samples):
    data = await call("packet_lengths", file=samples["misc"])
    assert (data["packets"], data["min"], data["max"], data["average"]) == (22, 54, 1454, 360.36)
    ranges = {r["range"]: r for r in data["ranges"]}
    assert ranges["40-79"]["packets"] == 15 and ranges["40-79"]["percent"] == 68.18
    assert ranges["1280-2559"]["average"] == 1454
    empty = await call("packet_lengths", file=samples["misc"], display_filter="arp")
    assert empty["packets"] == 0 and empty["max"] is None


async def test_statistics(call, samples):
    names = (await call("list_statistics"))["statistics"]
    assert {"http,tree", "dns,tree", "expert", "io,phs", "rtp,streams"} <= set(names)
    assert not any(n.startswith("follow,") for n in names)
    assert (await call("list_statistics", search="HTTP2"))["statistics"] == ["http2,tree"]
    data = await call(
        "run_statistic", file=samples["web"], statistic="http,tree", display_filter="tcp.stream in {0, 1}"
    )
    assert "Total HTTP Packets      4" in data["text"] and not data["truncated"]
    assert "SYN" in (await call("run_statistic", file=samples["web"], statistic="flow,tcp"))["text"]
    assert "37" in (await call("run_statistic", file=samples["web"], statistic="io,stat"))["text"]
    data = await call("run_statistic", file=samples["web"], statistic="plen,tree", max_chars=500)
    assert data["truncated"] and len(data["text"]) <= 500


@pytest.mark.parametrize("name", ["http,tree,tcp", "follow,tcp,raw,0", "-w", "", "proto,colinfo", "nosuch"])
async def test_unknown_statistic(call, samples, name):
    with pytest.raises(ToolFailed, match="list_statistics"):
        await call("run_statistic", file=samples["web"], statistic=name)


async def test_statistic_filter_keeps_packet_numbers_and_pairs(call, samples):
    data = await call("run_statistic", file=samples["misc"], statistic="icmp,srt", display_filter="icmp")
    assert "10.000" in data["text"]
    data = await call("run_statistic", file=samples["misc"], statistic="flow,any", display_filter="tcp")
    assert "SYN" in data["text"] and "ICMP" not in data["text"]
    data = await call("run_statistic", file=samples["misc"], statistic="io,stat", display_filter="icmp")
    assert "|     10 |" in data["text"]


@pytest.mark.parametrize("name", sorted(stats._WITHOUT_FILTER))
async def test_statistics_without_filter_refuse_one(call, samples, name):
    with pytest.raises(ToolFailed, match="takes no display filter"):
        await call("run_statistic", file=samples["web"], statistic=name, display_filter="tcp")


async def test_io_stat_refuses_commas(call, samples):
    with pytest.raises(ToolFailed, match="comma"):
        await call("run_statistic", file=samples["web"], statistic="io,stat", display_filter="tcp.port in {80, 81}")


def test_negative_start_and_unreadable_lines():
    good = "10.0.0.5:6000  <-> 10.0.0.6:7000   0 0   5 215   5 215   -4.000000000   8.0000"
    text = f"Filter:a <-> b\n{good}\n10.0.0.5:1 <-> 10.0.0.6:2   nonsense"
    rows = stats.parse_conversations(text, True)
    assert rows[0]["start"] == -4 and stats.unread_conversations(text, rows) == 1


async def test_unreadable_conversations_are_reported(call, samples, monkeypatch):
    monkeypatch.setattr(stats, "parse_conversations", lambda text, with_ports: [])
    assert "3 more conversations" in (await call("conversations", file=samples["web"]))["note"]


async def test_backslashes_are_not_doubled(call, tmp_path):
    clock = Clock()
    tcp_talk(clock, "10.0.0.1", "10.0.0.2", 40000, 80, [
        (True, b"GET /a\\b HTTP/1.1\r\nHost: x.test\r\n\r\n"),
        (False, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"),
    ])  # fmt: skip
    path = tmp_path / "slash.pcap"
    wrpcap(str(path), clock.packets)
    data = await call("response_times", file=str(path))
    assert data["slowest"][0]["http.request.full_uri"] == "http://x.test/a\\b"
    rows, _ = await stats.all_rows(path, ["http.request.uri"], "http.request")
    assert rows == [["/a\\b"]]


async def test_every_page_of_the_lists(call, samples):
    asks = [
        ("conversations", "conversations", {"file": samples["suspicious"]}, 7),
        ("endpoints", "endpoints", {"file": samples["suspicious"], "protocol": "tcp"}, 20),
        ("expert_info", "messages", {"file": samples["suspicious"], "min_severity": "chat"}, 20),
        ("traffic_over_time", "intervals", {"file": samples["misc"]}, 7),
    ]
    for tool, name, ask, limit in asks:
        whole = (await call(tool, **ask))[name]
        seen, offset = [], 0
        while offset is not None and len(seen) < len(whole):
            data = await call(tool, **ask, offset=offset, limit=limit)
            assert data["offset"] == offset and data["has_more"] == ("next_offset" in data)
            seen += data[name]
            offset = data.get("next_offset")
        assert len(whole) > limit and seen[: len(whole)] == whole


async def test_ipv4_is_ip(call, samples):
    for tool in ("conversations", "endpoints"):
        four = await call(tool, file=samples["web"], protocol="ipv4")
        same = await call(tool, file=samples["web"], protocol="ip")
        assert four[tool] == same[tool] and four["total"] > 0


async def test_many_filters_keep_the_answer_small(call, samples):
    names = {f"filter{i}": "tcp" for i in range(8)}
    data = await call("traffic_over_time", file=samples["misc"], interval=0.001, filters=names, limit=1000)
    assert len(json.dumps(data)) < 100_000 and data["next_offset"] == len(data["intervals"])
