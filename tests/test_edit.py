import asyncio
import gzip
import hashlib
import os
from pathlib import Path

import pytest
from conftest import ToolFailed
from make_samples import C, S, Clock, tcp_talk
from scapy.all import ICMP, IP, TCP, UDP, Ether, Raw, fragment, wrpcap

from wireshark_mcp import common, config, runner
from wireshark_mcp.tools import edit


def digest(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


async def column(file, field, display_filter=""):
    rows, _ = await common.field_rows(file, [field], display_filter, limit=1000)
    return [r[field] for r in rows]


@pytest.fixture(autouse=True)
def inputs_unchanged(samples):
    before = {k: digest(v) for k, v in samples.items()}
    yield
    assert {k: digest(v) for k, v in samples.items()} == before


def no_leftovers(folder):
    return not [p for p in Path(folder).rglob("*") if p.name.startswith(".")]


async def test_filter(call, samples, work_dir):
    made = await call("filter_capture", file=samples["web"], display_filter="dns")
    assert made["packets"] == 4 and Path(made["output"]).parent == work_dir
    assert set(await column(made["output"], "udp.dstport")) == {"53", "50001", "50002"}
    assert no_leftovers(work_dir)


# --- messages that were split over several packets ---

A, B = "10.0.0.1", "10.0.0.2"


def save(path, packets):
    """Write scapy packets, 10 ms apart."""
    for i, packet in enumerate(packets):
        packet.time = 1_700_000_000 + i / 100
    wrpcap(str(path), packets)
    return str(path)


def segments(data, size, sport=80, dport=40000):
    """``data`` as TCP segments from the server."""
    return [
        Ether() / IP(src=B, dst=A) / TCP(sport=sport, dport=dport, seq=1 + i, ack=1, flags="PA")
        / Raw(data[i:i + size])
        for i in range(0, len(data), size)
    ]


BODY = b"0123456789" * 500
RESPONSE = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n" % len(BODY) + BODY


async def test_filter_keeps_tcp_segments_of_a_message(call, tmp_path):
    noise = Ether() / IP(src=A, dst=B) / UDP(sport=1, dport=2) / Raw(b"noise")
    parts = segments(RESPONSE, 1000)
    source = save(tmp_path / "in.pcap", [p for part in parts for p in (noise.copy(), part)])
    made = await call("filter_capture", file=source, display_filter="http")
    assert (made["matched_packets"], made["added_for_reassembly"]) == (1, len(parts) - 1)
    assert made["packets"] == len(parts)
    assert await column(made["output"], "http.content_length", "http") == [str(len(BODY))]
    assert await column(made["output"], "udp.port") == [""] * len(parts)
    exact = await call("filter_capture", file=source, display_filter="http", keep_reassembly=False)
    assert (exact["packets"], exact["added_for_reassembly"]) == (1, 0)


async def test_filter_keeps_ip_fragments(call, tmp_path):
    big = Ether() / IP(src=A, dst=B, id=7) / UDP(sport=5000, dport=5001) / Raw(BODY)
    other = Ether() / IP(src=A, dst=B, id=8) / ICMP()
    parts = fragment(big, fragsize=1000)
    source = save(tmp_path / "in.pcap", [other, *parts, other.copy()])
    made = await call("filter_capture", file=source, display_filter="udp")
    assert made["matched_packets"] == 1 and made["packets"] == len(parts) > 4
    assert await column(made["output"], "udp.length", "udp") == [str(len(BODY) + 8)]


async def test_filter_keeps_fragments_of_segments(call, tmp_path):
    first, *rest = segments(RESPONSE, 2600)
    first[IP].id = 9
    source = save(tmp_path / "in.pcap", [*fragment(first, fragsize=1000), *rest])
    made = await call("filter_capture", file=source, display_filter="http")
    assert made["matched_packets"] == 1 and made["packets"] == 3 + len(rest)
    assert await column(made["output"], "http.content_length", "http") == [str(len(BODY))]


async def test_filter_with_very_many_ranges(call, tmp_path, monkeypatch):
    # Two connections in turn, so no two wanted packets are neighbours.
    wanted = segments(b"HTTP/1.1 200 OK\r\nContent-Length: 1300\r\n\r\n" + b"x" * 1300, 1)
    other = segments(b"y" * len(wanted), 1, sport=9999, dport=9998)
    source = save(tmp_path / "in.pcap", [p for pair in zip(wanted, other) for p in pair])
    assert len(wanted) > 2 * edit.MAX_RANGES
    target = tmp_path / "out" / "a.pcap"
    made = await call("filter_capture", file=source, display_filter="http", output_path=str(target))
    assert made["packets"] == len(wanted) and made["matched_packets"] == 1
    rows, _ = await common.field_rows(target, ["tcp.srcport"], limit=5000)
    assert len(rows) == len(wanted) and {r["tcp.srcport"] for r in rows} == {"80"}
    assert await column(target, "http.content_length", "http") == ["1300"]
    assert [p.name for p in target.parent.iterdir()] == ["a.pcap"]
    monkeypatch.setattr(edit, "MAX_BATCHES", 1)
    made = await call("filter_capture", file=source, display_filter="http")
    assert made["packets"] == 1 and "narrower filter" in made["note"]


async def test_filter_nothing_matches(call, samples):
    made = await call("filter_capture", file=samples["web"], display_filter="sip")
    assert made["packets"] == 0 and "no packets" in made["note"]


async def test_filter_errors_leave_target_alone(call, samples, tmp_path):
    target = tmp_path / "keep.pcapng"
    target.write_bytes(b"precious")
    with pytest.raises(ToolFailed, match="already exists"):
        await call("filter_capture", file=samples["web"], display_filter="dns",
                   output_path=str(target))
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("filter_capture", file=samples["web"], display_filter="nosuch.x",
                   output_path=str(target), overwrite=True)
    assert target.read_bytes() == b"precious" and no_leftovers(tmp_path)
    with pytest.raises(ToolFailed, match="empty"):
        await call("filter_capture", file=samples["web"], display_filter=" ")
    await call("filter_capture", file=samples["web"], display_filter="dns",
               output_path=str(target), overwrite=True)
    assert len(await column(target, "frame.number")) == 4


async def test_never_onto_the_input(call, samples):
    for tool, more in [("filter_capture", {"display_filter": "dns"}),
                       ("convert_capture", {"format": "pcap"}), ("shift_time", {"seconds": 1})]:
        with pytest.raises(ToolFailed, match="differ"):
            await call(tool, file=samples["web"], output_path=samples["web"], overwrite=True, **more)
    with pytest.raises(ToolFailed, match="differ"):
        await call("merge_captures", files=[samples["web"], samples["misc"]],
                   output_path=samples["misc"], overwrite=True)


async def test_cut_input_is_kept_and_noted(call, samples):
    for tool, more in [("filter_capture", {"display_filter": "frame"}),
                       ("convert_capture", {"format": "pcapng"})]:
        made = await call(tool, file=samples["cut"], **more)
        assert made["packets"] == 36 and "middle of a packet" in made["note"]


async def test_slice(call, samples):
    ports = await column(samples["web"], "frame.time_epoch")
    made = await call("slice_capture", file=samples["web"], first_packet=5, last_packet=9)
    assert await column(made["output"], "frame.time_epoch") == ports[4:9]
    made = await call("slice_capture", file=samples["web"], first_packet=30)
    assert made["packets"] == 8
    made = await call("slice_capture", file=samples["web"], last_packet=3)
    assert made["packets"] == 3
    made = await call("slice_capture", file=samples["web"], first_packet=500)
    assert made["packets"] == 0 and made["note"]
    made = await call("slice_capture", file=samples["web"], snaplen=40)
    assert made["packets"] == 37 and set(await column(made["output"], "frame.cap_len")) == {"40"}
    for start, end in [("1700000000.05", "1700000000.1"),
                       ("2023-11-14T22:13:20.05Z", "2023-11-14 22:13:20.1Z")]:
        made = await call("slice_capture", file=samples["web"], start_time=start, end_time=end)
        assert made["packets"] == 4


@pytest.mark.parametrize("arguments, text", [
    ({}, "Give first_packet"),
    ({"first_packet": 1, "start_time": "1700000000"}, "not both"),
    ({"first_packet": 5, "last_packet": 2}, "smaller"),
    ({"start_time": "yesterday"}, "Bad time"),
    ({"start_time": "-r"}, "Bad time"),
    ({"start_time": "-5"}, "Bad time"),
])
async def test_slice_errors(call, samples, arguments, text):
    with pytest.raises(ToolFailed, match=text):
        await call("slice_capture", file=samples["web"], **arguments)


async def test_slice_by_seconds_from_the_first_packet(call, samples):
    # Pings about once a second; the first packet has relative time 0.
    relative = [float(t) for t in await column(samples["misc"], "frame.time_relative")]
    for start, end in [("1", "3"), ("+1", "+3"), ("1.5", "4.25")]:
        made = await call("slice_capture", file=samples["misc"], start_time=start, end_time=end)
        expected = [t for t in relative if float(start) <= t < float(end)]
        assert made["packets"] == len(expected) > 0
    made = await call("slice_capture", file=samples["misc"], start_time="1", end_time="1700000003")
    assert made["packets"] == len([t for t in relative if 1 <= t < 2])


async def test_empty_slice_tells_the_range(call, samples):
    made = await call("slice_capture", file=samples["web"], start_time="500", end_time="600")
    assert made["packets"] == 0
    assert "37 packets" in made["note"] and "0.380000 seconds" in made["note"]
    assert "from 1700000000.01" in made["note"]


async def test_merge(call, samples, tmp_path):
    files = [samples["misc"], samples["web"]]
    made = await call("merge_captures", files=files)
    assert made["packets"] == 22 + 37 and made["merged_files"] == 2
    times = [float(t) for t in await column(made["output"], "frame.time_epoch")]
    assert times == sorted(times)
    made = await call("merge_captures", files=files, append=True,
                      output_path=str(tmp_path / "a.pcap.gz"))
    assert made["packets"] == 59 and Path(made["output"]).read_bytes()[:2] == b"\x1f\x8b"
    first = await column(samples["misc"], "frame.time_epoch")
    assert (await column(made["output"], "frame.time_epoch"))[:22] == first


async def test_merge_sorts_unsorted_input(call, samples, tmp_path):
    packets = []
    for second in (5, 1, 4, 2):
        packet = Ether() / IP(src=A, dst=B) / UDP(sport=second, dport=9)
        packet.time = 1_700_000_000 + second
        packets.append(packet)
    source = str(tmp_path / "unsorted.pcap")
    wrpcap(source, packets)
    before = digest(source)
    for name in ("a.pcapng", "a.pcap.gz"):
        made = await call("merge_captures", files=[source, samples["web"]],
                          output_path=str(tmp_path / "out" / name))
        times = [float(t) for t in await column(made["output"], "frame.time_epoch")]
        assert len(times) == made["packets"] == 41 and times == sorted(times)
    made = await call("merge_captures", files=[source, source], append=True)
    assert await column(made["output"], "udp.srcport") == ["5", "1", "4", "2"] * 2
    assert digest(source) == before and no_leftovers(tmp_path)


async def test_split(call, samples, tmp_path):
    folder = tmp_path / "parts"
    made = await call("split_capture", file=samples["web"], packets_per_file=20,
                      output_folder=str(folder))
    assert [f["packets"] for f in made["files"]] == [20, 17] and "note" not in made
    assert len(list(folder.iterdir())) == made["file_count"] == 2
    with pytest.raises(ToolFailed, match="already holds"):
        await call("split_capture", file=samples["web"], packets_per_file=20,
                   output_folder=str(folder))
    made = await call("split_capture", file=samples["web"], packets_per_file=20,
                      output_folder=str(folder), overwrite=True)
    assert made["file_count"] == 2 and no_leftovers(folder)
    made = await call("split_capture", file=samples["web"], seconds_per_file=0.2)
    assert sum(f["packets"] for f in made["files"]) == 37 and made["file_count"] == 2


async def test_split_lists_only_the_first_files(call, samples, monkeypatch):
    monkeypatch.setattr(edit, "MAX_LISTED", 3)
    made = await call("split_capture", file=samples["web"], packets_per_file=5)
    assert made["file_count"] == 8 and len(made["files"]) == 3
    assert "has_more" not in made and "first 3 files" in made["note"]


async def test_split_errors(call, samples):
    with pytest.raises(ToolFailed, match="exactly one"):
        await call("split_capture", file=samples["web"])
    with pytest.raises(ToolFailed, match="larger parts"):
        await call("split_capture", file=samples["web"], seconds_per_file=0.000001)


async def test_remove_duplicates(call, samples):
    double = await call("merge_captures", files=[samples["web"], samples["web"]])
    made = await call("remove_duplicates", file=double["output"])
    assert (made["packets_before"], made["removed"], made["packets"]) == (74, 37, 37)
    made = await call("remove_duplicates", file=samples["misc"], window_seconds=1.0)
    assert made["removed"] == 2 and made["packets"] == 20


@pytest.mark.parametrize("window, removed", [(1, 0), (2, 0), (3, 1), (999_999, 1)])
async def test_duplicate_window_counts_earlier_packets(call, tmp_path, window, removed):
    packets = [Ether() / IP(src=A, dst=B) / UDP(sport=n, dport=9) for n in (1, 2, 3, 1)]
    source = save(tmp_path / "in.pcap", packets)  # the repeat comes 3 packets later
    made = await call("remove_duplicates", file=source, window=window)
    assert made["removed"] == removed


@pytest.mark.parametrize("name", sorted(edit._FORMAT_SUFFIX))
async def test_convert(call, samples, name):
    made = await call("convert_capture", file=samples["web"], format=name)
    assert made["packets"] == 37 and made["output"].endswith(edit._FORMAT_SUFFIX[name])
    before = [float(t) for t in await column(samples["web"], "frame.time_epoch")]
    after = [float(t) for t in await column(made["output"], "frame.time_epoch")]
    # The answer must say so when, and only when, the format cannot keep the times.
    same = after == pytest.approx(before, abs=1e-5, rel=0)
    assert same == ("absolute packet times" not in made.get("note", ""))
    assert [t - after[0] for t in after] == pytest.approx([t - before[0] for t in before], abs=1e-5)


async def test_shift_time(call, samples):
    before = [float(t) for t in await column(samples["web"], "frame.time_epoch")]
    for seconds in (-0.5, 3600.25, 1e-6):
        made = await call("shift_time", file=samples["web"], seconds=seconds)
        after = [float(t) for t in await column(made["output"], "frame.time_epoch")]
        assert after == pytest.approx([t + seconds for t in before], abs=1e-6)


async def test_comments(call, samples, tmp_path):
    text = "Привет: -x \"quoted\" 100%"
    made = await call("add_packet_comment", file=samples["web"], packet_number=3, comment=text)
    made = await call("add_packet_comment", file=made["output"], packet_number=3, comment="second")
    assert await column(made["output"], "frame.number", "frame.comment") == ["3"]
    [comments] = await column(made["output"], "frame.comment", "frame.comment")
    assert comments == f"{text}{common.SEP}second"
    with pytest.raises(ToolFailed, match="no packet 99"):
        await call("add_packet_comment", file=samples["web"], packet_number=99, comment="x")
    with pytest.raises(ToolFailed, match="pcapng"):
        await call("add_packet_comment", file=samples["web"], packet_number=1, comment="x",
                   output_path=str(tmp_path / "a.pcap"))


async def test_export_objects(call, samples, tmp_path):
    folder = tmp_path / "Файлы, 1"
    made = await call("export_objects", file=samples["web"], output_folder=str(folder))
    found = {o["name"]: o for o in made["objects"]}
    assert set(found) == {"index.html", "data.bin"} and made["file_count"] == 2
    data = bytes(range(256)) * 20
    assert found["data.bin"]["size_bytes"] == 5120
    assert found["data.bin"]["sha256"] == hashlib.sha256(data).hexdigest()
    assert found["index.html"]["content_type"] == "text/html"
    assert found["index.html"]["url"] == "http://example.test/index.html"
    assert found["index.html"]["host"] == "example.test"
    assert found["index.html"]["http_content_type"] == "text/html; charset=utf-8"
    assert found["index.html"]["packet_number"] == 10
    # Never among existing files.
    with pytest.raises(ToolFailed, match="already has files"):
        await call("export_objects", file=samples["web"], output_folder=str(folder))
    assert {p.name for p in folder.iterdir()} == {"index.html", "data.bin"}
    made = await call("export_objects", file=samples["web"], limit=1)
    assert made["file_count"] == 2 and len(made["objects"]) == 1
    assert "has_more" not in made and "first 1 files" in made["note"]


def http_capture(path, exchanges):
    """exchanges: (request target, extra response headers, body as sent)"""
    clock = Clock()
    for i, (target, headers, body) in enumerate(exchanges):
        tcp_talk(clock, C, S, 45000 + i, 80, [
            (True, f"GET {target} HTTP/1.1\r\nHost: h{i}.test\r\n\r\n".encode()),
            (False, b"HTTP/1.1 200 OK\r\n" + headers
             + b"Content-Length: %d\r\n\r\n" % len(body) + body)])
    wrpcap(str(path), clock.packets)
    return str(path)


async def test_export_objects_origins(call, tmp_path):
    source = http_capture(tmp_path / "in.pcap", [
        ("/", b"Content-Type: text/html\r\n", b"<p>root</p>"),
        ("/", b"Content-Type: application/json\r\n", b"{}"),
        ("/a/b.txt", b"", b"same"),
        ("/c/b.txt", b"", b"same"),
        ("/d/other.txt?x=1", b"", b"same"),
        ("/z.bin", b"Content-Encoding: gzip\r\n", gzip.compress(b"z" * 5000)),
    ])
    made = await call("export_objects", file=source)
    urls = {o["name"]: o.get("url") for o in made["objects"]}
    assert urls["index.html"] == "http://h0.test/" and urls["index"] == "http://h1.test/"
    assert urls["b.txt"] == "http://h2.test/a/b.txt" and urls["b(1).txt"] == "http://h3.test/c/b.txt"
    assert urls["z.bin"] == "http://h5.test/z.bin"
    assert len(urls) == made["file_count"] == 6 and not any("%5c" in name for name in urls)


async def test_export_objects_pipelined_gets_no_wrong_address(call, tmp_path):
    clock = Clock()
    reply = b"HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\n"
    tcp_talk(clock, C, S, 45000, 80, [
        (True, b"GET /1.txt HTTP/1.1\r\nHost: x\r\n\r\nGET /2.txt HTTP/1.1\r\nHost: x\r\n\r\n"),
        (False, reply + b"one" + reply + b"two")])
    wrpcap(str(tmp_path / "in.pcap"), clock.packets)
    made = await call("export_objects", file=str(tmp_path / "in.pcap"))
    assert made["file_count"] == 2 and not any("url" in o for o in made["objects"])


async def test_export_objects_display_filter(call, samples):
    for text in ("tcp.port == 40002", 'http.content_type contains "octet" || sip'):
        made = await call("export_objects", file=samples["web"], display_filter=text)
        assert [o["name"] for o in made["objects"]] == ["data.bin"]
        assert made["objects"][0]["size_bytes"] == 5120
        assert made["objects"][0]["url"] == "http://example.test/files/data.bin"
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("export_objects", file=samples["web"], display_filter="nosuch.x")


async def test_export_objects_size_limit(call, tmp_path, monkeypatch):
    monkeypatch.setenv("WIRESHARK_MCP_MAX_EXPORT_MB", "1")
    config.settings.cache_clear()
    packed = gzip.compress(b"\0" * 3_000_000)
    source = http_capture(
        tmp_path / "in.pcap",
        [(f"/{i}.bin", b"Content-Encoding: gzip\r\n", packed) for i in range(3)])
    assert os.path.getsize(source) < 50_000
    folder = tmp_path / "out"
    with pytest.raises(ToolFailed, match="larger than 1 MB.*WIRESHARK_MCP_MAX_EXPORT_MB"):
        await call("export_objects", file=source, output_folder=str(folder))
    assert list(folder.iterdir()) == []


async def test_locked_temporary_files_are_deleted_after_cancel(samples, tmp_path, monkeypatch):
    """Windows refuses to delete a file that a program, here this test, still holds."""
    started = asyncio.Event()
    held = []

    async def slow(tool, args, **options):
        path = Path(args[-1])
        path.write_bytes(b"x")
        held.append(path.open("rb"))
        started.set()
        await asyncio.sleep(60)

    monkeypatch.setattr(runner, "run", slow)
    target = tmp_path / "out.pcapng"
    job = asyncio.create_task(edit._write("editcap", lambda out: [str(out)], target))
    await started.wait()
    job.cancel()
    await asyncio.sleep(0.2)
    job.cancel()  # a second one, as the SDK does, must not stop the cleaning up
    with pytest.raises(asyncio.CancelledError):
        await job
    held[0].close()
    await asyncio.sleep(0.3)
    assert list(tmp_path.iterdir()) == []


async def test_temporary_folders_are_deleted_when_released(tmp_path):
    folder = tmp_path / ".parts"
    folder.mkdir()
    stream = (folder / "0.pcapng").open("wb")
    asyncio.get_running_loop().call_later(0.3, stream.close)
    await edit._discard(folder)
    assert not folder.exists()


async def test_export_objects_none_and_cut(call, samples):
    made = await call("export_objects", file=samples["web"], protocol="smb")
    assert made["objects"] == [] and "No smb" in made["note"]
    made = await call("export_objects", file=samples["cut"])
    assert made["file_count"] == 2


async def test_export_objects_hostile_names(call, tmp_path):
    names = ["/..%2f..%2f..%2fevil.exe", "/a/..\\..\\evil2.exe", "/con.txt", "/x.exe:stream",
             "/" + "n" * 400 + ".txt", "/.."]
    clock = Clock()
    for i, name in enumerate(names):
        tcp_talk(clock, C, S, 45000 + i, 80, [
            (True, f"GET {name} HTTP/1.1\r\nHost: x.test\r\n\r\n".encode()),
            (False, b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nMZ%02d" % i)])
    source = tmp_path / "hostile.pcap"
    wrpcap(str(source), clock.packets)
    folder = tmp_path / "deep" / "er" / "out"
    before = {p for p in tmp_path.rglob("*") if p.is_file()}
    made = await call("export_objects", file=str(source), output_folder=str(folder))
    new = {p for p in tmp_path.rglob("*") if p.is_file()} - before
    assert new and all(p.parent == folder for p in new)
    assert len(new) == made["file_count"] >= 5
    for item in made["objects"]:
        assert item["content_type"] == "application/x-msdownload"
        assert item["name"] == edit.safe_name(item["name"])


@pytest.mark.parametrize("raw, safe", [
    ("../../a.txt", "_.._a.txt"), ("..", "object"), ("CON.txt", "_CON.txt"), ("a:b", "a_b"),
    ("x\u202egnp.exe", "x_gnp.exe"), ("name. .", "name"), ("отчёт.pdf", "отчёт.pdf"),
])
def test_safe_name(raw, safe):
    assert edit.safe_name(raw) == safe
    assert os.path.basename(safe) == safe


ARP = "ffffffffffff 020000000001 0806 0001 0800 06 04 0001 020000000001 c0a80101 000000000000 c0a80102"


@pytest.mark.parametrize("text", [
    ARP,
    "0x" + ARP.replace(" ", ""),
    ":".join(ARP.replace(" ", "")[i:i + 2] for i in range(0, 84, 2)),
])
async def test_import_plain_hex(call, text):
    made = await call("import_hex", hex_text=f"{text}\n\n{text}\n")
    assert made["packets"] == 2
    assert await column(made["output"], "arp.dst.proto_ipv4") == ["192.168.1.2"] * 2


async def test_import_dumps_with_offsets(call, samples, tmp_path):
    data = bytes.fromhex(ARP.replace(" ", ""))
    wireshark = "".join(
        f"{i:04x}  {data[i:i + 16].hex(' '):<47}   {'ab cd be ef 12 34'[:16]}\n"
        for i in range(0, 42, 16))
    xxd = "".join(f"{i:08x}: {data[i:i + 16].hex(' ', 2):<39}  ....\n" for i in range(0, 42, 16))
    for text in (xxd, wireshark.replace("ab cd be ef 12 3", "................")):
        made = await call("import_hex", hex_text=text)
        assert made["packets"] == 1
        assert await column(made["output"], "frame.len") == ["42"]
    ip = bytes.fromhex("4500001c000100004001f7de7f0000017f0000010800f7ff00000000")
    tcpdump = "".join(f"\t0x{i:04x}:  {ip[i:i + 16].hex(' ', 2)}\n" for i in range(0, 28, 16))
    made = await call("import_hex", hex_text=tcpdump, encapsulation="raw-ip",
                      output_path=str(tmp_path / "ip.pcap"))
    assert await column(made["output"], "icmp.type") == ["8"]


ROW = "61 62 63 64 65 66 67 68 69 6a 6b 6c 6d 6e 6f 70"  # a to p
A_TO_P = "6162636465666768696a6b6c6d6e6f70"


@pytest.mark.parametrize("text, expected", [
    ("0000  61 62        ab", "6162"),
    ("0000  61 62                                             ab", "6162"),
    ("0000  61 62  ab", "6162"),
    ("00000000: 6162                                     ab", "6162"),
    ("00000000: 6162 6364 6566 6768  ab cd ef", "6162636465666768"),
    (f"0000  {ROW}   ab cd ef 12 34 5\n0010  61 62{' ' * 44}ab", A_TO_P + "6162"),
    # Only one space before the text: its place is known from the full line above.
    (f"0000 {ROW} ab cd ef 12 34 5\n0010 {ROW[:44]}    ab", A_TO_P + A_TO_P[:30]),
    (f"0000 {ROW} abcdefghijklmnop\n0010 {ROW} ab cd", A_TO_P * 2),
    # hexdump -C: a gap after 8 bytes, and a last line with the length.
    (f"00000000  {ROW[:23]}  {ROW[24:]}  |abcdefghijklmnop|\n00000010", A_TO_P),
    (f"0000   {ROW[:23]}  {ROW[24:]}", A_TO_P),
    (f"00000000: {ROW[:23]}  {ROW[24:]}  abcdefghijklmnop", A_TO_P),
    ("Frame (2 bytes):\n0000  61 62   ab\n\nData (1 byte):\n0000  63   c\n", "6162 63"),
])
def test_hex_dump_text_column(text, expected):
    assert [p.hex() for p in edit._dump_packets(text)] == expected.split()


async def test_import_ignores_text_column(call):
    made = await call("import_hex", hex_text="0000  61 62        ab\r\n")
    assert await column(made["output"], "frame.len") == ["2"]
    with pytest.raises(ToolFailed, match="Lines may be missing"):
        await call("import_hex", hex_text=f"0000  {ROW}\n*\n0040  61 62")


async def test_import_message_in_udp(call):
    query = "0001 0100 0001 0000 0000 0000 04 74657374 00 0001 0001"
    made = await call("import_hex", hex_text=query, wrap_in="udp", destination_port=53)
    assert await column(made["output"], "dns.qry.name") == ["test"]


@pytest.mark.parametrize("arguments, text", [
    ({"hex_text": "hello"}, "not a hex digit"),
    ({"hex_text": "abc"}, "odd number"),
    ({"hex_text": " \n "}, "no bytes"),
    ({"hex_text": "4500", "wrap_in": "tcp", "encapsulation": "raw-ip"}, "ethernet"),
])
async def test_import_errors(call, arguments, text, work_dir):
    with pytest.raises(ToolFailed, match=text):
        await call("import_hex", **arguments)
    assert not work_dir.exists() or not list(work_dir.iterdir())


async def test_embed_tls_keys(call, samples, tmp_path):
    keys = tmp_path / "keys, 1.log"
    keys.write_text(f"# comment\nCLIENT_RANDOM {'11' * 32} {'ab' * 48}\n")
    made = await call("embed_tls_keys", file=samples["suspicious"], keylog_file=str(keys))
    assert made["embedded_keys"] == 1 and made["packets"] > 300
    assert b"CLIENT_RANDOM" in Path(made["output"]).read_bytes()
    keys.write_text("hello\n")
    with pytest.raises(ToolFailed, match="no TLS keys"):
        await call("embed_tls_keys", file=samples["suspicious"], keylog_file=str(keys))


async def test_not_a_capture(call, tmp_path):
    junk = tmp_path / "junk.pcap"
    junk.write_bytes(b"not a capture at all" * 10)
    with pytest.raises(ToolFailed, match="junk.pcap"):
        await call("convert_capture", file=str(junk), format="pcap")
    with pytest.raises(ToolFailed, match="junk.pcap"):
        await call("split_capture", file=str(junk), packets_per_file=1)
    with pytest.raises(ToolFailed, match="not found"):
        await call("shift_time", file=str(tmp_path / "none.pcap"), seconds=1)
