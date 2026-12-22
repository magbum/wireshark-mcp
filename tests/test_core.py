import asyncio
import gzip
import sys

import pytest

from wireshark_mcp import common, config, paths, runner
from wireshark_mcp.errors import WiresharkError


async def test_field_rows_pages(samples):
    rows, more = await common.field_rows(samples["web"], ["frame.number", "ip.src"], limit=5)
    assert [r["frame.number"] for r in rows] == ["1", "2", "3", "4", "5"] and more
    rows, more = await common.field_rows(samples["web"], ["frame.number"], "dns", offset=3, limit=5)
    assert [r["frame.number"] for r in rows] == ["4"] and not more


async def test_exact_page_has_no_more(samples):
    _, more = await common.field_rows(samples["web"], ["frame.number"], "dns", limit=4)
    assert not more


async def test_cut_file_still_gives_packets(samples):
    result = await runner.run("tshark", common.read_args(samples["cut"]))
    assert result.stdout.strip() and "cut short" in result.stderr


async def test_cut_file_without_matches_is_empty(samples):
    assert await common.field_rows(samples["cut"], ["frame.number"], "sctp") == ([], False)
    result = await runner.run("tshark", common.read_args(samples["cut"], "sctp"))
    assert result.stdout == ""


async def test_failure_is_not_cached(samples):
    file = [paths.input_file(samples["web"])]
    args = common.read_args(samples["web"], "nosuch.field")
    assert (await runner.run("tshark", args, check=False, cache_files=file)).returncode
    with pytest.raises(WiresharkError):
        await runner.run("tshark", args, cache_files=file)


async def test_too_long_filter_is_explained(samples):
    with pytest.raises(WiresharkError, match="too long"):
        await common.field_rows(samples["web"], ["frame.number"], "tcp || " * 6000 + "udp")


async def test_bad_filter_is_explained(samples):
    with pytest.raises(WiresharkError, match="nosuch"):
        await common.field_rows(samples["web"], ["frame.number"], "nosuch.field == 1")


async def test_timeout_stops_process(samples):
    with pytest.raises(WiresharkError, match="did not finish"):
        await runner.run("tshark", ["-G", "fields"], timeout=0.02)


async def test_output_limit(samples):
    result = await runner.run("tshark", common.read_args(samples["web"]) + ["-V"], max_bytes=2000)
    assert result.truncated and len(result.stdout.encode()) <= 2000


async def test_cache_reuses_until_file_changes(samples, tmp_path):
    copy = tmp_path / "copy.pcap"
    data = open(samples["web"], "rb").read()
    copy.write_bytes(data)
    args = common.read_args(copy)
    first = await runner.run("tshark", args, cache_files=[copy])
    assert await runner.run("tshark", args, cache_files=[copy]) is first
    copy.write_bytes(data[:2000])
    assert (await runner.run("tshark", args, cache_files=[copy])).stdout != first.stdout


async def test_parallel_runs(samples):
    jobs = [common.field_rows(samples["web"], ["frame.number"], limit=3) for _ in range(12)]
    assert all(len(rows) == 3 for rows, _ in await asyncio.gather(*jobs))


def test_paths(monkeypatch, tmp_path, work_dir):
    inside, outside = tmp_path / "in", tmp_path / "out"
    for d in (inside, outside):
        d.mkdir()
        (d / "a.pcap").write_bytes(b"x")
    monkeypatch.setenv("WIRESHARK_MCP_ALLOWED_DIRS", str(inside))
    config.settings.cache_clear()
    assert paths.input_file(str(inside / "a.pcap")).name == "a.pcap"
    with pytest.raises(WiresharkError, match="outside"):
        paths.input_file(str(inside / ".." / "out" / "a.pcap"))
    with pytest.raises(WiresharkError, match="already exists"):
        paths.output_file(str(inside / "a.pcap"), "a", ".pcap")
    assert paths.output_file(None, "a b/c", ".pcap").parent == work_dir


async def test_field_values_are_not_escaped(tmp_path):
    from scapy.all import IP, UDP, Ether, wrpcap

    wrpcap(str(tmp_path / "a.pcap"), Ether() / IP() / UDP(dport=9999) / b"C:\\new|x\ty")
    file = str(tmp_path / "a.pcap")
    rows, _ = await common.field_rows(file, ["data.text"], resolve_names=False)
    rows2, _ = await common.field_rows(file, ["_ws.col.info", "udp.dstport"])
    assert rows2 == [{"_ws.col.info": rows2[0]["_ws.col.info"], "udp.dstport": "9999"}]
    assert common.unescape(r"C:\\new|x\ty") == "C:\\new|x\ty" and len(rows) == 1


WIN = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")


@WIN
@pytest.mark.parametrize("raw", [
    r"\\192.0.2.1\share\a.pcap", "//192.0.2.1/share/a.pcap", r"\/192.0.2.1\share\a.pcap",
    r"\\?\UNC\192.0.2.1\share\a.pcap", r"\\.\PhysicalDrive0", r"\??\C:\a.pcap", r"C:\a.txt:hid.pcap",
])
def test_network_and_device_paths_are_never_touched(raw, monkeypatch):
    def touched(*_args, **_kwargs):
        raise AssertionError("the file system was asked")

    paths.settings()
    monkeypatch.setattr(paths.Path, "resolve", touched)
    monkeypatch.setattr(paths.Path, "exists", touched)
    with pytest.raises(WiresharkError, match="not allowed|does not allow"):
        paths.input_file(raw)
    with pytest.raises(WiresharkError, match="not allowed|does not allow"):
        paths.output_file(raw, "a", ".pcap", overwrite=True)


@pytest.mark.parametrize("content", [
    b"-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n", b"note\n-----BEGIN PRIVATE KEY-----\n",
    b'\xef\xbb\xbf {"password": "x"}', b"[1]", b"<?xml version='1.0'?><a/>", b"\x89PNG\r\n\x1a\n\0\0",
])
def test_documents_are_not_captures(content, tmp_path):
    for name, data in {"a.pcap": content, "b.pcap.gz": gzip.compress(content)}.items():
        (tmp_path / name).write_bytes(data)
        with pytest.raises(WiresharkError, match="not a capture"):
            paths.input_file(str(tmp_path / name))


def test_real_captures_are_accepted(samples, tmp_path):
    packed = tmp_path / "a.pcap.gz"
    packed.write_bytes(gzip.compress(open(samples["web"], "rb").read()))
    for file in (*samples.values(), str(packed)):
        assert paths.input_file(file).is_file()


def test_output_places(tmp_path, monkeypatch):
    monkeypatch.setenv("APPDATA", str(tmp_path / "roaming"))
    for folder in (tmp_path / "roaming/Wireshark/plugins", *map(paths.Path, config.wireshark_dirs())):
        with pytest.raises(WiresharkError, match="own folder"):
            paths.output_dir(str(folder / "new"), "x")
        with pytest.raises(WiresharkError, match="own folder"):
            paths.output_file(str(folder / "x.pcap"), "x", ".pcap")
    for name in ("x.bat", "x.lua", "x.docx", "x.exe.gz"):
        with pytest.raises(WiresharkError, match="does not end like"):
            paths.output_file(str(tmp_path / name), "x", ".pcap", overwrite=True)
    assert paths.output_file(str(tmp_path / "name"), "x", ".pcapng").name == "name.pcapng"
    (tmp_path / "full").mkdir()
    (tmp_path / "full/a").write_text("x")
    with pytest.raises(WiresharkError, match="already has files"):
        paths.output_dir(str(tmp_path / "full"), "x", empty=True)


def test_keylog_must_hold_keys(tmp_path):
    file = tmp_path / "keys.log"
    file.write_text("hello\n")
    with pytest.raises(WiresharkError, match="no TLS keys"):
        paths.keylog_path(str(file))
    file.write_text("# comment\nCLIENT_RANDOM " + "0" * 64 + " " + "1" * 96 + "\n")
    assert paths.keylog_path(str(file)) == file.resolve()


async def test_unknown_parameter_is_refused(call, samples):
    with pytest.raises(Exception, match="no parameter 'colour'.*display_filter"):
        await call("list_packets", file=samples["web"], colour="red")


async def test_harmless_slips_are_forgiven(call, samples):
    right = await call("list_packets", file=samples["web"], display_filter="dns", columns=["dns.id"])
    slip = await call("list_packets", path=samples["web"], filter="dns", columns="dns.id", offset=None)
    assert slip == right and len(right["packets"]) == 4
    assert await call("list_streams", file=samples["web"], protocol="TCP")


async def test_wrong_argument_is_explained(call, samples):
    with pytest.raises(Exception, match="limit") as caught:
        await call("list_packets", file=samples["web"], limit=-1)
    assert "pydantic" not in str(caught.value) and "Arguments" not in str(caught.value)


def test_tool_groups(monkeypatch):
    from wireshark_mcp import server

    monkeypatch.setenv("WIRESHARK_MCP_TOOLS", "files, stats")
    config.settings.cache_clear()
    assert [m.__name__.rsplit(".")[-1] for m in server._modules()] == ["files", "stats"]


async def test_grown_keylog_is_read_again(samples, tmp_path):
    keys = tmp_path / "keys.log"
    keys.write_text("CLIENT_RANDOM " + "0" * 64 + " " + "1" * 96 + "\n")
    file = [paths.input_file(samples["web"])]
    args = common.read_args(file[0], keylog_file=str(keys))
    first = await runner.run("tshark", args, cache_files=file)
    assert await runner.run("tshark", args, cache_files=file) is first
    with keys.open("a") as out:
        out.write("CLIENT_RANDOM " + "2" * 64 + " " + "3" * 96 + "\n")
    assert await runner.run("tshark", args, cache_files=file) is not first
