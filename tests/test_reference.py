import asyncio
import re

import pytest
from conftest import ToolFailed
from mcp.client import Client

from wireshark_mcp import config
from wireshark_mcp.server import create_server
from wireshark_mcp.tools import reference


async def test_status(call, work_dir):
    status = await call("wireshark_status")
    assert status["ready"] and status["missing_tools"] == [] and status["advice"] == []
    assert re.match(r"\d+\.\d+\.\d+$", status["wireshark_version"])
    assert all(t["version"] == status["wireshark_version"] for t in status["tools"])
    assert status["work_folder"] == str(work_dir) and status["work_folder_writable"]
    assert status["limits"]["seconds_per_command"] == 120


async def test_status_without_wireshark(call, monkeypatch):
    monkeypatch.setattr(config, "_find", lambda name: None)
    status = await call("wireshark_status")
    assert not status["ready"] and not status["capture_possible"]
    assert "tshark" in status["missing_tools"]
    assert "wireshark.org" in status["advice"][0]
    with pytest.raises(ToolFailed, match="tshark was not found"):
        await call("search_fields", query="tcp")


async def test_status_capture_switched_off(call, monkeypatch):
    monkeypatch.setenv("WIRESHARK_MCP_ALLOW_CAPTURE", "0")
    config.settings.cache_clear()
    status = await call("wireshark_status")
    assert status["ready"] and not status["capture_allowed"] and not status["capture_possible"]


async def test_search_fields(call):
    names = lambda r: [f["name"] for f in r["fields"]]  # noqa: E731
    exact = await call("search_fields", query="tcp.port")
    assert exact["fields"][0] == {
        "name": "tcp.port", "type": "uint16", "description": "Source or Destination Port",
        "protocol": "tcp"}
    assert names(await call("search_fields", query="http"))[0] == "http"
    assert "tcp.analysis.retransmission" in names(await call("search_fields", query="retransmission"))
    window = await call("search_fields", query="Window Size", protocol="tcp")
    assert names(window)[0] == "tcp.window_size"
    assert all(n.startswith("tcp.") for n in names(window))


@pytest.mark.parametrize("query, best", [
    ("dns query name", "dns.qry.name"),
    ("source ip address", "ip.src"),
    ("retransmission", "tcp.analysis.retransmission"),
    ("tcp destination port", "tcp.dstport"),
    ("window size", "tcp.window_size"),
    ("user agent", "http.user_agent"),
    ("http status code", "http.response.code"),
])
async def test_search_fields_ranking(call, query, best):
    top = [f["name"] for f in (await call("search_fields", query=query, limit=3))["fields"]]
    assert top[0] == best


async def test_search_fields_pages(call):
    first = await call("search_fields", query="port", limit=3)
    assert len(first["fields"]) == 3 and first["has_more"] and first["total"] > 100
    assert first["next_offset"] == 3
    second = await call("search_fields", query="port", limit=3, offset=first["next_offset"])
    assert not {f["name"] for f in first["fields"]} & {f["name"] for f in second["fields"]}
    nothing = await call("search_fields", query="zzqqxx")
    assert nothing["fields"] == [] and not nothing["has_more"] and "next_offset" not in nothing


async def test_search_fields_errors(call):
    with pytest.raises(ToolFailed, match="list_protocols"):
        await call("search_fields", query="port", protocol="nosuchproto")
    with pytest.raises(ToolFailed, match="empty"):
        await call("search_fields", query="   ")


async def test_list_protocols(call):
    dns = await call("list_protocols", query="dns", limit=5)
    assert dns["protocols"][0]["filter_name"] == "dns"
    assert dns["protocols"][0]["description"] == "Domain Name System"
    everything = await call("list_protocols", limit=10)
    assert everything["next_offset"] == 10
    assert everything["total"] > 1000 and len(everything["protocols"]) == 10


@pytest.mark.parametrize("text", [
    "", "tcp.port == 80", "http && !(ip.addr == 1.2.3.4)", 'http.host contains "ü"'])
async def test_valid_filters(call, text):
    result = await call("validate_display_filter", display_filter=text)
    assert result["valid"] and not result.get("warnings")


async def test_unknown_field(call):
    result = await call("validate_display_filter", display_filter="ip && tcp.prt == 80")
    assert not result["valid"] and "tcp.prt" in result["error"]
    assert result["unknown_field"] == "tcp.prt"
    assert result["error_position"] == {"start": 6, "length": 7, "text": "tcp.prt"}
    assert "tcp.port" in result["similar_fields"] and len(result["similar_fields"]) <= 5
    result = await call("validate_display_filter", display_filter="htp.hots")
    assert "http.host" in result["similar_fields"]
    result = await call("validate_display_filter", display_filter="htttp")
    assert "http" in result["similar_fields"]


@pytest.mark.parametrize("text", ["tcp.port ==", "tcp.port == abc", "(tcp", "-r", "--version", "tcp ="])
async def test_invalid_filters(call, text):
    result = await call("validate_display_filter", display_filter=text)
    assert not result["valid"] and result["error"]
    assert not result["error"].startswith("tshark:")


async def test_old_names_give_a_warning(call):
    result = await call("validate_display_filter", display_filter='ssl.record || http.host == "bootp"')
    assert "'ssl' is an old name, use 'tls'." in result["warnings"]
    assert len([w for w in result["warnings"] if "old name" in w]) == 1


def test_position_with_and_without_indent():
    text = "tcp.port = 80 || udp = 1"
    kept = 'tshark: "=" was unexpected in this context.\n    ' + text + "\n" + " " * 25 + "^"
    assert reference._position(kept, text) == (21, 1)
    stripped = "\n".join(line.strip() for line in kept.splitlines())
    assert reference._position(stripped, text) is None  # "=" occurs twice: rather nothing than wrong


async def test_list_decode_as(call):
    result = await call("list_decode_as", query="tcp.port 80")
    assert result["decode_as"][0] == {
        "layer": "tcp.port", "value": "80", "protocol": "http", "rule": "tcp.port==80,http"}
    assert (await call("list_decode_as", query="http", limit=2))["next_offset"] == 2
    assert (await call("list_decode_as", query="zzqqxx"))["decode_as"] == []


async def test_cheatsheet_filters_are_valid(call):
    async with Client(create_server()) as client:
        resource = await client.read_resource("wireshark://filters/cheatsheet")
        text = resource.contents[0].text
        assert resource.contents[0].mime_type == "text/markdown"
        section = text.split("## Display filters")[1].split("## Capture filters")[0]
        filters = re.findall(r"`([^`]+)`", section)
        assert len(filters) > 35
        results = await asyncio.gather(*(
            client.call_tool("validate_display_filter", {"display_filter": f}) for f in filters))
    bad = [(f, r.structured_content) for f, r in zip(filters, results)
           if r.is_error or not r.structured_content["valid"] or r.structured_content["warnings"]]
    assert bad == []


async def test_prompts_name_existing_tools():
    arguments = {
        "analyze_capture": {"file": "a.pcap"}, "find_network_problems": {"file": "a.pcap"},
        "security_review": {"file": "a.pcap"}, "capture_and_explain": {"goal": "slow login"}}
    async with Client(create_server()) as client:
        assert {p.name for p in (await client.list_prompts()).prompts} >= set(arguments)
        for name, values in arguments.items():
            message = (await client.get_prompt(name, values)).messages[0]
            assert next(iter(values.values())) in message.content.text
            assert "1. " in message.content.text


async def test_prompts_mention_only_known_tools():
    known = set("""capture_info protocol_hierarchy conversations endpoints traffic_over_time
        expert_info tcp_health response_times list_packets get_packet extract_fields list_streams
        follow_stream list_interfaces capture_packets start_capture stop_capture export_objects
        filter_capture http_requests dns_queries tls_sessions find_credentials extract_indicators
        security_scan wireshark_status search_fields validate_display_filter""".split())
    words_that_are_no_tools = {"display_filter", "only_errors"}
    async with Client(create_server()) as client:
        for prompt in (await client.list_prompts()).prompts:
            values = {a.name: "x" for a in prompt.arguments}
            text = (await client.get_prompt(prompt.name, values)).messages[0].content.text
            names = set(re.findall(r"\b[a-z]+(?:_[a-z]+)+\b", text))
            assert names - words_that_are_no_tools <= known
