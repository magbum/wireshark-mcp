import base64
import json
import threading
import time

import pytest
from conftest import ToolFailed
from make_samples import MC, MS, C, Clock, S, eth, tcp_talk
from scapy.all import (
    ARP, ASN1_OID, DNS, DNSQR, DNSRR, ICMP, IP, SNMP, TCP, UDP, Ether, IPv6, Raw, SNMPget,
    SNMPvarbind, wrpcap,
)

from wireshark_mcp.tools import security

# Recorded handshakes of a local test server with an invented certificate (expired in 2023).
CLIENT_12 = base64.b64decode(
    """
    FgMBALwBAAC4AwNPHSjeuGgR8inUNxbuMG9SdJAfoPYN/NpUwQxoR/DCAgAAHMAswDDAK8AvzKnMqMAkwCjAI8An
    AJ8AngBrAGcBAABz/wEAAQAAAAAYABYAABNzZWN1cmUuZXhhbXBsZS50ZXN0AAsABAMAAQIACgAMAAoAHQAXAB4A
    GAAZACMAAAAWAAAAFwAAAA0AKgAoBAMFAwYDCAcICAgJCAoICwgECAUIBgQBBQEGAQMDAwEDAgQCBQIGAg==
    """
)
SERVER_12 = base64.b64decode(
    """
    FgMDAEECAAA9AwPOlzozh50R2rk1XBrV7hpg7X8bnj2zqO0TRqblMes3BwDALAAAFf8BAAEAAAsABAMAAQIAIwAA
    ABcAABYDAwGwCwABrAABqQABpjCCAaIwggFIoAMCAQICAhCSMAoGCCqGSM49BAMCMD0xCzAJBgNVBAYTAkRFMRQw
    EgYDVQQKDAtFeGFtcGxlIEx0ZDEYMBYGA1UEAwwPRXhhbXBsZSBUZXN0IENBMB4XDTIzMDEwMTAwMDAwMFoXDTIz
    MDIwMTAwMDAwMFowQTELMAkGA1UEBhMCREUxFDASBgNVBAoMC0V4YW1wbGUgTHRkMRwwGgYDVQQDDBNzZWN1cmUu
    ZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEwCSB6NznSfzkaja2Y+a3Ds8miUzwztn28RX5
    0nvcMC2S0R0s7xbBPJsx/UiBZ/myeuLtYMFal1ywCVxV3Ow6z6M0MDIwMAYDVR0RBCkwJ4ITc2VjdXJlLmV4YW1w
    bGUudGVzdIIQd3d3LmV4YW1wbGUudGVzdDAKBggqhkjOPQQDAgNIADBFAiBIv+hrzipYVpy5GRt8oq6VBSTVQK6+
    EdmGTXXdQmau+gIhAK4B1frfcqazQilhnet0GYljN69jVpSW/wPD5boKFTX9FgMDAHMMAABvAwAdIOoUg8I8N1zH
    wEhofz3j0N+Rnetoyuv9jsSMQGuHidt1BAMARzBFAiBtZ1X+x2H1Z8UEShzPzK9t7HO4wXP0mh42zCfW/7b3twIh
    AM2oG/GE6Ij3V2TcZjyDBdoy5wKfu35+sGMnMADJ73gfFgMDAAQOAAAA
    """
)
CLIENT_13 = base64.b64decode(
    """
    FgMBAgABAAH8AwPLre0p4zDfIC/jCE2e1lg/mLtl6XHd4fD+DCCJfENP1iBAnOOTO4UUEsv3Is8q3d9EtQW3BFli
    2waXpKgfq0VoigAiEwITAxMBwCzAMMArwC/MqcyowCTAKMAjwCcAnwCeAGsAZwEAAZH/AQABAAAAABgAFgAAE3Nl
    Y3VyZS5leGFtcGxlLnRlc3QACwAEAwABAgAKAAQAAgAdACMAAAAWAAAAFwAAAA0ANgA0CQUJBgkEBAMFAwYDCAcI
    CAgaCBsIHAgJCAoICwgECAUIBgQBBQEGAQMDAwEDAgQCBQIGAgArAAUEAwQDAwAtAAIBAQAzACYAJAAdACBi0GhL
    /UJ2tTueD+fGiT4dzNVvew5vEjCvMuGZ2yY+KQAVAN0AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
    """
)
SERVER_13 = base64.b64decode(
    """
    FgMDAHoCAAB2AwPOAmEBpqMBbKFmfu/AgS0W/9Mx9yMz8Qf28WwZuyxpliBAnOOTO4UUEsv3Is8q3d9EtQW3BFli
    2waXpKgfq0VoihMCAAAuACsAAgMEADMAJAAdACA4KC+aPl4dUkhEX41383a7VLY+qtgPOkXLkevWU1JcAA==
    """
)

# A recorded HTTPS request and the key to read it.
TLS_KEYS = (
    "CLIENT_RANDOM 859d442cd4db896e16c629add368c49983d5e8a3413dfdfb9ae0ac72765fde23 1e66c24a3"
    "96c536a3c261bd966b64743553b8e3ed30baea9e5da0ac4947cfece2b51133b9613682ad6912a09ecef0fa0"
)
TLS_TALK = [(me, base64.b64decode(data)) for me, data in (
    (True, """
    FgMBALoBAAC2AwOFnUQs1NuJbhbGKa3TaMSZg9Xoo0E9/fua4Kxydl/eIwAAHMAswDDAK8AvzKnMqMAkwCjAI8An
    AJ8AngBrAGcBAABx/wEAAQAAAAAWABQAABFrZXlzLmV4YW1wbGUudGVzdAALAAQDAAECAAoADAAKAB0AFwAeABgA
    GQAjAAAAFgAAABcAAAANACoAKAQDBQMGAwgHCAgICQgKCAsIBAgFCAYEAQUBBgEDAwMBAwIEAgUCBgI=
    """),
    (False, """
    FgMDAF0CAABZAwOpIHly8BGJ8M1ElOtqAKE1KfIeBSQKl8FET1dOR1JEASDuhUN0E6pg8qk5zR44SrA2+U1J0lBo
    ssJVFV/MIkRbHcAsAAAR/wEAAQAACwAEAwABAgAXAAAWAwMBMgsAAS4AASsAASgwggEkMIHLoAMCAQICAQcwCgYI
    KoZIzj0EAwIwHDEaMBgGA1UEAwwRa2V5cy5leGFtcGxlLnRlc3QwHhcNMjMwMTAxMDAwMDAwWhcNMjQwMTAxMDAw
    MDAwWjAcMRowGAYDVQQDDBFrZXlzLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJkYu0dT
    cg/lS1eSRhz1iAx+s5z/RieQ9szNohsElstq5Kci2MNWGEXoOnZ0gFnBTRS+cuNh85bogKEGQU1rkS0wCgYIKoZI
    zj0EAwIDSAAwRQIgFcZ3fn1RKiARv8URf5psxqbFUHgXyJVMRYT8XtzUABgCIQCJpxEc+bCUubMO2S06p2F8Hmu6
    DsaCNl2j4ufxIPL8LhYDAwBzDAAAbwMAHSATnGs5SIKKTVFkXBtijbZLcolaMhWj5Rzq4UZ39MWTXQQDAEcwRQIh
    AJhwbKE5gNvN6DbErsF4KtlL7LOAsBoElfSnWjR5xIz1AiBMLFnCT9s+aWUN1ig3pWC1Zw2+v3Fxftugyc0Fs5kl
    oxYDAwAEDgAAAA==
    """),
    (True, """
    FgMDACUQAAAhIKAEkXs6ijWPKy6WGghQcQTUcwRBoaQ1h+IiSOJSEh9WFAMDAAEBFgMDACjnemeSmKUJJFZWMQ+m
    ugjg5OM/gGnOVj++cZEIve8nhAP88ByjMziq
    """),
    (False, """
    FAMDAAEBFgMDACh/I1ATokKg4t/0qOUS6QyRcrhWU3e1HQTc7GAVF2R/qJNR9rXLlEdK
    """),
    (True, """
    FwMDAHDnemeSmKUJJW5oTeG50iERi7CBhojTWLwIjwDHtL7Awhhfr/el9HQ6rOSMMKIY8Z/BDkNqbsvZE4cuhnjZ
    QXePxyo8+9s9KrwagJhbUzi93shqmgW49sq33eSdSTYLG9g+h52cvZjhuGd4LQiZP/A5
    """),
    (False, """
    FwMDAD5/I1ATokKg4+uYqFHttVg84OqILGJftufEGw29/j+Qe8cFYwcvCEw3zkjx9H1tNqZtJHQcdR2WGIIN9pL5
    rA==
    """),
)]


@pytest.fixture
def pcap(tmp_path):
    """Writes packets made by ``fill(clock)`` and returns the path of the file."""

    def make(fill):
        clock = Clock()
        fill(clock)
        path = tmp_path / "made.pcap"
        wrpcap(str(path), clock.packets)
        return str(path)

    return make


def syn(clock, source, target, port, sport=40000, gap=0.01, answer="", layer=IP):
    """A connection attempt, answered by "SA" (open), "RA" (refused) or nothing."""
    clock.add(eth() / layer(src=source, dst=target) / TCP(sport=sport, dport=port, seq=1), gap)
    if answer:
        clock.add(eth(MS, MC) / layer(src=target, dst=source)
                  / TCP(sport=port, dport=sport, flags=answer, seq=9, ack=2), 0.001)


def found(result, check):
    return [f for f in result["findings"] if f["check"] == check]


# --- HTTP


async def test_http_requests(call, samples):
    result = await call("http_requests", file=samples["web"])
    first, second, third = result["requests"]
    assert not result["has_more"]
    assert (first["method"], first["host"], first["uri"]) == ("GET", "example.test", "/index.html")
    assert (first["client"], first["server"], first["server_port"]) == (C, S, 80)
    assert first["url"] == "http://example.test/index.html"
    assert first["user_agent"] == "curl/8.0"
    assert (first["packet"], first["response_packet"], first["response_seconds"]) == (8, 10, 0.02)
    assert [r["status"] for r in (first, second, third)] == [200, 200, 404]
    assert [r["stream"] for r in (first, second, third)] == [0, 1, 2]
    assert first["time"].startswith("2023-11-14T22:13:20.1")


async def test_http_requests_filter_and_paging(call, samples):
    page = await call("http_requests", file=samples["web"], offset=1, limit=1)
    assert [r["uri"] for r in page["requests"]] == ["/files/data.bin"] and page["has_more"]
    # An "||" must not escape from the "only requests" condition.
    either = 'http.request.uri == "/nope" || dns'
    result = await call("http_requests", file=samples["web"], display_filter=either)
    assert [r["uri"] for r in result["requests"]] == ["/nope"]
    assert (await call("http_requests", file=samples["misc"]))["requests"] == []


async def test_http_requests_sharing_a_packet(call, pcap):
    def fill(clock):
        ask = b"GET /%s HTTP/1.1\r\nHost: h.test\r\n\r\n"
        reply = b"HTTP/1.1 %s\r\nContent-Length: 0\r\n\r\n"
        tcp_talk(clock, C, S, 1500, 80, [
            (True, ask % b"a|b"),
            (False, b"HTTP/1.1 100 Continue\r\n\r\n"),
            (False, reply % b"200 OK"),
            (True, ask % b"c" + ask % b"d"),
            (False, reply % b"204 No Content" + reply % b"500 Oops"),
        ])

    requests = (await call("http_requests", file=pcap(fill)))["requests"]
    assert [(r["uri"], r["status"]) for r in requests] == [("/a|b", 200), ("/c", 204), ("/d", 500)]


async def test_errors_are_explained(call, samples):
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("http_requests", file=samples["web"], display_filter="nosuch.field == 1")
    with pytest.raises(ToolFailed, match="File not found"):
        await call("security_scan", file="missing.pcap")


# --- DNS


async def test_dns_queries(call, samples):
    ok, missing = (await call("dns_queries", file=samples["web"]))["queries"]
    assert (ok["name"], ok["type"], ok["result"], ok["answers"]) == (
        "example.test", "A", "No error", [S])
    assert (ok["client"], ok["server"]) == (C, "8.8.8.8")
    assert (ok["query_packet"], ok["response_packet"], ok["response_seconds"]) == (1, 2, 0.02)
    assert (missing["result"], missing["answers"]) == ("No such name", [])


async def test_dns_queries_choice(call, samples):
    failed = await call("dns_queries", file=samples["web"], only_errors=True)
    assert [q["name"] for q in failed["queries"]] == ["missing.example.test"]
    named = await call("dns_queries", file=samples["web"], name_contains="MISSING")
    assert [q["name"] for q in named["queries"]] == ["missing.example.test"]
    page = await call("dns_queries", file=samples["suspicious"], offset=38, limit=1)
    assert ".38.tunnel.test" in page["queries"][0]["name"] and page["has_more"]
    assert page["queries"][0]["type"] == "TXT"


@pytest.mark.parametrize("text", ['a"b', "a\\", '" || dns.qry.name contains "', "a\nb", "-x", "ü"])
async def test_dns_name_is_escaped(call, samples, text):
    assert (await call("dns_queries", file=samples["web"], name_contains=text))["queries"] == []


async def test_dns_without_response(call, pcap):
    def fill(clock):
        ask = DNS(id=5, rd=1, qd=DNSQR(qname="silent.test", qtype="AAAA"))
        clock.add(eth() / IP(src=C, dst="8.8.8.8") / UDP(sport=5000, dport=53) / ask)
        q = DNSQR(qname="v6.test", qtype="AAAA")
        for reply in (0, 1):
            ends = [("2001:db8::1", 5001), ("2001:db8::53", 53)]
            (a, sport), (b, dport) = ends[::-1] if reply else ends
            an = [DNSRR(rrname="v6.test", type="CNAME", rdata="real.test"),
                  DNSRR(rrname="real.test", type="AAAA", rdata="2001:db8::9")] if reply else None
            clock.add(eth() / IPv6(src=a, dst=b) / UDP(sport=sport, dport=dport)
                      / DNS(id=6, qr=reply, rd=1, qd=q, an=an))

    file = pcap(fill)
    silent, six = (await call("dns_queries", file=file))["queries"]
    assert (silent["result"], silent["response_packet"], silent["type"]) == (
        "No response", None, "AAAA")
    assert six["answers"] == ["real.test", "2001:db8::9"]
    assert (six["client"], six["server"]) == ("2001:db8::1", "2001:db8::53")
    failed = await call("dns_queries", file=file, only_errors=True)
    assert [q["name"] for q in failed["queries"]] == ["silent.test"]


# --- TLS


async def test_tls_old_client(call, samples):
    (session,) = (await call("tls_sessions", file=samples["suspicious"]))["sessions"]
    assert session["server_name"] == "old.example.test"
    assert (session["offered_version"], session["chosen_version"]) == ("TLS 1.0", None)
    assert session["offered_weak_ciphers"] == ["TLS_RSA_WITH_RC4_128_SHA"]
    assert len(session["ja3"]) == 32 and session["ja4"].startswith("t10d")
    weak = " ".join(session["weak"])
    assert "TLS 1.0" in weak and "RC4" in weak


async def test_tls_versions_and_certificate(call, pcap):
    def fill(clock):
        tcp_talk(clock, C, S, 1112, 443, [(True, CLIENT_12), (False, SERVER_12)])
        tcp_talk(clock, C, S, 1113, 443, [(True, CLIENT_13), (False, SERVER_13)])

    file = pcap(fill)
    old, new = (await call("tls_sessions", file=file))["sessions"]
    assert (old["offered_version"], old["chosen_version"]) == ("TLS 1.2", "TLS 1.2")
    assert (new["offered_version"], new["chosen_version"]) == ("TLS 1.3", "TLS 1.3")
    assert old["chosen_cipher"] == "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384"
    assert new["chosen_cipher"] == "TLS_AES_256_GCM_SHA384"
    assert old["server_name"] == new["server_name"] == "secure.example.test"
    cert = old["certificate"]
    assert "CN=secure.example.test" in cert["subject"] and "CN=Example Test CA" in cert["issuer"]
    assert cert["valid_until"].startswith("2023-02-01") and not cert["valid_at_capture_time"]
    assert cert["names"] == ["secure.example.test", "www.example.test"]
    assert "certificate" in old["weak"][0]
    assert new["certificate"] is None and new["weak"] == []
    page = await call("tls_sessions", file=file, limit=1)
    assert len(page["sessions"]) == 1 and page["has_more"]


async def test_tls_none(call, samples):
    result = await call("tls_sessions", file=samples["misc"])
    assert result == {"sessions": [], "offset": 0, "has_more": False}


# --- credentials


def logins(clock):
    def post(kind, body, uri=b"/login", extra=b""):
        return (b"POST " + uri + b" HTTP/1.1\r\nHost: h.test\r\n" + extra + b"Content-Type: " + kind
                + b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)

    me, it = True, False
    tcp_talk(clock, C, S, 1501, 110, [
        (it, b"+OK\r\n"), (me, b"USER bob\r\n"), (it, b"+OK\r\n"), (me, b"PASS pop-pw\r\n")])
    tcp_talk(clock, C, S, 1502, 143, [(it, b"* OK\r\n"), (me, b'a1 LOGIN "carol" "imap-pw"\r\n')])
    tcp_talk(clock, C, S, 1503, 25, [
        (it, b"220 x\r\n"), (me, b"EHLO a\r\n"), (it, b"250 AUTH LOGIN PLAIN\r\n"),
        (me, b"AUTH LOGIN\r\n"), (it, b"334 VXNlcm5hbWU6\r\n"), (me, b"ZGF2ZQ==\r\n"),
        (it, b"334 UGFzc3dvcmQ6\r\n"), (me, b"c210cC1wdw==\r\n"), (it, b"235 ok\r\n")])
    tcp_talk(clock, C, S, 1504, 25, [
        (it, b"220 x\r\n"), (me, b"EHLO a\r\n"), (it, b"250 AUTH PLAIN\r\n"),
        (me, b"AUTH PLAIN AGVyaW4AcGxhaW4tcHc=\r\n"), (it, b"235 ok\r\n")])
    typed = [(it, b"\xff\xfb\x01Ubuntu\r\nhost login: ")]
    for char in b"frank":
        typed += [(me, bytes([char])), (it, bytes([char]))]  # the server repeats the name
    typed += [(me, b"\r\n"), (it, b"\r\nPassword: ")]
    typed += [(me, bytes([char])) for char in b"tel-pw"]
    typed += [(me, b"\r\0"), (it, b"\r\nWelcome\r\n$ "), (me, b"ls\r\n")]
    tcp_talk(clock, C, S, 1505, 23, typed)
    form = post(b"application/x-www-form-urlencoded", b"username=gina&password=form%26pw&x=")
    tcp_talk(clock, C, S, 1506, 80, [(me, form)])
    tcp_talk(clock, C, S, 1507, 80, [
        (me, post(b"application/json", b'{"email":"hal@h.test","password":"json pw","page":1}'))])
    tcp_talk(clock, C, S, 1508, 80, [
        (me, post(b"text/plain", b"", b"/a?api_key=url-key&page=2",
                  b"Authorization: Bearer bearer-token\r\n"))])
    get = SNMP(community="publ1c",
               PDU=SNMPget(varbindlist=[SNMPvarbind(oid=ASN1_OID("1.3.6.1.2.1.1.1.0"))]))
    clock.add(eth() / IP(src=C, dst=S) / UDP(sport=1509, dport=161) / get)
    clock.add(eth(MS, MC) / IP(src=S, dst=C) / UDP(sport=161, dport=1509) / get)


async def test_find_credentials(call, pcap):
    file = pcap(logins)
    result = await call("find_credentials", file=file, reveal=True)
    seen = {c["protocol"]: (c["username"], c["secret"], c["server_port"], c["times_seen"])
            for c in result["credentials"]}
    del seen["SMTP"]  # two of them, checked below
    assert seen == {
        "POP": ("bob", "pop-pw", 110, 1),
        "IMAP": ("carol", "imap-pw", 143, 1),
        "Telnet": ("frank", "tel-pw", 23, 1),
        "HTTP form 'password'": ("gina", "form&pw", 80, 1),
        "HTTP JSON 'password'": ("hal@h.test", "json pw", 80, 1),
        "HTTP Bearer": (None, "bearer-token", 80, 1),
        "HTTP URL parameter 'api_key'": (None, "url-key", 80, 1),
        "SNMP community": (None, "publ1c", 161, 2),
    }
    mail = [(c["username"], c["secret"]) for c in result["credentials"] if c["protocol"] == "SMTP"]
    assert mail == [("dave", "smtp-pw"), ("erin", "plain-pw")]
    assert all((c["client"], c["server"]) == (C, S) for c in result["credentials"])


async def test_secrets_are_masked(call, pcap, samples):
    file = pcap(logins)
    text = json.dumps([
        await call("find_credentials", file=file),
        await call("security_scan", file=file),
        await call("find_credentials", file=samples["suspicious"]),
        await call("find_credentials", file=samples["web"]),
    ])
    secrets = ["pop-pw", "imap-pw", "smtp-pw", "c210cC1wdw", "plain-pw", "AGVyaW4", "tel-pw",
               "form&pw", "json pw", "bearer-token", "url-key", "publ1c", "hunter2", "s3cret"]
    assert [s for s in secrets if s in text] == []


async def test_find_credentials_in_samples(call, samples):
    (ftp,) = (await call("find_credentials", file=samples["suspicious"]))["credentials"]
    assert (ftp["protocol"], ftp["username"], ftp["server"]) == ("FTP", "alice", "192.168.1.20")
    assert ftp["secret"] == "********"
    (basic,) = (await call("find_credentials", file=samples["web"], reveal=True))["credentials"]
    assert (basic["username"], basic["secret"], basic["packet"]) == ("user", "s3cret", 8)
    assert (await call("find_credentials", file=samples["misc"]))["credentials"] == []


# --- indicators


async def test_extract_indicators(call, samples):
    result = await call("extract_indicators", file=samples["web"])
    assert result["ip_addresses"]["items"] == [
        {"value": S, "count": 33}, {"value": "8.8.8.8", "count": 4}]
    assert result["domains"]["items"][0] == {"value": "example.test", "count": 4}
    assert "http://example.test/nope" in [u["value"] for u in result["urls"]["items"]]
    assert result["user_agents"]["items"] == [{"value": "curl/8.0", "count": 1}]
    everything = await call("extract_indicators", file=samples["web"], public_only=False)
    assert C in [i["value"] for i in everything["ip_addresses"]["items"]]


async def test_extract_indicators_limit(call, samples):
    result = await call("extract_indicators", file=samples["suspicious"], limit=2)
    assert result["domains"]["unique"] == 40 and result["domains"]["has_more"]
    assert len(result["domains"]["items"]) == 2
    assert result["tls_server_names"]["items"] == [{"value": "old.example.test", "count": 1}]


# --- security scan


async def test_scan_suspicious(call, samples):
    result = await call("security_scan", file=samples["suspicious"])
    assert {f["check"] for f in result["findings"]} == {
        "port_scan", "arp_conflict", "dns_tunnel", "cleartext_credentials",
        "cleartext_protocols", "weak_tls"}
    (scan,) = found(result, "port_scan")
    assert scan["title"] == "Port scan from 192.168.1.66 to 192.168.1.20"
    assert scan["evidence"]["source"] == "192.168.1.66" and scan["severity"] == "high"
    (case,) = scan["evidence"]["examples"]
    assert (case["target"], case["ports_tried"]) == ("192.168.1.20", 120)
    (arp,) = found(result, "arp_conflict")
    (case,) = arp["evidence"]["examples"]
    assert case["address"] == "192.168.1.1" and len(case["claims"]) == 2
    (tunnel,) = found(result, "dns_tunnel")
    assert tunnel["evidence"]["examples"][0]["domain"] == "tunnel.test" and "Possible" in tunnel["title"]
    (login,) = found(result, "cleartext_credentials")
    assert login["evidence"]["examples"][0]["username"] == "alice"
    (tls,) = found(result, "weak_tls")
    assert "RC4" in str(tls["evidence"]) and "TLS 1.0" in str(tls["evidence"])
    assert result["partial_checks"] == [] and len(result["checks_done"]) == 8
    assert result["findings_omitted"] == 0 and "failed_checks" not in result
    severities = [f["severity"] for f in result["findings"]]
    assert severities == sorted(severities, key=["high", "medium", "low", "info"].index)


async def test_scan_filters_match_packets(call, samples):
    from wireshark_mcp.common import field_rows

    for finding in (await call("security_scan", file=samples["suspicious"]))["findings"]:
        rows, _ = await field_rows(
            samples["suspicious"], ["frame.number"], finding["display_filter"], limit=1)
        assert rows, finding["display_filter"]


@pytest.mark.parametrize("name", ["web", "misc", "cut"])
async def test_scan_has_no_false_alarms(call, samples, name):
    result = await call("security_scan", file=samples[name])
    allowed = set() if name == "misc" else {"cleartext_credentials", "cleartext_protocols"}
    assert {f["check"] for f in result["findings"]} == allowed


async def test_scan_ignores_normal_traffic(call, pcap):
    def fill(clock):
        for i in range(40):  # many ports and hosts, but the connections work
            syn(clock, C, "10.0.0.5", 2000 + i, 30000 + i, answer="SA")
            syn(clock, C, f"10.0.1.{i}", 443, 31000 + i, answer="SA")
        for i in range(30):  # short names below one domain
            name = DNSQR(qname=f"img{i}.cdn.example.com")
            clock.add(eth() / IP(src=C, dst="8.8.8.8") / UDP(sport=6000 + i, dport=53)
                      / DNS(id=i, qd=name))
        for i in range(12):  # repeated, but without a rhythm
            syn(clock, C, "10.0.0.6", 443, 32000 + i, gap=5 + (i * 37) % 60, answer="SA")

    assert (await call("security_scan", file=pcap(fill)))["findings"] == []


async def test_scan_sweeps(call, pcap):
    def fill(clock):
        for i in range(1, 31):
            syn(clock, "2001:db8::66", f"2001:db8::1:{i}", 445, 33000, layer=IPv6)
            clock.add(eth() / IP(src="10.0.0.7", dst=f"10.0.0.{100 + i}") / ICMP() / Raw(b"x"))
        for i in range(60):
            clock.add(Ether(src=MC, dst="ff:ff:ff:ff:ff:ff")
                      / ARP(op=1, hwsrc=MC, psrc=C, pdst=f"192.168.1.{i + 100}"))

    result = await call("security_scan", file=pcap(fill))
    sweeps = {f["title"]: f for f in found(result, "host_sweep")}
    assert set(sweeps) == {
        "Host sweep from 2001:db8::66 on port 445", "Ping sweep from 10.0.0.7",
        f"Possible ARP sweep from {MC}"}
    tcp = sweeps["Host sweep from 2001:db8::66 on port 445"]
    assert tcp["evidence"]["examples"][0]["hosts_tried"] == 30
    assert tcp["display_filter"].startswith("ipv6.src == 2001:db8::66")
    assert found(result, "failed_connections") == []  # the sweep already tells it


async def test_scan_failed_connections(call, pcap):
    def fill(clock):
        for i in range(25):
            syn(clock, C, "10.0.0.5", 5432, 34000 + i, answer="RA" if i % 2 else "")

    (finding,) = (await call("security_scan", file=pcap(fill)))["findings"]
    assert finding["check"] == "failed_connections"
    assert finding["evidence"]["failed"] == 25
    assert finding["evidence"]["most_failed"] == [{"service": "10.0.0.5 port 5432", "count": 25}]


async def test_scan_beaconing(call, pcap):
    def fill(clock):
        for i in range(15):
            gap = 180 if i == 7 else 60 + i % 3  # one missed contact
            syn(clock, C, "203.0.113.9", 8443, 35000 + i, gap=gap, answer="SA")

    (finding,) = (await call("security_scan", file=pcap(fill)))["findings"]
    assert finding["check"] == "beaconing" and "Possible" in finding["title"]
    (case,) = finding["evidence"]["examples"]
    assert case["connections"] == 15 and 60 <= case["interval_seconds"] <= 62.1


async def test_scan_groups_and_keeps_every_check(call, pcap):
    def fill(clock):
        tcp_talk(clock, C, S, 1500, 80, [(True, b"GET / HTTP/1.1\r\nHost: h.test\r\n\r\n")])
        for turn in range(9):  # 60 programs with a rhythm, and one with 30 such services
            for i in range(90):
                source, target = (f"10.1.0.{i}", 1) if i < 60 else ("10.2.0.1", i)
                syn(clock, source, f"203.0.113.{target}", 443, 20000 + turn * 100 + i,
                    gap=0.2, answer="SA")
        for host in range(30):  # one source scans many hosts
            for port in range(1, 31):
                syn(clock, "10.3.0.1", f"10.0.0.{host}", port, 41000, gap=0.0001)

    result = await call("security_scan", file=pcap(fill))
    assert len(found(result, "cleartext_protocols")) == 1
    (scan,) = found(result, "port_scan")
    assert scan["title"] == "Port scan from 10.3.0.1 against 30 hosts"
    assert scan["evidence"]["count"] == 30 and len(scan["evidence"]["examples"]) == 5
    assert result["by_check"]["beaconing"] == 61
    assert result["total_findings"] - len(result["findings"]) == result["findings_omitted"] > 0
    assert len(json.dumps(result)) < 25_000


def refused(clock, source, target, port, kind, own_port=40000):
    """A probe and the answer of a host where nothing listens."""
    if kind == "udp":
        probe = IP(src=source, dst=target) / UDP(sport=own_port, dport=port) / Raw(b"x")
        answer = ICMP(type=3, code=3) / probe
    else:
        probe = IP(src=source, dst=target) / TCP(sport=own_port, dport=port, flags="A", ack=5)
        answer = TCP(sport=port, dport=own_port, flags="R", seq=5)
    clock.add(eth() / probe, 0.001)
    clock.add(eth(MS, MC) / IP(src=target, dst=source) / answer, 0.001)


@pytest.mark.parametrize("kind, title", [("udp", "UDP port scan"), ("ack", "ACK scan")])
async def test_scan_udp_and_ack_probes(call, pcap, kind, title):
    def fill(clock):
        for port in range(1, 301):
            refused(clock, "10.0.0.66", "10.0.0.5", port, kind)

    file = pcap(fill)
    (finding,) = found(await call("security_scan", file=file), "port_scan")
    assert finding["title"] == f"{title} from 10.0.0.66 to 10.0.0.5"
    assert finding["evidence"]["examples"][0]["ports_tried"] == 300
    shown = await security._rows(file, ["frame.number"], finding["display_filter"], limit=1000)
    assert len(shown[0]) >= 300  # the refusals quote the probes, so they match as well


async def test_scan_ignores_late_answers_of_servers(call, pcap):
    def fill(clock):
        for i in range(200):  # servers answer programs that have ended in the meantime
            refused(clock, "8.8.8.8", C, 50000 + i, "udp", own_port=53)
            refused(clock, S, C, 51000 + i, "udp", own_port=443)
            refused(clock, S, C, 52000 + i, "ack", own_port=443)
            refused(clock, "10.0.0.9", C, 53000 + i, "udp", own_port=8443)
        for i in range(5):
            refused(clock, C, "10.0.0.5", 33434 + i, "udp")  # traceroute

    assert (await call("security_scan", file=pcap(fill)))["findings"] == []


async def test_scan_with_display_filter(call, samples):
    only = await call("security_scan", file=samples["suspicious"],
                      display_filter="ip.addr == 192.168.1.66")
    assert set(only["by_check"]) == {"port_scan"}
    only = await call("security_scan", file=samples["suspicious"], display_filter="ftp || tls")
    assert set(only["by_check"]) == {"cleartext_credentials", "cleartext_protocols", "weak_tls"}
    with pytest.raises(ToolFailed, match="nosuch"):
        await call("security_scan", file=samples["web"], display_filter="nosuch == 1")


async def test_scan_survives_one_failing_check(call, samples, monkeypatch):
    monkeypatch.setattr(security, "REFUSAL_FILTER", "field.of.the.future")
    result = await call("security_scan", file=samples["web"])
    assert len(result["failed_checks"]) == 1 and len(result["findings"]) == 2


# --- secrets in names, headers and URLs


def ask(uri=b"/login", body=b"", headers=b""):
    return (b"POST " + uri + b" HTTP/1.1\r\nHost: h.test\r\n" + headers
            + b"Content-Length: %d\r\n\r\n" % len(body) + body)


def web(*requests):
    def fill(clock):
        for i, request in enumerate(requests):
            tcp_talk(clock, C, S, 1500 + i, 80, [(True, request)])

    return fill


FORM = b"Content-Type: application/x-www-form-urlencoded\r\n"


@pytest.mark.parametrize("request_, protocol, user", [
    (ask(body=b"uid=bob&userpwd=HUNTER2&csrf_token=abc", headers=FORM), "HTTP form 'userpwd'", "bob"),
    (ask(body=b"loginpin=HUNTER2&user[email]=a@b.test", headers=FORM), "HTTP form 'loginpin'",
     "a@b.test"),
    (ask(headers=b"Authorization: HUNTER2 v1\r\n"), "HTTP Authorization", None),
    (ask(headers=b"Authorization: apikey=HUNTER2, id=5\r\n"), "HTTP Authorization", None),
    (ask(headers=b"Authorization: HUNTER2\r\n"), "HTTP Authorization", None),
    (ask(headers=b"Authorization: bearer HUNTER2\r\n"), "HTTP Bearer", None),
    (ask(headers=b"Authorization: Basic SFVOVEVSMjo=\r\n"), "HTTP Basic", None),  # "HUNTER2:"
    (ask(headers=b"Proxy-Authorization: Basic Ym9iOkhVTlRFUjI=\r\n"), "HTTP Basic", "bob"),
    (ask(uri=b"http://bob:HUNTER2@h.test/x"), "HTTP URL", "bob"),
    (ask(uri=b"/x?user=bob&sessionToken=HUNTER2"), "HTTP URL parameter 'sessionToken'", "bob"),
    (ask(body=b'{"user":"bob","userPassword":"HUNTER2"}'), "HTTP JSON 'userPassword'", "bob"),
    (ask(body=b'\n [{"a":{"login":"bob","pwd":"HUNTER2"}}]', headers=b"Content-Type: text/plain\r\n"),
     "HTTP JSON 'pwd'", "bob"),
    (ask(body=b'{"login":"bob","pwd":"HUNTER2"}', headers=b"Content-Type: application/json\r\n"),
     "HTTP JSON 'pwd'", "bob"),
])
async def test_secret_never_shows_unasked(call, pcap, request_, protocol, user):
    file = pcap(web(request_))
    masked = await call("find_credentials", file=file)
    (login,) = masked["credentials"]
    assert (login["protocol"], login["username"]) == (protocol, user)
    assert login["secret"] == "********" and login["encrypted_in_transit"] is False
    everything = [masked, await call("security_scan", file=file),
                  await call("http_requests", file=file),
                  await call("extract_indicators", file=file, public_only=False)]
    assert "HUNTER2" not in json.dumps(everything)
    (shown,) = (await call("find_credentials", file=file, reveal=True))["credentials"]
    assert "HUNTER2" in shown["secret"]


@pytest.mark.parametrize("url, masked", [
    ("http://h.test/a?b=1&c=2#d", None),
    ("http://h.test/a@b", None),
    ("http://bob:x@h.test/", "http://bob:********@h.test/"),
    ("http://key@h.test/", "http://********@h.test/"),
    ("/a?x=1&password=a;b=c&y=2", "/a?x=1&password=********&y=2"),
    ("/a;api_key=x", "/a;api_key=********"),
    ("/a?pass%77ord=x&token=", "/a?pass%77ord=********&token="),
    ("/a?to=http%3A%2F%2Fh%2F%3Ftoken%3Dx", "/a?to=********"),
    ("/a?data=password%3Dx", "/a?data=********"),
])
def test_mask_url(url, masked):
    assert security._mask_url(url) == (masked or url)


# --- work that takes long


async def test_long_telnet_output_is_quick(call, pcap):
    def fill(clock):
        for i in range(100):
            clock.add(eth(MS, MC) / IP(src=S, dst=C)
                      / TCP(sport=23, dport=1500, flags="PA", seq=1 + i * 60000, ack=1)
                      / Raw(b"password" * 7500))

    file = pcap(fill)
    start = time.monotonic()
    assert (await call("find_credentials", file=file))["credentials"] == []
    assert time.monotonic() - start < 8


def test_patterns_are_linear():
    start = time.monotonic()
    for text in ("password" * 20_000, "://" * 50_000, "?a=" * 50_000, "?" * 100_000, "a@" * 50_000):
        security._mask_url(text)
        security._is_secret(text)
        security._is_user(text)
    assert time.monotonic() - start < 3


async def test_parsing_runs_outside_the_event_loop(call, samples, monkeypatch):
    names = ["_collect_logins", "_count_indicators", "_build_sessions", "_judge_connections",
             "_judge_refusals", "_judge_pings", "_judge_arp", "_judge_dns"]
    threads = {}

    def watched(name, function):
        def run(*args):
            threads[name] = threading.current_thread()
            return function(*args)

        return run

    for name in names:
        monkeypatch.setattr(security, name, watched(name, getattr(security, name)))
    await call("security_scan", file=samples["suspicious"])
    await call("extract_indicators", file=samples["web"])
    assert set(threads) == set(names)
    assert threading.current_thread() not in threads.values()


# --- filters, keys and paging


async def test_dns_display_filter_covers_both_directions(call, samples):
    for chosen in (f"ip.src == {C}", f"ip.dst == {C}", 'dns.qry.name == "missing.example.test"'):
        result = await call("dns_queries", file=samples["web"], display_filter=chosen)
        names = [q["name"] for q in result["queries"]]
        assert names[-1] == "missing.example.test" and all(q["response_packet"]
                                                           for q in result["queries"])
        assert len(names) == (1 if "name" in chosen else 2)
    page = await call("dns_queries", file=samples["web"], display_filter="dns", limit=1)
    assert page["has_more"] and page["next_offset"] == 1


async def test_tls_display_filter(call, samples):
    chosen = f"ip.src == {C}"
    assert (await call("tls_sessions", file=samples["suspicious"], display_filter=chosen))["sessions"]
    chosen = "ip.src == 1.2.3.4"
    result = await call("tls_sessions", file=samples["suspicious"], display_filter=chosen)
    assert result["sessions"] == []


async def test_credentials_and_indicators_display_filter(call, pcap):
    file = pcap(logins)
    result = await call("find_credentials", file=file, display_filter="tcp.port == 110")
    assert [c["protocol"] for c in result["credentials"]] == ["POP"]
    result = await call("extract_indicators", file=file, display_filter="udp.port == 161")
    assert result["urls"]["unique"] == 0
    assert result["ip_addresses"]["items"] == [{"value": S, "count": 2}]


async def test_keylog_file(call, pcap, tmp_path):
    file = pcap(lambda clock: tcp_talk(clock, C, S, 1500, 443, TLS_TALK))
    keys = tmp_path / "keys.txt"
    keys.write_text(TLS_KEYS + "\n")
    result = await call("http_requests", file=file)
    assert result["requests"] == [] and "keylog_file" in result["note"]
    assert "embed_tls_keys" in result["note"]
    assert (await call("find_credentials", file=file))["credentials"] == []

    result = await call("http_requests", file=file, keylog_file=str(keys))
    (request,) = result["requests"]
    assert (request["uri"], request["status"]) == ("/secret", 200) and "note" not in result
    result = await call("find_credentials", file=file, keylog_file=str(keys), reveal=True)
    (login,) = result["credentials"]
    assert (login["username"], login["secret"]) == ("user", "tls-pw")
    assert login["encrypted_in_transit"] is True


async def test_no_tls_note_without_tls(call, samples):
    assert "note" not in await call("http_requests", file=samples["misc"])


async def test_next_offset_reaches_everything_once(call, pcap):
    get = b"GET /%d HTTP/1.1\r\nHost: h.test\r\n\r\n"

    def fill(clock):  # two requests in one packet: items and packets differ
        tcp_talk(clock, C, S, 1500, 80, [(True, get % 1 + get % 2), (True, get % 3), (True, get % 4)])

    file, seen, offset = pcap(fill), [], 0
    while offset is not None:
        page = await call("http_requests", file=file, offset=offset, limit=1)
        seen += [r["uri"] for r in page["requests"]]
        assert page["has_more"] == ("next_offset" in page)
        offset = page.get("next_offset")
    assert seen == ["/1", "/2", "/3", "/4"]
