"""Defensive analysis: web, DNS and TLS activity, leaked credentials, signs of attacks."""

from __future__ import annotations

import asyncio
import base64
import binascii
import ipaddress
import json
import re
import statistics
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.parse import unquote

from cryptography import x509
from mcp.server import MCPServer
from pydantic import Field

from .. import runner
from ..common import (
    READ_ONLY,
    SEP,
    CaptureFile,
    DisplayFilter,
    KeylogFile,
    Offset,
    clip,
    field_rows,
    number,
    read_args,
    stat_filter,
)
from ..errors import WiresharkError
from ..paths import input_file

Row = dict[str, str]
Limit = Annotated[int, Field(ge=1, le=500, description="Most items to return.")]
WholeConnections = Annotated[
    str,
    Field(
        description="Display filter that keeps both directions, e.g. 'ip.addr == 10.0.0.1' or "
        "'tcp.stream == 3'. Half a conversation gives wrong results."
    ),
]

# Most rows one check reads. Larger captures are judged by their beginning and marked partial.
MAX_ROWS = 200_000
MAX_CREDENTIALS = 500
# security_scan: findings per answer, and cases shown per finding.
MAX_FINDINGS = 20
MAX_EXAMPLES = 5
MASK = "********"

# Port scan: one source tried this many ports of one target, and most attempts got no connection.
SCAN_MIN_PORTS = 20
# Host sweep: one source tried this many hosts.
SWEEP_MIN_HOSTS = 20
ARP_SWEEP_MIN_HOSTS = 50
# Share of attempts that must fail before scans, sweeps and failed connections are reported.
MIN_FAILED_SHARE = 0.5
FAILED_MIN_CONNECTIONS = 20
# DNS tunnelling: many different, long names below one domain.
TUNNEL_MIN_NAMES = 20
TUNNEL_MIN_NAME_LENGTH = 30
TUNNEL_MIN_LABEL_LENGTH = 20
# Beaconing: many connections to one service with nearly equal pauses.
BEACON_MIN_CONNECTIONS = 8
BEACON_MIN_INTERVAL = 5.0
BEACON_MAX_JITTER = 0.1

SEVERITIES = ("high", "medium", "low", "info")

ENDS = ["ip.src", "ipv6.src", "ip.dst", "ipv6.dst"]
# Connection starts, their answers (SYN+ACK), and scans with unusual flags (FIN, NULL, Xmas).
# Headers quoted inside ICMP errors do not count.
CONNECTION_FILTER = (
    "(tcp.flags.syn == 1 || (tcp.flags.ack == 0 && tcp.flags.reset == 0)) && !icmp && !icmpv6"
)
# Refused packets: UDP to a closed port, and TCP that belongs to no connection. For the latter
# tshark has seen nothing but single ACKs (4) and resets (32) in the stream.
REFUSAL_FILTER = (
    "(udp && ((icmp.type == 3 && icmp.code == 3) || (icmpv6.type == 1 && icmpv6.code == 4))) "
    "|| (tcp.flags.reset == 1 && tcp.flags.ack == 0 && tcp.completeness in {0, 4, 32, 36} "
    "&& !icmp && !icmpv6)"
)
# Systems give ports from here on to programs that connect to others, so few services use them.
FIRST_CLIENT_PORT = 32768

DNS_TYPES = {
    "1": "A", "2": "NS", "5": "CNAME", "6": "SOA", "10": "NULL", "12": "PTR", "15": "MX",
    "16": "TXT", "28": "AAAA", "33": "SRV", "35": "NAPTR", "43": "DS", "46": "RRSIG",
    "48": "DNSKEY", "64": "SVCB", "65": "HTTPS", "252": "AXFR", "255": "ANY", "257": "CAA",
}  # fmt: skip
DNS_CODES = {
    "0": "No error", "1": "Format error", "2": "Server failure", "3": "No such name",
    "4": "Not implemented", "5": "Refused", "9": "Not authorized",
}  # fmt: skip
TLS_VERSIONS = {
    0x0200: "SSL 2.0", 0x0300: "SSL 3.0", 0x0301: "TLS 1.0", 0x0302: "TLS 1.1",
    0x0303: "TLS 1.2", 0x0304: "TLS 1.3",
}  # fmt: skip
OLDEST_GOOD_TLS = 0x0303
WEAK_CIPHER = re.compile(r"RC4|RC2|DES|NULL|EXPORT|anon|_MD5$")

# Protocols that send data readable by anyone on the path, by their name in the protocol tree.
CLEARTEXT = {
    "telnet": "medium", "ftp": "medium", "rlogin": "medium", "rsh": "medium", "tftp": "medium",
    "pop": "medium", "imap": "medium", "smtp": "low", "ldap": "low", "mqtt": "low", "http": "low",
}  # fmt: skip

# Field names, compared in lower case and without separators.
SECRET_KEY = re.compile(
    r"passw|passphrase|passcode|secret|apikey|accesskey|privatekey|credential"
    r"|(pass|pwd|pw|pin|otp|token|auth|sessionid)\d*$"
)
USER_KEY = re.compile(r"\w*username|user(id|login|e?mail)?|uid|login(name|id)?|e?mail(address)?"
                      r"|account(name|id)?|uname|usr")  # fmt: skip
# "user:password" in front of the host of a URL
URL_LOGIN = re.compile(r"//([^/?#\s]*)@")
LOGIN_PROMPT = re.compile(r"(login|user ?name|user)\s*:\s*$", re.I)
PASSWORD_PROMPT = re.compile(r"(password|passcode|passwd)[^:]*:\s*$", re.I)


# --- small helpers -----------------------------------------------------------------------------


def _both(first: str, second: str) -> str:
    return f"({first}) && ({second})" if second.strip() else first


def _quote(text: str) -> str:
    """A display filter string literal that cannot end early."""
    escaped = "".join(
        f"\\x{ord(c):02x}" if ord(c) < 32 or ord(c) == 127 else c
        for c in text.replace("\\", "\\\\").replace('"', '\\"')
    )
    return f'"{escaped}"'


def _is_secret(key: str) -> bool:
    return bool(SECRET_KEY.search(re.sub(r"[\W_]", "", key.lower())))


def _is_user(key: str) -> bool:
    """Only clear names of a login, because the value is shown."""
    last = next((p for p in reversed(re.split(r"[^\w\- ]+", key)) if p), "")  # user[email]
    return bool(USER_KEY.fullmatch(re.sub(r"[\W_]", "", last.lower()))) and not _is_secret(key)


def _mask_url(url: str, depth: int = 2) -> str:
    """Hide passwords and tokens in a URL, also in URLs passed as a parameter."""

    def parameter(match: re.Match[str]) -> str:
        value = unquote(match[3])
        hidden = _is_secret(unquote(match[2])) or (
            depth > 0 and _mask_url(f"?{value}", depth - 1) != f"?{value}"
        )
        return f"{match[1]}{match[2]}={MASK if value and hidden else match[3]}"

    url = URL_LOGIN.sub(
        lambda m: f"//{m[1].partition(':')[0] + ':' if ':' in m[1] else ''}{MASK}@", url
    )
    return re.sub(r"([?&;#])([^?&;#=]*)=([^&]*)", parameter, url)


def _page(key: str, items: list[Any], offset: int, read: int, more: bool) -> dict[str, Any]:
    """One page of a list. ``read``: how many matching packets it took."""
    answer = {key: items, "offset": offset, "has_more": more}
    if more:
        answer["next_offset"] = offset + read
    return answer


def _first(value: str) -> str:
    return value.split(SEP, 1)[0]


def _ends(row: Row) -> tuple[str, str]:
    """Source and destination address; the outer pair when packets are tunnelled."""
    return (
        _first(row["ip.src"] or row["ipv6.src"]),
        _first(row["ip.dst"] or row["ipv6.dst"]),
    )


def _is(side: Literal["src", "dst"], *addresses: str) -> str:
    field = f"{'ipv6' if ':' in addresses[0] else 'ip'}.{side}"
    if len(addresses) == 1:
        return f"{field} == {addresses[0]}"
    return f"{field} in {{{', '.join(addresses)}}}"


def _epoch(row: Row) -> float:
    return float(row["frame.time_epoch"] or 0)


def _iso(seconds: float) -> str:
    return datetime.fromtimestamp(seconds, UTC).isoformat(timespec="milliseconds")


async def _rows(
    file: str, fields: Sequence[str], display_filter: str, **options: Any
) -> tuple[list[Row], bool]:
    """field_rows that leaves out fields an older tshark does not know."""
    try:
        return await field_rows(file, fields, display_filter, **options)
    except WiresharkError as error:
        if "fields aren't valid" not in str(error):
            raise
        unknown = {line.strip() for line in str(error).splitlines()}
        known = [f for f in fields if f not in unknown]
        if len(known) == len(fields):
            raise
        rows, more = await field_rows(file, known, display_filter, **options)
        return [dict.fromkeys(fields, "") | row for row in rows], more


# --- HTTP and DNS ------------------------------------------------------------------------------


async def _http_requests(
    file: str, display_filter: str, offset: int, limit: int, keylog_file: str | None
) -> dict[str, Any]:
    fields = [
        "http.request.method", "http.host", "http.request.uri", "http.request.full_uri",
        "http.user_agent",
    ]  # fmt: skip
    rows, more = await _rows(
        file,
        ["frame.number", "frame.time_epoch", *ENDS, "tcp.dstport", "tcp.stream", *fields],
        _both("http.request", display_filter),
        offset=offset,
        limit=limit,
        keylog_file=keylog_file,
    )
    answers: dict[str, list[Row]] = defaultdict(list)
    if rows:
        packets = ", ".join(r["frame.number"] for r in rows)
        names = ["http.request_in", "http.response.code", "http.time"]
        found, _ = await _rows(
            file,
            ["frame.number", *names],
            f"http.request_in in {{{packets}}}",
            limit=limit * 10,
            keylog_file=keylog_file,
        )
        for row in found:
            asked, codes, times = (row[n].split(SEP) for n in names)
            for i, code in enumerate(codes):
                # Of several responses in one packet tshark links and times only the first.
                request = asked[min(i, len(asked) - 1)]
                seconds = times[i] if i < len(times) else ""
                if code and not code.startswith("1"):  # skip "100 Continue"
                    answers[request].append(
                        {"packet": row["frame.number"], "code": code, "time": seconds}
                    )

    requests = []
    for row in rows:
        client, server = _ends(row)
        # Several requests can share a packet. When one of them lacks a field, nothing tells which.
        count = row["http.request.method"].count(SEP) + 1
        split = {f: row[f].split(SEP) for f in fields}
        replies = answers[row["frame.number"]]
        for i in range(count):
            item = {f: v[i] if len(v) == count else " | ".join(v) for f, v in split.items()}
            reply = replies[i] if i < len(replies) else None
            requests.append(
                {
                    "packet": int(row["frame.number"]),
                    "time": _iso(_epoch(row)),
                    "client": client,
                    "server": server,
                    "server_port": number(_first(row["tcp.dstport"])),
                    "stream": number(_first(row["tcp.stream"])),
                    "method": item["http.request.method"],
                    "host": item["http.host"].rpartition("@")[2],
                    "uri": clip(_mask_url(item["http.request.uri"]), 2000)[0],
                    "url": clip(_mask_url(item["http.request.full_uri"]), 2000)[0],
                    "user_agent": item["http.user_agent"],
                    "status": number(reply["code"]) if reply else None,
                    "response_packet": int(reply["packet"]) if reply else None,
                    "response_seconds": number(reply["time"]) if reply else None,
                }
            )
    answer = _page("requests", requests, offset, len(rows), more)
    if not rows and offset == 0:
        hidden, _ = await _rows(file, ["frame.number"], "tls || quic", limit=1)
        if hidden and keylog_file:
            answer["note"] = (
                "No HTTP/1 requests, also not after decryption. The keys may not fit, or the "
                "traffic is HTTP/2 or HTTP/3: try extract_fields with http2.headers.path."
            )
        elif hidden:
            answer["note"] = (
                "No readable HTTP requests, but this capture holds TLS traffic, which is "
                "encrypted. To read it, pass keylog_file, or store the keys in the capture with "
                "embed_tls_keys. tls_sessions shows the servers without keys."
            )
    return answer


async def _dns_queries(
    file: str,
    name_contains: str,
    only_errors: bool,
    display_filter: str,
    offset: int,
    limit: int,
) -> dict[str, Any]:
    # One row per exchange: the response, or the query when no response was captured.
    # Knowing that needs two passes.
    chosen = "dns && (dns.flags.response == 1 || !dns.response_in)"
    if only_errors:
        chosen = "dns && (dns.flags.rcode != 0 || (dns.flags.response == 0 && !dns.response_in))"
    if name_contains:
        chosen = f"({chosen}) && lower(dns.qry.name) contains {_quote(name_contains.lower())}"
    answer_fields = [
        "dns.cname", "dns.a", "dns.aaaa", "dns.ptr.domain_name", "dns.mx.mail_exchange",
        "dns.srv.target",
    ]  # fmt: skip
    fields = [
        "frame.number", "frame.time_epoch", *ENDS, "dns.flags.response", "dns.qry.name",
        "dns.qry.type", "dns.flags.rcode", "dns.time", "dns.response_to", *answer_fields,
        "dns.ns", "dns.txt",
    ]  # fmt: skip
    if display_filter.strip():
        # The filter may match the query or the response, so compare whole exchanges.
        wanted, (rows, more) = await asyncio.gather(
            _rows(file, ["frame.number", "dns.response_to"], _both("dns", display_filter),
                  limit=MAX_ROWS, two_pass=True),
            _rows(file, fields, chosen, limit=MAX_ROWS, two_pass=True),
        )  # fmt: skip
        numbers = {r["dns.response_to"] or r["frame.number"] for r in wanted[0]}
        rows = [r for r in rows if (r["dns.response_to"] or r["frame.number"]) in numbers]
        more = more or len(rows) > offset + limit
        rows = rows[offset : offset + limit]
    else:
        rows, more = await _rows(
            file, fields, chosen, offset=offset, limit=limit, two_pass=True
        )
    queries = []
    for row in rows:
        source, target = _ends(row)
        answered = row["dns.flags.response"] in ("1", "True")
        kind, code = _first(row["dns.qry.type"]), _first(row["dns.flags.rcode"])
        answers = [v for f in answer_fields for v in row[f].split(SEP) if v]
        if kind == "2":  # otherwise these are only hints about who is responsible
            answers += [v for v in row["dns.ns"].split(SEP) if v]
        if row["dns.txt"]:
            answers.append(clip(row["dns.txt"].replace(SEP, " "), 300)[0])
        queries.append(
            {
                "query_packet": number(row["dns.response_to"]) if answered
                else int(row["frame.number"]),
                "response_packet": int(row["frame.number"]) if answered else None,
                "time": _iso(_epoch(row)),
                "client": target if answered else source,
                "server": source if answered else target,
                "name": _first(row["dns.qry.name"]),
                "type": DNS_TYPES.get(kind, f"TYPE{kind}" if kind else ""),
                "result": DNS_CODES.get(code, f"Code {code}") if answered else "No response",
                "answers": answers[:20],
                "answer_count": len(answers),
                "response_seconds": number(row["dns.time"]),
            }
        )  # fmt: skip
    return _page("queries", queries, offset, len(rows), more)


# --- TLS ---------------------------------------------------------------------------------------


def _tls_version(row: Row) -> int | None:
    """Best version in a hello. TLS 1.3 stands only in the supported_versions extension."""
    listed = row["tls.handshake.extensions.supported_version"] or row["tls.handshake.version"]
    versions = [int(v, 16) for v in listed.split(SEP) if v]
    # Drop GREASE (0x0a0a, 0x1a1a ...): placeholder values that mean nothing.
    versions = [v for v in versions if v & 0x0F0F != 0x0A0A]
    return max(versions, default=None)


def _version_name(version: int | None) -> str | None:
    if version is None:
        return None
    if version >> 8 == 0x7F:
        return f"TLS 1.3 draft {version & 0xFF}"
    return TLS_VERSIONS.get(version, f"0x{version:04x}")


def _certificate(field: str, seen_at: float) -> dict[str, Any] | None:
    """Facts about the first certificate of the chain, which is the server's own."""
    if not field:
        return None
    try:
        cert = x509.load_der_x509_certificate(bytes.fromhex(_first(field).replace(":", "")))
        try:
            names = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
            hosts = names.value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            hosts = []
        start, end = cert.not_valid_before_utc, cert.not_valid_after_utc
        return {
            "subject": cert.subject.rfc4514_string(),
            "issuer": cert.issuer.rfc4514_string(),
            "self_signed": cert.subject == cert.issuer,
            "valid_from": start.isoformat(),
            "valid_until": end.isoformat(),
            "valid_at_capture_time": start.timestamp() <= seen_at <= end.timestamp(),
            "names": hosts[:20],
        }
    except ValueError:
        return {"error": "The certificate could not be read."}


async def _cipher_names(file: str, display_filter: str, limit: int) -> dict[str, list[str]]:
    """Cipher suite names by packet number. Only packet list columns carry resolved names."""
    columns = '"n","%Cus:frame.number:0:R","c","%Cus:tls.handshake.ciphersuite:0:R"'
    page = await runner.run_lines(
        "tshark",
        [*read_args(file, display_filter), "-o", f"gui.column.format:{columns}", "-T", "tabs"],
        limit=limit,
    )
    names = {}
    for line in page.lines:
        packet, _, ciphers = line.partition("\t")
        names[packet.strip()] = [c.strip() for c in ciphers.split(",") if c.strip()]
    return names


def _stream(row: Row) -> str:
    kind = "tcp" if row["tcp.stream"] else "udp"
    return f"{kind}.stream == {_first(row[f'{kind}.stream'])}"


async def _tls_sessions(
    file: str, display_filter: str, offset: int, limit: int
) -> tuple[list[dict[str, Any]], int, bool]:
    """Sessions, the number of ClientHellos read for them, and whether there are more."""
    base = ["frame.number", "frame.time_epoch", *ENDS, "tcp.stream", "udp.stream"]
    hello = ["tls.handshake.version", "tls.handshake.extensions.supported_version"]
    clients, more = await _rows(
        file,
        [*base, *hello, "tcp.dstport", "udp.dstport", "tls.handshake.extensions_server_name",
         "tls.handshake.extensions_alpn_str", "tls.handshake.ja3", "tls.handshake.ja4"],
        _both("tls.handshake.type == 1", display_filter),
        offset=offset,
        limit=limit,
    )  # fmt: skip
    if not clients:
        return [], 0, more

    answer = "(tls.handshake.type == 2 || tls.handshake.type == 11)"
    names = "tls.handshake.type == 1 || tls.handshake.type == 2"
    if len(clients) <= 500:  # a longer list would not fit on a command line
        parts = []
        for kind in ("tcp", "udp"):
            ids = {_first(r[f"{kind}.stream"]) for r in clients if _stream(r).startswith(kind)}
            if ids:
                parts.append(f"{kind}.stream in {{{', '.join(sorted(ids, key=int))}}}")
        only = " || ".join(parts)
        answer, names = _both(answer, only), _both(names, only)
    (servers, _), ciphers = await asyncio.gather(
        _rows(
            file,
            [*base, *hello, "tls.handshake.type", "tls.handshake.ja3s",
             "tls.handshake.certificate"],
            answer,
            limit=MAX_ROWS,
        ),
        _cipher_names(file, names, MAX_ROWS),
    )  # fmt: skip
    sessions = await asyncio.to_thread(_build_sessions, clients, servers, ciphers)
    return sessions, len(clients), more


def _build_sessions(
    clients: list[Row], servers: list[Row], ciphers: dict[str, list[str]]
) -> list[dict[str, Any]]:
    hellos: dict[str, Row] = {}
    certificates: dict[str, dict[str, Any] | None] = {}
    for row in servers:
        key = _stream(row)
        if "2" in row["tls.handshake.type"].split(SEP):
            hellos[key] = row  # the last one: an earlier one may only ask for a new ClientHello
        if row["tls.handshake.certificate"] and key not in certificates:
            certificates[key] = _certificate(row["tls.handshake.certificate"], _epoch(row))

    sessions: dict[str, dict[str, Any]] = {}
    for row in clients:
        key = _stream(row)
        if key in sessions:  # second ClientHello after a HelloRetryRequest
            continue
        client, server = _ends(row)
        reply = hellos.get(key)
        offered, chosen = _tls_version(row), _tls_version(reply) if reply else None
        suites = ciphers.get(row["frame.number"], [])
        chosen_suites = ciphers.get(reply["frame.number"], []) if reply else []
        cipher = chosen_suites[0] if chosen_suites else None
        weak_offers = [c for c in suites if WEAK_CIPHER.search(c)]
        certificate = certificates.get(key)

        weak = []
        if chosen is not None and chosen < OLDEST_GOOD_TLS:
            weak.append(f"old version in use: {_version_name(chosen)}")
        elif chosen is None and offered is not None and offered < OLDEST_GOOD_TLS:
            weak.append(f"client supports nothing newer than {_version_name(offered)}")
        if cipher and WEAK_CIPHER.search(cipher):
            weak.append(f"weak cipher in use: {cipher}")
        elif cipher is None and weak_offers:
            weak.append(f"client offers weak ciphers: {', '.join(weak_offers[:5])}")
        if certificate and certificate.get("valid_at_capture_time") is False:
            weak.append("certificate was not valid at the time of the capture")

        port = row["tcp.dstport"] or row["udp.dstport"]
        sessions[key] = {
            "packet": int(row["frame.number"]),
            "time": _iso(_epoch(row)),
            "stream_filter": key,
            "client": client,
            "server": server,
            "server_port": number(_first(port)),
            "server_name": _first(row["tls.handshake.extensions_server_name"]) or None,
            "offered_version": _version_name(offered),
            "chosen_version": _version_name(chosen),
            "chosen_cipher": cipher,
            "offered_weak_ciphers": weak_offers[:10],
            "alpn_offered": [a for a in row["tls.handshake.extensions_alpn_str"].split(SEP) if a],
            "ja3": _first(row["tls.handshake.ja3"]) or None,
            "ja3s": (_first(reply["tls.handshake.ja3s"]) or None) if reply else None,
            "ja4": _first(row["tls.handshake.ja4"]) or None,
            "certificate": certificate,
            "weak": weak,
        }
    return list(sessions.values())


# --- credentials -------------------------------------------------------------------------------

CREDENTIAL_FIELDS = [
    "ftp.request.command", "ftp.request.arg", "pop.request.command", "pop.request.parameter",
    "imap.request.username", "imap.request.password", "smtp.auth.username", "smtp.auth.password",
    "smtp.auth.username_password", "http.authbasic", "http.authorization",
    "http.proxy_authorization", "http.request.full_uri", "http.request.uri.query.parameter",
    "urlencoded-form.key", "urlencoded-form.value", "json.member_with_value", "telnet.data",
    "snmp.community", "ldap.name", "ldap.simple", "mqtt.username", "mqtt.passwd", "pap.peer_id",
    "pap.password",
]  # fmt: skip
CREDENTIAL_FILTER = (
    'ftp.request.command in {"USER", "PASS"} || pop.request.command in {"USER", "PASS"} '
    "|| imap.request.password || smtp.auth.username || smtp.auth.password "
    "|| smtp.auth.username_password || http.authorization || http.proxy_authorization "
    '|| http.request.uri.query.parameter || http.request.full_uri contains "@" '
    "|| (http.request && (urlencoded-form || json)) || telnet.data || snmp.community "
    "|| ldap.simple || mqtt.passwd || pap.password"
)
# Bodies that look like JSON although their content type does not say so.
JSON_BODY_FILTER = (
    "http.request && !json && !urlencoded-form && http.content_length < 100000 "
    '&& http.file_data matches "^\\\\s*[{\\\\[]"'
)
AUTH_SCHEMES = {
    name.lower(): name
    for name in ("Basic", "Bearer", "Digest", "NTLM", "Negotiate", "OAuth", "Token", "ApiKey",
                 "HOBA", "Mutual", "DPoP", "AWS4-HMAC-SHA256")
}  # fmt: skip
PROMPT_LENGTH = 200  # a login prompt is the end of what the server sent
TYPED_LENGTH = 1000


def _base64(text: str) -> str:
    try:
        return base64.b64decode(text, validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return text


def _secret_pairs(pairs: Iterable[tuple[str, str]]) -> list[tuple[str, str, str]]:
    """(user, field name, secret) for each secret among key/value pairs."""
    pairs = [(k, v) for k, v in pairs if v]
    user = next((v for k, v in pairs if _is_user(k)), "")
    # Tokens against request forgery are in nearly every form and no login.
    return [
        (user, k, v) for k, v in pairs if _is_secret(k) and not re.search("[cx]srf", k, re.I)
    ]


def _json_pairs(field: str) -> list[tuple[str, str]]:
    """Every "key": value of a JSON body, given as tshark's hex or, in old versions, as text."""
    try:
        text = bytes.fromhex(field.replace(":", "")).decode("utf-8", "replace")
    except ValueError:
        text = field
    try:
        left = [json.loads(text)]
    except (ValueError, RecursionError):
        return []
    pairs = []
    while left:
        item = left.pop()
        if isinstance(item, dict):
            pairs += [(k, str(v)) for k, v in item.items() if isinstance(v, str | int | float)]
            left += item.values()
        elif isinstance(item, list):
            left += item
    return pairs


class _Logins:
    """Collects logins packet by packet; some protocols spread one over several packets."""

    def __init__(self) -> None:
        self.found: dict[tuple, dict[str, Any]] = {}
        self.packets: set[int] = set()
        self._users: dict[tuple[str, str], str] = {}
        self._telnet: dict[str, dict[str, str]] = {}

    def add(self, row: Row, protocol: str, user: str, secret: str, server: str = "") -> None:
        client, target = _ends(row)
        side = "dstport"
        if server and server == client:
            client, target, side = target, client, "srcport"
        packet = int(row["frame.number"])
        self.packets.add(packet)
        user, secret = clip(user, 300)[0], clip(secret, 2000)[0]
        key = (protocol, client, target, user, secret)
        if key in self.found:
            self.found[key]["times_seen"] += 1
            return
        port = _first(row[f"tcp.{side}"] or row[f"udp.{side}"])
        self.found[key] = {
            "packet": packet,
            "protocol": protocol,
            "client": client,
            "server": target,
            "server_port": number(port),
            "username": user or None,
            "secret": secret,
            "times_seen": 1,
            # Readable here only because the TLS keys are known.
            "encrypted_in_transit": "tls" in row["frame.protocols"].split(":"),
        }

    def add_pairs(self, row: Row, protocol: str, pairs: Iterable[tuple[str, str]]) -> None:
        for user, key, secret in _secret_pairs(pairs):
            self.add(row, f"{protocol} '{clip(key, 100)[0]}'", user, secret)

    def read(self, row: Row) -> None:
        stream = row["tcp.stream"]
        for name, argument in (("ftp", "arg"), ("pop", "parameter")):
            command = row[f"{name}.request.command"].upper()
            value = row[f"{name}.request.{argument}"]
            if command == "USER":
                self._users[name, stream] = value
                self.packets.add(int(row["frame.number"]))
            elif command == "PASS":
                self.add(row, name.upper(), self._users.get((name, stream), ""), value)

        if row["imap.request.password"]:
            user, secret = row["imap.request.username"], row["imap.request.password"]
            self.add(row, "IMAP", user.strip('"'), secret.strip('"'))
        if row["smtp.auth.username"]:
            self._users["smtp", stream] = _base64(row["smtp.auth.username"])
            self.packets.add(int(row["frame.number"]))
        if row["smtp.auth.password"]:
            user = self._users.get(("smtp", stream), "")
            self.add(row, "SMTP", user, _base64(row["smtp.auth.password"]))
        if row["smtp.auth.username_password"]:  # base64 of "\0user\0password"
            parts = _base64(row["smtp.auth.username_password"]).split("\0")
            self.add(row, "SMTP", parts[-2] if len(parts) > 1 else "", parts[-1])
        self._read_http(row)

        if row["snmp.community"]:
            # Answers carry the community too, so the sender may be the server.
            answer = _first(row["udp.srcport"]) == "161"
            self.add(row, "SNMP community", "", row["snmp.community"], _ends(row)[0] * answer)
        if row["ldap.simple"]:
            self.add(row, "LDAP", row["ldap.name"], row["ldap.simple"])
        if row["mqtt.passwd"]:
            self.add(row, "MQTT", row["mqtt.username"], row["mqtt.passwd"])
        if row["pap.password"]:
            self.add(row, "PPP PAP", row["pap.peer_id"], row["pap.password"])
        if row["telnet.data"]:
            self._read_telnet(row, stream)

    def _read_http(self, row: Row) -> None:
        for login in filter(None, row["http.authbasic"].split(SEP)):
            user, _, secret = login.partition(":")
            if secret:
                self.add(row, "HTTP Basic", user, secret)
            else:  # some services take an access key as the user name, without a password
                self.add(row, "HTTP Basic", "", user)
        for header in ("http.authorization", "http.proxy_authorization"):
            for value in filter(None, row[header].split(SEP)):
                name, _, secret = value.partition(" ")
                scheme = AUTH_SCHEMES.get(name.lower())
                if scheme == "Basic" and row["http.authbasic"]:
                    continue
                if scheme and secret:
                    self.add(row, f"HTTP {scheme}", "", secret)
                else:  # the first word may already be the secret
                    self.add(row, "HTTP Authorization", "", value)
        for url in row["http.request.full_uri"].split(SEP):
            if login := URL_LOGIN.search(url):
                user, colon, secret = login[1].partition(":")
                self.add(row, "HTTP URL", user if colon else "", secret if colon else user)

        query = row["http.request.uri.query.parameter"].split(SEP)
        split = (p.partition("=") for p in query)
        self.add_pairs(row, "HTTP URL parameter", [(unquote(k), unquote(v)) for k, _, v in split])
        keys = row["urlencoded-form.key"].split(SEP)
        values = row["urlencoded-form.value"].split(SEP)
        if len(keys) != len(values):  # nothing tells which value belongs to which key
            keys, values = [k for k in keys if _is_secret(k)][:1], [" | ".join(values)]
        self.add_pairs(row, "HTTP form", zip(keys, values))
        members = row["json.member_with_value"].split(SEP)
        self.add_pairs(row, "HTTP JSON", [m.partition(":")[::2] for m in members])

    def _read_telnet(self, row: Row, stream: str) -> None:
        """Telnet has no login command: follow the prompts and what is typed after them."""
        source, _ = _ends(row)
        data = row["telnet.data"]
        for wanted, prompt in (("user", LOGIN_PROMPT), ("secret", PASSWORD_PROMPT)):
            if prompt.search(data[-PROMPT_LENGTH:]):
                old = self._telnet.get(stream, {})
                self._telnet[stream] = {
                    "server": source, "wanted": wanted, "typed": "", "user": old.get("user", ""),
                }  # fmt: skip
                return
        state = self._telnet.get(stream)
        if state is None or source == state["server"] or not state["wanted"]:
            return
        typed = re.split(r"[\r\n]", data, maxsplit=1)
        state["typed"] = (state["typed"] + typed[0][:TYPED_LENGTH])[:TYPED_LENGTH]
        if len(typed) == 1:
            return
        if state["wanted"] == "user":
            state["user"] = state["typed"]
        elif state["typed"]:
            self.add(row, "Telnet", state["user"], state["typed"], state["server"])
        state["wanted"] = ""


def _collect_logins(
    rows: list[Row], bodies: list[Row], tap: str, reveal: bool
) -> list[dict[str, Any]]:
    logins = _Logins()
    for row in rows:
        logins.read(row)
    for row in bodies:
        logins.add_pairs(row, "HTTP JSON", _json_pairs(row["http.file_data"]))
    found = list(logins.found.values())
    for item in found:
        if not reveal:
            item["secret"] = MASK
    # tshark's own list names no secrets, but may know logins that the fields above do not.
    for line in tap.splitlines():
        if not re.match(r"\d+\s", line):
            continue
        packet, protocol = int(line.split(maxsplit=1)[0]), line[11:27].strip()
        user = re.split(r"\s{2,}|\s*Username in packet", line[28:].strip(), maxsplit=1)[0]
        if packet not in logins.packets:
            found.append(
                {"packet": packet, "protocol": protocol, "client": None, "server": None,
                 "server_port": None, "username": None if user in ("", "n.a.") else user,
                 "secret": None, "times_seen": 1, "encrypted_in_transit": None}
            )  # fmt: skip
    return sorted(found, key=lambda item: item["packet"])


async def _credentials(
    file: str, reveal: bool, display_filter: str = "", keylog_file: str | None = None
) -> tuple[list[dict[str, Any]], bool]:
    """All logins, and whether some packets were left out."""
    path = input_file(file)
    base = ["frame.number", "frame.protocols", *ENDS, "tcp.stream", "tcp.srcport", "tcp.dstport",
            "udp.srcport", "udp.dstport"]  # fmt: skip
    tap = [*read_args(path, keylog_file=keylog_file), "-q", "-z", "credentials"]
    if display_filter.strip():  # this list takes no filter, so let tshark read less
        tap += ["-2", "-R", display_filter.strip()]
    options = {"limit": MAX_ROWS, "keylog_file": keylog_file}
    (rows, cut), (bodies, bodies_cut), listed = await asyncio.gather(
        _rows(file, [*base, *CREDENTIAL_FIELDS], _both(CREDENTIAL_FILTER, display_filter),
              **options),
        _rows(file, [*base, "http.file_data"], _both(JSON_BODY_FILTER, display_filter), **options),
        runner.run("tshark", tap, cache_files=[path]),
    )  # fmt: skip
    found = await asyncio.to_thread(_collect_logins, rows, bodies, listed.stdout, reveal)
    return found, cut or bodies_cut


# --- indicators --------------------------------------------------------------------------------


def _public_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return ip.is_global and not ip.is_multicast


def _is_address(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
    except ValueError:
        return False
    return True


def _public_name(name: str) -> bool:
    local = (".local", ".lan", ".home", ".internal", ".localdomain", ".localhost", ".arpa")
    return "." in name and not name.endswith(local)


async def _addresses(file: str, display_filter: str) -> Counter[str]:
    """Packets per IP address. tshark counts them, so the size of the capture does not matter."""
    path = input_file(file)
    only = stat_filter(display_filter)
    args = [*read_args(path), "-q", "-z", f"endpoints,ip{only}", "-z", f"endpoints,ipv6{only}"]
    text = (await runner.run("tshark", args, cache_files=[path])).stdout
    counts: Counter[str] = Counter()
    for line in text.splitlines():
        if (match := re.match(r"(\S+)\s+(\d+)\s+\d+", line)) and _is_address(match[1]):
            counts[match[1]] += int(match[2])
    return counts


def _count_indicators(
    addresses: Counter[str], rows: list[Row], public_only: bool, limit: int
) -> dict[str, Any]:
    domains, urls, agents, tls_names = Counter(), Counter(), Counter(), Counter()
    for row in rows:
        host = re.sub(r":\d+$", "", row["http.host"].rpartition("@")[2]).strip("[]")
        for value in (row["dns.qry.name"], host):
            value = value.rstrip(".").lower()
            if value and not _is_address(value) and value != "<root>":
                domains[value] += 1
        if row["http.request.full_uri"]:
            urls[clip(_mask_url(row["http.request.full_uri"]), 2000)[0]] += 1
        if row["http.user_agent"]:
            agents[row["http.user_agent"]] += 1
        if row["tls.handshake.extensions_server_name"]:
            tls_names[row["tls.handshake.extensions_server_name"].lower()] += 1
    if public_only:
        addresses = Counter({a: n for a, n in addresses.items() if _public_address(a)})
        domains = Counter({d: n for d, n in domains.items() if _public_name(d)})
        tls_names = Counter({d: n for d, n in tls_names.items() if _public_name(d)})

    def top(counts: Counter[str]) -> dict[str, Any]:
        return {
            "unique": len(counts),
            "has_more": len(counts) > limit,
            "items": [{"value": v, "count": n} for v, n in counts.most_common(limit)],
        }

    return {
        "ip_addresses": top(addresses),
        "domains": top(domains),
        "urls": top(urls),
        "user_agents": top(agents),
        "tls_server_names": top(tls_names),
    }


async def _indicators(
    file: str, public_only: bool, display_filter: str, limit: int
) -> dict[str, Any]:
    names = [
        "dns.qry.name", "http.host", "http.request.full_uri", "http.user_agent",
        "tls.handshake.extensions_server_name",
    ]  # fmt: skip
    chosen = "(dns && dns.flags.response == 0) || http.request || tls.handshake.type == 1"
    addresses, (rows, partial) = await asyncio.gather(
        _addresses(file, display_filter),
        _rows(file, names, _both(chosen, display_filter), limit=MAX_ROWS, first_only=True),
    )
    counts = await asyncio.to_thread(_count_indicators, addresses, rows, public_only, limit)
    return counts | {"public_only": public_only, "partial": partial}


# --- security scan -----------------------------------------------------------------------------


def _finding(
    check: str, severity: str, title: str, explanation: str, evidence: Any, display_filter: str
) -> dict[str, Any]:
    return {
        "check": check,
        "severity": severity,
        "title": title,
        "explanation": explanation,
        "evidence": evidence,
        "display_filter": display_filter,
    }


def _examples(items: list[dict[str, Any]]) -> dict[str, Any]:
    """Similar cases of one finding: how many there are, and the first few."""
    return {"count": len(items), "examples": items[:MAX_EXAMPLES]}


Findings = list[dict[str, Any]]
Check = tuple[Findings, bool]  # findings, and whether some packets were left out


def _port_scan(
    kind: str, source: str, scans: list[dict[str, Any]], sign: str, packets: str
) -> dict[str, Any]:
    """One finding for all targets that ``source`` scanned."""
    scans.sort(key=lambda s: -s["ports_tried"])
    targets = [s["target"] for s in scans]
    whom = f"to {targets[0]}" if len(targets) == 1 else f"against {len(targets)} hosts"
    return _finding(
        "port_scan", "high", f"{kind} from {source} {whom}",
        f"{source} tried up to {scans[0]['ports_tried']} different ports of a host, and {sign}. "
        "This is how a scanner looks for open services. It is harmless if you or your monitoring "
        "ran the scan.",
        {"source": source, **_examples(scans)},
        f"{_is('src', source)} && {_is('dst', *targets[:MAX_EXAMPLES])} && {packets}",
    )  # fmt: skip


def _judge_connections(rows: list[Row]) -> Findings:
    answered = {r["tcp.stream"] for r in rows if r["tcp.flags.ack"] in ("1", "True")}
    attempts: dict[str, dict[str, Any]] = {}
    for row in rows:
        if row["tcp.flags.ack"] in ("1", "True") or row["tcp.stream"] in attempts:
            continue  # an answer, or a repeated SYN
        source, target = _ends(row)
        attempts[row["tcp.stream"]] = {
            "packet": int(row["frame.number"]),
            "time": _epoch(row),
            "source": source,
            "target": target,
            "port": int(row["tcp.dstport"]),
            "failed": row["tcp.stream"] not in answered,
        }

    by_pair, by_service, by_source, by_flow = (defaultdict(list) for _ in range(4))
    for item in attempts.values():
        source, target, port = item["source"], item["target"], item["port"]
        by_pair[source, target].append(item)
        by_service[source, port].append(item)
        by_source[source].append(item)
        by_flow[source, target, port].append(item)

    def mostly_failed(items: list[dict[str, Any]]) -> bool:
        return sum(i["failed"] for i in items) >= len(items) * MIN_FAILED_SHARE

    # Similar cases of one source become one finding.
    scans, sweeps, beacons = (defaultdict(list) for _ in range(3))
    for (source, target), items in by_pair.items():
        ports = {i["port"] for i in items}
        if len(ports) >= SCAN_MIN_PORTS and mostly_failed(items):
            scans[source].append(
                {
                    "target": target,
                    "ports_tried": len(ports),
                    "lowest_port": min(ports),
                    "highest_port": max(ports),
                    "open_ports": sorted({i["port"] for i in items if not i["failed"]})[:20],
                    "first_packet": items[0]["packet"],
                    "seconds": round(items[-1]["time"] - items[0]["time"], 3),
                }
            )
    for (source, port), items in by_service.items():
        targets = sorted({i["target"] for i in items})
        if len(targets) >= SWEEP_MIN_HOSTS and mostly_failed(items):
            sweeps[source].append(
                {
                    "port": port,
                    "hosts_tried": len(targets),
                    "example_hosts": targets[:MAX_EXAMPLES],
                    "first_packet": items[0]["packet"],
                }
            )
    for (source, target, port), items in by_flow.items():
        if len(items) < BEACON_MIN_CONNECTIONS:
            continue
        times = sorted(i["time"] for i in items)
        gaps = [b - a for a, b in zip(times, times[1:])]
        interval = statistics.median(gaps)
        if interval < BEACON_MIN_INTERVAL:
            continue
        # The median ignores a few missed or extra contacts.
        jitter = statistics.median(abs(g - interval) for g in gaps) / interval
        if jitter <= BEACON_MAX_JITTER:
            beacons[source].append(
                {
                    "target": target,
                    "port": port,
                    "connections": len(items),
                    "interval_seconds": round(interval, 2),
                    "jitter": round(jitter, 3),
                    "first_packet": items[0]["packet"],
                }
            )

    findings = [
        _port_scan("Port scan", source, cases, "most attempts did not lead to a connection",
                   "tcp.flags.ack == 0")
        for source, cases in scans.items()
    ]  # fmt: skip
    for source, cases in sweeps.items():
        cases.sort(key=lambda c: -c["hosts_tried"])
        ports = ", ".join(str(c["port"]) for c in cases[:MAX_EXAMPLES])
        what = f"port {ports}" if len(cases) == 1 else f"{len(cases)} ports"
        findings.append(
            _finding(
                "host_sweep", "high", f"Host sweep from {source} on {what}",
                f"{source} tried the same port on up to {cases[0]['hosts_tried']} hosts, mostly "
                "without success. Worms and scanners search for one vulnerable service this way.",
                {"source": source, **_examples(cases)},
                f"{_is('src', source)} && tcp.dstport in {{{ports}}} && tcp.flags.ack == 0",
            )
        )  # fmt: skip
    for source, items in by_source.items():
        failed = [i for i in items if i["failed"]]
        known = source in scans or source in sweeps
        if known or len(failed) < FAILED_MIN_CONNECTIONS or not mostly_failed(items):
            continue
        services = Counter(f"{i['target']} port {i['port']}" for i in failed)
        findings.append(
            _finding(
                "failed_connections", "medium", f"Many failed connections from {source}",
                f"{len(failed)} of {len(items)} connection attempts of {source} were refused or "
                "not answered. Common reasons are a service that is down, a firewall, or a "
                "program looking for hosts. If only one direction was captured, ignore this.",
                {
                    "source": source,
                    "attempts": len(items),
                    "failed": len(failed),
                    "most_failed": [
                        {"service": s, "count": n} for s, n in services.most_common(MAX_EXAMPLES)
                    ],
                    "first_packet": failed[0]["packet"],
                },
                f"{_is('src', source)} && tcp.flags.syn == 1 && tcp.flags.ack == 0",
            )
        )  # fmt: skip
    for source, cases in beacons.items():
        cases.sort(key=lambda c: -c["connections"])
        top = cases[0]
        whom = f"{len(cases)} services"
        if len(cases) == 1:
            whom = f"{top['target']} port {top['port']}"
        flows = " || ".join(
            f"({_is('dst', c['target'])} && tcp.dstport == {c['port']})"
            for c in cases[:MAX_EXAMPLES]
        )
        findings.append(
            _finding(
                "beaconing", "medium", f"Possible beaconing from {source} to {whom}",
                f"{source} connected {top['connections']} times to {top['target']} port "
                f"{top['port']}, about every {top['interval_seconds']:.0f} s. Malware often "
                "reports to its server in such a steady rhythm, but monitoring, update checks and "
                "sync programs do too. Check who owns the address and which program connects.",
                {"source": source, **_examples(cases)},
                f"{_is('src', source)} && tcp.flags.syn == 1 && ({flows})",
            )
        )  # fmt: skip
    return findings


async def _check_connections(file: str, display_filter: str) -> Check:
    """TCP port scans, host sweeps, failed connections and beaconing, from connection starts."""
    rows, partial = await _rows(
        file,
        ["frame.number", "frame.time_epoch", *ENDS, "tcp.dstport", "tcp.stream", "tcp.flags.ack"],
        _both(CONNECTION_FILTER, display_filter),
        limit=MAX_ROWS,
        first_only=True,
    )
    return await asyncio.to_thread(_judge_connections, rows), partial


def _judge_refusals(rows: list[Row]) -> Findings:
    probes: dict[tuple[str, str, str], dict[int, int]] = defaultdict(dict)
    for row in rows:
        target, source = _ends(row)  # the packet is the refusal, so its sender was the target
        if row["udp.dstport"]:  # quoted from the refused packet
            kind, own_port, port = "udp", row["udp.srcport"], row["udp.dstport"]
        else:
            kind, own_port, port = "ack", row["tcp.dstport"], row["tcp.srcport"]
        # A server that still talks to closed programs of its clients is refused as well.
        if own_port and port and int(own_port) >= 1024:
            probes[kind, source, target].setdefault(int(port), int(row["frame.number"]))

    scans: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for (kind, source, target), ports in probes.items():
        services = sum(port < FIRST_CLIENT_PORT for port in ports)
        if len(ports) >= SCAN_MIN_PORTS and services >= len(ports) / 2:
            scans[kind, source].append(
                {
                    "target": target,
                    "ports_tried": len(ports),
                    "lowest_port": min(ports),
                    "highest_port": max(ports),
                    "first_refusal_packet": min(ports.values()),
                }
            )
    kinds = {
        "udp": ("UDP port scan", "the host answered that nothing listens there", "udp"),
        "ack": ("ACK scan", "the packets belonged to no connection and were reset",
                "tcp.flags == 0x010 && tcp.len == 0"),
    }  # fmt: skip
    return [
        _port_scan(kinds[kind][0], source, cases, *kinds[kind][1:])
        for (kind, source), cases in scans.items()
    ]


async def _check_refusals(file: str, display_filter: str) -> Check:
    """UDP and ACK scans. Only the refusals are read, so probes without any answer stay unseen."""
    rows, partial = await _rows(
        file,
        ["frame.number", *ENDS, "udp.srcport", "udp.dstport", "tcp.srcport", "tcp.dstport"],
        _both(REFUSAL_FILTER, display_filter),
        limit=MAX_ROWS,
        first_only=True,
    )
    return await asyncio.to_thread(_judge_refusals, rows), partial


def _judge_pings(rows: list[Row]) -> Findings:
    targets: dict[str, dict[str, str]] = defaultdict(dict)
    for row in rows:
        source, target = _ends(row)
        targets[source].setdefault(target, row["frame.number"])
    return [
        _finding(
            "host_sweep", "medium", f"Ping sweep from {source}",
            f"{source} sent ping requests to {len(hosts)} different hosts. Network scanners do "
            "this to find live hosts; monitoring systems do it as well.",
            {
                "source": source,
                "hosts_tried": len(hosts),
                "example_hosts": list(hosts)[:MAX_EXAMPLES],
                "first_packet": int(next(iter(hosts.values()))),
            },
            f"{_is('src', source)} && (icmp.type == 8 || icmpv6.type == 128)",
        )
        for source, hosts in targets.items()
        if len(hosts) >= SWEEP_MIN_HOSTS
    ]  # fmt: skip


async def _check_ping_sweep(file: str, display_filter: str) -> Check:
    rows, partial = await _rows(
        file, ["frame.number", *ENDS],
        _both("icmp.type == 8 || icmpv6.type == 128", display_filter),
        limit=MAX_ROWS, first_only=True,
    )  # fmt: skip
    return await asyncio.to_thread(_judge_pings, rows), partial


def _judge_arp(rows: list[Row]) -> Findings:
    owners: dict[str, dict[str, int]] = defaultdict(dict)
    asked: dict[str, set[str]] = defaultdict(set)
    for row in rows:
        mac, address = row["arp.src.hw_mac"], row["arp.src.proto_ipv4"]
        if mac and address and address != "0.0.0.0":  # 0.0.0.0: a host testing an address
            owners[address].setdefault(mac, int(row["frame.number"]))
        if row["arp.opcode"] == "1" and row["arp.dst.proto_ipv4"] != address:
            asked[mac].add(row["arp.dst.proto_ipv4"])

    findings = []
    conflicts = [
        {
            "address": address,
            "mac_addresses": len(macs),
            "claims": [
                {"mac": m, "first_packet": p} for m, p in list(macs.items())[:MAX_EXAMPLES]
            ],
        }
        for address, macs in owners.items()
        if len(macs) > 1
    ]
    if conflicts:
        first = conflicts[0]
        addresses = ", ".join(c["address"] for c in conflicts[:MAX_EXAMPLES])
        title = f"{first['address']} is claimed by {first['mac_addresses']} MAC addresses"
        if len(conflicts) > 1:
            title = f"{len(conflicts)} IP addresses are each claimed by several MAC addresses"
        findings.append(
            _finding(
                "arp_conflict", "high", title,
                f"Different devices say they own the same address ({addresses}). Possible ARP "
                "spoofing, where an attacker redirects traffic through their own machine. "
                "Harmless reasons are two devices with the same address, replaced hardware, or a "
                "failover pair.",
                _examples(conflicts),
                f"arp.src.proto_ipv4 in {{{addresses}}}",
            )
        )  # fmt: skip
    for mac, targets in asked.items():
        if len(targets) >= ARP_SWEEP_MIN_HOSTS:
            findings.append(
                _finding(
                    "host_sweep", "low", f"Possible ARP sweep from {mac}",
                    f"{mac} asked for {len(targets)} different addresses in the local network. "
                    "Scanners do this, but a busy router can look the same.",
                    {"source_mac": mac, "addresses_asked": len(targets)},
                    f"arp.opcode == 1 && arp.src.hw_mac == {mac}",
                )
            )  # fmt: skip
    return findings


async def _check_arp(file: str, display_filter: str) -> Check:
    rows, partial = await _rows(
        file,
        ["frame.number", "arp.opcode", "arp.src.hw_mac", "arp.src.proto_ipv4",
         "arp.dst.proto_ipv4"],
        _both("arp", display_filter),
        limit=MAX_ROWS,
        first_only=True,
    )  # fmt: skip
    return await asyncio.to_thread(_judge_arp, rows), partial


def _parent_domain(name: str) -> str:
    """'a.b.example.com' -> 'example.com', 'a.example.co.uk' -> 'example.co.uk'."""
    labels = name.split(".")
    shared = {"co", "com", "net", "org", "gov", "ac", "edu"}
    three = len(labels) > 2 and len(labels[-1]) == 2 and labels[-2] in shared
    return ".".join(labels[-3 if three else -2 :])


def _judge_dns(rows: list[Row]) -> Findings:
    domains: dict[str, dict[str, Any]] = {}
    for row in rows:
        name = row["dns.qry.name"].rstrip(".").lower()
        parent = _parent_domain(name)
        if name == parent or name.endswith((".arpa", ".local")):
            continue
        seen = domains.setdefault(
            parent,
            {"names": {}, "clients": set(), "types": Counter(), "queries": 0, "missing": 0},
        )
        seen["names"].setdefault(name[: -len(parent) - 1], int(row["frame.number"]))
        source, target = _ends(row)
        if row["dns.flags.response"] in ("1", "True"):
            seen["clients"].add(target)
            seen["missing"] += row["dns.flags.rcode"] == "3"
        else:
            seen["clients"].add(source)
            seen["queries"] += 1
            kind = row["dns.qry.type"]
            seen["types"][DNS_TYPES.get(kind, kind)] += 1

    tunnels = []
    severity = "medium"
    for parent, seen in domains.items():
        names = seen["names"]
        if len(names) < TUNNEL_MIN_NAMES:
            continue
        length = statistics.mean(map(len, names))
        label = statistics.mean(max(map(len, n.split("."))) for n in names)
        if length < TUNNEL_MIN_NAME_LENGTH or label < TUNNEL_MIN_LABEL_LENGTH:
            continue
        queries = max(seen["queries"], 1)
        odd_types = seen["types"]["TXT"] + seen["types"]["NULL"]
        if odd_types > queries / 2 or seen["missing"] > queries / 2:
            severity = "high"
        tunnels.append(
            {
                "domain": parent,
                "different_names": len(names),
                "average_length": round(length, 1),
                "queries": seen["queries"],
                "query_types": dict(seen["types"].most_common(MAX_EXAMPLES)),
                "no_such_name_answers": seen["missing"],
                "clients": sorted(seen["clients"])[:MAX_EXAMPLES],
                "example_names": [f"{n}.{parent}" for n in list(names)[:2]],
                "first_packet": next(iter(names.values())),
            }
        )
    if not tunnels:
        return []
    tunnels.sort(key=lambda t: -t["different_names"])
    top = tunnels[0]
    whom = top["domain"] if len(tunnels) == 1 else f"{len(tunnels)} domains"
    return [
        _finding(
            "dns_tunnel", severity, f"Possible DNS tunnelling through {whom}",
            f"{top['different_names']} different long names below {top['domain']} were looked up, "
            f"on average {top['average_length']:.0f} characters before the domain. Programs that "
            "smuggle data through DNS look like this. Some virus scanners, spam lists and content "
            "networks also use such names.",
            _examples(tunnels),
            " || ".join(
                f"dns.qry.name contains {_quote('.' + t['domain'])}"
                for t in tunnels[:MAX_EXAMPLES]
            ),
        )
    ]  # fmt: skip


async def _check_dns(file: str, display_filter: str) -> Check:
    rows, partial = await _rows(
        file,
        ["frame.number", *ENDS, "dns.flags.response", "dns.qry.name", "dns.qry.type",
         "dns.flags.rcode"],
        _both("dns", display_filter),
        limit=MAX_ROWS,
        first_only=True,
    )  # fmt: skip
    return await asyncio.to_thread(_judge_dns, rows), partial


async def _check_cleartext(file: str, display_filter: str) -> Check:
    path = input_file(file)
    # Without !tls, traffic decrypted with keys inside the file would count.
    tree = f"io,phs{stat_filter(_both('!tls', display_filter))}"
    text = (await runner.run("tshark", [*read_args(path), "-q", "-z", tree], cache_files=[path]))
    packets: Counter[str] = Counter()
    for line in text.stdout.splitlines():
        if (match := re.match(r"\s*(\S+)\s+frames:(\d+)", line)) and match[1] in CLEARTEXT:
            packets[match[1]] += int(match[2])
    if not packets:
        return [], False
    severity = min((CLEARTEXT[p] for p in packets), key=SEVERITIES.index)
    names = ", ".join(p.upper() for p in packets)
    return [
        _finding(
            "cleartext_protocols", severity, f"Unencrypted protocols in use: {names}",
            "Everyone on the network path can read and change this traffic. Prefer the encrypted "
            "form (HTTPS, SSH, SFTP, mail over TLS). Mail and LDAP sessions may switch to "
            "encryption after their first packets.",
            {"packets_by_protocol": dict(packets)},
            f"({' || '.join(packets)}) && !tls",
        )
    ], False  # fmt: skip


async def _check_credentials(file: str, display_filter: str) -> Check:
    found, partial = await _credentials(file, False, display_filter)
    logins = [item for item in found if not item["encrypted_in_transit"]]
    if not logins:
        return [], partial
    keys = ("packet", "protocol", "username", "client", "server")
    cases = _examples([{k: item[k] for k in keys} for item in logins])
    packets = dict.fromkeys(str(item["packet"]) for item in cases["examples"])
    return [
        _finding(
            "cleartext_credentials", "high", f"{len(logins)} login(s) sent unencrypted",
            "User names with passwords, tokens or community strings can be read in this capture. "
            "Treat them as known to others: change them and move the service to an encrypted "
            "protocol. find_credentials lists all of them.",
            cases,
            f"frame.number in {{{', '.join(packets)}}}",
        )
    ], partial  # fmt: skip


async def _check_tls(file: str, display_filter: str) -> Check:
    sessions, _, partial = await _tls_sessions(file, display_filter, 0, MAX_ROWS)
    weak = [s for s in sessions if s["weak"]]
    if not weak:
        return [], partial
    keys = ("packet", "client", "server", "server_name", "weak")
    return [
        _finding(
            "weak_tls", "medium", f"Weak TLS in {len(weak)} of {len(sessions)} sessions",
            "These sessions use or offer outdated TLS versions or ciphers, or a certificate that "
            "was not valid. Such encryption can be broken or faked more easily. Update the "
            "client or the server.",
            _examples([{k: s[k] for k in keys} for s in weak]),
            " || ".join(s["stream_filter"] for s in weak[:MAX_EXAMPLES]),
        )
    ], partial  # fmt: skip


def _select(findings: Findings) -> Findings:
    """The most important findings, but the first one of every check in any case."""
    findings = sorted(findings, key=lambda f: SEVERITIES.index(f["severity"]))
    seen: Counter[str] = Counter()
    ranked = []
    for finding in findings:
        ranked.append((seen[finding["check"]], finding))
        seen[finding["check"]] += 1
    kept = [f for _, f in sorted(ranked, key=lambda pair: pair[0])[:MAX_FINDINGS]]
    return sorted(kept, key=lambda f: SEVERITIES.index(f["severity"]))


async def _security_scan(file: str, display_filter: str) -> dict[str, Any]:
    checks = {
        "TCP connections: port scan, host sweep, many failures, beaconing": _check_connections,
        "UDP and ACK port scans, as far as the target refused the packets": _check_refusals,
        "ping sweep": _check_ping_sweep,
        "ARP conflicts and sweeps": _check_arp,
        "DNS tunnelling": _check_dns,
        "cleartext protocols": _check_cleartext,
        "cleartext credentials": _check_credentials,
        "weak TLS": _check_tls,
    }
    results = await asyncio.gather(
        *(check(file, display_filter) for check in checks.values()), return_exceptions=True
    )
    findings: Findings = []
    done, partial, failed = [], [], {}
    for name, result in zip(checks, results):
        if isinstance(result, WiresharkError):
            failed[name] = str(result)
        elif isinstance(result, BaseException):
            raise result
        else:
            findings += result[0]
            done.append(name)
            if result[1]:
                partial.append(name)
    if not done:  # a problem of the file or the filter
        raise next(r for r in results if isinstance(r, WiresharkError))
    count = Counter(f["severity"] for f in findings)
    shown = _select(findings)
    answer = {
        "findings": shown,
        "total_findings": len(findings),
        "findings_omitted": len(findings) - len(shown),
        "by_severity": {s: count[s] for s in SEVERITIES if count[s]},
        "by_check": dict(Counter(f["check"] for f in findings)),
        "checks_done": done,
        "partial_checks": partial,
        "note": "Findings are signs, not proof. No finding does not mean the traffic is safe.",
    }
    if failed:
        answer["failed_checks"] = failed
    return answer


# --- tools -------------------------------------------------------------------------------------


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def http_requests(
        file: CaptureFile,
        display_filter: DisplayFilter = "",
        keylog_file: KeylogFile = None,
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """List HTTP/1 requests with method, URL, user agent, response status and response time.

        Use it to see which web pages and APIs were called over unencrypted HTTP, or over HTTPS
        with keylog_file; otherwise see tls_sessions. For HTTP/2 use extract_fields with
        http2.headers fields. Passwords and tokens in URLs are masked; find_credentials shows them.
        """
        return await _http_requests(file, display_filter, offset, limit, keylog_file)

    @mcp.tool(annotations=READ_ONLY)
    async def dns_queries(
        file: CaptureFile,
        name_contains: Annotated[
            str, Field(max_length=255, description="Only names with this text, any letter case.")
        ] = "",
        only_errors: Annotated[
            bool, Field(description="Only lookups that failed or got no response.")
        ] = False,
        display_filter: DisplayFilter = "",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """List DNS lookups with name, type, answers, result code and response time.

        Use it to see which names were looked up and which lookups failed. Each lookup is one item,
        with "No response" when the answer is missing. mDNS and LLMNR are not included.
        """
        return await _dns_queries(
            file, name_contains, only_errors, display_filter, offset, limit
        )

    @mcp.tool(annotations=READ_ONLY)
    async def tls_sessions(
        file: CaptureFile,
        display_filter: Annotated[
            str, Field(description="Display filter for the ClientHello, e.g. 'ip.src == 10.0.0.1'.")
        ] = "",
        offset: Offset = 0,
        limit: Limit = 50,
    ) -> dict[str, Any]:
        """List TLS and QUIC sessions: server name, versions, cipher, JA3/JA4 and certificate.

        Use it to see which encrypted services were contacted and how well they are protected; the
        "weak" list names problems. Certificates are visible up to TLS 1.2 only.
        """
        sessions, read, more = await _tls_sessions(file, display_filter, offset, limit)
        return _page("sessions", sessions, offset, read, more)

    @mcp.tool(annotations=READ_ONLY)
    async def find_credentials(
        file: CaptureFile,
        reveal: Annotated[
            bool, Field(description="Show the secrets instead of masking them.")
        ] = False,
        display_filter: WholeConnections = "",
        keylog_file: KeylogFile = None,
    ) -> dict[str, Any]:
        """Find logins that were sent unencrypted, to show the owner of a network what leaks.

        Covers HTTP (Basic, bearer tokens, forms, JSON, URL parameters), FTP, Telnet, SMTP, POP,
        IMAP, LDAP, SNMP, MQTT and PAP. Secrets are masked unless reveal is true. With keylog_file
        it also reads TLS and marks such logins as encrypted_in_transit.
        """
        found, partial = await _credentials(file, reveal, display_filter, keylog_file)
        return {
            "credentials": found[:MAX_CREDENTIALS],
            "total": len(found),
            "secrets_masked": not reveal,
            "partial": partial or len(found) > MAX_CREDENTIALS,
        }

    @mcp.tool(annotations=READ_ONLY)
    async def extract_indicators(
        file: CaptureFile,
        public_only: Annotated[
            bool, Field(description="Leave out private addresses and local names.")
        ] = True,
        display_filter: DisplayFilter = "",
        limit: Annotated[int, Field(ge=1, le=1000, description="Most items per kind.")] = 50,
    ) -> dict[str, Any]:
        """Collect unique IP addresses, domains, URLs, user agents and TLS server names with counts.

        Use it to compare a capture with threat lists or to see at a glance who was contacted. IP
        counts are packets, the others are requests. Passwords and tokens in URLs are masked.
        """
        return await _indicators(file, public_only, display_filter, limit)

    @mcp.tool(annotations=READ_ONLY)
    async def security_scan(
        file: CaptureFile, display_filter: WholeConnections = ""
    ) -> dict[str, Any]:
        """Check a capture for security problems and return findings with severity and evidence.

        Looks for port scans (TCP, and UDP or ACK scans that the target refused), host sweeps, ARP
        conflicts, DNS tunnelling, cleartext protocols and logins, weak TLS, many failed
        connections and beaconing. Start a security review here, then use each finding's
        display_filter with list_packets to look closer. Similar cases share one finding.
        """
        return await _security_scan(file, display_filter)
