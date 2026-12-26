"""Public domain configuration checks using bounded DNS messages and pinned TLS."""

import io
import ipaddress
import os
import re
import secrets
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore
from typing import Any

from .. import ssrf
from .._valun_loader import normalize_domain
from ..errors import SubcentError
from ..jcs_strict import enforce_schema_latch

# At most four batches add four DNS workers each. Busy callers keep their serial path.
_DNS_BATCHES = BoundedSemaphore(4)
_TYPES = (1, 28, 15, 16)
_HEADER = struct.Struct("!6H")
_RR = struct.Struct("!HHIH")


def _invalid():
    return SubcentError("E_INVALID_INPUT", "Invalid domain or DNS parameters")


def _failed():
    return SubcentError("E_UPSTREAM_FETCH_FAILED", "Invalid or unavailable DNS response")


def build_dns_query(qname: str, qtype: int, txid: int) -> bytes:
    if (type(qname) is not str or not 1 <= len(qname) <= 254
            or type(qtype) is not int or qtype not in _TYPES
            or type(txid) is not int or not 0 <= txid <= 65535):
        raise _invalid()
    labels = qname.removesuffix(".").split(".")
    if any(not re.fullmatch("[a-zA-Z0-9_-]{1,63}", label) for label in labels):
        raise _invalid()
    name = b"".join(bytes([len(s)]) + s.encode("ascii") for s in labels) + b"\0"
    if len(name) > 255:
        raise _invalid()
    return _HEADER.pack(txid, 0x100, 1, 0, 0, 0) + name + struct.pack("!HH", qtype, 1)


def _name(packet, pos):
    labels = []
    resume = None
    hops = 0
    size = 1
    while 12 <= pos < len(packet):
        length = packet[pos]
        if length & 0xc0 == 0xc0:
            if pos + 1 >= len(packet) or hops >= 32:
                raise _failed()
            target = ((length & 63) << 8) | packet[pos + 1]
            if target >= pos:
                raise _failed()
            resume = resume or pos + 2
            pos = target
            hops += 1
            continue
        pos += 1
        if not length:
            return ".".join(labels).lower(), resume or pos
        size += length + 1
        if length > 63 or size > 255 or pos + length > len(packet):
            raise _failed()
        label = packet[pos:pos + length]
        if not re.fullmatch(rb"[a-zA-Z0-9_*-]+", label):
            raise _failed()
        labels.append(label.decode("ascii"))
        pos += length
    raise _failed()


def _envelope(packet, txid):
    if type(packet) is not bytes or not 12 <= len(packet) <= 65535:
        raise _failed()
    ident, flags, questions, *counts = _HEADER.unpack_from(packet)
    if (type(txid) is not int or ident != txid or flags & 0xf840 != 0x8000
            or questions != 1 or flags & 15 not in (0, 3)):
        raise _failed()
    return flags, counts


def _txt(data):
    if not data:
        raise _failed()
    chunks = bytearray()
    pos = 0
    while pos < len(data):
        end = pos + 1 + data[pos]
        if end > len(data):
            raise _failed()
        chunks.extend(data[pos + 1:end])
        pos = end
    return chunks.decode("utf-8", errors="replace")


def _parse(packet, txid, qtype, expected_name=None):
    flags, (answers, authority, extra) = _envelope(packet, txid)
    if flags & 0x200 or type(qtype) is not int or qtype not in _TYPES:
        raise _failed()
    name, pos = _name(packet, 12)
    if (not name or (expected_name and name != expected_name)
            or packet[pos:pos + 4] != struct.pack("!HH", qtype, 1)):
        raise _failed()
    pos += 4
    records = []
    aliases = {}
    for index in range(answers + authority + extra):
        owner, pos = _name(packet, pos)
        if pos + _RR.size > len(packet):
            raise _failed()
        kind, cls, _, length = _RR.unpack_from(packet, pos)
        pos += _RR.size
        end = pos + length
        if end > len(packet):
            raise _failed()
        data = packet[pos:end]
        if cls == 1 and kind in (1, 28):
            if length != (4 if kind == 1 else 16):
                raise _failed()
            value = str(ipaddress.ip_address(data))
            if expected_name and not ssrf.is_public_ip(value):
                raise SubcentError("E_SSRF_BLOCKED", "Domain resolves to non-public address")
        elif cls == 1 and kind in (5, 15):
            target, after = _name(packet, pos + (2 if kind == 15 else 0))
            if after != end:
                raise _failed()
            if kind == 5 and index < answers:
                if not target or aliases.setdefault(owner, target) != target:
                    raise _failed()
            value = {"preference": int.from_bytes(data[:2]), "exchange": target or "."}
        elif cls == 1 and kind == 16:
            value = _txt(data)
        else:
            pos = end
            continue
        if index < answers and kind == qtype:
            records.append((owner, value))
        pos = end
    if pos != len(packet):
        raise _failed()
    seen = set()
    while name in aliases:
        if name in seen or len(seen) >= 32:
            raise _failed()
        seen.add(name)
        name = aliases[name]
    if any(owner != name for owner, _ in records) or (flags & 15 and records):
        raise _failed()
    return [value for _, value in records]


def parse_dns_response(packet: bytes, *, expected_txid: int, expected_qtype: int) -> list[Any]:
    return _parse(packet, expected_txid, expected_qtype)


def _receive(sock, size, deadline):
    result = bytearray()
    while len(result) < size:
        sock.settimeout(ssrf._remaining(deadline))
        part = sock.recv(size - len(result))
        if not part:
            raise _failed()
        result.extend(part)
    return bytes(result)


def _exchange(query, ip, tcp, deadline):
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with socket.socket(family, socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(ssrf._remaining(deadline))
        sock.connect((ip, 53))
        if tcp:
            sock.sendall(struct.pack("!H", len(query)) + query)
            size = int.from_bytes(_receive(sock, 2, deadline))
            return _receive(sock, size, deadline)
        sock.send(query)
        return sock.recv(65535)


def _lookup(name, kind, timeout, transport):
    txid = secrets.randbits(16)
    query = build_dns_query(name, kind, txid)
    servers = [None] if transport else os.getenv("VALUN_DNS_SERVERS", "1.1.1.1,8.8.8.8").split(",")
    for server in servers:
        try:
            if server is not None:
                server = str(ipaddress.ip_address(server.strip()))
                if not ssrf.is_public_ip(server):
                    raise _failed()
            deadline = time.monotonic() + timeout
            for tcp in (False, True):
                packet = (transport(query, name, kind) if transport
                          else _exchange(query, server, tcp, deadline))
                flags, _ = _envelope(packet, txid)
                if not flags & 0x200:
                    return _parse(packet, txid, kind, name)
        except SubcentError as exc:
            if exc.code == "E_SSRF_BLOCKED":
                raise
        except (OSError, ValueError):
            pass
    raise _failed()


def _domain_records(domain, timeout, transport):
    queries = ((domain, 1), (domain, 28), (domain, 15), (domain, 16), ("_dmarc." + domain, 16))
    # Injected transports may be stateful and depend on the original call order.
    if transport is not None or not _DNS_BATCHES.acquire(blocking=False):
        return [_lookup(host, kind, timeout, transport) for host, kind in queries]
    try:
        # Keep A on this thread. Read results in the original order so the first
        # error still wins, and join every worker before returning or raising.
        with ThreadPoolExecutor(max_workers=4) as pool:
            others = [pool.submit(_lookup, host, kind, timeout, None) for host, kind in queries[1:]]
            return [_lookup(domain, 1, timeout, None), *(job.result() for job in others)]
    finally:
        _DNS_BATCHES.release()


_HEADER_NAMES = {
    "hsts": "strict-transport-security", "csp": "content-security-policy",
    "x_content_type_options": "x-content-type-options", "x_frame_options": "x-frame-options",
    "referrer_policy": "referrer-policy", "permissions_policy": "permissions-policy",
}


def _empty_probe():
    return {
        "tls": {"reachable": False, "cert_verified": False, "protocol": "", "cipher": "",
                "subject_cn": "", "issuer": "", "san_count": 0, "not_before_epoch": 0,
                "not_after_epoch": 0, "days_remaining": 0},
        "headers": {"https_status": 0, **dict.fromkeys(_HEADER_NAMES, False)},
    }


def _cn(fields):
    return next((value for group in fields for key, value in group if key == "commonName"), "")


def _probe(domain, ip, timeout):
    result = _empty_probe()
    deadline = time.monotonic() + timeout
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, 443))
            sock.settimeout(ssrf._remaining(deadline))
            with ssl.create_default_context().wrap_socket(sock, server_hostname=domain) as conn:
                cert = conn.getpeercert()
                expiry = int(ssl.cert_time_to_seconds(cert["notAfter"]))
                result["tls"].update(
                    reachable=True, cert_verified=True, protocol=conn.version(), cipher=conn.cipher()[0],
                    subject_cn=_cn(cert["subject"]), issuer=_cn(cert["issuer"]),
                    san_count=len(cert.get("subjectAltName", ())),
                    not_before_epoch=int(ssl.cert_time_to_seconds(cert["notBefore"])),
                    not_after_epoch=expiry, days_remaining=(expiry - time.time_ns() // 10**9) // 86400,
                )
                conn.settimeout(ssrf._remaining(deadline))
                conn.sendall(f"HEAD / HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n".encode("ascii"))
                with io.BufferedReader(ssrf._DeadlineReader(conn, deadline)) as stream:
                    match = re.fullmatch(rb"HTTP/1\.[01] ([1-5]\d\d)(?: .*)?", ssrf._line(stream))
                    if match:
                        headers = ssrf._headers(ssrf._header_lines(stream))
                        result["headers"] = {"https_status": int(match[1]), **{
                            k: bool(headers.get(v)) for k, v in _HEADER_NAMES.items()}}
    except ssl.SSLCertVerificationError:
        result["tls"]["reachable"] = True
    except (OSError, ValueError, KeyError):
        pass
    return result


def _spf_term(term):
    if term[:1] in ("+", "-", "~", "?"):
        term = term[1:]
    if term.startswith(("ip4:", "ip6:")):
        try:
            return ipaddress.ip_network(term[4:], strict=False).version == int(term[2])
        except ValueError:
            return False
    return bool(re.fullmatch(
        r"all|(?:include|exists):[^\s:]+|(?:a|mx)(?::[^/\s]+)?(?:/\d{1,3})?(?://\d{1,3})?"
        r"|ptr(?::\S+)?|[a-z][a-z0-9_.-]*=\S+", term))


def _spf(txt):
    records = [v for v in txt if re.match(r"^v=spf1(?:\s|$)", v, re.I)]
    record = next(iter(records), "")
    terms = record.lower().split()[1:]
    all_terms = [v for v in terms if re.fullmatch(r"[+?~-]?all", v)]
    valid = (len(records) == 1 and len(all_terms) <= 1 and all(_spf_term(t) for t in terms))
    qualifier = next(iter(all_terms), "none")
    return {"present": bool(records), "valid_syntax": valid, "record": record,
            "qualifier": "+all" if qualifier == "all" else qualifier}


def _dmarc(txt):
    records = [v for v in txt if re.match(r"^v=DMARC1\s*(?:;|$)", v, re.I)]
    record = next(iter(records), "")
    tags = {}
    for field in record.lower().split(";"):
        key, _, value = field.partition("=")
        tags[key.strip()] = value.strip()
    policy = tags.get("p")
    if len(records) != 1 or policy not in ("reject", "quarantine", "none"):
        policy = "missing"
    pct = tags.get("pct", "100" if records else "0")
    return {"present": bool(records), "policy": policy, "record": record,
            "pct": int(pct) if re.fullmatch(r"[0-9]{1,2}|100", pct) else 0,
            "rua_present": bool(tags.get("rua"))}


def _score(dns, spf, dmarc, tls, headers):
    points = 15 * dns["resolves"] + 10 * any(mx["exchange"] != "." for mx in dns["mx"])
    if spf["present"] and spf["valid_syntax"]:
        points += 15 + 5 * (spf["qualifier"] in ("-all", "~all"))
    if dmarc["present"]:
        points += 10 + 10 * (dmarc["policy"] in ("reject", "quarantine"))
    if tls["reachable"] and tls["cert_verified"]:
        points += 15 + 5 * (tls["protocol"] in ("TLSv1.3", "TLSv1.2"))
    points += 3 * sum(bool(headers[k]) for k in _HEADER_NAMES if k != "permissions_policy")
    grade = next(g for floor, g in ((85, "A"), (70, "B"), (55, "C"), (40, "D"), (0, "F"))
                 if points >= floor)
    return points, grade


def verify_domain(args: dict, *, dns_transport=None, tls_probe_fn=None) -> dict:
    from . import VERIFY_DOMAIN_OUTPUT_SCHEMA, VERIFY_DOMAIN_SCHEMA_SHA256

    if type(args) is not dict or args.keys() - {"domain", "timeout_sec"}:
        raise _invalid()
    timeout = args.get("timeout_sec", 5)
    if type(timeout) is not int or not 1 <= timeout <= 10 or type(args.get("domain")) is not str:
        raise _invalid()
    try:
        domain = normalize_domain(args["domain"])
    except ValueError as exc:
        raise _invalid() from exc
    if domain in ssrf.BLOCKED_HOSTNAMES or domain.endswith(ssrf.BLOCKED_SUFFIXES):
        raise SubcentError("E_SSRF_BLOCKED", "Domain is not public")
    if (len(domain) > 246 or "." not in domain
            or not re.fullmatch("[a-z][a-z0-9-]*", domain.rsplit(".", 1)[1])):
        raise _invalid()

    a, aaaa, mx, txt, dmarc_txt = _domain_records(domain, timeout, dns_transport)
    ips = a + aaaa
    dns = {"resolves": bool(ips), "a": sorted(set(a)), "aaaa": sorted(set(aaaa)),
           "mx": sorted(mx, key=lambda v: (v["preference"], v["exchange"])),
           "txt": sorted(txt), "dmarc_txt": sorted(dmarc_txt)}
    spf, dmarc = _spf(dns["txt"]), _dmarc(dns["dmarc_txt"])
    probe = _empty_probe()
    if ips:
        observed = (tls_probe_fn or _probe)(domain, ips[0], timeout)
        for key in probe:
            probe[key].update(observed[key])
    score, grade = _score(dns, spf, dmarc, **probe)
    output = {"tool": "verify_domain", "schema_sha256": VERIFY_DOMAIN_SCHEMA_SHA256,
              "domain": domain, "dns": dns, "spf": spf, "dmarc": dmarc,
              **probe, "score": score, "grade": grade}
    enforce_schema_latch(output, VERIFY_DOMAIN_OUTPUT_SCHEMA, VERIFY_DOMAIN_SCHEMA_SHA256)
    return output
