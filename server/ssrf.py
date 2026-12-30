"""Public HTTPS only. Validate every answer, then dial one numeric address."""

import io
import ipaddress
import math
import re
import socket
import ssl
import threading
import time
from contextlib import contextmanager
from urllib.parse import quote, urljoin, urlsplit

from ._valun_loader import normalize_domain
from .errors import SubcentError
from .jcs_strict import require_int

BLOCKED_HOSTNAMES = frozenset({
    "localhost", "local", "internal", "localdomain", "home.arpa",
    "metadata.google.internal", "metadata.goog", "instance-data",
})
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".localdomain", ".home.arpa")
_V4_DENY = tuple(map(ipaddress.ip_network, (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
    "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24",
    "224.0.0.0/4", "240.0.0.0/4", "255.255.255.255/32",
)))
_V6_DENY = tuple(map(ipaddress.ip_network, ("fd00:ec2::/32", "fc00::/7", "fe80::/10")))
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL = ipaddress.ip_network("64:ff9b:1::/48")
_REDIRECT = {301, 302, 303, 307, 308}
_TOKEN = re.compile(r"[!#$%&'*+.^_|~0-9A-Za-z-]+")


def _blocked(message="Destination is not public HTTPS"):
    return SubcentError("E_SSRF_BLOCKED", message)


def _failed(message="Malformed or incomplete upstream response"):
    return SubcentError("E_UPSTREAM_FETCH_FAILED", message)


def is_public_ip(ip_str: object) -> bool:
    if type(ip_str) is not str or "%" in ip_str:
        return False
    try:
        ip = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address):
        embedded = [ip.ipv4_mapped, ip.sixtofour]
        if ip.teredo:
            embedded.extend(ip.teredo)  # server and client
        if ip in _NAT64 or ip in _NAT64_LOCAL:
            embedded.append(ipaddress.IPv4Address(ip.packed[-4:]))
        if ip in _NAT64_LOCAL:
            # /48 translation also permits a split IPv4 field around the u octet.
            embedded.append(ipaddress.IPv4Address(ip.packed[6:8] + ip.packed[9:11]))
        if any(v is not None and not is_public_ip(str(v)) for v in embedded):
            return False
        if ip.is_site_local or any(ip in network for network in _V6_DENY):
            return False
    elif any(ip in network for network in _V4_DENY):
        return False
    return ip.is_global and not (
        ip.is_private or ip.is_multicast or ip.is_reserved or ip.is_unspecified
        or ip.is_loopback or ip.is_link_local
    )


def _validate_host(host: str) -> str:
    if type(host) is not str or not host.isascii() or "%" in host or len(host) > 253:
        raise _blocked()
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        try:
            host = normalize_domain(host)
        except ValueError as exc:
            raise _blocked() from exc
        if host in BLOCKED_HOSTNAMES or host.endswith(BLOCKED_SUFFIXES):
            raise _blocked()
        # No single-label search names, numeric final labels or legacy inet_aton forms.
        if "." not in host or not re.fullmatch(r"[a-z][a-z0-9-]*", host.rsplit(".", 1)[1]):
            raise _blocked()
        return host
    if not is_public_ip(host):
        raise _blocked()
    return str(literal)


def _check_url_text(text):
    if type(text) is not str or not 1 <= len(text) <= 2048 or "\\" in text:
        raise _blocked()
    if any(ch.isspace() or not ch.isprintable() for ch in text):
        raise _blocked()


def validate_public_https_url(url: str) -> tuple[str, str, int, str]:
    _check_url_text(url)
    try:
        parts = urlsplit(url)
        if (parts.scheme != "https" or not parts.netloc.isascii() or "@" in parts.netloc
                or parts.port not in (None, 443)):
            raise _blocked()
        raw_host = parts.hostname or ""
        host = _validate_host(raw_host)
        authority = f"[{raw_host}]" if ":" in raw_host else raw_host
        if parts.netloc.lower() not in (authority, authority + ":443"):
            raise _blocked()
        path = quote(parts.path or "/", safe="/%:@!$&'()*+,;=-._~")
        if parts.query:
            path += "?" + quote(parts.query, safe="/?%:@!$&'()*+,;=-._~")
    except SubcentError:
        raise
    except ValueError as exc:
        raise _blocked() from exc
    if re.search(r"%(?![0-9a-fA-F]{2})", path):
        raise _blocked()
    authority = f"[{host}]" if ":" in host else host
    normalized = f"https://{authority}{path}"
    if len(normalized) > 2048:
        raise _blocked()
    return normalized, host, 443, path


def resolve_and_validate_public_ips(host: str, port: int = 443, *, resolver=None) -> list[str]:
    host = _validate_host(host)
    if type(port) is not int or port != 443:
        raise _blocked()
    ips: dict[str, None] = {}
    try:
        records = (socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                   if resolver is None else resolver(host, port))
        for record in records:
            address = record if isinstance(record, str) else record[4][0]
            if not is_public_ip(address):
                raise _blocked("DNS answer includes a non-public address")
            ips[str(ipaddress.ip_address(address))] = None
    except SubcentError:
        raise
    except (OSError, ValueError, TypeError, IndexError, KeyError) as exc:
        raise _blocked("Cannot validate DNS answers") from exc
    if not ips:
        raise _blocked("No public DNS answers")
    return list(ips)


def _line(stream, limit=8192):
    line = stream.readline(limit + 1)
    if len(line) > limit or not line.endswith(b"\r\n"):
        raise _failed()
    return line[:-2]


def _headers(pairs):
    result = {}
    size = 0
    for i, (name, value) in enumerate(pairs):
        if type(name) is not str or not _TOKEN.fullmatch(name) or type(value) is not str:
            raise _failed()
        size += len(name) + len(value) + 4
        if i >= 100 or size > 65536 or re.search(r"[\x00-\x08\x0a-\x1f\x7f]", value):
            raise _failed()
        key = name.lower()
        if key in result and key in {"content-length", "transfer-encoding", "location", "content-encoding"}:
            raise _failed()
        result[key] = value.strip(" \t")
    return result


def _header_lines(stream):
    while line := _line(stream):
        key, sep, value = line.partition(b":")
        if not sep:
            raise _failed()
        yield key.decode("ascii"), value.decode("iso-8859-1")


def _framing(status, headers, limit):
    if type(status) is not int or not 200 <= status <= 599:
        raise _failed()
    if headers.get("content-encoding", "identity").lower() != "identity":
        raise _failed("Unsupported content encoding")
    length = headers.get("content-length")
    transfer = headers.get("transfer-encoding")
    if transfer is not None and (transfer.lower() != "chunked" or length is not None):
        raise _failed()
    if length is not None:
        if not re.fullmatch("[0-9]{1,19}", length):
            raise _failed()
        length = int(length)
        if length > limit:
            raise _failed("Response exceeds byte limit")
    if status in (204, 304):
        if transfer or length:
            raise _failed()
        return 0
    return length


def _read_chunked(stream, limit):
    body = bytearray()
    overhead = 0
    while True:
        line = _line(stream)
        overhead += len(line) + 4
        if overhead > 262144 or not re.fullmatch(rb"[0-9A-Fa-f]{1,16}(?:;[\x20-\x7e]+)?", line):
            raise _failed()
        size = int(line.partition(b";")[0], 16)
        if not size:
            trailers = _headers(_header_lines(stream))
            if trailers.keys() & {"transfer-encoding", "content-length", "location", "content-encoding"}:
                raise _failed()
            return bytes(body)
        if size > limit - len(body):
            raise _failed("Response exceeds byte limit")
        chunk = stream.read(size)
        if len(chunk) != size or stream.read(2) != b"\r\n":
            raise _failed()
        body.extend(chunk)


def _read_response(stream, limit):
    match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [^\x00-\x1f\x7f]*)?", _line(stream))
    if not match:
        raise _failed()
    status = int(match[1])
    headers = _headers(_header_lines(stream))
    length = _framing(status, headers, limit)
    if "transfer-encoding" in headers:
        body = _read_chunked(stream, limit)
    else:
        body = stream.read(limit + 1 if length is None else length)
        if len(body) > limit or (length is not None and len(body) != length):
            raise _failed()
    return status, headers, body


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    return remaining


class _DeadlineReader(io.RawIOBase):
    """Bound elapsed time even when the peer keeps sending single bytes."""

    def __init__(self, sock, deadline):
        self.sock, self.deadline = sock, deadline

    def readable(self):
        return True

    def readinto(self, buffer):
        self.sock.settimeout(_remaining(self.deadline))
        return self.sock.recv_into(buffer)


class _ContextGroup:
    def __init__(self):
        self.context = ssl.create_default_context()
        self.expires = time.monotonic() + 8.0
        self.users = 0


_context_lock = threading.Lock()
_current_group = None


@contextmanager
def _fetch_context():
    """Share an unmodified trust store only across overlapping fetches."""
    global _current_group
    with _context_lock:
        if _current_group is None or time.monotonic() >= _current_group.expires:
            _current_group = _ContextGroup()
        group = _current_group
        group.users += 1
    try:
        yield group.context
    finally:
        with _context_lock:
            group.users -= 1
            # A slow fetch can outlive its group under sustained load.
            if group.users == 0 and _current_group is group:
                _current_group = None


def _pinned_get(host, ip, port, path, headers, timeout, limit):
    request = f"GET {path} HTTP/1.1\r\n" + "".join(f"{k}: {v}\r\n" for k, v in headers.items())
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    with _fetch_context() as context:
        deadline = time.monotonic() + timeout
        with socket.socket(family, socket.SOCK_STREAM) as tcp:
            tcp.settimeout(timeout)
            tcp.connect((ip, port))
            tcp.settimeout(_remaining(deadline))
            with context.wrap_socket(tcp, server_hostname=host, suppress_ragged_eofs=False) as tls:
                tls.settimeout(_remaining(deadline))
                tls.sendall((request + "\r\n").encode("ascii"))
                with io.BufferedReader(_DeadlineReader(tls, deadline)) as stream:
                    return _read_response(stream, limit)


def _test_response(response, limit):
    # Test transports can supply wire bytes or an already dechunked body.
    if isinstance(response, bytes):
        return _read_response(io.BytesIO(response), limit)
    if isinstance(response, dict):
        response = response["status"], response["headers"], response["body"]
    status, headers, body = response
    headers = _headers(headers.items())
    length = _framing(status, headers, limit)
    if type(body) is not bytes or len(body) > limit or (length is not None and len(body) != length):
        raise _failed()
    return status, headers, body


def safe_https_fetch(
    url: str, *, max_bytes: int = 1_048_576, timeout_sec: float = 8.0,
    max_redirects: int = 3, resolver=None, connect_fn=None,
) -> dict:
    require_int(max_bytes, name="max_bytes", allow_zero=True)
    require_int(max_redirects, name="max_redirects", allow_zero=True)
    if type(timeout_sec) not in (int, float) or not 0 < timeout_sec < math.inf:
        raise SubcentError("E_INVALID_INPUT", "Invalid fetch timeout")
    redirects = 0
    while True:
        current, host, port, path = validate_public_https_url(url)
        ip = resolve_and_validate_public_ips(host, port, resolver=resolver)[0]
        headers = {
            "Host": f"[{host}]" if ":" in host else host,
            "User-Agent": "ValunSubcentBot/0.1",
            "Accept": "text/html,application/xhtml+xml,text/plain;q=0.9",
            "Accept-Encoding": "identity",
            "Connection": "close",
        }
        try:
            args = (host, ip, port, path, headers, timeout_sec)
            if connect_fn is None:
                status, received, body = _pinned_get(*args, max_bytes)
            else:
                status, received, body = _test_response(connect_fn(*args), max_bytes)
            if status not in _REDIRECT:
                return {
                    "status": status, "final_url": current, "final_host": host, "resolved_ip": ip,
                    "headers": received, "body": body, "redirects": redirects,
                }
            if redirects >= max_redirects or not received.get("location"):
                raise _failed("Invalid redirect or redirect limit exceeded")
            location = received["location"]
            _check_url_text(location)
            try:
                url = urljoin(current, location)
            except ValueError as exc:
                raise _blocked() from exc
            redirects += 1
        except SubcentError:
            raise
        except (OSError, ValueError, OverflowError, KeyError, TypeError, AttributeError) as exc:
            raise _failed("HTTPS request failed") from exc
