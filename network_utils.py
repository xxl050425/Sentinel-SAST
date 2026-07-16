"""Network helpers with TLS and outbound-target safety checks."""

from __future__ import annotations

import ipaddress
import functools
import http.client
import os
import socket
import ssl
import urllib.parse
import urllib.request
from typing import Optional, Tuple, Union


PRIVATE_TARGETS_ENV = "SENTINEL_ALLOW_PRIVATE_TARGETS"
_TRUE_VALUES = {"1", "true", "yes", "on"}


class UnsafeTargetError(ValueError):
    """Raised when an outbound URL could reach a non-public network target."""


def private_targets_allowed(allow_private: Optional[bool] = None) -> bool:
    """Return whether the explicit development-only private-network opt-in is set."""
    if allow_private is not None:
        return bool(allow_private)
    return os.environ.get(PRIVATE_TARGETS_ENV, "").strip().lower() in _TRUE_VALUES


def _resolved_addresses(hostname: str) -> tuple[str, ...]:
    try:
        literal = ipaddress.ip_address(hostname)
    except ValueError:
        try:
            records = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
        except socket.gaierror as exc:
            raise UnsafeTargetError("无法解析远程主机：%s" % hostname) from exc
        addresses = tuple(sorted({item[4][0] for item in records if item[4]}))
        if not addresses:
            raise UnsafeTargetError("远程主机没有可用地址：%s" % hostname)
        return addresses
    return (str(literal),)


def _validated_endpoints(
    hostname: str,
    port: int,
    allow_private: Optional[bool] = None,
) -> Tuple[tuple, ...]:
    """Resolve once and return only endpoints checked by the target policy."""
    try:
        records = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise UnsafeTargetError("Unable to resolve remote host: %s" % hostname) from exc
    if not records:
        raise UnsafeTargetError("Remote host has no usable address: %s" % hostname)

    allowed = private_targets_allowed(allow_private)
    endpoints = []
    blocked = []
    seen = set()
    for family, socktype, proto, _canonname, sockaddr in records:
        if not sockaddr:
            continue
        address = sockaddr[0]
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise UnsafeTargetError("Remote host returned an invalid address: %s" % hostname) from exc
        if not allowed and not parsed.is_global:
            blocked.append(str(parsed))
        key = (family, socktype, proto, sockaddr)
        if key not in seen:
            seen.add(key)
            endpoints.append((family, socktype, proto, sockaddr))
    if blocked:
        raise UnsafeTargetError("Remote host resolved to a non-public address: %s" % hostname)
    if not endpoints:
        raise UnsafeTargetError("Remote host has no usable address: %s" % hostname)
    return tuple(endpoints)


def open_validated_connection(
    address,
    timeout=socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address=None,
    *,
    allow_private: Optional[bool] = None,
):
    """Connect directly to an address from the same validated DNS answer.

    ``socket.create_connection`` resolves the hostname internally.  Resolving
    here and connecting to the returned sockaddr prevents a DNS answer from
    changing between the SSRF policy check and the actual connection.
    """
    hostname, port = address
    endpoints = _validated_endpoints(hostname, port, allow_private=allow_private)
    last_error = None
    for family, socktype, proto, sockaddr in endpoints:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            if timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sockaddr)
            return sock
        except OSError as exc:
            last_error = exc
            if sock is not None:
                sock.close()
    if last_error is not None:
        raise last_error
    raise OSError("getaddrinfo returned no connectable addresses")


class _PinnedConnectionMixin:
    def __init__(self, *args, allow_private: bool = False, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = functools.partial(
            open_validated_connection,
            allow_private=allow_private,
        )


class _PinnedHTTPConnection(_PinnedConnectionMixin, http.client.HTTPConnection):
    pass


class _PinnedHTTPSConnection(_PinnedConnectionMixin, http.client.HTTPSConnection):
    pass


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, allow_private: bool) -> None:
        super().__init__()
        self.allow_private = allow_private

    def http_open(self, req):
        connection = functools.partial(
            _PinnedHTTPConnection,
            allow_private=self.allow_private,
        )
        return self.do_open(connection, req)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, context: ssl.SSLContext, allow_private: bool) -> None:
        super().__init__(context=context)
        self.allow_private = allow_private

    def https_open(self, req):
        connection = functools.partial(
            _PinnedHTTPSConnection,
            allow_private=self.allow_private,
        )
        return self.do_open(
            connection,
            req,
            context=self._context,
            check_hostname=self._check_hostname,
        )


def validate_target_url(url: Union[str, urllib.request.Request], allow_private: Optional[bool] = None) -> str:
    """Validate an HTTP(S) target before making an outbound request.

    Every DNS answer must be globally routable unless the process explicitly
    opts into private targets for a local development environment.  Checking
    all answers prevents a hostname with mixed public/private A or AAAA
    records from bypassing the policy.
    """
    raw_url = url.full_url if isinstance(url, urllib.request.Request) else str(url)
    try:
        parts = urllib.parse.urlsplit(raw_url)
        # Accessing ``port`` validates malformed and out-of-range values.
        _ = parts.port
    except ValueError as exc:
        raise UnsafeTargetError("远程地址格式不合法") from exc
    if parts.scheme.lower() not in {"http", "https"} or not parts.hostname:
        raise UnsafeTargetError("仅允许 HTTP/HTTPS 远程地址")
    if parts.username is not None or parts.password is not None:
        raise UnsafeTargetError("远程地址不允许包含用户名或密码")

    if private_targets_allowed(allow_private):
        return raw_url

    blocked = []
    for address in _resolved_addresses(parts.hostname):
        try:
            parsed = ipaddress.ip_address(address)
        except ValueError as exc:
            raise UnsafeTargetError("远程主机解析结果不合法：%s" % parts.hostname) from exc
        if not parsed.is_global:
            blocked.append(str(parsed))
    if blocked:
        raise UnsafeTargetError("不允许访问非公网地址：%s" % parts.hostname)
    return raw_url


class _ValidatedRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Apply the same target policy to every redirect hop."""

    def __init__(self, allow_private: bool) -> None:
        super().__init__()
        self.allow_private = allow_private

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_target_url(newurl, allow_private=self.allow_private)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def secure_urlopen(request, timeout=30, allow_private: Optional[bool] = None):
    """Open a validated URL without inheriting a broken SSLKEYLOGFILE path."""
    allow_private = private_targets_allowed(allow_private)
    validate_target_url(request, allow_private=allow_private)
    # ssl.create_default_context() honors SSLKEYLOGFILE and can raise
    # PermissionError before a request starts when that inherited path is not
    # writable.  Constructing the same verified client context explicitly
    # avoids making optional TLS key logging a hard dependency.
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_default_certs()
    # Build an explicit opener for both HTTP and HTTPS. Python 3.12 may
    # initialize the default HTTPS handler even for an HTTP-only request.
    # Environment proxies are disabled because proxy-side DNS would bypass the
    # address validation performed by the pinned connection classes.
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _PinnedHTTPHandler(allow_private),
        _PinnedHTTPSHandler(context, allow_private),
        _ValidatedRedirectHandler(allow_private),
    )
    return opener.open(request, timeout=timeout)


__all__ = [
    "PRIVATE_TARGETS_ENV",
    "UnsafeTargetError",
    "open_validated_connection",
    "private_targets_allowed",
    "secure_urlopen",
    "validate_target_url",
]
