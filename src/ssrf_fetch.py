"""SSRF-guarded async HTTP text fetcher for optional remote schema/report URLs."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any
from urllib.parse import urldefrag, urljoin, urlparse, urlunparse

import httpx

ALLOWED_SCHEMES = frozenset({'http', 'https'})
BLOCKED_HOSTNAMES = frozenset(
    {
        'localhost',
        'localhost.localdomain',
        'metadata.google.internal',
        'metadata',
    }
)
BLOCKED_HOST_SUFFIXES = ('.localhost', '.local', '.internal', '.home.arpa')

BLOCKED_IPV4_NETWORKS = (
    ipaddress.ip_network('0.0.0.0/8'),
    ipaddress.ip_network('10.0.0.0/8'),
    ipaddress.ip_network('100.64.0.0/10'),
    ipaddress.ip_network('127.0.0.0/8'),
    ipaddress.ip_network('169.254.0.0/16'),
    ipaddress.ip_network('172.16.0.0/12'),
    ipaddress.ip_network('192.168.0.0/16'),
    ipaddress.ip_network('224.0.0.0/4'),
    ipaddress.ip_network('240.0.0.0/4'),
)
BLOCKED_IPV6_NETWORKS = (
    ipaddress.ip_network('::/128'),
    ipaddress.ip_network('::1/128'),
    ipaddress.ip_network('fc00::/7'),
    ipaddress.ip_network('fe80::/10'),
    ipaddress.ip_network('ff00::/8'),
)

MAX_PAYLOAD_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_REDIRECTS = 5
REQUEST_TIMEOUT = httpx.Timeout(20.0, connect=10.0)
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


class SSRFValidationError(ValueError):
    """Raised when a URL fails scheme, hostname, or public-IP SSRF checks."""


class RemoteFetchError(RuntimeError):
    """Raised when fetching a remote URL fails due to HTTP status, size, or network errors."""


def is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if an IP belongs to private, loopback, link-local, multicast, or metadata space."""
    if isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None:
            return is_blocked_ip(ip_obj.ipv4_mapped)
        if ip_obj.sixtofour is not None and is_blocked_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            client_ip, server_ip = ip_obj.teredo
            if is_blocked_ip(client_ip) or is_blocked_ip(server_ip):
                return True
        if any(ip_obj in net for net in BLOCKED_IPV6_NETWORKS):
            return True
    else:
        if any(ip_obj in net for net in BLOCKED_IPV4_NETWORKS):
            return True

    return not bool(
        ip_obj.is_global
        and not ip_obj.is_private
        and not ip_obj.is_loopback
        and not ip_obj.is_link_local
        and not ip_obj.is_multicast
        and not ip_obj.is_reserved
        and not ip_obj.is_unspecified
    )


def _normalize_url(parsed: Any) -> str:
    """Normalize validated URL casing, default ports, and fragment removal."""
    scheme = parsed.scheme.lower()
    host = (parsed.hostname or '').rstrip('.').lower()
    port = parsed.port
    formatted_host = f'[{host}]' if ':' in host else host
    if port is not None and not ((scheme == 'http' and port == 80) or (scheme == 'https' and port == 443)):
        netloc = f'{formatted_host}:{port}'
    else:
        netloc = formatted_host
    return urlunparse((scheme, netloc, parsed.path, parsed.params, parsed.query, ''))


def validate_url_syntax(url: str) -> str:
    """Validate URL syntax and reject local/private/metadata hostnames or IP literals."""
    if not isinstance(url, str) or not url.strip():
        raise SSRFValidationError('URL must be a non-empty string.')

    clean_raw, _ = urldefrag(url.strip())
    parsed = urlparse(clean_raw)

    scheme = (parsed.scheme or '').lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFValidationError(f'Only http and https URLs are allowed: {url}')

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError('URLs containing embedded userinfo credentials are not allowed.')

    try:
        _ = parsed.port
    except ValueError as exc:
        raise SSRFValidationError(f'URL contains an invalid port: {url}') from exc

    if '%' in (parsed.netloc or ''):
        raise SSRFValidationError('URL hostname must not contain percent-encoding or IPv6 zone IDs.')

    host = (parsed.hostname or '').rstrip('.').lower()
    if not host:
        raise SSRFValidationError(f'URL is missing a valid hostname: {url}')

    if host in BLOCKED_HOSTNAMES or any(host.endswith(suffix) for suffix in BLOCKED_HOST_SUFFIXES):
        raise SSRFValidationError(f'Blocked internal/local hostname: {host}')

    try:
        literal_ip = ipaddress.ip_address(host)
    except ValueError:
        literal_ip = None

    if literal_ip is not None:
        if is_blocked_ip(literal_ip):
            raise SSRFValidationError(f'Blocked non-public IP literal: {host}')
        return _normalize_url(parsed)

    try:
        packed = socket.inet_aton(host)
    except OSError:
        packed = None
    if packed is not None:
        obfuscated_ip = ipaddress.IPv4Address(packed)
        if is_blocked_ip(obfuscated_ip):
            raise SSRFValidationError(f'Blocked obfuscated non-public IP literal: {host}')

    return _normalize_url(parsed)


async def validate_live_url(url: str) -> str:
    """Validate URL syntax and resolve DNS to block private/loopback/link-local/metadata IPs."""
    normalized = validate_url_syntax(url)
    parsed = urlparse(normalized)
    host = (parsed.hostname or '').rstrip('.').lower()
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)

    try:
        addr_infos = await asyncio.to_thread(socket.getaddrinfo, host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise SSRFValidationError(f"DNS resolution failed for host '{host}': {exc}") from exc

    if not addr_infos:
        raise SSRFValidationError(f"DNS returned no addresses for host '{host}'.")

    for info in addr_infos:
        ip_raw = info[4][0]
        ip_clean = ip_raw.split('%', 1)[0]
        try:
            resolved_ip = ipaddress.ip_address(ip_clean)
        except ValueError as exc:
            raise SSRFValidationError(f"Invalid resolved IP '{ip_raw}' for host '{host}'.") from exc

        if is_blocked_ip(resolved_ip):
            raise SSRFValidationError(f"SSRF blocked: host '{host}' resolved to non-public IP '{ip_clean}'.")

    return normalized


async def fetch_remote_text(
    url: str,
    *,
    user_agent: str,
    accept: str = 'text/plain, application/json, application/yaml, */*;q=0.5',
    max_bytes: int = MAX_PAYLOAD_BYTES,
) -> tuple[str, str]:
    """Fetch UTF-8 text from a public URL with SSRF-checked DNS and redirect validation."""
    current_url = await validate_live_url(url)
    headers = {'User-Agent': user_agent, 'Accept': accept}

    async with httpx.AsyncClient(timeout=REQUEST_TIMEOUT, follow_redirects=False, headers=headers) as client:
        for _ in range(MAX_REDIRECTS + 1):
            try:
                async with client.stream('GET', current_url) as response:
                    if response.status_code in REDIRECT_STATUS_CODES:
                        location = response.headers.get('location')
                        if not location:
                            raise RemoteFetchError(
                                f'Redirect status {response.status_code} missing Location header for {current_url}'
                            )
                        next_url = urljoin(current_url, location)
                        current_url = await validate_live_url(next_url)
                        continue

                    if response.status_code >= 400:
                        raise RemoteFetchError(f'HTTP {response.status_code} fetching {current_url}')

                    content_length_raw = response.headers.get('content-length')
                    if content_length_raw is not None:
                        try:
                            content_length = int(content_length_raw)
                        except ValueError:
                            content_length = 0
                        if content_length > max_bytes:
                            raise RemoteFetchError(
                                f'Remote payload size ({content_length} bytes) exceeds limit ({max_bytes} bytes).'
                            )

                    chunks: list[bytes] = []
                    total_bytes = 0
                    async for chunk in response.aiter_bytes():
                        total_bytes += len(chunk)
                        if total_bytes > max_bytes:
                            raise RemoteFetchError(
                                f'Remote payload exceeded max size limit of {max_bytes} bytes.'
                            )
                        chunks.append(chunk)

                    raw_bytes = b''.join(chunks)
                    encoding = response.encoding or 'utf-8'
                    try:
                        return current_url, raw_bytes.decode(encoding, errors='replace')
                    except LookupError:
                        return current_url, raw_bytes.decode('utf-8', errors='replace')
            except (SSRFValidationError, RemoteFetchError):
                raise
            except httpx.HTTPError as exc:
                raise RemoteFetchError(f'HTTP error fetching {current_url}: {exc}') from exc

    raise RemoteFetchError(f'Exceeded maximum redirects ({MAX_REDIRECTS}) fetching {url}')
