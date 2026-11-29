"""Outbound webhook calls protected against SSRF."""

import asyncio
import ipaddress
import socket
from urllib.parse import urlsplit

from aiohttp import ClientSession, ClientTimeout, TCPConnector
from aiohttp.abc import AbstractResolver, ResolveResult
from aiohttp.resolver import DefaultResolver

from .const import WEBHOOK_ALLOWED_HOSTS, WEBHOOK_TIMEOUT

ALLOWED_SCHEMES = ("http", "https")


class WebhookURLError(ValueError):
    """Webhook URL refused."""


def _is_public_ip(value: str) -> bool:
    """Return True when the address is globally routable (not private, loopback...)."""
    ip = ipaddress.ip_address(value.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    return ip.is_global and not ip.is_multicast


def _is_allowed_host(host: str) -> bool:
    """Hosts explicitly trusted by the operator skip the public address check."""
    return host.lower().rstrip(".") in WEBHOOK_ALLOWED_HOSTS


def _host_of(url: str) -> str:
    parts = urlsplit(url)
    if parts.scheme.lower() not in ALLOWED_SCHEMES:
        raise WebhookURLError("Webhook url: scheme must be http or https")
    if parts.username or parts.password:
        raise WebhookURLError("Webhook url: credentials are not allowed")
    if not parts.hostname:
        raise WebhookURLError("Webhook url: host is required")
    return parts.hostname


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    return True


async def check_webhook_url(url: str) -> None:
    """Refuse a webhook url that targets a non-public address.

    Raises WebhookURLError. Hosts listed in WEBHOOK_ALLOWED_HOSTS are accepted as is.
    """
    host = _host_of(url)
    if _is_allowed_host(host):
        return
    if _is_ip_literal(host):
        if not _is_public_ip(host):
            raise WebhookURLError("Webhook url: address not allowed")
        return
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as e:
        raise WebhookURLError("Webhook url: host cannot be resolved") from e
    if not infos or not all(_is_public_ip(info[4][0]) for info in infos):
        raise WebhookURLError("Webhook url: address not allowed")


class PublicOnlyResolver(AbstractResolver):
    """Resolver that drops non-public addresses (defeats DNS rebinding)."""

    def __init__(self) -> None:
        self._inner = DefaultResolver()

    async def resolve(
        self, host: str, port: int = 0, family: socket.AddressFamily = socket.AF_INET
    ) -> list[ResolveResult]:
        results = await self._inner.resolve(host, port, family)
        if _is_allowed_host(host):
            return results
        safe = [r for r in results if _is_public_ip(r["host"])]
        if not safe:
            raise OSError(f"Webhook host {host} resolves to a non-public address")
        return safe

    async def close(self) -> None:
        await self._inner.close()


async def post_webhook(url: str, payload: str) -> None:
    """POST the JSON payload to the webhook, without following redirects."""
    await check_webhook_url(url)
    connector = TCPConnector(resolver=PublicOnlyResolver())
    async with ClientSession(
        connector=connector,
        raise_for_status=True,
        timeout=ClientTimeout(total=WEBHOOK_TIMEOUT),
    ) as session:
        async with session.post(
            url,
            data=payload,
            headers={"Content-Type": "application/json"},
            allow_redirects=False,
        ):
            pass
