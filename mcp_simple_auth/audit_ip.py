"""Audit-only transport attribution. Never rewrite ASGI client or headers."""
import logging
from contextvars import ContextVar
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_address, ip_network
from typing import NamedTuple

logger = logging.getLogger(__name__)
Network = IPv4Network | IPv6Network
SCOPE_KEY = "mcp_simple_auth.audit_ip"


class AddressInfo(NamedTuple):
    client_ip: str | None = None
    peer_ip: str | None = None
    ip_source: str | None = None


current_address = ContextVar("audit_address", default=AddressInfo())


def address(value: str):
    if not isinstance(value, str) or "%" in value or len(value) > 45:
        raise ValueError("Expected a plain IP address")
    try:
        parsed = ip_address(value)
    except ValueError:
        raise ValueError("Expected a plain IP address") from None
    return getattr(parsed, "ipv4_mapped", None) or parsed


def networks(values: list[str]) -> tuple[Network, ...]:
    result = []
    for value in values:
        host, sep, prefix = value.partition("/")
        if "%" in host or (sep and not (prefix.isascii() and prefix.isdecimal())):
            raise ValueError("Expected a proxy address or CIDR")
        net = ip_network(value, strict=True)
        if net.version == 6 and net.network_address.ipv4_mapped:
            net = ip_network((net.network_address.ipv4_mapped, net.prefixlen - 96))
        result.append(net)
    for version in (4, 6):
        if any(n.prefixlen == 0 for n in collapse_addresses(n for n in result if n.version == version)):
            raise ValueError("Trusting every peer is forbidden")
    return tuple(result)


def attribution(scope, trusted: tuple[Network, ...], *, dev_mode=False) -> AddressInfo:
    # Explicit None means an upstream ASGI layer lost the original socket peer.
    client = scope.get("mcp_auth.original_peer", scope.get("client"))
    if not client or len(client) != 2 or not client[1]:
        return AddressInfo()
    try:
        peer = address(client[0])
    except ValueError:
        return AddressInfo()
    observed = str(peer)
    if not any(peer in net for net in trusted):
        return AddressInfo(observed, observed, "direct")

    def peer_only(reason):
        if dev_mode:
            logger.info("peer_only reason=%s", reason)
        return AddressInfo(None, observed, "peer_only")

    fields = []
    size = hops = 0
    for name, value in scope["headers"]:
        if name.lower() == b"x-forwarded-for":
            size += len(value) + bool(fields)  # Include the joining comma.
            if size > 1024:
                return peer_only("xff_limit")
            hops += 1 + value.count(b",")
            if hops > 16:
                return peer_only("xff_limit")
            fields.append(value)
    forwarded = b",".join(fields)
    if not forwarded or not forwarded.strip(b" \t"):
        return peer_only("xff_empty")
    try:
        chain = [address(item.strip(" \t")) for item in forwarded.decode("ascii").split(",")]
    except ValueError:
        return peer_only("xff_invalid")
    if any(hop.is_unspecified or hop.is_multicast for hop in chain):
        return peer_only("xff_excluded")
    for hop in reversed(chain):
        if not any(hop in net for net in trusted):
            return AddressInfo(str(hop), observed, "trusted_proxy")
    return peer_only("xff_all_trusted")


class AuditIPMiddleware:
    def __init__(self, app, settings):
        self.app = app
        self.enabled = settings.audit_enabled and settings.audit_log_ip
        self.dev_mode = settings.dev_mode
        self.trusted = networks(settings.trusted_proxies)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        info = attribution(scope, self.trusted, dev_mode=self.dev_mode) if self.enabled else AddressInfo()
        scope[SCOPE_KEY] = info
        token = current_address.set(info)
        try:
            await self.app(scope, receive, send)
        finally:
            current_address.reset(token)
