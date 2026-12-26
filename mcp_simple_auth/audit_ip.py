"""Audit-only transport attribution. Never rewrite ASGI client or headers."""
from contextvars import ContextVar
from ipaddress import IPv4Network, IPv6Network, collapse_addresses, ip_address, ip_network
from typing import NamedTuple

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


def attribution(scope, trusted: tuple[Network, ...]) -> AddressInfo:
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

    unknown = AddressInfo(None, observed, "peer_only")
    forwarded = None
    for name, value in scope["headers"]:
        if name.lower() == b"x-forwarded-for":
            if forwarded is not None or len(value) > 1024 or value.count(b",") >= 16:
                return unknown
            forwarded = value
    if not forwarded:
        return unknown
    try:
        chain = [address(item.strip(" \t")) for item in forwarded.decode("ascii").split(",")]
    except ValueError:
        return unknown
    if any(hop.is_unspecified or hop.is_multicast for hop in chain):
        return unknown
    for hop in reversed(chain):
        if not any(hop in net for net in trusted):
            return AddressInfo(str(hop), observed, "trusted_proxy")
    return unknown


class AuditIPMiddleware:
    def __init__(self, app, settings):
        self.app = app
        self.enabled = settings.audit_enabled and settings.audit_log_ip
        self.trusted = networks(settings.trusted_proxies)

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        info = attribution(scope, self.trusted) if self.enabled else AddressInfo()
        scope[SCOPE_KEY] = info
        token = current_address.set(info)
        try:
            await self.app(scope, receive, send)
        finally:
            current_address.reset(token)
