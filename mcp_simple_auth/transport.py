"""One exact HTTP authority policy for the whole ASGI application."""
import ipaddress
import re
from urllib.parse import urlsplit

from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.responses import Response


def loopback(authority: str) -> bool:
    """Validate an ASCII host[:port] and identify local names and addresses."""
    if not re.fullmatch(r"(?:[a-zA-Z0-9.-]+|\[[a-fA-F0-9:.]+\])(?::[0-9]{1,5})?", authority):
        raise ValueError("Expected an exact host with optional port")
    parsed = urlsplit("//" + authority)
    if parsed.port == 0:
        raise ValueError("Invalid port")
    host = parsed.hostname.rstrip(".")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if len(host) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                      for label in host.split(".")):
            raise ValueError("Invalid hostname") from None
        # Reject alternate numeric IP spellings such as 127.1 and hexadecimal IPv4.
        if AnyHttpUrl("http://" + authority).host.rstrip(".") != host:
            raise ValueError("Use a canonical hostname or IP address")
        return host == "localhost" or host.endswith(".localhost")
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return address.is_loopback


def policy(settings, origin: str, port: int) -> TransportSecuritySettings:
    authority = urlsplit(origin).netloc
    hosts = settings.allowed_hosts
    origins = settings.allowed_origins
    local = [f"localhost:{port}", f"127.0.0.1:{port}"] if settings.allow_loopback else []
    if hosts is None:
        hosts = [authority, *local]
    if origins is None:
        origins = [origin, *("http://" + host for host in local)]
    for host in hosts:
        if loopback(host) and not settings.allow_loopback:
            raise ValueError("Loopback Host is disabled")
    for value in origins:
        match = re.fullmatch(r"https?://(.+)", value)
        if not match:
            raise ValueError("Expected an exact HTTP(S) origin")
        if loopback(match[1]) and not settings.allow_loopback:
            raise ValueError("Loopback Origin is disabled")
    return TransportSecuritySettings(enable_dns_rebinding_protection=True,
                                     allowed_hosts=hosts, allowed_origins=origins)


class AuthorityGuard:
    def __init__(self, app, security):
        self.app = app
        self.hosts = {h.encode("ascii") for h in security.allowed_hosts}
        self.origins = {o.encode("ascii") for o in security.allowed_origins}

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            hosts = [v for k, v in scope["headers"] if k.lower() == b"host"]
            origins = [v for k, v in scope["headers"] if k.lower() == b"origin"]
            if len(hosts) != 1 or hosts[0] not in self.hosts:
                return await Response(status_code=421)(scope, receive, send)
            if len(origins) > 1 or (origins and origins[0] not in self.origins):
                return await Response(status_code=403)(scope, receive, send)
        await self.app(scope, receive, send)
