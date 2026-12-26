"""Public registration contract. The core checks declared permissions at dispatch."""
from collections.abc import Mapping, Sequence
import inspect
import re
from typing import Protocol

from mcp.server import MCPServer


class MCPModule(Protocol):
    """Provide a stable ID, declarative feature permissions and native SDK registration."""

    @property
    def id(self) -> str: ...

    @property
    def permissions(self) -> Mapping[str, str]: ...

    def register(self, server: MCPServer) -> None:
        """Register synchronously. Handlers may be asynchronous."""
        ...


def validate_modules(modules: Sequence[MCPModule]) -> None:
    seen = set()
    for module in modules:
        name = getattr(module, "id", None)
        if not isinstance(name, str) or not re.fullmatch(r"[a-z][a-z0-9_-]*", name):
            raise ValueError("Invalid MCP module identifier")
        if name in seen:
            raise ValueError("Duplicate MCP module identifier")
        seen.add(name)
        register = getattr(module, "register", None)
        if isinstance(module, type) or not callable(register) or inspect.iscoroutinefunction(register):
            raise ValueError("Expected a module instance with synchronous register(server)")
