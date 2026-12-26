"""Built-in MCP modules and the public module protocol."""
from .base import MCPModule
from .demo import DemoModule
from .diagnostics import DiagnosticsModule

__all__ = ["MCPModule", "DemoModule", "DiagnosticsModule"]
