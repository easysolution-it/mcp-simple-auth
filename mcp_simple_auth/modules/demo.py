"""Demonstration MCP tools."""
import datetime
from typing import Any

from mcp.server import MCPServer


class DemoModule:
    id = "demo"
    permissions = {"get_time": "demo.time.read"}

    def register(self, server: MCPServer) -> None:
        @server.tool()
        async def get_time() -> dict[str, Any]:
            """
            Get the current server time.

            This tool demonstrates that system information can be protected
            by OAuth authentication. User must be authenticated to access it.
            """

            now = datetime.datetime.now(datetime.timezone.utc)

            return {
                "current_time": now.isoformat(),
                "timezone": "UTC",  # Simplified for demo
                "timestamp": now.timestamp(),
                "formatted": now.strftime("%Y-%m-%d %H:%M:%S"),
            }
