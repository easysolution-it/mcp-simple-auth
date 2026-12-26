"""Main entry point for simple MCP server with OAuth authentication."""

import sys

from mcp_simple_auth.demo import main

sys.exit(main())  # type: ignore[call-arg]
