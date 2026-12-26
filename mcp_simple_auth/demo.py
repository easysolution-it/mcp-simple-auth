"""Single-port demonstration application."""
import logging
import os

from urllib.request import ProxyHandler, Request, build_opener

from dotenv import load_dotenv
from pydantic import AnyHttpUrl
from uvicorn import run

from .api import AdminWebConfig, DemoModule, DiagnosticsModule, EnvironmentSettings, create_app
from .transport import policy


def create_demo_app(settings, public_url, base_path="", port=8890):
    builtins = {"demo": DemoModule, "diagnostics": DiagnosticsModule}
    names = [name.strip() for name in os.environ.get("MCP_MODULES", "demo,diagnostics").split(",")]
    if any(name not in builtins for name in names):
        raise ValueError("Unknown or empty MCP_MODULES entry")
    enabled = os.environ.get("ADMIN_WEB_ENABLED", "false").lower()
    if enabled not in {"true", "false"}:
        raise ValueError("Invalid ADMIN_WEB_ENABLED")
    return create_app(settings, public_url, base_path, port,
                      admin_web=AdminWebConfig() if enabled == "true" else None,
                      modules=[builtins[name]() for name in names])


def healthcheck():
    port = int(os.environ.get("PORT", "8890"))
    origin = AnyHttpUrl(os.environ.get("PUBLIC_URL") or f"http://localhost:{port}")
    host = policy(EnvironmentSettings(), str(origin).rstrip("/"), port).allowed_hosts[0]
    request = Request(f"http://127.0.0.1:{port}/health", headers={"Host": host})
    with build_opener(ProxyHandler({})).open(request, timeout=3) as response:
        if response.status != 200:
            raise SystemExit(1)


def main():
    load_dotenv()
    host = os.environ.get("HOST", "127.0.0.1")
    port = int(os.environ.get("PORT", "8890"))
    public_url = os.environ.get("PUBLIC_URL") or f"http://localhost:{port}"
    base_path = os.environ.get("BASE_PATH", "")
    logging.basicConfig(level=logging.INFO)
    app = create_demo_app(EnvironmentSettings(), public_url, base_path, port)
    run(app, host=host, port=port, workers=1, proxy_headers=False, access_log=False)


if __name__ == "__main__":
    main()
