"""main() behind the nginx edge: bound to loopback, but asked for by its LAN name."""

import os

os.environ.setdefault("CH_PASSWORD", "x")
os.environ.setdefault("MCP_AUTH_TOKEN", "t")

import httpx
import pytest
import uvicorn

LAN = "192.0.2.1"
NAME = "ssdf-mcp-query"


def _status(monkeypatch, headers, allowed=f"{LAN}:30032, {NAME}:30032"):
    """Status of an unauthenticated GET /mcp on the app main() hands to uvicorn."""
    import ssdf_mcp_query.server as server

    class _Dummy:
        def __init__(self, *a, **k):
            pass

    async def ask(self, sockets=None):
        # The ASGI transport reports the URL's host as the bound address.
        transport = httpx.ASGITransport(app=self.config.app)
        url = f"http://{self.config.host}:{self.config.port}/mcp"
        async with httpx.AsyncClient(transport=transport) as client:
            statuses.append((await client.get(url, headers=headers)).status_code)

    statuses: list[int] = []
    monkeypatch.setattr(server, "ClickHouseClient", _Dummy)
    monkeypatch.setattr(
        server, "make_ch_auditor", lambda config, tier="sovereign": server.Auditor(lambda row: None)
    )
    monkeypatch.setattr(uvicorn.Server, "serve", ask)
    monkeypatch.setenv("MCP_BIND", "127.0.0.1")
    monkeypatch.setenv("MCP_PORT", "31032")
    monkeypatch.setenv("MCP_ALLOWED_HOSTS", allowed)
    server.main()
    return statuses[0]


@pytest.mark.parametrize(
    ("headers", "status"),
    [
        ({"Host": LAN}, 401),  # what nginx sends: its $host has no port
        ({"Host": NAME}, 401),
        ({"Host": "127.0.0.1:31032"}, 401),
        ({"Host": "evil.example"}, 421),
        ({"Host": "192.0.2.2"}, 421),
        # The same origins the edge's own gate lets through, and no others.
        ({"Host": LAN, "Origin": f"https://{LAN}:30032"}, 401),
        ({"Host": LAN, "Origin": f"https://{NAME}:30032"}, 401),
        ({"Host": LAN, "Origin": f"https://{LAN}:9999"}, 403),
        ({"Host": LAN, "Origin": "https://evil.example"}, 403),
    ],
)
def test_only_the_servers_own_names_are_served(monkeypatch, headers, status):
    assert _status(monkeypatch, headers) == status


def test_without_an_allowlist_only_loopback_is_served(monkeypatch):
    assert _status(monkeypatch, {"Host": LAN}, allowed="") == 421
    assert _status(monkeypatch, {"Host": "localhost"}, allowed="") == 401


def test_a_wildcard_is_refused(monkeypatch):
    from ssdf_mcp_query.config import ConfigError

    with pytest.raises(ConfigError, match="MCP_ALLOWED_HOSTS"):
        _status(monkeypatch, {"Host": LAN}, allowed="*")
