"""Integration test only runs when official MCP Python SDK v2 is installed."""
import asyncio
import pytest


def test_approved_mcp_sidecar_tool():
    pytest.importorskip("mcp")
    from mcp import Client
    from secureops.mcp_server import build_server

    async def check():
        async with Client(build_server()) as client:
            listed = await client.list_tools()
            assert any(t.name == "security_guidance" for t in listed.tools)
            assert all(t.name == "security_guidance" for t in listed.tools)
            result = await client.call_tool("security_guidance", {"topic": "rag"})
            assert result.is_error is False
            assert "tenant" in str(result.content).lower()

    asyncio.run(check())
