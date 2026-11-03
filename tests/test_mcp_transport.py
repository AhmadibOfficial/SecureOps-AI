"""SEC-002 networked MCP acceptance against the actual loopback sidecar."""
import asyncio
import socket
import subprocess
import sys
import time

import pytest

from secureops.config import validate_mcp_url
from secureops.mcp_server import APPROVED_GUIDANCE

HOST = "127.0.0.1"
PORT = 8765
URL = "http://127.0.0.1:8765/mcp"


def _connectable() -> bool:
    try:
        with socket.create_connection((HOST, PORT), timeout=0.2):
            return True
    except OSError:
        return False


def test_networked_mcp_tool_transport():
    pytest.importorskip("mcp")
    from mcp import Client

    validate_mcp_url(URL)
    if _connectable():
        pytest.fail("Port 8765 already in use: cannot prove a fresh MCP server is being tested")

    process = subprocess.Popen(
        [sys.executable, "-m", "secureops.mcp_server"],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 15
        while not _connectable():
            if process.poll() is not None:
                pytest.fail(f"MCP server terminated during startup (exit {process.returncode})")
            if time.monotonic() > deadline:
                pytest.fail("MCP server did not start on the approved loopback endpoint")
            time.sleep(0.1)

        async def check():
            async with Client(URL) as client:
                listed = await client.list_tools()
                assert {item.name for item in listed.tools} == {"security_guidance"}
                result = await client.call_tool("security_guidance", {"topic": "rag"})
                assert result.is_error is False
                text = " ".join(getattr(item, "text", "") for item in result.content).strip()
                assert text == APPROVED_GUIDANCE["rag"]

        asyncio.run(asyncio.wait_for(check(), timeout=12))
    finally:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
