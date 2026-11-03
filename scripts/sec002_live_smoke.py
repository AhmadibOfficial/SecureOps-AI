"""Opt-in, real-provider SEC-002 smoke; never runs in CI automatically."""
import asyncio
import os
import tempfile
from pathlib import Path

from secureops.agent import Agent
from secureops.config import Principal, Settings, validate_mcp_url
from secureops.db import Database


async def main():
    if os.environ.get("SEC002_LIVE_CONFIRM") != "YES":
        raise SystemExit("Live external calls disabled. Set SEC002_LIVE_CONFIRM=YES explicitly.")
    key = os.environ.get("OPENAI_API_KEY", "").strip()
    if not key:
        raise SystemExit("OPENAI_API_KEY required; do not paste it in chat or commit it.")
    url = os.environ.get("MCP_URL", "http://127.0.0.1:8765/mcp")
    validate_mcp_url(url)
    with tempfile.TemporaryDirectory(prefix="secureops-sec002-") as tmp:
        db_file = str(Path(tmp) / "isolated.sqlite")
        db = Database(db_file)
        db.ingest("trial", "Smoke SOP", "Incident response requires notifying the internal security lead.")
        agent = Agent(db, Settings(db_path=db_file, auth_keys={}, openai_key=key,
            model=os.environ.get("OPENAI_MODEL", "gpt-4.1-mini"), mcp_url=url))
        principal = Principal("trial", "tester", "reader")
        print("Checking local MCP allowlist and guidance...")
        guidance = await agent.mcp_guidance("rag")
        if guidance == "MCP guidance unavailable":
            raise SystemExit("FAIL: MCP server unavailable; start python -m secureops.mcp_server separately")
        print("PASS: MCP guidance (no tenant context sent)")
        print("Calling real OpenAI model with synthetic test data...")
        result = await agent.answer(principal,
            "Use search_knowledge to find incident response instructions and cite the source. "
            "Then use mcp_security_guidance with topic rag; summarize both briefly.")
        seen = set(result["tool_calls"])
        print("Model mode:", result["mode"], "| tool names:", sorted(seen), "| sources:", len(result["sources"]))
        if not {"search_knowledge", "mcp_security_guidance"}.issubset(seen):
            raise SystemExit("INCOMPLETE: model did not call both approved tools; inspect separately")
        if not result["sources"] or result["mode"] != "llm_agent":
            raise SystemExit("FAIL: no grounded LLM response or sources")
        print("PASS: real model invoked both approved tools and produced scoped sources")
        print("SEC-002 live smoke complete (not production authorization).")


if __name__ == "__main__":
    asyncio.run(main())
