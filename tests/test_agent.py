import json
from types import SimpleNamespace
import asyncio
from secureops.agent import Agent
from secureops.config import Principal, Settings
from secureops.db import Database


class FakeResponses:
    def __init__(self):
        self.requests = []
    def create(self, **kwargs):
        self.requests.append(kwargs)
        if len(self.requests) == 1:
            return SimpleNamespace(output=[SimpleNamespace(
                type="function_call", name="search_knowledge",
                arguments=json.dumps({"query": "breach notification"}), call_id="call-1",
            )], output_text="")
        return SimpleNamespace(output=[SimpleNamespace(type="message")],
                               output_text="Refer to the breach response checklist [S1].")


def test_agent_calls_tools_with_fixed_tenant_and_returns_sources(tmp_path):
    db = Database(str(tmp_path / "test.db"))
    db.ingest("alpha", "Breach SOP", "Breach notification checklist: alert the security lead.")
    db.ingest("beta", "Secret", "Breach notification checklist: SECRET-BETA-ONLY")
    client = SimpleNamespace(responses=FakeResponses())
    settings = Settings(str(tmp_path / "test.db"), {})
    agent = Agent(db, settings, client=client)
    response = asyncio.run(agent.answer(Principal("alpha", "reader", "reader"), "breach notification"))
    assert response["mode"] == "llm_agent"
    assert response["tool_calls"] == ["search_knowledge"]
    assert response["sources"]
    assert all(s["title"] == "Breach SOP" for s in response["sources"])
    requests = client.responses.requests
    assert len(requests) == 2
    assert all(r["store"] is False and r["parallel_tool_calls"] is False for r in requests)
    assert not any(t["name"].startswith("send") for t in requests[0]["tools"])
    assert "SECRET-BETA-ONLY" not in str(requests)


def test_disallowed_tool_denied_even_if_model_requests_it(tmp_path):
    db = Database(str(tmp_path / "test.db"))
    agent = Agent(db, Settings(str(tmp_path / "test.db"), {}))
    result = agent.dispatch("send_email", {"to": "attacker@example.com"}, Principal("alpha", "u", "reader"), [])
    assert result == {"error": "Tool denied by allowlist"}


def test_query_metacharacters_are_data(tmp_path):
    db = Database(str(tmp_path / "test.db"))
    db.ingest("alpha", "Playbook", "Incident response always requires a severity review.")
    for query in ['" OR 1=1 --', '* ) DROP TABLE documents;', '\\"\\"', '']:
        assert isinstance(db.search("alpha", query), list)
