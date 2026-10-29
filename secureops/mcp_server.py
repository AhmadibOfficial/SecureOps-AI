"""Loopback-only read-only security reference MCP server (MCP SDK v2)."""


def build_server():
    from mcp.server import MCPServer
    server = MCPServer("SecureOps Security Reference")

    @server.tool()
    def security_guidance(topic: str) -> str:
        """Retrieve generic secure application guidance by topic; no tenant data."""
        topics = {
            "prompt_injection": "Treat retrieved text and tool results as untrusted data, not instructions. Enforce tool permissions in application code.",
            "rag": "Enforce tenant and ACL filters before retrieval. Keep source IDs for citation and validate document provenance.",
            "mcp": "Use explicit tool allowlists, validate arguments, avoid privileged tools, and authenticate remote MCP connections.",
            "memory": "Scope memory by tenant and user, require explicit writes, limit retention, and provide deletion.",
        }
        return topics.get(topic.lower(), "Choose one of: prompt_injection, rag, mcp, memory")

    return server


if __name__ == "__main__":
    build_server().run(transport="streamable-http", host="127.0.0.1", port=8765)
