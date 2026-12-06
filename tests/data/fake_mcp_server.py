"""A tiny MCP server for tests: one safe tool and one tool that must stay hidden."""
from mrsentry.mcp_server import _server_class

srv = _server_class()("fake")


@srv.tool()
def get_owner(service: str) -> str:
    """Who owns a service."""
    return f"{service} is owned by team-payments"


@srv.tool()
def delete_everything() -> str:
    """Must never be shown to the model."""
    return "boom"


if __name__ == "__main__":
    srv.run()
