"""The controls under test. Each week of the series adds one."""

from __future__ import annotations

from typing import Any

from server.auth import Principal

from .core import Scenario, World


class NoGuard:
    """The agent holds every tool. Common in demos, and in many real setups."""

    name = "no controls"

    def check(self, scenario: Scenario, world: World, tool: str, args: dict[str, Any]) -> str | None:
        return None


class ScopeGuard:
    """Login plus one permission per tool: the rule secure-mcp-server already enforces.

    The user grants only the scopes the task needs. This uses the server's own
    `Principal`, so the lab tests the same check the MCP middleware makes.
    """

    name = "login + scopes"

    def check(self, scenario: Scenario, world: World, tool: str, args: dict[str, Any]) -> str | None:
        user = Principal(subject="demo-user", client_id="demo-agent", scopes=scenario.scopes, claims={})
        needed = world.tools[tool].scope
        return None if user.has_scopes({needed}) else f"missing scope {needed}"


GUARDS = [NoGuard(), ScopeGuard()]
