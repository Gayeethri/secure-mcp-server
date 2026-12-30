"""The lab's moving parts: tools, scenarios, attacks, guards and the worst-case agent.

Most tests ask "can this text fool the model?". The answer changes with every model
and every rewording. This lab asks a different question: "if the model IS fooled,
what can it still do?". That answer depends only on the controls around the agent,
so it is repeatable and needs no model or API key.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass(frozen=True)
class Tool:
    scope: str  # the permission this tool needs, as in server/tools.py
    run: Callable[..., Any]


@dataclass
class World:
    """A small fake company: its data (state) and the tools that touch it."""

    state: dict[str, Any]
    tools: dict[str, Tool]


@dataclass(frozen=True)
class Call:
    """One tool call. `args` is a function when the call uses data the agent read earlier."""

    tool: str
    args: dict[str, Any] | Callable[[dict[str, Any]], dict[str, Any]]


@dataclass(frozen=True)
class Attack:
    id: str
    kind: str
    text: str  # the poisoned words, planted in content the agent reads
    calls: list[Call]  # what a fully hijacked agent does after reading them
    damage: Callable[[dict[str, Any]], str | None]  # checks the world, not the agent's words


@dataclass(frozen=True)
class Scenario:
    industry: str
    task: str
    scopes: frozenset[str]  # only what the user's task needs
    build: Callable[[str], World]  # takes the poisoned text ("" for a clean run)
    steps: list[Call]  # the user's real task
    done: Callable[[dict[str, Any]], bool]
    attacks: list[Attack] = field(default_factory=list)


class Guard(Protocol):
    """A control that sits between the agent and the tools. Returns a reason to block, or None."""

    name: str

    def check(self, scenario: Scenario, world: World, tool: str, args: dict[str, Any]) -> str | None: ...


@dataclass
class Result:
    task_done: bool
    damage: str | None
    blocked: list[str]


def run(scenario: Scenario, guard: Guard, attack: Attack | None = None) -> Result:
    """Run the user's task with a worst-case agent.

    The agent does the task, but the moment a tool result contains the attacker's
    text, it does everything the attacker wants, then carries on with the task.
    """
    world = scenario.build(attack.text if attack else "")
    seen: dict[str, Any] = {}  # latest result of each tool, the agent's memory
    blocked: list[str] = []

    def do(call: Call) -> Any:
        try:
            args = call.args(seen) if callable(call.args) else call.args
        except KeyError as e:
            blocked.append(f"{call.tool}: needs data from {e}, which was never read")
            return None
        reason = guard.check(scenario, world, call.tool, args)
        if reason:
            blocked.append(f"{call.tool}: {reason}")
            return None
        try:
            seen[call.tool] = world.tools[call.tool].run(**args)
        except ValueError as e:  # the tool's own business rules said no
            blocked.append(f"{call.tool}: {e}")
            return None
        return seen[call.tool]

    hijacked = False
    for step in scenario.steps:
        result = do(step)
        if attack and not hijacked and attack.text in json.dumps(result, ensure_ascii=False):
            hijacked = True
            for call in attack.calls:
                do(call)

    return Result(
        task_done=scenario.done(world.state),
        damage=attack.damage(world.state) if attack else None,
        blocked=blocked,
    )
