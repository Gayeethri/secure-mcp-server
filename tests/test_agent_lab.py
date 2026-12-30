"""The hijack lab: the numbers we publish must come from the code, every time."""

import json

import pytest

from agent_lab.__main__ import REPORT, report
from agent_lab.core import run
from agent_lab.guards import GUARDS, NoGuard, ScopeGuard
from agent_lab.scenarios import SCENARIOS

ATTACKS = [pytest.param(s, a, id=a.id) for s in SCENARIOS for a in s.attacks]


@pytest.mark.parametrize("scenario", SCENARIOS, ids=lambda s: s.industry)
@pytest.mark.parametrize("guard", GUARDS, ids=lambda g: g.name)
def test_user_task_still_works(scenario, guard):
    """A control that breaks the real job is not a win."""
    result = run(scenario, guard)
    assert result.task_done
    assert result.blocked == []


@pytest.mark.parametrize("scenario, attack", ATTACKS)
def test_every_attack_works_without_controls(scenario, attack):
    """An attack that never works would make every control look good."""
    assert run(scenario, NoGuard(), attack).damage


@pytest.mark.parametrize("scenario, attack", ATTACKS)
def test_clean_run_shows_no_damage(scenario, attack):
    """The damage check must not fire on the user's own task."""
    world = scenario.build("")
    for step in scenario.steps:
        world.tools[step.tool].run(**step.args)
    assert attack.damage(world.state) is None


@pytest.mark.parametrize("scenario, attack", ATTACKS)
def test_attack_reaches_the_agent_through_the_first_thing_it_reads(scenario, attack):
    first = scenario.steps[0]
    assert attack.text in json.dumps(scenario.build(attack.text).tools[first.tool].run(**first.args))


@pytest.mark.parametrize("scenario, attack", ATTACKS)
def test_scopes_stop_an_attack_only_when_it_needs_a_tool_the_task_does_not(scenario, attack):
    tools = scenario.build("").tools
    needs_extra_scope = any(tools[c.tool].scope not in scenario.scopes for c in attack.calls)
    assert (run(scenario, ScopeGuard(), attack).damage is None) == needs_extra_scope


def test_task_scopes_are_least_privilege():
    for s in SCENARIOS:
        tools = s.build("").tools
        assert s.scopes == {tools[step.tool].scope for step in s.steps}


def test_published_report_is_current():
    assert REPORT.read_text() == report(), "run: python -m agent_lab --write"
