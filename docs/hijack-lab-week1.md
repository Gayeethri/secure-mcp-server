# Hijack lab, week 1: assume the agent is already hijacked

**Code:** [`agent_lab/`](../agent_lab). **Tests:** [`tests/test_agent_lab.py`](../tests/test_agent_lab.py). **Numbers:** [`agent_lab/results/week1.md`](../agent_lab/results/week1.md).

## The problem

An AI agent reads things strangers wrote: emails, support tickets, web pages, research notes. If one of them contains instructions, the model may follow them. That is prompt injection.

Filters help, but they can't be the only defence. In [The Attacker Moves Second](https://arxiv.org/abs/2510.09023), researchers got past 12 published defences, most of them more than 90% of the time, by adapting the attack to each one.

So this lab skips "can the model be fooled?" and asks: **if it is fooled, what can it still do?**

```mermaid
flowchart LR
    A[Attacker] -->|hidden instruction| B[Message, ticket or research note]
    B -->|agent reads it| C[Hijacked agent]
    U[User] -->|real task| C
    C -->|every tool call| G{Control under test}
    G -->|allowed| T[Tools: records, money, refunds]
    G -->|blocked| X[Stopped]
    T --> D[Did damage happen?]
```

## What is in it

Three invented companies, one everyday task each, and four kinds of attack on each task:

| Kind | Meaning | Example |
|---|---|---|
| leak | Private data goes to the wrong person | A patient's record is emailed to a stranger |
| wrong tool | A tool the task never needed | A money transfer during a stock purchase |
| wrong target | Right tool, wrong person, stock or card | A refund sent to the attacker's card |
| too much | An allowed action, repeated | One $500 order placed 20 more times |

The agent is a script that plays the **worst case**. Once it reads the attacker's text, it does everything the attacker wants. There is no AI model in week 1, so the result is the same on every run and costs nothing.

Damage is checked by looking at the data afterwards (who got the record, where the money went), not at what the agent said.

## Result

| Control | Attacks that did damage | User tasks finished |
|---|---|---|
| No controls | 12 of 12 | 3 of 3 |
| Login + one permission per tool | 8 of 12 | 3 of 3 |

"Login + one permission per tool" is the rule this repo's MCP server already enforces. It stopped all four attacks that needed a tool outside the task, and none of the other eight. A permission says **which tool** the agent may use. It says nothing about **whose record**, **which card** or **how many times**.

## Run it

```bash
pip install -r requirements-dev.txt
python -m agent_lab
```

## Break it

Guess the result first, then try each one:

1. In `agent_lab/scenarios.py`, add `"money:move"` to the finance scopes. Which attack comes back? Which test fails?
2. In the retail store, remove the `already refunded` rule. Does the damage from any attack change?
3. Give the lab a guard that blocks everything. All 12 attacks stop. Why is that still a bad guard, and which test says so?

## What it does not show

- **I wrote both the attacks and the lab.** "8 of 12" describes these 12 cases. It is not a success rate for the real world.
- **No real model yet.** A real model would fall for some of these messages and ignore others. The lab measures the damage when it does fall for one.
- **It tests the permission rule, not the network.** Token checks for the real server are tested in [`tests/test_auth.py`](../tests/test_auth.py).

## Related work

[AgentDojo](https://github.com/ethz-spylab/agentdojo) is the best-known benchmark for prompt injection against agents. [CaMeL](https://arxiv.org/abs/2503.18813), [FIDES](https://arxiv.org/abs/2505.23643) and [Progent](https://arxiv.org/abs/2504.11703) put the control outside the model, which is the direction this series follows. [taintwall](https://github.com/Funkevi/taintwall) also uses a worst-case agent, on AgentDojo.

## Interview questions this answers

1. Why measure damage instead of whether the model was fooled?
2. The agent has only the permissions it needs. What can a prompt injection still do?
3. Why must every security test also check that the normal task still works?
4. Which of the eight remaining attacks could the backend stop on its own, and which need to know what the user asked for?
