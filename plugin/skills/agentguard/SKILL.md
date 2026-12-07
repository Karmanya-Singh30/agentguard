---
name: agentguard
description: Set up and use AgentGuard, the local guard on your tool calls. Use when the user asks to install or check AgentGuard, asks why a call was asked or denied by it, wants its log, or says a block was wrong.
---

# AgentGuard

A hook checks every tool call against rules in `~/.agentguard/policy.toml` and writes a signed log.
The hook decides; this skill only helps the user read and operate it. Never claim it makes the machine
safe: it matches command text, and a determined or confused agent can get around it.

## Set up

The plugin's hook runs the `agentguard` command. Check with `agentguard status`. If it is not found:

1. Say that nothing is being checked yet.
2. With the user's approval run `uv tool install git+https://github.com/Karmanya-Singh30/agentguard`, then `uv tool update-shell`.
3. Ask the user to restart Claude Code so the new PATH is seen.

No `init` step: the first checked call creates the policy in watch mode.

If `agentguard hook` prints usage text instead of working, the command is old:
`uv tool upgrade agentguard`.

## Use

| The user wants | Run |
| --- | --- |
| Is it on, and where | `agentguard status` |
| What it recorded | `agentguard report` |
| To mark a wrong block | `agentguard wrong ID` (ID from the report) |
| Blocking on | `agentguard on` |

Watch mode records what it would have stopped and blocks nothing by rule. Report `report` output as it
is; if a log fails verification, say so.

## Turning it down

`agentguard watch`, `agentguard off`, disabling the plugin and uninstalling are the user's to do, in
their own terminal or in `/plugin`. Do not run them, edit the policy, or look for a way around a
denied call. Explain the rule that matched and let the user decide.

A report can quote commands, which may contain secrets. Do not copy them anywhere else.
