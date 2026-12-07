# AgentGuard as a Claude Code plugin

A research prototype. It catches obvious mistakes; it is not a security boundary
([limits](HOOK.md)).

## What you get

- **A hook** that checks every tool call and records it in a signed log.
- **A skill** so you can ask Claude "is AgentGuard on?" or "why was that blocked?".

## Install

You need [uv](https://docs.astral.sh/uv/), git and Claude Code 2.1.275 or later.

1. In a terminal:

```
uv tool install git+https://github.com/Karmanya-Singh30/agentguard
uv tool update-shell
```

2. Restart your terminal, start Claude Code, and type:

```
/plugin install agentguard --marketplace Karmanya-Singh30/agentguard
```

3. Restart Claude Code. Ask: `is AgentGuard on?`

It starts in **watch mode**: it records what it would have stopped and blocks nothing by rule.

## Use it

Run these in a terminal, or ask Claude for the first three.

| Command | What it does |
| --- | --- |
| `agentguard status` | Mode, and whether this folder is covered |
| `agentguard report` | Checks the logs and lists what it asked or denied |
| `agentguard wrong ID` | Marks one of those as a false block |
| `agentguard on` | Starts asking and denying |
| `agentguard watch` | Back to recording only (your own terminal) |
| `agentguard off` | Checks and records nothing (your own terminal) |

A sensible start: leave it on watch for a few days, read the report, then turn it on.

Rules live in `~/.agentguard/policy.toml`. The log keeps the first 200 characters of a flagged
command, which can include secrets.

## Know this

- **If the `agentguard` command is missing, calls run unchecked.** Claude Code shows a hook error and
  carries on. This is deliberate: a plugin that blocked everything before setup would lock you out.
  If you want a missing guard to block instead, use the [manual setup](HOOK.md), not the plugin.
- If the guard is installed but broken (unreadable policy, damaged log), it blocks the call.
- A hook that runs past 30 seconds is skipped by Claude Code, so the call runs.
- Use the plugin **or** the manual setup, not both: you would get every call twice in the log.

## Update or remove

```
uv tool upgrade agentguard
```

To remove, type `/plugin uninstall agentguard@agentguard` in Claude Code, then run
`uv tool uninstall agentguard`. Your logs stay in `~/.agentguard`.
