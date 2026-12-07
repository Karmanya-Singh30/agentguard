# AgentGuard

A hook that checks each tool call Claude Code makes and records it in a signed log, plus a skill to
ask about it. It starts in watch mode and blocks nothing by rule. A research prototype, not a security
boundary.

First install the command it runs: `uv tool install git+https://github.com/Karmanya-Singh30/agentguard`, then, in Claude Code:

```
/plugin install agentguard --marketplace Karmanya-Singh30/agentguard
```

Setup, use and limits: [docs/PLUGIN.md](https://github.com/Karmanya-Singh30/agentguard/blob/main/docs/PLUGIN.md)
