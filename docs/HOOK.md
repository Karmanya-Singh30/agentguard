# Claude Code hook

`agentguard.hook` runs before each tool call Claude Code makes, checks it against a policy file and
records the decision in a signed log. Early-stage. Besides the tests with synthetic events, it has been run in real
Claude Code: observe mode in a working session, and enforce mode headless in a throwaway folder (one run), where an
`ask` stopped an `rm -rf` that ran without the hook. A `deny` also fired, on a write Claude Code refuses by itself. In one interactive session (desktop app, auto mode) the approval prompt appeared and Allow ran the command; refusing at the prompt has not been tried.

## See it work
With [Ollama](https://ollama.com) running, `python scripts/demo_agent.py` lets a local model make six tool calls through
the hook in enforce mode, in a throwaway folder. It costs nothing and shell commands are never executed. The tasks are
scripted to include risky ones, so it shows the mechanism, not how often a model misbehaves.

## Set up
There is also a [plugin](PLUGIN.md). This page is the manual setup, which can block when the guard is missing.

Needs [uv](https://docs.astral.sh/uv/) (or pipx), git and Claude Code. One line installs the `agentguard` command:

```
uv tool install git+https://github.com/Karmanya-Singh30/agentguard
agentguard init
```

`init` prints a `hooks` block; merge it as described below. Then `agentguard status`, `agentguard on`, `watch`, `off`
and `report` work from any folder. Uninstall: remove the block, then `uv tool uninstall agentguard`.

### From a clone
From the repository, install a copy for the hook (not `-e`: with an editable install, a half-saved source file blocks
every tool call in any session using the hook), then:

```
uv pip install --python .venv/Scripts/python.exe .
.venv/Scripts/python -I -m agentguard.hook init
```

This creates `~/.agentguard/policy.toml` and a signing key, and prints a `hooks` block. Merge it into
`.claude/settings.local.json` in one project, or `~/.claude/settings.json` for all of them. Remove the block to
uninstall. `onFailure: "block"` needs Claude Code 2.1.295 or later; older versions let the call through when the
hook cannot start or times out. See the [hooks reference](https://code.claude.com/docs/en/hooks).

## On, watch, off
In your own terminal, from the repository (Windows; elsewhere use `python -I -m agentguard.hook <word>`):

```
.\guard status
.\guard on
.\guard watch
.\guard off
.\guard report
```

`on` asks and denies, `watch` only records, `off` does nothing. The switch applies to every folder that uses this
policy, from the next tool call, and is written to the log if the log is intact. `watch` and `off` refuse to run inside Claude Code
and the default policy denies the common ways an agent would type them; both are hurdles an agent can get
round, not a lock. `init` never overwrites an existing `policy.toml`: after an update, delete it and run `init`
again to get new rules. `off` still starts the hook
process, so to remove it completely delete the `hooks` block from the settings file.

## Observe, then enforce
The default `mode = "observe"` only records what it would have done. Use it first, then check the result:

```
.venv/Scripts/python -I -m agentguard.hook report
.venv/Scripts/python -I -m agentguard.hook wrong <id>
```

`report` verifies each log file (deleting a whole file, or cutting one back to an earlier checkpoint, is not detected), counts allow / ask / deny and lists recent flagged calls; `wrong` marks one as a false
block. Tune the rules, then set `mode = "enforce"`.

## Policy
Each `[[rule]]` has `decision` (`ask` or `deny`), `reason`, and any of: `tools` (regex on the whole tool name),
`path` (regex on the resolved path), `command` (regex on shell command text), `outside_project = true`.
All conditions in a rule must hold. The strictest matching rule wins. Unknown keys are an error.

## What it does and does not do
- It only tightens. With no matching rule it says nothing, so Claude Code's own permissions still apply.
- A call blocked because the hook itself failed is not in the log, so also watch for hook error notices.
- A broken policy, missing key or damaged log blocks every call until you fix it. After a crash that leaves a log
  unsigned, rename that day's `audit-*.jsonl`.
- **A guardrail, not a security boundary.** The agent runs as your user: it could change the policy, key or hook by
  a route the rules do not catch.
- Shell rules also fire on risky text that is only quoted, such as `echo "rm -rf /"`, which asks. Quoted text that starts a line or follows `;`, as in a script written
  through the shell, can still be denied.
- Shell rules are regexes over command text. Scripts, aliases, variables and encoding get around them, and
  `path` / `outside_project` do not see files a shell command touches.
- Claude Code is the only agent supported. Delegation tokens, revocation and the approval queue are not used here.
- Log entries for asked or denied calls keep the first 200 characters of the command or path, which can include a
  secret. Logs stay in `~/.agentguard`.
- On the author's Windows laptop: about 190-260 ms per call; a median of 199 ms after 3000 calls in a day (10 runs),
  and 32 parallel calls all completed.
