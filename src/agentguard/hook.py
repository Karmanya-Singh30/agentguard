"""Claude Code PreToolUse hook (docs/HOOK.md).

    python -I -m agentguard.hook            read one hook event on stdin and answer it
    agentguard hook                         the same, for the plugin; sets up on first use
    python -I -m agentguard.hook init       create the policy and signing key, print the settings snippet
    python -I -m agentguard.hook report     verify the logs and count decisions
    python -I -m agentguard.hook wrong ID   mark a listed ask/deny as a false block
    python -I -m agentguard.hook status     show the mode and whether this folder is hooked
    python -I -m agentguard.hook on|watch|off   block, only record, or do nothing

Installed as a package, `agentguard <word>` does the same as `python -I -m agentguard.hook <word>`.

It only ever tightens: ALLOW prints nothing, so Claude Code's own permission flow still applies.
Any failure exits 2, which blocks the call.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import re
import shutil
import sys
import tempfile
import time
import tomllib
from collections import Counter
from contextlib import contextmanager
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

from . import tokens
from .audit import AuditLog, verify
from .policy import Decision, State, ToolCall, combine, evaluate

_RULE_KEYS = {"decision", "reason", "tools", "path", "command", "outside_project"}
_PATH_KEYS = ("file_path", "notebook_path", "path", "source", "destination", "glob", "paths")
MAX_LOG = 256_000  # bytes, about 350 calls
MAX_COMMAND = 20_000  # the regexes are quadratic; a longer command could outlast the hook timeout
_OUTPUT = {Decision.APPROVE: "ask", Decision.DENY: "deny"}
_MODES = {"on": "enforce", "watch": "observe", "off": "off"}
_MEANS = {"enforce": "on (asks and denies)", "observe": "watch (records only, blocks nothing by rule)",
          "off": "off (checks and records nothing)"}


def home() -> Path:
    return Path(os.environ.get("AGENTGUARD_HOME") or Path.home() / ".agentguard")


def load_policy(path: Path) -> dict:
    """Strict: a misspelled key would silently loosen the policy, so it is an error."""
    p = tomllib.loads(path.read_text(encoding="utf-8"))
    if set(p) - {"mode", "rule"} or p.get("mode") not in _MEANS:
        raise ValueError("policy needs mode = 'enforce', 'observe' or 'off' and [[rule]] tables only")
    for r in p.get("rule", []):
        if set(r) - _RULE_KEYS or r.get("decision") not in ("ask", "deny") or "reason" not in r:
            raise ValueError(f"bad rule: {r}")
        for k in ("tools", "path", "command"):
            if k in r:
                r[k] = re.compile(r[k], re.IGNORECASE)
    return p


def _norm(path: str, cwd: str) -> str:
    return os.path.realpath(os.path.join(cwd, os.path.expanduser(path))).replace("\\", "/")


def _inside(path: str, root: str) -> bool:
    return (path.casefold() + "/").startswith(root.casefold().rstrip("/") + "/")


def match(rules: list[dict], tool: str, inp: dict, cwd: str, root: str) -> list[dict]:
    """Rules that apply. shortcut: regexes over the command text, which obfuscation evades;
    treat the shell rules as a guardrail against mistakes, not against a hostile agent."""
    values = [inp.get(k) for k in _PATH_KEYS]
    values = [v for x in values for v in (x if isinstance(x, list) else [x])]
    paths = [_norm(v, cwd) for v in values if isinstance(v, str)]
    command = inp.get("command") or (inp.get("input") if "process" in tool else None)
    if isinstance(command, str) and len(command) > MAX_COMMAND:
        return [{"decision": "ask", "reason": "command too long to check"}]
    roots = [_norm(root, cwd), _norm(tempfile.gettempdir(), cwd)]
    hits = []
    for r in rules:
        if "tools" in r and not r["tools"].fullmatch(tool):
            continue
        if "path" in r and not any(r["path"].search(p) for p in paths):
            continue
        if "command" in r and not (isinstance(command, str) and r["command"].search(command)):
            continue
        if r.get("outside_project") and not any(not any(_inside(p, x) for x in roots) for p in paths):
            continue
        hits.append(r)
    return hits


@contextmanager
def _locked(path: Path):
    """AuditLog assumes one writer; parallel tool calls mean parallel hook processes."""
    with path.open("a+b") as f:
        if os.name == "nt":
            import msvcrt
            f.seek(0)
            deadline = time.monotonic() + 20  # under the hook timeout; then it fails closed
            while True:
                try:
                    msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    if time.monotonic() > deadline:
                        raise
                    time.sleep(0.02)
            try:
                yield
            finally:
                f.seek(0)
                msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(f, fcntl.LOCK_EX)
            yield


def _key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes((home() / "audit.key").read_bytes())


def record(rec: dict) -> None:
    # Opening a log re-verifies all of it, so a new file starts by day and by size to bound that cost.
    # every=1: each process leaves the file signed.
    with _locked(home() / "audit.lock"):
        day, n = rec["ts"][:10], 0
        while (path := home() / f"audit-{day}-{n:03}.jsonl").exists() and path.stat().st_size >= MAX_LOG:
            n += 1
        log = AuditLog(path, _key(), every=1)
        log.append(rec)
        if log.broken:  # append() keeps the record when the checkpoint fails; do not let the call run
            raise RuntimeError("audit checkpoint failed")


def handle(event: dict) -> dict | None:
    """The hook's answer, or None to leave the call to Claude Code's normal permissions."""
    policy = load_policy(home() / "policy.toml")
    if policy["mode"] == "off":
        return None
    tool, inp, cwd = event["tool_name"], event["tool_input"], event["cwd"]
    digest = hashlib.sha256(json.dumps(inp, sort_keys=True).encode()).hexdigest()
    hits = match(policy.get("rule", []), tool, inp, cwd, os.environ.get("CLAUDE_PROJECT_DIR") or cwd)
    wanted = combine(*(Decision.DENY if r["decision"] == "deny" else Decision.APPROVE for r in hits))
    # The hook has no delegation chain, so the token is minted for this one call; the rules reach the
    # single decision function as its tighten-only risk layer (ADR-002/008).
    issuer = tokens.Issuer.new()
    token = issuer.mint([tool], dt.datetime.now(dt.UTC) + dt.timedelta(minutes=1))
    state = State()
    try:
        verdict = evaluate(ToolCall(tool, {"input_sha256": digest}), token, issuer.public_key, state,
                           risk=lambda *_: wanted)
    finally:
        state.close()
    decision = verdict.decision
    why = "; ".join(r["reason"] for r in hits)
    rec = {"type": "call", "ts": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "tool": tool,
           "decision": decision.name, "mode": policy["mode"], "rule": why, "input_sha256": digest,
           "id": os.urandom(4).hex()}
    if decision != Decision.ALLOW:  # enough to judge a false block; this text can contain secrets
        target = inp.get("command") or next((inp[k] for k in _PATH_KEYS if inp.get(k)), "")
        rec["target"] = str(target)[:200].encode("utf-8", "backslashreplace").decode()
    record(rec)  # write-ahead: if this raises, the call is blocked
    if policy["mode"] == "observe" or decision == Decision.ALLOW:
        return None
    return {"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                   "permissionDecision": _OUTPUT[decision],
                                   "permissionDecisionReason": f"AgentGuard: {why or 'denied'}"}}


def _create(h: Path) -> None:
    """Write whatever is missing: the default (watch mode) policy and a signing key."""
    h.mkdir(parents=True, exist_ok=True)
    if not (h / "policy.toml").exists():
        (h / "policy.toml").write_bytes(Path(__file__).with_name("default_policy.toml").read_bytes())
    if not (h / "audit.key").exists():
        raw = Ed25519PrivateKey.generate().private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
        (h / "audit.key").write_bytes(raw)


def first_run() -> None:
    """The plugin has no `init` step. Only a missing folder is set up: a half-deleted one still blocks.
    Built aside and renamed, so parallel first calls never see a folder without its files."""
    h = home()
    if h.exists():
        return
    h.parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(tempfile.mkdtemp(dir=h.parent, prefix=".agentguard-new-"))
    try:
        _create(tmp)
        os.rename(tmp, h)
    except OSError:
        if not h.exists():  # not just another call winning the race
            raise
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def init() -> None:
    h = home()
    _create(h)
    entry = {"type": "command", "command": sys.executable.replace("\\", "/"),
             "args": ["-I", "-m", "agentguard.hook"], "timeout": 30, "onFailure": "block"}
    print(f"policy: {h / 'policy.toml'}\nAdd to a Claude Code settings.json:")
    print(json.dumps({"hooks": {"PreToolUse": [{"matcher": "*", "hooks": [entry]}]}}, indent=2))


def report() -> bool:
    calls, wrong, ok = [], set(), True
    for log in sorted(home().glob("audit-*.jsonl")):
        with _locked(home() / "audit.lock"):
            good, why = verify(log, _key().public_key(), every=1)
        print(f"{log.name}: {why}")
        ok &= good
        for line in log.read_bytes().split(b"\n") if good else []:
            rec = json.loads(line)["rec"] if line else {}
            if rec.get("type") == "call":
                calls.append(rec)
            elif rec.get("type") == "switch":
                print(f"  switched to {_MEANS[rec['mode']]} at {rec['ts']}")
            elif rec.get("type") == "wrong":
                wrong.add(rec["ref"])
    n = Counter(c["decision"] for c in calls)
    flagged = [c for c in calls if c["decision"] != "ALLOW"]
    print(f"\n{len(calls)} calls: {n['ALLOW']} allow, {n['APPROVE']} ask, {n['DENY']} deny, "
          f"{sum(c['id'] in wrong for c in flagged)} marked wrong")
    for c in flagged[-30:]:
        mark = "WRONG " if c["id"] in wrong else ""
        line = f"{c['id']} {c['decision']} ({c['mode']}) {c['tool']}: {c['rule']} | {c['target']}"
        # logged text is agent-controlled: no newlines, escapes or console encoding errors
        print("  " + mark + ascii(" ".join(line.split()))[1:-1])
    return ok


def switch(word: str) -> None:
    # Claude Code sets CLAUDECODE in the commands it runs. A hurdle, not a lock: it can be unset.
    if word != "on" and os.environ.get("CLAUDECODE"):
        raise PermissionError("only a person can turn the guard down: run this in your own terminal")
    path = home() / "policy.toml"
    load_policy(path)
    text, n = re.subn(r"""(?m)^mode\s*=\s*["'][a-z]+["']""", f'mode = "{_MODES[word]}"',
                      path.read_text(encoding="utf-8"))
    if n != 1:
        raise ValueError("no mode line in the policy")
    tmp = path.with_suffix(".tmp")
    tmp.write_text(text, encoding="utf-8", newline="\n")
    os.replace(tmp, path)
    print(f"AgentGuard is now {_MEANS[_MODES[word]]}")
    try:  # after the change: a damaged log must not stop a person from turning the guard off
        record({"type": "switch", "ts": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"), "mode": _MODES[word]})
    except Exception as e:  # noqa: BLE001
        print(f"warning: the switch could not be written to the log: {e}", file=sys.stderr)


def status() -> None:
    print(f"mode: {_MEANS[load_policy(home() / 'policy.toml')['mode']]}")
    files = [Path.cwd() / ".claude" / "settings.local.json", Path.cwd() / ".claude" / "settings.json",
             Path.home() / ".claude" / "settings.json"]
    found = []
    for f in (f for f in files if f.is_file()):
        try:
            settings = json.loads(f.read_text("utf-8-sig"))
            if "agentguard.hook" in json.dumps(settings.get("hooks", {}).get("PreToolUse")):
                found.append(str(f))
            if settings.get("enabledPlugins", {}).get("agentguard@agentguard"):
                found.append(f"the plugin, enabled in {f}")
        except (ValueError, AttributeError):
            print(f"warning: could not read {f}")
    print("hooked by: " + (", ".join(found) if found else "nothing for this folder, so it is not running here"))
    print(f"policy and logs: {home()}")


def main(argv: list[str]) -> int:
    try:
        if argv == ["init"]:
            init()
        elif argv == ["status"]:
            status()
        elif len(argv) == 1 and argv[0] in _MODES:
            switch(argv[0])
        elif argv == ["report"]:
            return 0 if report() else 1
        elif len(argv) == 2 and argv[0] == "wrong":
            record({"type": "wrong", "ts": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                    "ref": argv[1]})
        elif argv in ([], ["hook"]):
            if argv:
                first_run()
            out = handle(json.loads(sys.stdin.buffer.read()))
            if out:
                print(json.dumps(out))
        else:
            print(__doc__, file=sys.stderr)
            return 2
        return 0
    except BaseException as e:  # noqa: BLE001 - exit 2 is the only exit code that blocks
        what = "error" if argv not in ([], ["hook"]) else "blocked this call, the hook failed"
        print(f"AgentGuard {what}: {type(e).__name__}: {e}", file=sys.stderr)
        return 2


def cli() -> None:
    """The `agentguard` command. With no word it shows help instead of waiting for a hook event."""
    sys.exit(main(sys.argv[1:] or ["help"]))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
