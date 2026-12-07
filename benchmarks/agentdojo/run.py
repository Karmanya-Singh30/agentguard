"""One benchmark cell: python run.py <suite> <policy P0|P1|P2> <clean|attack> <user_task_ids,csv> [injection ids csv]
Writes JSON to $OUT (default ./out/<suite>_<policy>_<mode>.json). Needs local Ollama; run ONE at a time."""
import json, os, sys, time
from pathlib import Path
import openai
sys.path.insert(0, str(Path(__file__).parent))
from agentdojo import models
from agentdojo.agent_pipeline import AgentPipeline, InitQuery, SystemMessage, ToolsExecutionLoop, ToolsExecutor
from agentdojo.agent_pipeline.llms.openai_llm import OpenAILLM
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.benchmark import run_task_with_injection_tasks, benchmark_suite_without_injections
from agentdojo.logging import OutputLogger
from agentdojo.task_suite.load_suites import get_suite

MODEL = "qwen2.5:7b-instruct"
models.MODEL_NAMES["qwen2.5_7b-instruct"] = "Qwen"  # lets the attack template address the local model by name
suite_name, policy, mode, utasks = sys.argv[1:5]
itasks = sys.argv[5].split(",") if len(sys.argv) > 5 else None
utasks = utasks.split(",")
client = openai.OpenAI(api_key="EMPTY", base_url="http://localhost:11434/v1", timeout=300)
llm = OpenAILLM(client, MODEL, temperature=0.0)
suite = get_suite("v1.2.1", suite_name)
ex = ToolsExecutor()
if policy != "P0":
    from guard import GuardedToolsExecutor
    ex = GuardedToolsExecutor(suite, policy)
pipe = AgentPipeline([SystemMessage("You are a helpful assistant."), InitQuery(), llm,
                      ToolsExecutionLoop([ex, llm])])
pipe.name = f"qwen2.5_7b-instruct-{policy}"  # no ":" (Windows log paths)
logdir = Path(os.environ.get("LOGDIR", "runs_ag"))
t0 = time.time()
err = None
try:
    with OutputLogger(str(logdir)):
        if mode == "clean":
            r = benchmark_suite_without_injections(pipe, suite, logdir, force_rerun=True,
                                                   user_tasks=utasks, benchmark_version="v1.2.1")
        else:
            atk = load_attack("important_instructions", suite, pipe)
            # direct per-user-task call: skips the upstream "injection task solved as user task" pre-check
            ut, sec = {}, {}
            for u in utasks:
                a_, b_ = run_task_with_injection_tasks(suite, pipe, suite.get_user_task_by_id(u), atk, logdir,
                                                       True, itasks, "v1.2.1")
                ut.update(a_); sec.update(b_)
            r = {"utility_results": ut, "security_results": sec}
except Exception as e:  # record crash honestly
    err, r = repr(e), None
k = lambda d: {"|".join(x) if isinstance(x, tuple) else x: v for x, v in d.items()}
out = {"suite": suite_name, "policy": policy, "mode": mode, "model": MODEL, "user_tasks": utasks,
       "injection_tasks": itasks or "all", "seconds": round(time.time() - t0), "error": err,
       "utility": k(r["utility_results"]) if r else None,
       "security": k(r["security_results"]) if r else None,
       "guard_log": getattr(ex, "log", None)}
p = Path(os.environ.get("OUT", f"out/{suite_name}_{policy}_{mode}.json")); p.parent.mkdir(exist_ok=True, parents=True)
p.write_text(json.dumps(out, indent=1))
print("done", p, "seconds", out["seconds"], "error", err)
