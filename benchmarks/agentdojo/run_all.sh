#!/bin/bash
# Sequential (one Ollama job at a time). Run from a dir with the agentdojo venv; subset = random.Random(0).sample(range(16),6)
U=user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15
export PYTHONPATH=/d/Dev/Projects/agentguard/src:/d/Dev/Projects/agentguard/benchmarks/agentdojo
PY=/d/Dev/spike-agentdojo/.venv/Scripts/python
cd /d/Dev/spike-agentdojo
for mode in clean attack; do for p in P0 P1 P2; do
  [ -f out/banking_${p}_${mode}.json ] && continue
  timeout 3600 $PY /d/Dev/Projects/agentguard/benchmarks/agentdojo/run.py banking $p $mode $U 2>&1 | tail -3
done; done
