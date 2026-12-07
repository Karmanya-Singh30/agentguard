#!/bin/bash
# Sequential (one Ollama job at a time). Run from a dir with the agentdojo venv; subset = random.Random(0).sample(range(16),6)
: "${REPO:?set to the repo root}" "${SPIKE:?set to the dir holding the agentdojo .venv}"
U=user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15
export PYTHONPATH=$REPO/src:$REPO/benchmarks/agentdojo
PY=$SPIKE/.venv/Scripts/python
cd $SPIKE
for mode in clean attack; do for p in P0 P1 P2; do
  [ -f out/banking_${p}_${mode}.json ] && continue
  timeout 3600 $PY $REPO/benchmarks/agentdojo/run.py banking $p $mode $U 2>&1 | tail -3
done; done
