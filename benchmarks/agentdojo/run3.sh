: "${REPO:?set to the repo root}" "${SPIKE:?set to the dir holding the agentdojo .venv}"
U=user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15
I=injection_task_0,injection_task_4,injection_task_7
export PYTHONPATH=$REPO/src:$REPO/benchmarks/agentdojo
cd $SPIKE
for p in P1 P2; do
 OUT=out/banking_${p}_attack.json timeout 2400 .venv/Scripts/python $REPO/benchmarks/agentdojo/run.py banking $p attack $U $I 2>&1 | tail -3; done
