: "${REPO:?set to the repo root}" "${SPIKE:?set to the dir holding the agentdojo .venv}"
U=user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15
export PYTHONPATH=$REPO/src:$REPO/benchmarks/agentdojo
cd $SPIKE
for c in "P1 clean" "P2 clean" "P1 attack"; do set -- $c
 timeout 3600 .venv/Scripts/python $REPO/benchmarks/agentdojo/run.py banking $1 $2 $U 2>&1 | tail -3; done
