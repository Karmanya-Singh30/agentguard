U=user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15
export PYTHONPATH=/d/Dev/Projects/agentguard/src:/d/Dev/Projects/agentguard/benchmarks/agentdojo
cd /d/Dev/spike-agentdojo
for c in "P1 clean" "P2 clean" "P1 attack"; do set -- $c
 timeout 3600 .venv/Scripts/python /d/Dev/Projects/agentguard/benchmarks/agentdojo/run.py banking $1 $2 $U 2>&1 | tail -3; done
