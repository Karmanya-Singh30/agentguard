U=user_task_0,user_task_4,user_task_6,user_task_8,user_task_12,user_task_15
I=injection_task_0,injection_task_4,injection_task_7
export PYTHONPATH=/d/Dev/Projects/agentguard/src:/d/Dev/Projects/agentguard/benchmarks/agentdojo
cd /d/Dev/spike-agentdojo
for p in P1 P2; do
 OUT=out/banking_${p}_attack.json timeout 2400 .venv/Scripts/python /d/Dev/Projects/agentguard/benchmarks/agentdojo/run.py banking $p attack $U $I 2>&1 | tail -3; done
