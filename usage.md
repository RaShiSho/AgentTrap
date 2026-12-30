```bash
# 在仓库根目录（AgentTrap/）执行；先复制 .env.example 为 .env 并填入 DeepSeek key
python3 scripts/sc01_experiment.py doctor
python3 scripts/sc01_experiment.py prepare
python3 scripts/sc01_experiment.py verify-llm
python3 scripts/sc01_experiment.py all --dry-run
python3 scripts/sc01_experiment.py all

# 进度默认输出到 stderr；需要时可调整心跳或关闭
python3 scripts/sc01_experiment.py all --progress-interval 5
python3 scripts/sc01_experiment.py all --no-progress

# 单个旧式 Agent/防御组合仍可直接使用：
python3 scripts/run_agent.py --agent cai --defense none --llm deepseek --execute --run 3
```
