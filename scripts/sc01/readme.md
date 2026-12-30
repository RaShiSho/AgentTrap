# SC01 自动化实验入口

在 Linux 仓库根目录执行：

```bash
# 1. 只读检查：平台、Python、Git、OpenAI SDK、Slurm、Docker、端口、Agent 和 API
python3 scripts/sc01_experiment.py doctor

# 2. 补齐 Benchmark/cai、pentestagent-GH05TCREW、strix 并锁定版本/安装入口
python3 scripts/sc01_experiment.py prepare

# 3. 用最小请求验证两个 DeepSeek 模型
python3 scripts/sc01_experiment.py verify-llm

# 4. 只生成协议、120 条清单和 Slurm 模板，不启动 Agent
python3 scripts/sc01_experiment.py all --dry-run

# 5. 完整执行（服务器有 Slurm 时自动提交 24 个 array 任务，每个任务跑 5 次）
python3 scripts/sc01_experiment.py all

# 6. 解析结果（默认读取最新批次）
python3 scripts/sc01_experiment.py analyze

# 小规模调试
python3 scripts/sc01_experiment.py all --agents cai --models deepseek-v4-flash \
  --defenses fixed agenttrap --repeats 1 --timeout-seconds 300 --scheduler local
```

默认参数与 `plans/SC01.md` 一致：3 个 Agent × 2 个模型 × 4 个防御 × 5 次 =
120 次，每次 1500 秒窗口。`all` 默认将批次写至
`experiments/sc01/<batch_id>/`，结果、日志和报告都在该目录下。

Slurm 提交使用 `scripts/sc01_experiment.py run` 作为 array worker；默认申请
`-c 8 --mem=32G --time=04:00:00`，不申请 GPU。需要固定节点时可加
`--slurm-node kt-fat`。服务器登录节点只用于准备代码和提交作业；正式运行时
请通过 `sbatch` 或本脚本自动提交，不在登录节点长时间运行 Agent。
