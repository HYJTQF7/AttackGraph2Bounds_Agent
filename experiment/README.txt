CAGE Challenge 2 observation experiment

Open /home/hongyi/桌面/Incremental_AttackGraph_Hypergame in VS Code.
Press Ctrl+Shift+B to run the default task CAGE2：30轮实验.
Press F5 and choose CAGE2：30轮实验 to debug the same run.
CAGE2：单轮调试 is a separate one-episode debug configuration.

The interpreter is /home/hongyi/下载/.venv/bin/python.
The defaults are 30 episodes, 30 steps per episode, B_line and Blue Sleep.
Episode i uses seed 42 + i - 1 and a fresh simulator with fresh agents.
The outer tqdm bar counts completed episodes; the inner bar counts real steps.
Each finished episode immediately prints a persistent summary line.
If stdout is not a terminal, step lines are printed instead of animated bars.
No artificial delays are added. A fast simulation can finish quickly.

Each run creates its own UTC-stamped directory:
  logs/<run_id>/console.log
  logs/<run_id>/episode_001/observations.jsonl
  logs/<run_id>/episode_001/initial_observation.json
  logs/<run_id>/episode_001/final_observation.json
  results/<run_id>/steps.csv
  results/<run_id>/episodes.csv
  results/<run_id>/summary.json
  results/<run_id>/reward_curve.png

Step 0 contains the initial Blue observation, with null action and reward.
The following records contain Blue observation, Blue action and step reward.
Enum and IP values are stored as strings; NumPy numbers remain numeric values.
For graph/model input, use the blue_observation field only.
The runner never queries true attacker state. CybORG computes rewards internally.

summary.json stores the Python/package versions, scenario hash, seeds,
completed counts, episode reward mean and population standard deviation (ddof=0).
Episode duration includes environment construction, logging and progress output;
it is not a graph-update latency measurement.
The plot shows episode reward and the running mean episode reward.
This experiment does not train or update a learning model.

For a manual one-episode check from the project root:
  /home/hongyi/下载/.venv/bin/python -u experiment/run_experiment.py --episodes 1 --steps 30

Ctrl+C stops a terminal run. Partial records remain saved and summary.json
marks an interrupted or failed run, including its number of completed episodes.
