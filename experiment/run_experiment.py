"""运行 CybORG Scenario2 仿真，记录 Blue 观测并显示实时进度。

默认 Red 为 B_lineAgent，Blue 每步执行 Sleep；30 个 episode，每个最多 30 steps。
本脚本不训练模型，也不调用 ThreatWeaver。只从 Blue 接口读取动态观测。
输出：项目 logs/ 下的观测和日志，results/ 下的指标、摘要和 reward 曲线。
用指定 Python 加 -u 在 VS Code 集成终端运行；本文件的 main 是启动入口。"""

import argparse
import csv
import hashlib
import inspect
import json
import os
import random
import sys
from datetime import datetime, timezone
from enum import Enum
from importlib.metadata import version
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network
from pathlib import Path
from time import perf_counter

import numpy as np
from CybORG import CybORG
from CybORG.Agents import B_lineAgent, RedMeanderAgent
from CybORG.Shared.Actions import Sleep
from tqdm import tqdm


def jsonable(value):
    """将观测中的对象递归转换为 JSON 支持的数据。

    输入：value (Any)，可含 dict、list、tuple、numpy 数值或数组、枚举、IP、datetime。
    返回：JSON 兼容值，即 dict、list、str、int、float、bool 或 None。
    逻辑：遍历容器中的元素，再调用自身处理嵌套对象；这是递归，不是仿真循环。
    注意：未知类型抛出 TypeError，不会悄悄丢弃观测字段。"""
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(item) for item in value]
    if isinstance(value, np.ndarray):
        return jsonable(value.tolist())
    if isinstance(value, np.generic):
        return jsonable(value.item())
    if isinstance(value, (Enum, IPv4Address, IPv4Network, IPv6Address, IPv6Network)):
        return str(value)
    if isinstance(value, datetime):
        return value.isoformat()
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise TypeError(f"Unsupported observation value: {type(value).__name__}")


def write_json(path, record):
    """保存可读的 JSON 文件，用于观测快照或运行摘要。

    输入：path (pathlib.Path) 为文件路径；record (Any) 为 jsonable 可处理的数据。
    返回：None；实际输出是 path 指定的 UTF-8 JSON 文件。"""
    path.write_text(json.dumps(jsonable(record), ensure_ascii=False, indent=2,
                               allow_nan=False) + "\n", encoding="utf-8")


def write_observation(stream, episode, step, observation, action, reward):
    """保存一条 Blue 观测及其动作、reward，并立即刷新文件。

    输入：stream (TextIO) 已打开的文本文件；episode、step (int) 轮次和步数。
          observation (dict) Blue 观测；action (dict | None) 动作名与参数；reward (float | None)。
    返回：dict，包含 episode、step、blue_observation、blue_action、reward。
    输出：向 JSONL 文件追加一行。step=0 是初始观测，动作与 reward 均为 None。"""
    record = {"episode": episode, "step": step,
              "blue_observation": jsonable(observation),
              "blue_action": action, "reward": reward}
    stream.write(json.dumps(record, ensure_ascii=False, allow_nan=False) + "\n")
    stream.flush()
    return record


def log_line(message, stream):
    # tqdm.write 让日志与实时进度条共存。
    """将一条信息同时显示在终端并保存到日志。

    输入：message (str) 消息；stream (TextIO) 已打开的日志文件。
    返回：None；tqdm.write 避免破坏进度条，flush 使文件及时更新。"""
    tqdm.write(message, file=sys.stdout)
    stream.write(message + "\n")
    stream.flush()


def save_reward_curve(episodes, path):
    """绘制每轮累计 reward 和截至当前轮的平均 reward。

    输入：episodes (list[dict]) 非空的已完成轮次记录；path (pathlib.Path) PNG 路径。
    返回：None；输出一张含上下两个子图的 reward_curve.png。
    逻辑：从每轮记录提取数值；最后遍历两个坐标轴添加网格，不执行新仿真。
    注意：Blue 固定 Sleep，曲线表示不同轮次的评估结果，不表示学习进步。"""
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    from matplotlib.ticker import MaxNLocator

    indexes = np.array([row["episode"] for row in episodes])
    rewards = np.array([row["cumulative_reward"] for row in episodes])
    running_mean = np.cumsum(rewards) / np.arange(1, len(rewards) + 1)
    figure, axes = plt.subplots(2, 1, figsize=(10, 7), sharex=True,
                                layout="constrained")
    axes[0].plot(indexes, rewards, marker="o", markersize=4)
    axes[0].axhline(float(rewards.mean()), color="tab:orange", linestyle="--",
                    label=f"Mean: {rewards.mean():.2f}")
    axes[0].set_ylabel("Blue episode reward")
    axes[0].legend()
    axes[1].plot(indexes, running_mean, marker="o", markersize=4)
    axes[1].set_ylabel("Running mean episode reward")
    axes[1].set_xlabel("Episode")
    axes[1].set_xlim(0.5, len(episodes) + 0.5)
    axes[1].xaxis.set_major_locator(MaxNLocator(integer=True, nbins=10))
    # 只给两个子图添加网格，不增加仿真轮数。
    for axis in axes:
        axis.grid(alpha=0.25)
    figure.suptitle("CAGE 2 baseline | Blue action: Sleep")
    figure.savefig(path, dpi=160)
    plt.close(figure)


def run_episode(args, episode, scenario, observation_directory,
                step_writer, step_stream, live_progress):
    """创建新的环境和 Red agent，完成一轮 Blue Sleep 仿真。

    输入：args (argparse.Namespace)，需含 seed、red、steps、episodes 属性；episode (int) 从 1 开始。
          scenario、observation_directory (pathlib.Path) 场景与日志目录。
          step_writer (csv.DictWriter)、step_stream (TextIO) 写入逐步指标；live_progress (bool) 控制进度条。
    返回：dict；episode、seed、completed_steps 为 int，cumulative_reward、elapsed_seconds 为 float，
          environment_done 为 bool。另保存该轮观测文件并追加 steps.csv。
    逻辑：seed=基础种子+轮次-1；循环最多 steps 次，每次 step 完成后记录并更新进度，done 时提前结束。
    观测边界：只读取 reset/step 返回的 Blue observation，不读取真实 attacker state。"""
    episode_seed = args.seed + episode - 1
    random.seed(episode_seed)
    np.random.seed(episode_seed)
    started = perf_counter()
    red_class = B_lineAgent if args.red == "bline" else RedMeanderAgent
    # 每轮创建全新环境和 agents，避免上一轮状态影响本轮。
    env = CybORG(str(scenario), "sim", agents={"Red": red_class})
    initial = env.reset(agent="Blue")
    episode_directory = observation_directory / f"episode_{episode:03d}"
    episode_directory.mkdir()
    cumulative_reward = 0.0
    completed_steps = 0
    done = False

    with (episode_directory / "observations.jsonl").open(
            "w", encoding="utf-8") as observation_stream:
        initial_record = write_observation(observation_stream, episode, 0,
                                           initial.observation, None, None)
        write_json(episode_directory / "initial_observation.json", initial_record)
        with tqdm(total=args.steps, desc=f"Episode {episode}/{args.episodes}",
                  unit="step", position=1, leave=False, file=sys.stdout,
                  dynamic_ncols=True, mininterval=0, miniters=1,
                  bar_format="{desc} {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt}{postfix}",
                  disable=not live_progress) as step_bar:
            # 每次循环执行一个真实仿真 step；环境结束则提前跳出。
            for step in range(1, args.steps + 1):
                action = Sleep()
                # 只使用 Blue 接口返回的观测，不访问真实 attacker state。
                result = env.step(agent="Blue", action=action)
                reward = float(result.reward)
                cumulative_reward += reward
                completed_steps = step
                done = bool(result.done)
                action_record = {"name": type(action).__name__,
                                 "parameters": jsonable(action.get_params())}
                final_record = write_observation(
                    observation_stream, episode, step, result.observation,
                    action_record, reward)
                step_writer.writerow({"episode": episode, "seed": episode_seed,
                                      "step": step, "blue_action": "Sleep",
                                      "reward": reward,
                                      "cumulative_reward": cumulative_reward,
                                      "elapsed_seconds": perf_counter() - started,
                                      "done": done})
                step_stream.flush()
                step_bar.set_postfix(reward=f"{reward:.1f}",
                                     total=f"{cumulative_reward:.1f}", refresh=False)
                step_bar.update(1)
                if not live_progress:
                    print(f"Episode {episode}/{args.episodes} | "
                          f"step {step}/{args.steps} | reward={reward:.1f} | "
                          f"total={cumulative_reward:.1f}", flush=True)
                if done:
                    break
        write_json(episode_directory / "final_observation.json", final_record)

    return {"episode": episode, "seed": episode_seed,
            "completed_steps": completed_steps,
            "cumulative_reward": cumulative_reward,
            "elapsed_seconds": perf_counter() - started,
            "environment_done": done}


def main():
    """读取命令行参数，组织多轮仿真并保存总结果。

    输入：无函数参数；从命令行读取 --episodes、--steps、--seed、--red、--output-dir、--no-progress。
    返回：正常结束为 None；参数错误会退出，运行错误或用户中断会记录状态后继续抛出异常。
    输出：logs/ 和 results/ 中本次运行的独立目录，包含观测、CSV、summary.json 和 reward_curve.png。
    逻辑：外层循环运行 episode，run_episode 的内层循环运行 step；每轮完成就写指标和日志。
    统计：mean/std 来自已完成轮次的累计 reward，std 使用 ddof=0；finally 保证仿真阶段结束后保存摘要。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--episodes", type=int, default=30)
    parser.add_argument("--steps", type=int, default=30)
    parser.add_argument("--seed", type=int, default=42,
                        help="Episode i uses this seed + i - 1")
    parser.add_argument("--red", choices=["bline", "meander"], default="bline")
    parser.add_argument("--output-dir", type=Path,
                        default=Path(__file__).resolve().parents[1])
    parser.add_argument("--no-progress", action="store_true",
                        help="Print step lines instead of terminal progress bars")
    args = parser.parse_args()
    if args.episodes < 1 or args.steps < 1:
        parser.error("--episodes and --steps must be at least 1")
    if args.seed < 0 or args.seed + args.episodes - 1 >= 2**32:
        parser.error("All episode seeds must be in [0, 2**32)")

    scenario = (Path(inspect.getfile(CybORG)).resolve().parent /
                "Shared/Scenarios/Scenario2.yaml")
    if not scenario.is_file():
        raise FileNotFoundError(f"Scenario not found: {scenario}")
    run_id = (f"{args.red}_e{args.episodes}_s{args.steps}_seed{args.seed}_" +
              datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%fZ"))
    output_root = args.output_dir.resolve()
    observation_directory = output_root / "logs" / run_id
    result_directory = output_root / "results" / run_id
    observation_directory.mkdir(parents=True, exist_ok=False)
    result_directory.mkdir(parents=True, exist_ok=False)
    os.environ.setdefault("MPLCONFIGDIR", str(output_root / ".cache/matplotlib"))
    metadata = {"run_id": run_id, "status": "running",
                "requested_episodes": args.episodes, "steps_per_episode": args.steps,
                "base_seed": args.seed, "red_policy": args.red, "blue_policy": "Sleep",
                "python_executable": sys.executable,
                "python_version": sys.version.split()[0], "scenario": str(scenario),
                "scenario_sha256": hashlib.sha256(scenario.read_bytes()).hexdigest(),
                "packages": {name: version(name)
                             for name in ["CybORG", "numpy", "matplotlib", "tqdm"]},
                "observation_directory": str(observation_directory),
                "result_directory": str(result_directory),
                "std_definition": "Population standard deviation (ddof=0)"}
    summary_path = result_directory / "summary.json"
    write_json(summary_path, metadata)
    completed_episodes = []
    live_progress = sys.stdout.isatty() and not args.no_progress
    run_started = perf_counter()
    try:
        with ((observation_directory / "console.log").open("w", encoding="utf-8") as console,
              (result_directory / "steps.csv").open("w", newline="", encoding="utf-8") as steps,
              (result_directory / "episodes.csv").open("w", newline="", encoding="utf-8") as episodes):
            step_writer = csv.DictWriter(steps, fieldnames=["episode", "seed", "step",
                "blue_action", "reward", "cumulative_reward", "elapsed_seconds", "done"])
            episode_writer = csv.DictWriter(episodes, fieldnames=["episode", "seed",
                "completed_steps", "cumulative_reward", "elapsed_seconds", "environment_done"])
            step_writer.writeheader()
            episode_writer.writeheader()
            log_line(f"Python: {sys.executable}", console)
            log_line(f"Scenario: {scenario}", console)
            log_line(f"Red={args.red}; Blue=Sleep; episodes={args.episodes}; "
                     f"steps={args.steps}; base_seed={args.seed}", console)
            log_line(f"Observations: {observation_directory}", console)
            log_line(f"Results: {result_directory}", console)
            with tqdm(total=args.episodes, desc="Episodes", unit="episode", position=0,
                      leave=True, file=sys.stdout, dynamic_ncols=True,
                      bar_format="{desc} {percentage:3.0f}%|{bar}| {n_fmt}/{total_fmt}{postfix}",
                      mininterval=0, miniters=1, disable=not live_progress) as episode_bar:
                # 外层逐轮运行；每轮独立创建环境，完成后立即保存和打印指标。
                for episode in range(1, args.episodes + 1):
                    row = run_episode(args, episode, scenario, observation_directory,
                                      step_writer, steps, live_progress)
                    completed_episodes.append(row)
                    episode_writer.writerow(row)
                    episodes.flush()
                    mean_reward = float(np.mean([item["cumulative_reward"]
                                                 for item in completed_episodes]))
                    episode_bar.set_postfix(mean_reward=f"{mean_reward:.2f}", refresh=False)
                    episode_bar.update(1)
                    log_line(f"Episode {episode:02d}/{args.episodes} complete | "
                             f"seed={row['seed']} | steps={row['completed_steps']} | "
                             f"reward={row['cumulative_reward']:.1f} | "
                             f"time={row['elapsed_seconds']:.3f}s | "
                             f"completed={len(completed_episodes)}/{args.episodes}", console)
        metadata["status"] = "completed"
    except BaseException as error:
        metadata["status"] = "interrupted" if isinstance(error, KeyboardInterrupt) else "failed"
        metadata["error"] = f"{type(error).__name__}: {error}"
        raise
    finally:
        rewards = [row["cumulative_reward"] for row in completed_episodes]
        metadata.update({"completed_episodes": len(completed_episodes),
                         "steps_in_completed_episodes": sum(row["completed_steps"] for row in completed_episodes),
                         "elapsed_seconds": perf_counter() - run_started,
                         "mean_episode_reward": float(np.mean(rewards)) if rewards else None,
                         "std_episode_reward": float(np.std(rewards, ddof=0)) if rewards else None})
        write_json(summary_path, metadata)

    plot_path = result_directory / "reward_curve.png"
    try:
        save_reward_curve(completed_episodes, plot_path)
    except Exception as error:
        metadata["status"] = "plot_failed"
        metadata["error"] = f"{type(error).__name__}: {error}"
        write_json(summary_path, metadata)
        raise
    metadata["reward_curve"] = str(plot_path)
    write_json(summary_path, metadata)
    print(f"\nCompleted {len(completed_episodes)}/{args.episodes} episodes. "
          f"Mean reward={metadata['mean_episode_reward']:.2f}; "
          f"std={metadata['std_episode_reward']:.2f}", flush=True)
    print(f"Summary: {summary_path}", flush=True)
    print(f"Reward curve: {plot_path}", flush=True)


if __name__ == "__main__":
    main()
