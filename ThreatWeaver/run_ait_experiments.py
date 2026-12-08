"""S2 时间窗敏感性与重复测量：每次独立进程，重复共享同一冻结输入；不在编写阶段运行。"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import statistics
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

from ait.inventory import ROOT, save_csv, save_json
from ait.outputs import RESULT_ROOT


def main() -> None:
    """目标：重复冻结输入的增量/冷启动对照；输入 CLI；输出 None/每次结果、mean/std 与配置。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--prepared', type=Path, required=True, help='Ait_s1_run.py --prepare-only 生成的 prepared 目录')
    parser.add_argument('--windows', nargs='+', type=int, default=[15, 60])
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--detailed-output', action='store_true', help='额外保存逐事实计时和多种图格式')
    parser.add_argument('--worker-config', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    prepared = args.prepared.resolve()
    if not (prepared.is_relative_to(ROOT.resolve()) or prepared.is_relative_to(RESULT_ROOT.resolve())):
        parser.error('冻结输入必须位于 ThreatWeaver/ 或 result/AITtest/ 内')
    if args.repeats < 1 or any(v < 1 for v in args.windows):
        parser.error('窗口和重复次数必须为正数')
    if args.worker_config:
        from ait.engine import replay
        from Ait_s1_run import Tee
        worker = json.loads(args.worker_config.read_text())
        out, err = sys.stdout, sys.stderr
        with args.worker_config.with_suffix('.console.log').open('w', encoding='utf-8', buffering=1) as log:
            sys.stdout, sys.stderr = Tee(out, log), Tee(err, log)
            try:
                replay(prepared / 'evidence.sqlite', Path(worker['directory']), worker['config'])
            finally:
                sys.stdout, sys.stderr = out, err
        return
    config = json.loads((prepared / 'preparation_config.json').read_text())
    directory = RESULT_ROOT / 'performance' / datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    directory.mkdir(parents=True)
    with (prepared / 'evidence.sqlite').open('rb') as stream:
        digest = hashlib.file_digest(stream, 'sha256').hexdigest()
    save_json(directory / 'experiment_design.json', {'prepared': str(prepared), 'input_sha256': digest,
              'window_minutes': args.windows, 'repeats': args.repeats,
              'baseline': 'same ThreatWeaver engine cold cumulative prefix',
              'not_mulval_or_full_paper_reproduction': True})
    rows = []
    for minutes in sorted(set(args.windows)):
        for repeat in range(1, args.repeats + 1):
            updated = {**config, 'window_minutes': minutes, 'snapshot_every': 0,
                       'render_max_nodes': 0, 'repeat': repeat, 'detailed_output': args.detailed_output}
            name = f'window{minutes:03d}_repeat{repeat:02d}'
            worker_path = directory / (name + '.json')
            target = directory / name
            save_json(worker_path, {'config': updated, 'directory': str(target)})
            print(f'\n开始 {name}，共享冻结事实 {digest[:12]}', flush=True)
            env = {**os.environ, 'PYTHONUNBUFFERED': '1', 'PYTHONHASHSEED': '0',
                   'OMP_NUM_THREADS': '1', 'OPENBLAS_NUM_THREADS': '1', 'MKL_NUM_THREADS': '1'}
            subprocess.run([sys.executable, '-u', str(Path(__file__).resolve()), '--prepared', str(prepared),
                            '--worker-config', str(worker_path)], check=True, env=env)
            summary = json.loads((target / 'summary.json').read_text())
            if summary['database_sha256'] != digest:
                raise RuntimeError(f'{name} 冻结输入 SHA256 已改变，停止汇总。')
            if not summary['same_engine_consistency'] or not summary['delta_union_equals_total']:
                raise RuntimeError(f'{name} 一致性不通过，保留差异并停止汇总。')
            worker_path.unlink()  # 成功后移除临时启动配置，正式run_config已保存。
            rows.append({'window_minutes': minutes, 'repeat': repeat,
                         **{k: summary[k] for k in ['input_facts', 'incremental_core_seconds', 'cold_core_seconds_sum',
                                                    'final_fact_fingerprint', 'final_graph_fingerprint']}})
            save_csv(directory / 'runs.csv', rows, list(rows[0]))
    aggregate = []
    if len({(r['final_fact_fingerprint'], r['final_graph_fingerprint']) for r in rows}) != 1:
        raise RuntimeError('不同窗口或重复次数的最终语义不同，请检查各次差异，不能直接比较性能。')
    for minutes in sorted(set(args.windows)):
        group = [r for r in rows if r['window_minutes'] == minutes]
        if len({(r['final_fact_fingerprint'], r['final_graph_fingerprint']) for r in group}) != 1:
            raise RuntimeError(f'{minutes} 分钟重复实验最终语义不一致')
        result = {'window_minutes': minutes, 'repeats': len(group)}
        for metric in ['incremental_core_seconds', 'cold_core_seconds_sum']:
            values = [r[metric] for r in group]
            result[metric + '_mean'] = statistics.mean(values)
            result[metric + '_sample_std'] = statistics.stdev(values) if len(values) > 1 else None
        aggregate.append(result)
    save_csv(directory / 'aggregate.csv', aggregate, list(aggregate[0]))
    print(f'实验完成：{directory}', flush=True)


if __name__ == '__main__':
    main()
