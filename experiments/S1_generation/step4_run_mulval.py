"""S1 第 4 步：对一个网络族的每个网络、每个攻击场景跑一次原版 MulVAL，得到 M(F*)。

每个网络目录下写出 mulval_external.json.gz 和 mulval_internal_foothold.json.gz：
全部推理结论（answers）、各条规则的实例数、目标是否被拿下、最短攻击步数、被拿下的主机。
answers 取独立算出的最小模型（a2b/derivation/fixpoint.py），XSB 漏掉的结论另存在 fixpoint_only_answers；规则实例数和最短攻击步数取自 XSB 的攻击图。
（2026-11-25 全量数据是在加入这一步之前跑的，已用 step4b_check_fixpoint.py --apply 补全，结果相同。）
开始前先跑一次上游三主机示例，确认 MulVAL 运行环境正常（.tools/mulval-runtime，见 MulVAL/setup_runtime.py）。
已有结果默认跳过（--replace 重跑）。所有运行状态汇总到 generate_network/<族>/mulval_status.jsonl。
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step4_run_mulval.py --family fitted
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
import subprocess
import time
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from tqdm import tqdm

from a2b.common import family_dir, load_config, read_json, read_jsonl, read_text, write_json

_STATE = {}


def init_worker(family: str) -> None:
    """目标：工作进程载入配置、schema 和 MulVAL 调用函数；输入网络族；输出 None。"""
    from a2b.derivation import mulval_xsb as generate_groundtruth
    from a2b.derivation.fixpoint import compile_rules
    from a2b.derivation.mulval_inputs import load_schema
    schema = load_schema()
    _STATE.update(config=load_config(family), schema=schema, gt=generate_groundtruth,
                  rules=compile_rules(schema['active_rules']),
                  derived={(d['derived_fact'], d['arity']) for d in schema['derived_facts']})


def run_one(path: str, scenario: str, replace: bool) -> dict:
    """目标：对一个网络的一个场景推理并保存统计；输入网络目录、场景名、是否覆盖；输出状态 dict。"""
    folder = Path(path)
    target = folder / f'mulval_{scenario}.json.gz'
    if target.is_file() and not replace:
        stored = read_json(target)
        return {'path': path, 'scenario': scenario, 'status': stored.get('status', 'ok'), 'skipped': True}
    from a2b.derivation.fixpoint import least_model, model_terms, parse_facts, query_bindings, reconcile
    from a2b.derivation.mulval_inputs import analyze, build_inputs
    start = time.perf_counter()
    record = {'network': folder.name, 'scenario': scenario}
    try:
        network = read_json(folder / 'network.json.gz')
        input_text, query_text = build_inputs(network, read_text(folder / 'facts.P.gz'), scenario, _STATE['schema'])
        record['attacker'] = network['scenarios'][scenario]
        result = _STATE['gt'].infer(input_text, query_text, timeout=int(_STATE['config']['mulval']['timeout_seconds']))
        graph = _STATE['gt'].decode_trace(result, _STATE['schema']['active_rules'], network['atoms'], {})
        record.update(status='ok', **analyze(result, graph, network, scenario))
        # XSB 的答案不完整（见 step4b_check_fixpoint.py）：M(F*) 改用独立算出的最小模型，XSB 漏掉的结论另存
        model = model_terms(least_model(parse_facts(input_text), _STATE['rules']), _STATE['derived'], query_bindings(query_text))
        record['fixpoint_check'] = reconcile(record, model, network)
    except subprocess.TimeoutExpired:
        record.update(status='timeout')
    except Exception as error:   # XSB 失败或原生图与转换结果不一致：记为错误，留给格式检查报告
        record.update(status='error', error=f'{type(error).__name__}: {str(error)[-1500:]}')
    record['seconds'] = round(time.perf_counter() - start, 2)
    write_json(target, record)
    return {'path': path, 'scenario': scenario, 'status': record['status'], 'seconds': record['seconds'],
            'error': record.get('error'), 'skipped': False}


def main() -> None:
    """目标：并行推理一个网络族的全部网络和场景；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', choices=['fitted', 'random'], required=True)
    parser.add_argument('--workers', type=int, default=None, help='默认取配置 mulval.workers')
    parser.add_argument('--replace', action='store_true')
    args = parser.parse_args()
    config = load_config(args.family)
    root = family_dir(config)
    from a2b.derivation import mulval_xsb as generate_groundtruth
    from a2b.derivation.mulval_inputs import load_schema
    generate_groundtruth.self_test(load_schema())
    rows = [r for r in read_jsonl(root / 'manifest.jsonl') if r['status'] in ('generated', 'exists')]
    if not rows:
        raise SystemExit('清单为空：请先运行 step3_generate.py')
    jobs = [(r['path'], s) for r in rows for s in config['scenarios']]
    workers = args.workers or int(config['mulval']['workers'])
    statuses = []
    with ProcessPoolExecutor(max_workers=workers, initializer=init_worker, initargs=(args.family,)) as pool:
        futures = [pool.submit(run_one, path, scenario, args.replace) for path, scenario in jobs]
        for future in tqdm(as_completed(futures), total=len(futures), desc=f'MulVAL（{args.family}）', unit='次'):
            row = future.result()
            statuses.append(row)
            if row['status'] != 'ok' and not row.get('skipped'):
                tqdm.write(f"[{row['status']}] {Path(row['path']).name} {row['scenario']} {row.get('error') or ''}"[:300])
    with (root / 'mulval_status.jsonl').open('w', encoding='utf-8') as stream:
        for row in sorted(statuses, key=lambda r: (r['path'], r['scenario'])):
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    counts = {}
    for row in statuses:
        counts[row['status']] = counts.get(row['status'], 0) + 1
    print(json.dumps({'family': args.family, 'runs': len(statuses), 'status': counts}, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
