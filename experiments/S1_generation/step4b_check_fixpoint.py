"""S1 第 4b 步：用独立计算的最小模型核对第 4 步的 MulVAL 结果，并用它补全 M(F*)（在第 4 步之后、第 7、8 步之前运行）。

背景：XSB 5.0.0 对 MulVAL 规则的表格化求值不完整，而且与调用顺序有关。例如：
  accessFile(h, write, _) 查不到，accessFile(h, _, _) 却能查到 write 那一条，于是经规则 4（Trojan horse installation）
  推出的 execCode(h, root) 也漏掉；netAccess(h, tcp, 3128) 直接查不到，先查过 execCode 后再查 netAccess(h, _, _) 又能查到。
  这两种情况下，规则体在 XSB 里逐条手工求值都能满足。
第 4 步取 findall 答案与攻击图结论的并集，能补回大部分，但不是全部。
这一步用 a2b/derivation/fixpoint.py 自底向上算出规则的最小模型（不经 XSB），逐个场景比较三组结论（口径与 S1 查询相同）：
  findall_missing：最小模型里有、XSB findall 答案里没有的；
  union_missing：最小模型里有、findall 与攻击图并集里没有的；
  union_extra：并集里有、最小模型里没有的（应为 0；不为 0 说明两边规则或口径不一致，该场景不改写）。
加 --apply 时，把 union_extra 为 0 的场景的 M(F*) 改写为最小模型：XSB 漏掉的结论存在 fixpoint_only_answers，
被拿下的主机和目标随之重算；最短攻击步数和规则实例数仍取自 XSB 的攻击图。重复运行结果不变。
输出 generate_network/<族>/checks/fixpoint.jsonl（逐个场景）和 fixpoint_summary.json。
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step4b_check_fixpoint.py --family fitted --apply
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from tqdm import tqdm

from a2b.common import family_dir, load_config, read_json, read_jsonl, read_text, write_json

_STATE = {}


def init_worker() -> None:
    """目标：工作进程载入 schema 和编译后的规则；输入无；输出 None。"""
    from a2b.derivation.fixpoint import compile_rules
    from a2b.derivation.mulval_inputs import load_schema
    schema = load_schema()
    _STATE.update(schema=schema, rules=compile_rules(schema['active_rules']),
                  derived={(d['derived_fact'], d['arity']) for d in schema['derived_facts']})


def check_network(path: str, scenarios: list[str], apply: bool) -> list[dict]:
    """目标：核对（并按需补全）一个网络各场景的 M(F*)；输入网络目录、场景列表、是否改写；输出每个场景一条记录。"""
    from a2b.derivation.fixpoint import least_model, model_terms, parse_facts, query_bindings, reconcile
    from a2b.derivation.mulval_inputs import build_inputs
    folder = Path(path)
    rows = []
    try:
        network = read_json(folder / 'network.json.gz')
        facts_text = read_text(folder / 'facts.P.gz')
    except Exception as error:   # 读不到网络文件：每个场景记一条错误
        return [{'path': path, 'network': folder.name, 'scenario': s, 'status': 'error',
                 'error': f'{type(error).__name__}: {error}'} for s in scenarios]
    for scenario in scenarios:
        row = {'path': path, 'network': folder.name, 'scenario': scenario}
        try:
            target = folder / f'mulval_{scenario}.json.gz'
            record = read_json(target)
            if record.get('status') != 'ok':
                row.update(status='mulval_' + str(record.get('status')))
                rows.append(row)
                continue
            input_text, query_text = build_inputs(network, facts_text, scenario, _STATE['schema'])
            store = least_model(parse_facts(input_text), _STATE['rules'])
            model = model_terms(store, _STATE['derived'], query_bindings(query_text))
            row.update(status='ok', **reconcile(record, model, network))
            row['applied'] = bool(apply and not row['union_extra'])
            if row['applied']:
                write_json(target, record)
        except Exception as error:   # 单个场景出错不影响其他场景
            row.update(status='error', error=f'{type(error).__name__}: {str(error)[-800:]}')
        rows.append(row)
    return rows


def main() -> None:
    """目标：并行核对一个网络族的全部网络；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', choices=['fitted', 'random'], required=True)
    parser.add_argument('--workers', type=int, default=8)
    parser.add_argument('--apply', action='store_true', help='把 M(F*) 改写为最小模型（XSB 原结果另存）')
    args = parser.parse_args()
    config = load_config(args.family)
    root = family_dir(config)
    paths = [r['path'] for r in read_jsonl(root / 'manifest.jsonl') if r['status'] in ('generated', 'exists')]
    if not paths:
        raise SystemExit('清单为空：请先运行 step3_generate.py 和 step4_run_mulval.py')
    rows = []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker) as pool:
        futures = [pool.submit(check_network, p, list(config['scenarios']), args.apply) for p in paths]
        for future in tqdm(as_completed(futures), total=len(futures), desc=f'最小模型核对（{args.family}）', unit='网络'):
            for row in future.result():
                rows.append(row)
                if row['status'] != 'ok' or row.get('union_extra'):
                    tqdm.write(f"[{row['status']}] {row['network']} {row['scenario']} "
                               f"extra={row.get('union_extra')} {row.get('error') or ''}"[:300])
    rows.sort(key=lambda r: (r['path'], r['scenario']))
    checks = root / 'checks'
    checks.mkdir(parents=True, exist_ok=True)
    with (checks / 'fixpoint.jsonl').open('w', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False) + '\n')
    ok = [r for r in rows if r['status'] == 'ok']
    missing_by_predicate = {}
    for r in ok:
        for key, count in r['union_missing_by_predicate'].items():
            missing_by_predicate[key] = missing_by_predicate.get(key, 0) + count
    summary = {
        'family': args.family, 'runs': len(rows), 'checked': len(ok), 'applied': sum(1 for r in ok if r['applied']),
        'not_checked': {s: sum(1 for r in rows if r['status'] == s) for s in sorted({r['status'] for r in rows}) if s != 'ok'},
        'model_facts': sum(r['n_model'] for r in ok),
        'findall_missing': sum(r['findall_missing'] for r in ok),
        'runs_with_findall_missing': sum(1 for r in ok if r['findall_missing']),
        'union_missing': sum(r['union_missing'] for r in ok),
        'runs_with_union_missing': sum(1 for r in ok if r['union_missing']),
        'union_missing_by_predicate': missing_by_predicate,
        'union_extra': sum(r['union_extra'] for r in ok),
        'runs_with_union_extra': sum(1 for r in ok if r['union_extra']),
    }
    write_json(checks / 'fixpoint_summary.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
