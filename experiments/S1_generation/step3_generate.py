"""S1 第 3 步：生成一个网络族（拟合版或随机版）的全部网络。

每个网络一个目录 generate_network/<族>/networks/<模板>/n<规模>/<编号>/，内含：
  network.json.gz       完整真值 F*（主机、服务、版本、漏洞、账户、属性、共享、文档化规则、实际规则、Shorewall 文本、两个攻击场景）
  reachability.json.gz  生成器的可达真值表：放行的 [源, 目的, 协议, 端口, 来源]（其余组合都是拒绝）
  facts.P.gz            MulVAL 输入事实（不含 attackerLocated，运行时按场景追加）
  provenance.json.gz    每条事实的来源标签（模板数据、A1–A8、B1 误配置、B2 主机例外、B3 补丁滞后）
  summary.json          计数摘要
原生规模的统计对照网络放在 generate_network/<族>/fidelity_native/<模板>/<编号>/。
全部网络的清单写在 generate_network/<族>/manifest.jsonl。已生成的网络默认跳过（--replace 重新生成）。
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step3_generate.py --family fitted
      PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step3_generate.py --family random
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

import yaml
from tqdm import tqdm

from a2b.common import family_dir, load_config, read_json, write_json, write_text

_CTX = None


def init_worker(family: str) -> None:
    """目标：工作进程启动时载入只读资料；输入网络族名；输出 None（设置全局 _CTX）。"""
    global _CTX
    from a2b.generation.network import Context
    _CTX = Context(load_config(family))


def network_jobs(config: dict, max_per_tier: int | None) -> list[dict]:
    """目标：列出要生成的全部网络；输入配置、每档上限；输出 [{'template','mode','size','index','split','id','dir'}]。"""
    root = family_dir(config)
    fractions = config['split_fractions']
    jobs = []
    for template in config['templates']:
        for size, count in sorted(config['tiers'].items(), key=lambda kv: int(kv[0])):
            size, count = int(size), int(count)
            limit = min(count, max_per_tier) if max_per_tier else count
            for index in range(limit):
                position = index / count
                split = 'train' if position < fractions['train'] else (
                    'calibration' if position < fractions['train'] + fractions['calibration'] else 'test')
                network_id = f'{template}_n{size:03d}_{index:04d}'
                jobs.append({'template': template, 'mode': 'tier', 'size': size, 'index': index, 'split': split,
                             'id': network_id, 'dir': str(root / 'networks' / template / f'n{size:03d}' / network_id)})
        native = int(config['fidelity_native']['networks_per_template'])
        limit = min(native, max_per_tier) if max_per_tier else native
        for index in range(limit):
            network_id = f'{template}_native_{index:04d}'
            jobs.append({'template': template, 'mode': 'fidelity', 'size': None, 'index': index, 'split': 'fidelity',
                         'id': network_id, 'dir': str(root / 'fidelity_native' / template / network_id)})
    return jobs


def run_job(job: dict, replace: bool) -> dict:
    """目标：生成并写出一个网络；输入任务 dict、是否覆盖；输出清单行 dict（含状态）。"""
    folder = Path(job['dir'])
    if not replace and (folder / 'summary.json').is_file():
        summary = read_json(folder / 'summary.json')
        return {**summary, 'path': job['dir'], 'status': 'exists'}
    try:
        from a2b.generation.network import NetworkBuilder
        result = NetworkBuilder(_CTX, job['template'], job['mode'], job['size'], job['index'], job['split']).build(job['id'])
        write_json(folder / 'network.json.gz', result['network'])
        write_json(folder / 'reachability.json.gz', result['reachability'])
        write_text(folder / 'facts.P.gz', result['facts'])
        write_json(folder / 'provenance.json.gz', result['provenance'])
        write_json(folder / 'summary.json', result['summary'])
        return {**result['summary'], 'path': job['dir'], 'status': 'generated'}
    except Exception as error:   # 单个网络失败不影响其余网络；错误写进清单
        return {'id': job['id'], 'template': job['template'], 'mode': job['mode'], 'tier': job['size'],
                'index': job['index'], 'split': job['split'], 'path': job['dir'], 'status': 'error',
                'error': f'{type(error).__name__}: {error}', 'traceback': traceback.format_exc()[-3000:]}


def main() -> None:
    """目标：并行生成一个网络族并写出清单；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', choices=['fitted', 'random'], required=True)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--max-per-tier', type=int, default=None, help='试跑用：每个模板每档只生成前 N 个')
    parser.add_argument('--replace', action='store_true', help='重新生成已存在的网络')
    args = parser.parse_args()
    config = load_config(args.family)
    root = family_dir(config)
    root.mkdir(parents=True, exist_ok=True)
    (root / 'config_snapshot.yaml').write_text(yaml.safe_dump(config, allow_unicode=True, sort_keys=False), encoding='utf-8')
    jobs = network_jobs(config, args.max_per_tier or config.get('max_networks_per_tier'))
    rows = []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(args.family,)) as pool:
        futures = [pool.submit(run_job, job, args.replace) for job in jobs]
        for future in tqdm(as_completed(futures), total=len(futures), desc=f'生成（{args.family}）', unit='网络'):
            row = future.result()
            rows.append(row)
            if row['status'] == 'error':
                tqdm.write(f"[错误] {row['id']}: {row['error']}")
    rows.sort(key=lambda r: (r['template'], r['mode'], r.get('tier') or 0, r['index']))
    with (root / 'manifest.jsonl').open('w', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps({k: v for k, v in row.items() if k != 'traceback'}, ensure_ascii=False) + '\n')
    errors = [r for r in rows if r['status'] == 'error']
    if errors:
        write_json(root / 'generation_errors.json', errors)
    print(json.dumps({'family': args.family, 'networks': len(rows), 'errors': len(errors),
                      'generated': sum(r['status'] == 'generated' for r in rows),
                      'skipped_existing': sum(r['status'] == 'exists' for r in rows), 'output': str(root)},
                     ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
