"""S2b 第 1 步：在训练划分的网络上构造 O、D、C（沿用 S2a 的观测模型），给隐藏事实 D ∪ C 建特征表。

按整个网络切分：只用 S1 train 划分的网络；校准、测试划分的网络到第 3 步才碰。
输出：generate_network/s2b/tables/train/<编号>.pkl.gz（每条隐藏事实一行：term、label、特征）
运行（项目根目录下）：
  PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S2b_scoring_CRC/step1_train_tables.py --workers 8
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import time
import traceback
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path

from tqdm import tqdm

from a2b.common import PROJECT  # noqa: E402
from a2b.scoring.features import fact_table  # noqa: E402
from lib_s2b import load_s2b_config, output_root  # noqa: E402
from a2b.observation.observe import Prepared, load_observe_config, shared_resources  # noqa: E402
from a2b.common import read_jsonl

_STATE: dict = {}


def select_networks(config: dict, split: str) -> list[dict]:
    """目标：按配置选一个划分的网络；输入 S2b 配置、划分名（train/calibration/test）；输出清单行 list。"""
    observe = load_observe_config(PROJECT / config['observe_config'])
    rows = read_jsonl(PROJECT / 'generate_network' / observe['family'] / 'manifest.jsonl')
    rows = [r for r in rows if r['status'] in ('generated', 'exists') and r.get('mode') == 'tier' and r['split'] == split]
    chosen = []
    for template in config['templates']:
        for tier in config['tiers']:
            part = sorted((r for r in rows if r['template'] == template and r['tier'] == tier), key=lambda r: r['id'])
            chosen.extend(part[:config['networks'][split][tier]])
    return chosen


def init_worker(config: dict) -> None:
    """目标：工作进程载入只读资料；输入 S2b 配置；输出 None。"""
    observe = load_observe_config(PROJECT / config['observe_config'])
    vdb, catalog, drop = shared_resources(observe['family'])
    _STATE.update(config=config, observe=observe, vdb=vdb, catalog=catalog, drop=drop)


def build(path: str, out: str) -> dict:
    """目标：一个训练网络的特征表；输入网络目录、输出文件；输出摘要 dict。"""
    try:
        started = time.time()
        config, observe = _STATE['config'], _STATE['observe']
        prepared = Prepared(Path(path), observe['family'], _STATE['vdb'], _STATE['catalog'], _STATE['drop'])
        facts = prepared.observe(observe, config['mask'], config['level'])
        table = fact_table(prepared, facts)
        Path(out).parent.mkdir(parents=True, exist_ok=True)
        table.to_pickle(out + '.writing', compression='gzip')
        Path(out + '.writing').replace(out)
        return {'id': Path(path).name, 'rows': len(table), 'seconds': round(time.time() - started, 1)}
    except Exception as error:
        return {'id': Path(path).name, 'error': f'{type(error).__name__}: {error}', 'traceback': traceback.format_exc()[-1500:]}


def main() -> None:
    """目标：并行建训练特征表；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--config', default=None)
    parser.add_argument('--workers', type=int, default=8)
    args = parser.parse_args()
    config = load_s2b_config(args.config)
    folder = output_root(config) / 'tables' / 'train'
    jobs = [(r['path'], str(folder / f"{r['id']}.pkl.gz")) for r in select_networks(config, 'train')]
    todo = [j for j in jobs if not Path(j[1]).is_file()]
    tqdm.write(f'训练网络 {len(jobs)} 个，本次处理 {len(todo)} 个')
    errors = []
    with ProcessPoolExecutor(max_workers=args.workers, initializer=init_worker, initargs=(config,)) as pool:
        futures = [pool.submit(build, p, o) for p, o in todo]
        for f in tqdm(as_completed(futures), total=len(futures), desc='S2b 训练特征表', unit='网络'):
            r = f.result()
            if 'error' in r:
                errors.append(r)
                tqdm.write(f"[出错] {r['id']}: {r['error']}\n{r['traceback']}")
    print(f'完成，出错 {len(errors)} 个')


if __name__ == '__main__':
    main()
