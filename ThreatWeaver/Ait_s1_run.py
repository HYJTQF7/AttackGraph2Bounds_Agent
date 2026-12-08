"""AIT S1 最小复现主入口。

默认无 CVE：读取本地 AIT → 提取带来源的事实 → 生成逻辑攻击图。
同时保留单次逐窗更新和同引擎冷启动校验；S2 重复测量使用 run_ait_experiments.py。
本文件仅在你从 VS Code Terminal 手动启动后运行并保存结果。
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter

from ait.facts import build, iso_us
from ait.inventory import ROOT, RAW, save_json
from ait.outputs import RESULT_ROOT, resolve_output

DEFAULTS = {'raw': str(RAW), 'output': str(RESULT_ROOT / 'S1'), 'window_minutes': 60,
            'attacker_host': 'attacker_0',
            'seed_reason': '显式实验假设：选用场景主机 attacker_0 作为初始攻击位置；不是从标签推断。',
            'hosts': [], 'start': None, 'end': None, 'max_flows': 0, 'include_incomplete': False,
            'include_audit': False, 'observed_file_access': False, 'max_audit_lines': 0,
            'configuration_time': 'snapshot', 'declared_app_services': False,
            'cve_mode': 'none', 'cve_review': str(ROOT / 'configs/ait_cve_review.csv'),
            'snapshot_every': 0, 'render_max_nodes': 300, 'seed': 42, 'detailed_output': False}


def arguments() -> argparse.Namespace:
    """目标：读取 JSON 与命令行配置；输入 CLI；输出 argparse.Namespace，CLI 优先。"""
    early = argparse.ArgumentParser(add_help=False)
    early.add_argument('--config', type=Path)
    known, _ = early.parse_known_args()
    defaults = dict(DEFAULTS)
    if known.config:
        supplied = json.loads(known.config.read_text(encoding='utf-8'))
        unknown = set(supplied) - set(DEFAULTS)
        if unknown:
            early.error(f'未知配置项：{sorted(unknown)}')
        defaults.update(supplied)
    parser = argparse.ArgumentParser(description=__doc__, parents=[early])
    parser.set_defaults(**defaults)
    parser.add_argument('--raw', type=Path)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--window-minutes', type=int)
    parser.add_argument('--attacker-host')
    parser.add_argument('--seed-reason')
    parser.add_argument('--hosts', nargs='*')
    parser.add_argument('--start', help='包含的 UTC ISO 时间，例如 2022-01-24T00:00:00Z')
    parser.add_argument('--end', help='不包含的 UTC ISO 时间')
    parser.add_argument('--max-flows', type=int, help='0=不截断；正数用于自行检查小样本')
    parser.add_argument('--include-incomplete', action='store_true')
    parser.add_argument('--include-audit', action='store_true')
    parser.add_argument('--observed-file-access', action='store_true')
    parser.add_argument('--max-audit-lines', type=int)
    parser.add_argument('--configuration-time', choices=['snapshot', 'initial'])
    parser.add_argument('--declared-app-services', action='store_true')
    parser.add_argument('--cve-mode', choices=['none', 'reviewed'])
    parser.add_argument('--cve-review', type=Path)
    parser.add_argument('--snapshot-every', type=int, help='0=只保存最终图；正数=额外按间隔导出图快照')
    parser.add_argument('--detailed-output', action='store_true', help='额外导出累计输入、逐事实计时和多种图格式')
    parser.add_argument('--render-max-nodes', type=int)
    parser.add_argument('--seed', type=int)
    parser.add_argument('--prepare-only', action='store_true', help='仅准备冻结事实，不调用引擎')
    args = parser.parse_args()
    if args.window_minutes < 1 or args.snapshot_every < 0:
        parser.error('时间窗必须为正整数；快照间隔必须为非负整数')
    if min(args.max_flows, args.max_audit_lines, args.render_max_nodes) < 0:
        parser.error('数量上限不能为负数')
    if args.observed_file_access and not args.include_audit:
        parser.error('--observed-file-access 必须同时使用 --include-audit')
    if not args.seed_reason.strip():
        parser.error('必须说明初始攻击位置的依据或实验假设')
    return args


def normalize_config(args: argparse.Namespace) -> dict:
    """目标：配置转 JSON 兼容类型并限定结果目录；输入 Namespace；输出 dict。"""
    result = {k: str(v) if isinstance(v, Path) else v for k, v in vars(args).items()}
    output = resolve_output(result['output'])
    result['output'] = str(output)
    result['start_us'] = iso_us(result['start']) if result.get('start') else None
    result['end_us'] = iso_us(result['end']) if result.get('end') else None
    if result['start_us'] is not None and result['end_us'] is not None and result['end_us'] <= result['start_us']:
        raise ValueError('--end 必须晚于 --start')
    return result


class Tee:
    """目标：终端和日志同时实时输出；输入原流与日志流；输出 file-like 对象。"""
    def __init__(self, stream, log) -> None:
        """目标：保存两个输出流；输入 TextIO 对象；输出 None。"""
        self.stream, self.log = stream, log

    def write(self, text: str) -> int:
        """目标：复制实际输出；输入 str；输出已写字符数 int。"""
        self.stream.write(text)
        self.log.write(text.replace('\r', '\n'))
        self.flush()
        return len(text)

    def flush(self) -> None:
        """目标：立即刷新屏幕和日志；无输入；输出 None。"""
        self.stream.flush()
        self.log.flush()

    def isatty(self) -> bool:
        """目标：保留终端能力检查；无输入；输出 bool。"""
        return self.stream.isatty()

    def __getattr__(self, name: str):
        """目标：转发 encoding 等流属性；输入属性名 str；输出对应属性值。"""
        return getattr(self.stream, name)


def main() -> None:
    """目标：组织 S1 所需的数据与图生成流程，并保留逐窗校验；输入 CLI；输出 None/独立结果目录。"""
    args = arguments()
    config = normalize_config(args)
    os.environ.setdefault('MPLCONFIGDIR', str(RESULT_ROOT / '.cache/matplotlib'))
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    directory = Path(config['output']) / stamp
    directory.mkdir(parents=True, exist_ok=False)
    save_json(directory / 'run_manifest.json', {'status': 'preparing', 'config': config,
              'note': '编写阶段未运行；执行此命令后才产生本次真实实验结果。'})
    out, err = sys.stdout, sys.stderr
    started = perf_counter()
    with (directory / 'console.log').open('w', encoding='utf-8', buffering=1) as log:
        sys.stdout, sys.stderr = Tee(out, log), Tee(err, log)
        try:
            print(f'本次结果目录：{directory}', flush=True)
            database = build(Path(config['raw']), directory / 'prepared', config)
            preparation_seconds = perf_counter() - started
            save_json(directory / 'prepared/preparation_config.json', config)
            if args.prepare_only:
                summary = {'status': 'prepared_only', 'database': str(database)}
            else:
                save_json(directory / 'run_manifest.json', {'status': 'running', 'config': config,
                          'preparation_seconds': preparation_seconds})
                from ait.engine import replay
                summary = replay(database, directory / 'replay', config)
            save_json(directory / 'run_manifest.json', {'status': summary['status'], 'config': config,
                      'preparation_seconds': preparation_seconds, 'total_wall_seconds': perf_counter() - started,
                      'summary': summary})
            print(f'完成，状态：{summary["status"]}；结果：{directory}', flush=True)
            if summary['status'] == 'comparison_failed':
                raise SystemExit(2)
        except Exception as exception:
            save_json(directory / 'failure.json', {'type': type(exception).__name__, 'error': str(exception),
                      'traceback': traceback.format_exc(), 'config': config})
            save_json(directory / 'run_manifest.json', {'status': 'failed', 'config': config,
                      'error': str(exception)})
            raise
        except KeyboardInterrupt:
            save_json(directory / 'run_manifest.json', {'status': 'interrupted', 'config': config})
            raise
        finally:
            sys.stdout, sys.stderr = out, err


if __name__ == '__main__':
    main()
