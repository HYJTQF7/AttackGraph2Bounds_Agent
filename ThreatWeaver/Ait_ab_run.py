"""A/B 手动实验入口：先核验输入事实和增量图，再做主机信息/CVE 条件对照。

仅在 VS Code Terminal 手动运行时生成结果。代码不连接网络，不修改官方规则或旧结果。
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from Ait_s1_run import DEFAULTS
from ait.facts import build, iso_us
from ait.inventory import ROOT, save_json
from baseline.common import (ACCEPTANCE_PROFILE, OLD_INCREMENTAL, OLD_RUN, RESULT_ROOT,
                             digest, experiment_run, read_json, result_root, source_hashes)
from baseline.host_adapter import extend_host_input
from baseline.host_validation import verify_host_facts, verify_host_ingestion
from baseline.replay import compare_conditions, replay_condition
from baseline.validation import audit_input_coverage, check_fact_provenance, verify_previous_run, verify_three_phases


def arguments() -> argparse.Namespace:
    """目标：读取 A/B 参数；输入 CLI；输出 Namespace，不启动实验。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('stage', choices=['A','B'])
    parser.add_argument('--config', type=Path, default=ROOT / 'configs/baseline/ab.json')
    parser.add_argument('--output', type=Path, default=RESULT_ROOT, help='A/B共用结果根；默认项目 result/AITtest/')
    parser.add_argument('--previous-run', type=Path, default=OLD_RUN)
    parser.add_argument('--previous-incremental', type=Path, default=OLD_INCREMENTAL)
    parser.add_argument('--a-report', type=Path, help='阶段B使用的阶段A结果目录；缺省选最新完整通过记录')
    parser.add_argument('--detailed-output', action='store_true', help='额外保存全部逐行审计和多种图格式，默认仅摘要及失败明细')
    parser.add_argument('--raw', type=Path)
    parser.add_argument('--hosts', nargs='+', help='阶段B选择主机，必须包含初始起点')
    parser.add_argument('--start', help='阶段B开始UTC，包含')
    parser.add_argument('--end', help='阶段B结束UTC，不包含；默认不截掉较晚配置快照')
    parser.add_argument('--max-audit-lines', type=int, help='全局Audit行上限；0=读取所选主机全部Audit')
    parser.add_argument('--max-auth-lines', type=int, help='全局认证日志行上限；0=不截断')
    parser.add_argument('--window-hours', type=int)
    parser.add_argument('--render-max-nodes', type=int)
    parser.add_argument('--cve-policy', choices=['none','declared-candidate','reviewed'])
    parser.add_argument('--cve-review', type=Path)
    parser.add_argument('--login-review', type=Path, help='人工审核成功未授权登录的CSV，默认不启用')
    return parser.parse_args()


REQUIRED_A_CHECKS = ('official_baseline', 'input_coverage', 'provenance', 'previous_s1', 'previous_three_phases')


def stage_a(args: argparse.Namespace) -> int:
    """目标：核验已有输入和增量结果；输入 Namespace；输出退出码 int。"""
    with experiment_run('A', args.output) as directory:
        prepared = args.previous_run / 'prepared'
        database = prepared / 'evidence.sqlite'
        config = {**read_json(prepared / 'preparation_config.json'), 'detailed_output': args.detailed_output}
        print('A 1/4：核查全部网络输入，默认只导出错误明细', flush=True)
        coverage = audit_input_coverage(Path(config['raw']), database, config, directory / 'input')
        print('A 2/4：核查所有已有事实的来源、参数和时间', flush=True)
        provenance = check_fact_provenance(database, config, directory / 'input')
        print('A 3/4：复核旧S1的输入前缀与最终增量/完整重算', flush=True)
        previous = verify_previous_run(args.previous_run, directory / 'previous')
        print('A 4/4：复核P1/P2/P3与已有10条日志', flush=True)
        phases = verify_three_phases(args.previous_incremental, database, directory / 'previous')
        checks = {'official_baseline': True, 'input_coverage': coverage['passed'], 'provenance': provenance['passed'],
                  'previous_s1': previous['passed'], 'previous_three_phases': phases['passed']}
        save_json(directory / 'source.json', {'previous_run': str(args.previous_run), 'previous_incremental': str(args.previous_incremental),
                  'raw': config['raw'], 'database_sha256': digest(database)})
        passed = all(checks.values())
        save_json(directory / 'summary.json', {'status': 'passed' if passed else 'failed', 'checks': checks,
                  'acceptance_profile': ACCEPTANCE_PROFILE, 'rule_validation': 'skipped_official_baseline',
                  'detailed_output': args.detailed_output,
                  'scope': '全部读取范围仍核查；精简导出文件，不代表全部规则覆盖或论文性能复现。'})
        print('A：已省去人工规则案例；检查结果见 summary.json。', flush=True)
    return 0 if passed else 2


def require_stage_a(requested: Path | None, parent: Path | None = None) -> Path:
    """目标：找到当前代码通过的A报告；输入报告/结果根 Path；输出报告 Path或抛异常。"""
    candidates = [requested] if requested else sorted((result_root(parent) / 'A').glob('*'), reverse=True)
    current = source_hashes()
    for directory in candidates:
        if not directory or not (directory / 'summary.json').is_file() or not (directory / 'manifest.json').is_file():
            continue
        summary, manifest = read_json(directory / 'summary.json'), read_json(directory / 'manifest.json')
        if (summary.get('status') == 'passed' and summary.get('acceptance_profile') == ACCEPTANCE_PROFILE
                and all(summary.get('checks', {}).get(k) is True for k in REQUIRED_A_CHECKS)
                and manifest.get('stage') == 'A' and manifest.get('status') == 'passed'
                and manifest.get('source_sha256') == current):
            return directory
    raise ValueError('当前代码没有通过的A报告；请先在相同 --output 根目录运行A并查看输入及增量差异。')


def b_config(args: argparse.Namespace) -> dict:
    """目标：合并配置并检查实验范围；输入 Namespace；输出 JSON 兼容 dict。"""
    config = {**DEFAULTS, 'window_hours': 36, 'max_auth_lines': 0, 'auth_year': 2022,
              'cve_policy': 'none', 'login_review': None}
    config.update(read_json(args.config))
    config['detailed_output'] = args.detailed_output
    for name in ('raw','hosts','start','end','max_audit_lines','max_auth_lines','window_hours','render_max_nodes','cve_policy','cve_review','login_review'):
        value = getattr(args, name)
        if value is not None:
            config[name] = str(value) if isinstance(value, Path) else value
    if config.get('hosts') and config['attacker_host'] not in config['hosts']:
        raise ValueError('--hosts 必须包含 attacker_host')
    if config['window_hours'] < 1 or min(config['max_audit_lines'], config['max_auth_lines'], config['render_max_nodes']) < 0:
        raise ValueError('窗口必须为正数；行数/绘图上限不能为负')
    config['start_us'] = iso_us(config['start']) if config.get('start') else None
    config['end_us'] = iso_us(config['end']) if config.get('end') else None
    if config['start_us'] is not None and config['end_us'] is not None and config['end_us'] <= config['start_us']:
        raise ValueError('--end 必须晚于 --start')
    if config['cve_policy'] == 'reviewed':
        import csv
        with Path(config['cve_review']).open(encoding='utf-8-sig', newline='') as stream:
            if not any(r.get('enabled', '').lower() == 'true' for r in csv.DictReader(stream)):
                raise ValueError('人工审核表全为 false；不会自动替你批准。请填写审核表，或明确使用 --cve-policy declared-candidate 候选建模。')
    return config


def stage_b(args: argparse.Namespace) -> int:
    """目标：准备一次基础输入、审计并配对建图；输入 Namespace；输出退出码 int。"""
    a_report, config = require_stage_a(args.a_report, args.output), b_config(args)
    with experiment_run('B', args.output) as directory:
        save_json(directory / 'experiment_design.json', {'config': config, 'a_report': str(a_report),
                  'contrast': '相同主机/Audit/认证/配置输入，唯一条件增量为vulExists',
                  'cve_policy': config['cve_policy'], 'official_core_modified': False,
                  'note': '本阶段验证正确性；计时仅作运行记录，不替代阶段D性能复验。'})
        print('B 1/5：提取网络与快照基础事实', flush=True)
        base_config = {**config, 'include_audit': False, 'observed_file_access': False,
                       'cve_mode': 'none', 'declared_app_services': True}
        database = build(Path(config['raw']), directory / 'prepared', base_config)
        save_json(database.parent / 'preparation_config.json', {**config, 'include_audit': True,
                  'observed_file_access': True, 'declared_app_services': True, 'cve_stored_as_separate_overlay': True})
        print('B 2/5：关联Audit、认证与账户，评估本地CVE', flush=True)
        host_coverage, overlay = extend_host_input(Path(config['raw']), database, config, directory)
        with (directory / 'cve_overlay.jsonl').open('w', encoding='utf-8') as stream:
            for fact in overlay:
                stream.write(json.dumps({'predicate': fact.predicate, 'arguments': fact.arguments,
                                         'timestamp_us': fact.timestamp_us, 'evidence': fact.evidence}, ensure_ascii=False) + '\n')
        print('B 3/5：检查全部输出事实的证据与所有网络输入', flush=True)
        ingestion = verify_host_ingestion(database, config, directory)
        quality = verify_host_facts(database, host_coverage, directory)
        provenance = check_fact_provenance(database, config, directory / 'input_provenance')
        coverage = audit_input_coverage(Path(config['raw']), database, base_config, directory / 'network_audit')
        if not ingestion['passed'] or not quality['passed'] or not provenance['passed'] or not coverage['passed']:
            save_json(directory / 'summary.json', {'status': 'failed', 'host_ingestion': ingestion['passed'], 'host_fact_checks': quality['passed'],
                      'input_provenance': provenance['passed'], 'network_audit': coverage['passed']})
            return 2
        checksum = digest(database)
        print('B 4/5：无CVE条件的真实阶段更新与冷启动核对', flush=True)
        no_cve = replay_condition(database, [], directory / 'replay/no_cve', config)
        comparison, candidate = None, None
        if config['cve_policy'] != 'none' and overlay:
            print('B 5/5：CVE候选条件，只加入漏洞增量', flush=True)
            candidate = replay_condition(database, overlay, directory / 'replay/cve_candidate', config)
            comparison = compare_conditions(directory / 'replay/no_cve', directory / 'replay/cve_candidate', overlay,
                                            directory / 'comparison', config, database)
        else:
            print('B 5/5：未选择CVE条件或缺少合格候选，保留缺口报告。', flush=True)
        checks = {'host_ingestion': ingestion['passed'], 'host_facts': quality['passed'], 'input_provenance': provenance['passed'],
                  'network_coverage': coverage['passed'], 'no_cve_replay': no_cve['status'] == 'passed',
                  'shared_database_unchanged': checksum == digest(database)}
        if candidate:
            checks.update(candidate_replay=candidate['status'] == 'passed', paired_inputs=comparison['paired_inputs_valid'], monotone_facts=comparison['monotone_known_facts'])
        goals = {'file_access_evidence_available': host_coverage['facts_without_cve'].get('filesWithAccess', 0) > 0,
                 'cve_comparison_available': candidate is not None,
                 'all_selected_host_logs_read': not host_coverage['truncated']}
        status = 'failed' if not all(checks.values()) else ('passed' if all(goals.values()) else 'completed_with_missing_evidence')
        save_json(directory / 'summary.json', {'status': status, 'checks': checks, 'coverage_goals': goals,
                  'no_cve': no_cve, 'cve_candidate': candidate, 'comparison': comparison,
                  'missing_illegalLogIn_is_not_fabricated': True,
                  'scope': 'A/B实现与所选范围验证；声明版本候选不是漏洞确证；缺失/截断时不声称全部特征完成。'})
        return 2 if status == 'failed' else (3 if status == 'completed_with_missing_evidence' else 0)


def main() -> int:
    """目标：选择A或B；输入终端参数；输出退出码 int，实验只在入口调用后运行。"""
    args = arguments()
    os.environ.setdefault('PYTHONUNBUFFERED', '1')
    os.environ.setdefault('MPLCONFIGDIR', str(result_root(args.output) / '.cache/matplotlib'))
    return stage_a(args) if args.stage == 'A' else stage_b(args)


if __name__ == '__main__':
    raise SystemExit(main())
