"""最小复现：只读官方引擎/规则，固定基础输入，比较No-CVE和CVE-associated。

静态快照作为F0是显式的离线回顾性假设；不声称快照在所有日志时刻已可见。
每个条件先增量更新，再对同一累计输入独立冷启动，比较事实、推导和语义图。
"""
from __future__ import annotations

import json
import sqlite3
import sys
from collections import Counter
from pathlib import Path
from time import perf_counter

from tqdm import tqdm

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT) not in sys.path:
    sys.path.insert(0,str(PROJECT))
from data_preprocessing.common import sha256, stable_hash, write_csv, write_json


from data_preprocessing.legacy_prepare import prepare_base


def frozen_input(database: Path, cve_file: Path) -> tuple[list, list, dict]:
    """目标：一次读取基础及漏洞输入且去重编码；输入两个Path；输出基础list、漏洞list、反向映射dict。"""
    from data_preprocessing.common import atom
    mapping = json.loads((database.parent / 'atom_mapping.json').read_text())
    with sqlite3.connect(database.resolve().as_uri() + '?mode=ro', uri=True) as db:
        base = [(text, (predicate, tuple(json.loads(args))), ts, json.loads(evidence))
                for text, predicate, args, ts, evidence in db.execute('SELECT literal,predicate,args,ts,evidence FROM facts ORDER BY ts,literal')]
    cves = []
    with cve_file.open(encoding='utf-8') as stream:
        for line in stream:
            fact = json.loads(line)
            if fact['predicate'] != 'vulExists' or len(fact['arguments']) != 5 or not fact['evidence']:
                raise ValueError('漏洞文件缺少五参数或证据')
            value = ('vulExists', tuple(atom(a, mapping) for a in fact['arguments']))
            cves.append(value)
    return base, sorted(set(cves)), mapping


def batches(base: list, windows: int) -> tuple[list, list[list], list[dict]]:
    """目标：静态快照放F0，动态事实按等长真实时间分窗；输入记录list、窗口数int；输出F0、批次、边界。"""
    static, dynamic = [], []
    for _, fact, timestamp, evidence in base:
        is_static = (fact[0] == 'attackerLocated' or (evidence.get('confidence') == 'snapshot_configuration'
                     and evidence.get('configuration_time_policy','initial')=='initial'))
        (static if is_static else dynamic).append((timestamp, fact))
    if not dynamic:
        # 配置模式可全部是静态输入；保持空更新，明确报告缺少跨窗口证据。
        boundaries=[{'window':i+1,'begin_utc':None,'end_utc_exclusive':None,'new_input_facts':0} for i in range(windows)]
        return sorted({f for _,f in static}),[[] for _ in range(windows)],boundaries
    origin, maximum = min(t for t,_ in dynamic), max(t for t,_ in dynamic)
    width = max(1, (maximum - origin + windows) // windows)
    groups = [[] for _ in range(windows)]
    for timestamp, fact in sorted(dynamic, key=lambda row:(row[0], row[1])):
        groups[min(windows-1, (timestamp-origin)//width)].append(fact)
    from ait.facts import utc
    boundaries = [{'window':i+1, 'begin_utc':utc(origin+i*width),
                   'end_utc_exclusive':utc(origin+(i+1)*width), 'new_input_facts':len(group)}
                  for i,group in enumerate(groups)]
    return sorted({f for _,f in static}), groups, boundaries


def engine_snapshot(engine, viewer, traces: set) -> dict:
    """目标：比较内容而非节点编号；输入官方引擎/图/set；输出可重复的语义dict。"""
    from tw_common import canonical_graph
    return {'known_facts':sorted(engine.id2prop.values()), 'derivations':sorted(traces),
            'graph':canonical_graph(viewer.graph)}


def cross_window_examples(previous: set, current: set, before_known: set,
                          origins: dict[str, set[str]], required: set[str]) -> list[dict]:
    """目标：寻找真实新结论且前提依赖早晚窗口的推导；输入推导集/既知集/来源集合；输出例子list[dict]。"""
    from tw_common import literal
    known_before = {literal(fact) for fact in before_known}
    # 固定点传播来源，保留跨多条规则的间接依赖，不靠图片或节点数判断。
    changed = True
    while changed:
        changed = False
        for premises, rule, conclusions in sorted(current):
            provenance = set().union(*(origins.get(p, set()) for p in premises))
            for conclusion in conclusions:
                old = origins.setdefault(conclusion, set())
                if not provenance <= old:
                    old.update(provenance)
                    changed = True
    examples = []
    for premises, rule, conclusions in sorted(current - previous):
        provenance = set().union(*(origins.get(p, set()) for p in premises))
        if required <= provenance and any(c not in known_before for c in conclusions):
            examples.append({'premises':premises, 'rule':rule, 'conclusions':conclusions,
                             'origin_windows':sorted(provenance)})
    return examples[:10]


def run_condition(name: str, f0: list, groups: list[list], rules: Path,
                  output: Path, render_limit: int, save: bool = True) -> dict:
    """目标：同状态增量并与独立冷启动逐窗对照；输入名称/F0/批次/规则/目录/int/bool；输出检查dict。"""
    from threat_weaver import analyze, graph
    from ait.engine import full_rebuild, export_graph
    from tw_common import trace_key, literal
    engine, viewer, seen = analyze.LogicalAGAnalyzer(yaml_path=str(rules)), graph.MulVALGraph(), set()
    prefix, origins = [], {}
    def update(fact, origin: str) -> None:
        """目标：提交真实事实并收集官方推导；输入fact tuple、来源str；输出None。"""
        prefix.append(fact)
        origins.setdefault(literal(fact), set()).add(origin)
        for trace in engine.update(*fact):
            key = trace_key(trace)
            if key not in seen:
                seen.add(key)
                viewer.insert(trace)
    for fact in tqdm(f0, desc=name+' F0', unit='fact', file=sys.stdout): update(fact, 'F0')
    cross_window_examples(set(), seen, set(), origins, set())
    metrics, examples, hashes, failures = [], [], [], []
    for index, group in enumerate(groups, 1):
        before, before_known = set(seen), set(engine.id2prop.values())
        began = perf_counter()
        for fact in tqdm(group, desc=f'{name} W{index}', unit='fact', file=sys.stdout): update(fact, f'W{index}')
        elapsed = perf_counter() - began
        snapshot = engine_snapshot(engine, viewer, seen)
        cold, cold_view, cold_traces, cold_seconds, cold_graph_seconds = full_rebuild(prefix, rules)
        cold_snapshot = engine_snapshot(cold, cold_view, cold_traces)
        checks = {'known_facts':snapshot['known_facts'] == cold_snapshot['known_facts'],
                  'derived_facts':set(engine.id2prop.values()) - set(prefix) == set(cold.id2prop.values()) - set(prefix),
                  'derivations':snapshot['derivations'] == cold_snapshot['derivations'],
                  'semantic_graph':snapshot['graph'] == cold_snapshot['graph']}
        required = {'W1', f'W{index}'} if index > 1 else set()
        new_examples = cross_window_examples(before, seen, before_known, origins, required) if index > 1 else []
        if index == 1: cross_window_examples(before, seen, before_known, origins, set())
        examples.extend(new_examples)
        known, primitive = set(engine.id2prop.values()), set(prefix)
        derived_counts = Counter(p for p,_ in known - primitive)
        metrics.append({'condition':name, 'window':index, 'new_inputs':len(group), 'cumulative_inputs':len(prefix),
                        'derived_facts':len(known-primitive), 'nodes':len(viewer.graph), 'edges':viewer.graph.number_of_edges(),
                        'incremental_seconds':elapsed, 'cold_seconds':cold_seconds+cold_graph_seconds,
                        'equivalent':all(checks.values()), 'cross_window_examples':len(new_examples),
                        **{p:derived_counts[p] for p in ('netAccess','execCode','accessFile','dos','maliciousInput')}})
        hashes.append(stable_hash(snapshot))
        if not all(checks.values()):
            failures.append({'window':index, 'checks':checks, 'incremental':snapshot, 'full':cold_snapshot})
        if save:
            write_csv(output / 'window_metrics.csv', metrics, list(metrics[0]))
        print(f'{name} W{index}/{len(groups)}：已完成；输入{len(prefix)}，图{len(viewer.graph)}/{viewer.graph.number_of_edges()}，语义一致={all(checks.values())}', flush=True)
    known = set(engine.id2prop.values())
    primitive = set(prefix)
    if save:
        export_graph(viewer, engine, primitive, output / 'graph', render_limit, save_known=False)
        write_json(output / 'checks.json', {'all_windows_equivalent':not failures, 'window_semantic_sha256':hashes,
                   'differences':failures, 'cross_window_examples':examples[:10],
                   'timing_note':'单次正确性运行计时，不是论文性能复现或公平速度比'})
    return {'equivalent':not failures, 'hashes':hashes, 'cross_window':bool(examples), 'known':known,
            'inputs':primitive, 'metrics':metrics}


def reproduce(raw: Path, tw_root: Path, cve_dir: Path, output: Path, args) -> dict:
    """目标：执行计划的输入审计/两条件/增量/重复性四项验收；输入Path及Namespace；输出四条件判定dict。"""
    from baseline.common import check_environment
    from tw_common import literal
    environment = check_environment()
    source_hashes = {str(p.relative_to(tw_root)):sha256(p) for folder in ('ait','baseline') for p in sorted((tw_root/folder).glob('*.py'))}
    write_json(output / 'environment.json', {**environment, 'source_commit':None, 'commit_note':'本地安装包未提供可确认提交号',
               'adapter_sha256':source_hashes, 'configuration':vars(args), 'official_code_modified':False})
    if getattr(args,'prepared',None):
        from data_preprocessing.verify import verify
        from data_preprocessing.allocation import vulnerability_files
        prepared=Path(args.prepared)
        verified=verify(prepared,tw_root.parent)
        config=json.loads((prepared/'preparation_config.json').read_text())
        if args.attacker_host!=config['attacker_host']:
            raise ValueError('攻击起点与公共冻结输入不同，请重新prepare或使用相同--attacker-host')
        if args.hosts and set(args.hosts)!=set(config['hosts']) or args.start or args.end:
            raise ValueError('主机和时间范围已由公共输入冻结；请在prepare阶段设置，不在建图时静默改变')
        database=prepared/'evidence.sqlite'
        cve_file=vulnerability_files(prepared,tw_root.parent)['facts']
        input_checks={'shared_prepared_verified':verified['passed']}
        write_json(output/'input_checks.json',{'checks':input_checks,'prepared':str(prepared),
                   'database_sha256':sha256(database),'preparation_config':config,
                   'vulnerability_file':str(cve_file),'vulnerability_sha256':sha256(cve_file)})
    else:
        database, input_checks = prepare_base(raw, output, args.attacker_host, args.start, args.end, args.hosts)
        cve_file=cve_dir/'vulnerability_facts.jsonl'
    if not all(input_checks.values()):
        return {'status':'failed_input_checks', 'conditions':{'input_trustworthy':False}, 'checks':input_checks}
    base, cves, mapping = frozen_input(database, cve_file)
    database_hash = sha256(database)
    all_host_names = {p.parent.name for p in (raw / 'logs/gather').glob('*/facts.json')}
    chosen_hosts = set(args.hosts) if args.hosts else all_host_names
    cves = [f for f in cves if mapping.get(f[1][0], f[1][0]) in chosen_hosts]
    snapshot_cves=bool(getattr(args,'prepared',None)) and config['configuration_time']=='snapshot'
    if snapshot_cves:
        from data_preprocessing.common import atom,iso_us,read_jsonl
        timeline=[]
        for row in read_jsonl(cve_file):
            fact=('vulExists',tuple(atom(str(a),mapping) for a in row['arguments']))
            if fact not in cves:
                continue
            ts=iso_us(row['snapshot'])
            if config.get('start_us') is not None:
                ts=max(ts,config['start_us'])
            timeline.append((literal(fact),fact,ts,{'confidence':'vulnerability_snapshot'}))
        treatment_f0,treatment_groups,boundaries=batches(base+timeline,args.windows)
        f0=[f for f in treatment_f0 if f[0]!='vulExists']
        groups=[[f for f in g if f[0]!='vulExists'] for g in treatment_groups]
    else:
        f0, groups, boundaries = batches(base, args.windows)
        treatment_f0,treatment_groups=sorted(set(f0)|set(cves)),groups
    output.mkdir(parents=True, exist_ok=True)
    write_csv(output / 'windows.csv', boundaries, list(boundaries[0]))
    write_json(output / 'atom_mapping.json', mapping)
    input_dir = output / 'facts'
    input_dir.mkdir()
    for name, values in [('F0.P',f0), *[(f'W{i}.P',g) for i,g in enumerate(groups,1)]]:
        (input_dir/name).write_text('\n'.join(literal(f)+'.' for f in values)+'\n', encoding='utf-8')
    rules = tw_root / 'rules/interaction.yaml'
    results = {}
    repeat_checks = {}
    for name, static, dynamic in [('No-CVE',f0,groups), ('CVE-associated',treatment_f0,treatment_groups)]:
        first = run_condition(name, static, dynamic, rules, output/name, args.render_max_nodes)
        repeated = []
        for repeat in range(2, args.repeats+1):
            print(f'{name}：第{repeat}/{args.repeats}次重复，仅保留摘要', flush=True)
            again = run_condition(name, static, dynamic, rules, output/name, 0, save=False)
            repeated.append(again['equivalent'] and again['hashes'] == first['hashes'])
        results[name] = first
        repeat_checks[name] = bool(repeated) and all(repeated)
    left, right = results['No-CVE'], results['CVE-associated']
    only_vul = right['inputs']-left['inputs'] == set(cves) and not left['inputs']-right['inputs']
    write_json(output / 'condition_difference.json', {'only_vulExists_added':only_vul,
               'vulnerability_inputs':len(cves), 'new_derived_facts':sorted(right['known']-left['known']-set(cves)),
               'known_facts_monotone':left['known'] <= right['known'],
               'note':'同一基础库和相同动态窗口；自动模式名为CVE-associated，不能冒充人工Reviewed-CVE'})
    write_json(output / 'repeatability.json', repeat_checks)
    conditions = {'C1_input_traceable':all(input_checks.values()) and only_vul and bool(cves),
                  'C2_official_implementation_fixed':sha256(rules) == environment['rules_sha256'],
                  'C3_graph_equivalent_with_cross_window':all(r['equivalent'] for r in results.values()) and right['cross_window'],
                  'C4_reproducible':all(repeat_checks.values()) and sha256(database) == database_hash}
    return {'status':'passed_with_declared_scope' if all(conditions.values()) else 'completed_with_missing_evidence',
            'conditions':conditions, 'shared_database_sha256':database_hash,
            'shared_preprocessing':bool(getattr(args,'prepared',None)),
            'coverage':{'nonempty_vulnerability_condition':bool(cves),'cross_window_derivation':right['cross_window']},
            'cve_facts_used':len(cves), 'review_mode':'manual_only' if args.manual_only else 'automatic_assumptions',
            'limitations':['Ubuntu18.04 OVAL不能覆盖其他发行版', '未知OVAL条件和不支持的漏洞语义不强行生成',
                           '未做真实漏洞利用确证', '无Host-Centric/PMM/APD/ASI或论文性能复现'],
            'all_selected_fact_types_need_not_be_nonempty':True}
