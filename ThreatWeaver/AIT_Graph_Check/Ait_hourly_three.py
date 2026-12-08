"""固定1小时的小规模增量图：3/4/5台主机各一组，每组一个攻击起点。

用户启动后筛选真实主机子集，保存全部小时的累计GraphML，再展示三个有增量的小时。
默认每张完整小时图最多30节点，不裁图、不补造通信/CVE、不改变事件时间。
重新选择的attackerLocated是显式场景假设，不是检测到该主机被攻陷。
"""
from __future__ import annotations

import argparse
from collections import defaultdict
from itertools import combinations
import json
from pathlib import Path
import sqlite3
import sys


PROJECT = Path('/home/hongyi/桌面/Incremental_AttackGraph_Hypergame')
HOUR_US = 3_600_000_000
SOURCES = ['Ait_hourly_three.py', 'Ait_graph_check.py', 'graph_view.py',
           'test_hourly_three.py', 'README_hourly_three.txt']


def install(project: Path, update: bool) -> None:
    """目标：仅写入本实验源码；输入项目Path、更新bool；输出None，不生成或复制实验结果。"""
    target, origin = project / 'ThreatWeaver/AIT_Graph_Check', Path(__file__).resolve().parent
    if not (project / 'ThreatWeaver/ait/facts.py').is_file():
        raise FileNotFoundError(f'项目路径不正确：{project}')
    content = {name: (origin/name).read_bytes() for name in SOURCES}
    conflicts = [str(target/name) for name,data in content.items()
                 if (target/name).exists() and (target/name).read_bytes() != data]
    if conflicts and not update:
        raise FileExistsError('已有不同源码；需显式加--update-code：\n'+'\n'.join(conflicts))
    target.mkdir(parents=True, exist_ok=True)
    for name,data in content.items():
        if not (target/name).exists() or (target/name).read_bytes() != data:
            (target/name).write_bytes(data)
    print(f'仅更新源码：{target}；未运行实验，未搬运结果。', flush=True)


def load_all(source: Path, tw_root: Path) -> tuple[list[dict], dict, list[str]]:
    """目标：一次读取既有资产/事实/CVE；输入两个Path；输出记录list、编码映射dict、资产主机list。"""
    from Ait_graph_check import load_selected
    prepared = source / 'experiment/prepared'
    mapping = json.loads((prepared/'atom_mapping.json').read_text(encoding='utf-8'))
    uri = (prepared/'evidence.sqlite').resolve().as_uri()+'?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        seeds = [json.loads(a)[0] for a, in db.execute("SELECT args FROM facts WHERE predicate='attackerLocated'")]
    if len(seeds) != 1:
        raise ValueError('源冻结库需有一个原始攻击起点以核对输入。')
    old_seed = mapping.get(seeds[0], seeds[0])
    assets = sorted(p.parent.name for p in (tw_root/'data/ait/raw/logs/gather').glob('*/facts.json'))
    if old_seed not in assets:
        raise ValueError('源攻击起点不是已有AIT资产。')
    ordered = [old_seed, *[h for h in assets if h != old_seed]]
    records, mapping, _coverage = load_selected(source, tw_root, ordered)
    return records, mapping, assets


def hour_range(records: list[dict]) -> tuple[int, int]:
    """目标：固定UTC整点1小时的完整范围；输入记录list；输出[start,end)微秒int二元组。"""
    times = [r['timestamp_us'] for r in records if not r['initial']]
    if not times:
        raise ValueError('没有动态输入，无法生成小时序列。')
    return min(times)//HOUR_US*HOUR_US, (max(times)//HOUR_US+1)*HOUR_US


def hour_groups(records: list[dict], start: int, end: int) -> tuple[list[dict], list[list[dict]]]:
    """目标：按固定整点窗口归组且不遗漏空小时；输入list、两个微秒int；输出初始list和逐小时list。"""
    if end <= start or start % HOUR_US or (end-start) % HOUR_US:
        raise ValueError('小时范围必须是正的UTC整点区间。')
    initial, groups = [], [[] for _ in range((end-start)//HOUR_US)]
    for row in sorted(records, key=lambda r: (r['timestamp_us'] or 0, r['fact'])):
        if row['initial']:
            initial.append(row)
        else:
            if not start <= row['timestamp_us'] < end:
                raise ValueError('动态事实落在小时范围外。')
            groups[(row['timestamp_us']-start)//HOUR_US].append(row)
    return initial, groups


def scenario_records(all_records: list[dict], mapping: dict, hosts: tuple[str, ...]) -> list[dict]:
    """目标：保留指定主机事实及全部已有CVE，并重设一个起点；输入list/dict/主机tuple；输出记录list。"""
    from ait.facts import atom
    from Ait_graph_check import literal
    encoded = {atom(h, mapping) for h in hosts}
    chosen = []
    for row in all_records:
        pred, args = row['fact']
        if pred == 'attackerLocated':
            continue
        positions = (0,1) if pred == 'hacl' else (0,)
        if all(args[i] in encoded for i in positions):
            chosen.append(row)
    seed = ('attackerLocated', (atom(hosts[0], mapping),))
    chosen.append({'fact': seed, 'initial': True, 'timestamp_us': None,
                   'source': {'kind': 'explicit_scenario_assumption'},
                   'evidence': {'confidence': 'explicit_experiment_hypothesis',
                                'reason': '用户授权重新选择单个攻击起点，用于小规模逐小时增量展示',
                                'not_evidence_of_real_compromise': True, 'literal': literal(seed)}})
    return sorted(chosen, key=lambda r: r['fact'])


def candidates(records: list[dict], mapping: dict, assets: list[str], count: int,
               limit: int, beam_width: int = 8) -> list[tuple[str, ...]]:
    """目标：按真实通信小时分散程度提出小主机组；输入数据/映射/资产/规模/预算；输出有序主机tuple列表。"""
    pairs, adjacent = defaultdict(set), defaultdict(set)
    service_hosts = set()
    for row in records:
        pred,args = row['fact']
        if pred == 'hostServiceInfo':
            service_hosts.add(mapping.get(args[0], args[0]))
        if pred != 'hacl' or row['initial']:
            continue
        src,dst = (mapping.get(v,v) for v in args[:2])
        if src in assets and dst in assets and src != dst:
            pairs[src,dst].add(row['timestamp_us']//HOUR_US)
            adjacent[src].add(dst)
            adjacent[dst].add(src)

    def score(hosts: tuple[str, ...]) -> tuple:
        """目标：优先覆盖多个真实小时且包含服务；输入主机tuple；输出可排序tuple。"""
        seed, scope = hosts[0], set(hosts)
        direct = set().union(*(v for (a,b),v in pairs.items() if a == seed and b in scope))
        internal = set().union(*(v for (a,b),v in pairs.items() if a in scope and b in scope))
        direct_targets = {b for a,b in pairs if a == seed and b in scope}
        return (min(len(direct),3), len(direct_targets), len(internal), len(direct),
                len((scope-{seed}) & service_hosts), -sum(len(v) for (a,b),v in pairs.items() if a in scope and b in scope))

    pools = {}
    for seed in assets:
        beam = [(seed,)]
        for _ in range(count-1):
            expanded = set()
            for group in beam:
                neighbors = set().union(*(adjacent[h] for h in group))-set(group)
                for host in neighbors:
                    expanded.add((seed,*sorted((*group[1:],host))))
            beam = sorted(expanded, key=lambda g: (score(g),g), reverse=True)[:beam_width]
            if not beam:
                break
        valid = [g for g in beam if len(g) == count and score(g)[2] >= 3]
        if valid:
            pools[seed] = valid
    # 各起点轮流提取候选，避免预算全被同一个高频主机占据。
    order = sorted(pools, key=lambda s: (score(pools[s][0]),s), reverse=True)
    proposed = []
    for rank in range(beam_width):
        for seed in order:
            if rank < len(pools[seed]):
                proposed.append(pools[seed][rank])
                if len(proposed) >= limit:
                    return proposed
    return proposed


def simulate(records: list[dict], mapping: dict, hosts: tuple[str, ...], rules: Path,
             start: int, end: int, max_nodes: int) -> tuple[dict | None, dict]:
    """目标：在内存中真实逐小时累积推理；输入数据/主机/规则/时间/上限；输出试验状态或None、诊断dict。"""
    from threat_weaver import analyze, graph
    from tw_common import trace_key
    from graph_view import stable_graph, graph_delta
    from Ait_graph_check import graph_hosts, engine_state
    initial, groups = hour_groups(records, start, end)
    engine, viewer, seen, prefix = analyze.LogicalAGAnalyzer(yaml_path=str(rules)), graph.MulVALGraph(), set(), set()

    def update(row: dict) -> None:
        """目标：提交真实输入并收集唯一推导；输入dict；输出None，保留同一个引擎状态。"""
        prefix.add(row['fact'])
        for trace in engine.update(*row['fact']):
            key = trace_key(trace)
            if key not in seen:
                seen.add(key)
                viewer.insert(trace)

    for row in initial:
        update(row)
    current, previous, snapshots = stable_graph(viewer.graph), None, []
    for index, group in enumerate(groups,1):
        before = len(seen)
        for row in group:
            update(row)
        if len(seen) != before:
            current = stable_graph(viewer.graph)
        if len(current) > max_nodes:
            return None, {'reason': 'whole_hourly_graph_exceeds_node_limit', 'hour': index,
                          'nodes': len(current), 'max_nodes': max_nodes}
        delta = graph_delta(previous,current)
        if delta['removed_nodes'] or delta['removed_edges']:
            raise ValueError('小时图出现异常删除，不能当作累积更新。')
        snapshots.append({'hour': index, 'begin_us': start+(index-1)*HOUR_US,
                          'end_us_exclusive': start+index*HOUR_US, 'new_input_facts': len(group),
                          'cumulative_inputs': len(prefix), 'graph': current,
                          'new_nodes': len(delta['new_nodes']), 'new_edges': len(delta['new_edges']),
                          'changed_nodes': len(delta['changed_nodes']),
                          'visible_hosts': graph_hosts(current,list(hosts),mapping)})
        previous = current
    state = engine_state(engine,current,seen)
    return {'records': records, 'hosts': hosts, 'snapshots': snapshots, 'state': state,
            'all_inputs_used': prefix == {r['fact'] for r in records}}, {'reason': 'simulated'}


def choose_three(snapshots: list[dict], host_count: int, max_nodes: int) -> tuple[list[dict], tuple] | None:
    """目标：选择三张完整且逐步增长的小图；输入小时list/主机数int/上限int；输出三张快照及得分或None。"""
    from graph_view import graph_delta
    if any(len(s['graph']) > max_nodes for s in snapshots):
        return None
    eligible = [s for s in snapshots if 0 < len(s['graph']) <= max_nodes
                and (s['new_nodes'] or s['new_edges'] or s['changed_nodes'])]
    best = None
    for triple in combinations(eligible,3):
        if len(triple[-1]['visible_hosts']) != host_count:
            continue
        left = graph_delta(triple[0]['graph'],triple[1]['graph'])
        right = graph_delta(triple[1]['graph'],triple[2]['graph'])
        if not (left['new_nodes'] or left['new_edges']) or not (right['new_nodes'] or right['new_edges']):
            continue
        if any(d['removed_nodes'] or d['removed_edges'] for d in (left,right)):
            continue
        vulnerability_nodes = sum(d['fact'].startswith('vulExists(') for _,d in triple[-1]['graph'].nodes(data=True))
        additions = len(left['new_nodes']),len(right['new_nodes'])
        rank = (bool(vulnerability_nodes), min(additions), -abs(additions[0]-additions[1]),
                -abs(len(triple[-1]['graph'])-24), -(triple[-1]['hour']-triple[0]['hour']))
        if best is None or rank > best[1]:
            best = list(triple),rank
    return best


def select_case(all_records: list[dict], mapping: dict, assets: list[str], count: int,
                rules: Path, start: int, end: int, max_nodes: int, budget: int) -> tuple[dict | None, list[dict]]:
    """目标：为一种主机规模选择合格场景；输入共享数据和约束；输出场景或None、候选诊断list。"""
    from tqdm import tqdm
    proposed = candidates(all_records,mapping,assets,count,budget)
    best, best_rank, attempts = None,None,[]
    with tqdm(total=len(proposed), desc=f'筛选{count}台主机', unit='case', file=sys.stdout,
              dynamic_ncols=True) as bar:
        for hosts in proposed:
            rows = scenario_records(all_records,mapping,hosts)
            trial, diagnostic = simulate(rows,mapping,hosts,rules,start,end,max_nodes)
            entry = {'hosts': hosts, **diagnostic}
            if trial is not None:
                selected = choose_three(trial['snapshots'],count,max_nodes)
                entry['changing_hours'] = [s['hour'] for s in trial['snapshots']
                                           if s['new_nodes'] or s['new_edges'] or s['changed_nodes']]
                if selected is not None:
                    triple,rank = selected
                    entry.update(reason='qualified', selected_hours=[s['hour'] for s in triple])
                    trial['selected'] = triple
                    if best is None or rank > best_rank:
                        best,best_rank = trial,rank
                else:
                    entry['reason'] = 'fewer_than_three_qualifying_growth_hours_or_hosts_not_visible'
            attempts.append(entry)
            bar.update()
            if best_rank is not None and best_rank[0]:
                # 已找到有漏洞推导且满足全部约束的场景，无须继续枚举全部候选。
                break
    return best,attempts


def export_case(trial: dict, mapping: dict, output: Path, dot: str, direction: str,
                rules: Path, max_nodes: int) -> dict:
    """目标：先写全小时GraphML再写三张对比PNG；输入场景/映射/路径/样式/规则/上限；输出验收dict。"""
    import csv
    import networkx as nx
    from tqdm import tqdm
    from graph_view import graph_delta,mark_changes,dot_source,call_dot,write_yed,export_snapshot,display_fact
    from Ait_graph_check import full_reference,write_json,literal,utc,verify_structure
    output.mkdir()
    records,hosts,snapshots = trial['records'],trial['hosts'],trial['snapshots']
    reference = full_reference(records,rules)
    checks = {'all_inputs_used': trial['all_inputs_used'],
              'final_known_matches_full': trial['state']['known'] == reference['known'],
              'final_traces_match_full': trial['state']['traces'] == reference['traces'],
              'final_graph_matches_full': trial['state']['graph'] == reference['graph'],
              'all_hourly_graphs_within_limit': all(len(s['graph']) <= max_nodes for s in snapshots)}
    final_graph = snapshots[-1]['graph']
    checks.update(verify_structure(final_graph,trial['state']['traces'],{literal(r['fact']) for r in records}))
    if not all(checks.values()):
        raise ValueError(f'所选场景验收失败：{checks}')
    display_ids = {node: str(i) for i,node in enumerate(sorted(final_graph),1)}
    for snapshot in snapshots:
        for node in snapshot['graph']:
            snapshot['graph'].nodes[node]['display_id'] = display_ids[node]
    # 同组所有小时采用共同布局，只导出该小时实际存在的节点和边。
    final_view = mark_changes(final_graph,graph_delta(None,final_graph),mapping)
    plain = call_dot(dot,dot_source(final_view,'',direction),'plain').decode()
    hourly = output/'hourly_graphml'
    hourly.mkdir()
    previous,metrics = None,[]
    for snapshot in tqdm(snapshots,desc=f'{len(hosts)}台：保存小时GraphML',unit='hour',
                         file=sys.stdout,dynamic_ncols=True):
        graph = snapshot['graph']
        delta = graph_delta(previous,graph)
        view = mark_changes(graph,delta,mapping)
        path = hourly/f'hour_{snapshot["hour"]:04d}.graphml'
        write_yed(view,plain,path,'')
        recovered = nx.read_graphml(path)
        if {(n,d['fact'],d['dtype'],d['change']) for n,d in recovered.nodes(data=True)} != {
                (n,d['fact'],d['dtype'],d['change']) for n,d in view.nodes(data=True)} or set(recovered.edges()) != set(view.edges()):
            raise ValueError(f'小时GraphML读回不一致：{path}')
        metrics.append({'hour': snapshot['hour'], 'begin_utc': utc(snapshot['begin_us']),
                        'end_utc_exclusive': utc(snapshot['end_us_exclusive']), 'duration_seconds': 3600,
                        'new_input_facts': snapshot['new_input_facts'],
                        'cumulative_inputs': snapshot['cumulative_inputs'], 'nodes': len(graph),
                        'edges': graph.number_of_edges(), 'new_nodes': snapshot['new_nodes'],
                        'new_edges': snapshot['new_edges'], 'changed_nodes': snapshot['changed_nodes']})
        previous = graph
    with (output/'hourly_metrics.csv').open('w',encoding='utf-8-sig',newline='') as stream:
        writer = csv.DictWriter(stream,fieldnames=list(metrics[0]))
        writer.writeheader()
        writer.writerows(metrics)
    selected_root = output/'selected_3_windows'
    selected_root.mkdir()
    previous,selected_info = None,[]
    for index,snapshot in enumerate(trial['selected'],1):
        graph = snapshot['graph']
        delta = graph_delta(previous,graph)
        if (len(graph)>max_nodes or delta['removed_nodes'] or delta['removed_edges']
                or (previous is not None and not (delta['new_nodes'] or delta['new_edges']))):
            raise ValueError('PNG完整图超过上限或相对上一张没有实际更新。')
        path = selected_root/f'p{index}_hour_{snapshot["hour"]:04d}'
        path.mkdir()
        export_snapshot(graph,delta,mapping,path,dot,'',direction)
        comparison = {'panel': index, 'source_hour': snapshot['hour'],
                      'begin_utc': utc(snapshot['begin_us']), 'end_utc_exclusive': utc(snapshot['end_us_exclusive']),
                      'compared_to_hour': selected_info[-1]['source_hour'] if selected_info else None,
                      'nodes': len(graph), 'edges': graph.number_of_edges(),
                      'delta': delta, 'complete_cumulative_graph_not_cropped': True,
                      'visible_hosts': snapshot['visible_hosts']}
        write_json(path/'comparison.json',comparison)
        selected_info.append(comparison)
        previous = graph
    checks['three_complete_PNGs_with_strict_incremental_growth'] = len(selected_info)==3
    checks['all_hourly_graphml_written_and_roundtrip_equal'] = len(metrics)==len(snapshots)
    with (output/'input_facts.jsonl').open('w',encoding='utf-8') as stream:
        for row in records:
            stream.write(json.dumps({**row,'literal':literal(row['fact']),
                                     'display_fact':display_fact(literal(row['fact']),mapping)},ensure_ascii=False)+'\n')
    summary = {'status':'passed_with_declared_scope', 'hosts':hosts, 'attacker_host':hosts[0],
               'seed_is_explicit_scenario_assumption':True, 'input_facts':len(records),
               'vulnerability_facts':sum(r['fact'][0]=='vulExists' for r in records),
               'vulnerability_nodes_in_final_graph':sum(d['fact'].startswith('vulExists(') for _,d in final_graph.nodes(data=True)),
               'hour_count':len(snapshots), 'window_seconds':3600, 'max_nodes':max_nodes,
               'selected_hours':[s['source_hour'] for s in selected_info], 'selected':selected_info, 'checks':checks,
               'note':'小时GraphML与前一小时比较；三个展示PNG与前一张展示图比较，所选小时可不连续且不要求最后一小时。'}
    write_json(output/'summary.json',summary)
    print(f'{len(hosts)}台主机场景完成：起点{hosts[0]}；展示小时{summary["selected_hours"]}；{output}',flush=True)
    return summary


def main() -> None:
    """目标：由用户终端执行新实验；输入CLI；输出None/指定目录下全小时GraphML及三组三张PNG。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=PROJECT)
    parser.add_argument('--source-run',type=Path)
    parser.add_argument('--host-counts',type=int,nargs='+',default=[3,4,5])
    parser.add_argument('--max-nodes',type=int,default=30)
    parser.add_argument('--candidate-budget',type=int,default=40)
    parser.add_argument('--direction',choices=['TB','LR'],default='TB')
    parser.add_argument('--output',type=Path)
    parser.add_argument('--install-only',action='store_true')
    parser.add_argument('--update-code',action='store_true')
    args = parser.parse_args()
    project = args.project_root.resolve()
    if args.update_code and not args.install_only:
        parser.error('--update-code只能配合--install-only。')
    if args.install_only:
        install(project,args.update_code)
        return
    if any(n<3 or n>5 for n in args.host_counts) or len(set(args.host_counts))!=len(args.host_counts):
        parser.error('主机数只能从3、4、5中选择且不重复。')
    if args.max_nodes<4 or args.candidate_budget<1:
        parser.error('节点上限至少4，候选预算至少1。')
    sys.dont_write_bytecode = True
    tw_root = project/'ThreatWeaver'
    sys.path.insert(1,str(tw_root))
    from Ait_graph_check import find_source,RULE_SHA256,file_digest,write_json,utc
    import importlib.metadata
    import shutil
    rules = tw_root/'rules/interaction.yaml'
    if file_digest(rules)!=RULE_SHA256 or importlib.metadata.version('threat-weaver')!='1.0.0':
        raise ValueError('官方规则或引擎版本与冻结基线不同。')
    local_dot = project/'.tools/graphviz/bin/dot'
    dot = str(local_dot) if local_dot.is_file() else shutil.which('dot')
    if not dot:
        raise FileNotFoundError('找不到Graphviz dot。')
    result_root = (tw_root/'AIT_Graph_Check/results').resolve()
    output = (args.output or result_root/'window_3_update').resolve()
    if output==result_root or not output.is_relative_to(result_root):
        raise ValueError('结果必须位于AIT_Graph_Check/results下独立子目录。')
    if output.exists() and any(output.iterdir()):
        raise FileExistsError(f'结果目录非空，未覆盖或备份：{output}。可用--output指定新的空目录。')
    source = find_source(tw_root,args.source_run)
    print(f'[1/3] 只读冻结输入：{source}',flush=True)
    records,mapping,assets = load_all(source,tw_root)
    start,end = hour_range(records)
    print(f'固定UTC整点小时：{utc(start)} 至 {utc(end)}，共{(end-start)//HOUR_US}小时。',flush=True)
    output.mkdir(parents=True,exist_ok=True)
    write_json(output/'atom_mapping.json',mapping)
    reports,results = {},[]
    print('[2/3] 筛选真实主机组；只为合格场景保存全部小时GraphML和三张展示图。',flush=True)
    for count in args.host_counts:
        trial,attempts = select_case(records,mapping,assets,count,rules,start,end,args.max_nodes,args.candidate_budget)
        reports[str(count)] = attempts
        write_json(output/'selection_report.json',reports)
        if trial is None:
            results.append({'host_count':count,'status':'no_qualifying_case_within_candidate_budget'})
            print(f'{count}台主机：当前候选预算内未找到合格场景，没有伪造或裁剪图。',flush=True)
            continue
        result = export_case(trial,mapping,output/f'hosts_{count:02d}',dot,args.direction,rules,args.max_nodes)
        results.append({'host_count':count,**result})
    passed = all(r['status']=='passed_with_declared_scope' for r in results)
    write_json(output/'summary.json',{'status':'passed_with_declared_scope' if passed else 'selection_incomplete',
               'source_run':str(source),'window_seconds':3600,'begin_utc':utc(start),'end_utc_exclusive':utc(end),
               'host_counts':args.host_counts,'max_nodes':args.max_nodes,'candidate_budget_per_group':args.candidate_budget,
               'cases':results,'rules_sha256':RULE_SHA256,
               'code_sha256':{name:file_digest(Path(__file__).parent/name) for name in SOURCES},
               'scope':['固定1小时真实时间，不改变时间、不删去无变化小时；展示选择属于事后可读性筛选',
                        '每组一个重新选择的攻击起点，是显式场景假设，不是攻击检测或真实入侵证据',
                        '所选组保留全部已有匹配漏洞；未参与规则的CVE不强行画入图，未进行利用确证',
                        '每张完整小时图均受节点上限约束；三张PNG均为完整累计图，不裁剪节点或规则前提',
                        '全部小时GraphML按相邻小时着色；P2/P3分别按P1/P2着色，小时可以不连续',
                        '筛选预算内无合格场景会报告不足；不保证穷举所有主机组合，不声称论文性能复现']})
    print(f'[3/3] 完成：{output}；所有请求组均合格={passed}',flush=True)
    if not passed:
        raise SystemExit(3)


if __name__=='__main__':
    main()
