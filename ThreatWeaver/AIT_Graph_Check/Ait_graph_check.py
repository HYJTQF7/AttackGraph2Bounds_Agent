"""10台 AIT 主机的 2/4/8 窗口攻击图检查；仅在用户终端启动后生成结果。

读取已有冻结事实与匹配漏洞，不重做原始数据处理，不下载数据，不修改官方规则。
每窗保存累计图；着色只比较紧邻上一窗。相同事实的不同窗口划分有相同总输入。
默认使用离线图变化事件分窗以展示逐步增长；等时长模式需显式选择equal-time。
"""
from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import Counter
from datetime import datetime, timezone
import hashlib
import importlib.metadata
from itertools import groupby
import json
from pathlib import Path
import shutil
import sqlite3
import sys
from time import perf_counter


DEFAULT_PROJECT = Path('/home/hongyi/桌面/Incremental_AttackGraph_Hypergame')
DEFAULT_HOSTS = ['attacker_0', 'webserver', 'cloud_share', 'intranet_server',
                 'internal_share', 'vpn', 'inet-dns', 'inet-firewall',
                 'internal_employee_0', 'monitoring']
RULE_SHA256 = '5f06be0c8c731bcbdbf5796065b927947c90670bf822ed1ab3022ed51658e4d0'
SOURCE_FILES = ['Ait_graph_check.py', 'graph_view.py', 'test_graph_check.py', 'README.txt']
Fact = tuple[str, tuple[str, ...]]


def write_json(path: Path, value: object) -> None:
    """目标：保存说明/检查结果；输入 Path、JSON兼容对象；输出 None/UTF-8 JSON。"""
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def literal(fact: Fact) -> str:
    """目标：生成引擎事实文本；输入 (str,tuple[str,...])；输出不含句号的 str。"""
    return fact[0] + '(' + ','.join(fact[1]) + ')'


def digest(value: object) -> str:
    """目标：比较固定输入/语义；输入 JSON 兼容对象；输出 SHA256 str。"""
    return hashlib.sha256(json.dumps(value, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def file_digest(path: Path) -> str:
    """目标：记录源码或原始输入身份；输入 Path；输出 SHA256 str。"""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def utc(timestamp: int) -> str:
    """目标：显示微秒时间；输入 Unix 微秒 int；输出 UTC ISO str。"""
    origin = datetime(1970, 1, 1, tzinfo=timezone.utc)
    from datetime import timedelta
    return (origin + timedelta(microseconds=timestamp)).isoformat()


def install_sources(project: Path, update_code: bool = False) -> None:
    """目标：在用户终端安装/显式更新四个源码文件；输入项目 Path、bool；输出 None，不运行实验。"""
    origin = Path(__file__).resolve().parent
    target = project / 'ThreatWeaver/AIT_Graph_Check'
    if not (project / 'ThreatWeaver/ait/facts.py').is_file():
        raise FileNotFoundError(f'项目路径不正确：{project}')
    payload = {name: (origin / name).read_bytes() for name in SOURCE_FILES}
    conflicts = [str(target/name) for name, data in payload.items()
                 if (target/name).exists() and (target/name).read_bytes() != data]
    if conflicts and not update_code:
        raise FileExistsError('目标已有不同源码，未覆盖任何文件：\n' + '\n'.join(conflicts))
    target.mkdir(parents=True, exist_ok=True)
    for name, data in payload.items():
        if not (target/name).exists() or (target/name).read_bytes() != data:
            (target/name).write_bytes(data)
    print(f'新源码已写入：{target}\n本命令没有运行实验，没有创建或搬运实验结果。', flush=True)


def find_source(tw_root: Path, requested: Path | None) -> Path:
    """目标：定位原实验冻结数据；输入 Path、Path/None；输出包含 SQLite/CVE 的源目录 Path。"""
    candidates = [requested.resolve()] if requested else sorted(
        (tw_root / 'AIT_reproduce/results').glob('*'), reverse=True)
    for candidate in candidates:
        if ((candidate / 'experiment/prepared/evidence.sqlite').is_file()
                and (candidate / 'cve/vulnerability_facts.jsonl').is_file()):
            return candidate
    raise FileNotFoundError('找不到既有冻结数据；请用 --source-run 指定原 AIT_reproduce 结果目录。')


def load_selected(source: Path, tw_root: Path, hosts: list[str]) -> tuple[list[dict], dict, list[dict]]:
    """目标：读取10台主机全部适用输入；输入两个 Path、list[str]；输出记录 list、编码映射 dict、覆盖 list。"""
    from ait.facts import atom, ARITIES
    prepared = source / 'experiment/prepared'
    mapping = json.loads((prepared / 'atom_mapping.json').read_text(encoding='utf-8'))
    allowed = {atom(host, mapping) for host in hosts}
    for host in hosts:
        if not (tw_root / 'data/ait/raw/logs/gather' / host / 'facts.json').is_file():
            raise ValueError(f'不是已有AIT资产主机：{host}')
    records = {}
    uri = (prepared / 'evidence.sqlite').resolve().as_uri() + '?mode=ro'
    with sqlite3.connect(uri, uri=True) as db:
        # SQLite里每条事实已去重并保存首次出现时间；重复流不会重复产生图节点。
        for text, pred, args, timestamp, evidence in db.execute(
                'SELECT literal,predicate,args,ts,evidence FROM facts ORDER BY ts,literal'):
            values = tuple(json.loads(args))
            if pred not in ARITIES or len(values) != ARITIES[pred]:
                raise ValueError(f'不支持的源事实：{text}')
            positions = (0, 1) if pred == 'hacl' else (0,)
            if not all(values[i] in allowed for i in positions):
                continue
            fact = pred, values
            if literal(fact) != text:
                raise ValueError('冻结库文本和结构化参数不一致。')
            ev = json.loads(evidence)
            initial = pred == 'attackerLocated' or ev.get('confidence') == 'snapshot_configuration'
            records[fact] = {'fact': fact, 'timestamp_us': int(timestamp), 'initial': initial,
                             'source': {'database': str(prepared / 'evidence.sqlite'), 'key': text},
                             'evidence': ev}
    seed = 'attackerLocated', (atom(hosts[0], mapping),)
    seeds = [f for f in records if f[0] == 'attackerLocated']
    if seeds != [seed]:
        raise ValueError('主机列表第一项必须是原实验唯一攻击起点；不自动更换或新增起点。')
    cve_path = source / 'cve/vulnerability_facts.jsonl'
    with cve_path.open(encoding='utf-8') as stream:
        for number, line in enumerate(stream, 1):
            item = json.loads(line)
            values = item['arguments']
            if not values or values[0] not in hosts:
                continue
            if item['predicate'] != 'vulExists' or len(values) != 5 or not item.get('evidence'):
                raise ValueError(f'漏洞事实缺少参数或来源：{cve_path}:{number}')
            fact = 'vulExists', tuple(atom(str(v), mapping) for v in values)
            # 复用全部既有匹配，既不每主机只选一条，也不加入10%随机分配。
            levels = sorted({ev.get('mapping_level', 'unspecified') for ev in item['evidence']})
            if fact in records:
                raise ValueError('冻结漏洞文件出现重复事实；请先查明源数据。')
            records[fact] = {'fact': fact, 'timestamp_us': None, 'initial': True,
                             'source': {'file': str(cve_path), 'line': number},
                             'evidence': {'mapping_levels': levels,
                                          'note': '完整包版本和CVE依据见源文件对应行；未进行实际利用确证'}}
    encoded = {a for fact in records for a in fact[1]}
    mapping = {a: mapping.get(a, a) for a in encoded}
    coverage = []
    for host in hosts:
        ident = atom(host, mapping)
        facts = [f for f in records if f[1][0] == ident]
        cves = [f for f in facts if f[0] == 'vulExists']
        coverage.append({'host': host, 'facts_by_predicate': dict(Counter(f[0] for f in facts)),
                         'vulnerability_facts': len(cves), 'distinct_CVE_ids': len({f[1][1] for f in cves}),
                         'zero_CVE_does_not_mean_safe': not bool(cves)})
    return [records[f] for f in sorted(records)], mapping, coverage


def partition_records(records: list[dict], count: int, policy: str = 'graph-events',
                      events: list[dict] | None = None) -> tuple[list[dict], list[list[dict]], list[dict]]:
    """目标：按等时长或图变化时间点分窗；输入记录list/N int/策略str/事件list或None；输出三项list。"""
    initial = [r for r in records if r['initial']]
    dynamic = sorted((r for r in records if not r['initial']), key=lambda r: (r['timestamp_us'], r['fact']))
    if not dynamic or count < 1:
        raise ValueError('需要动态事实和正窗口数。')
    start, end = dynamic[0]['timestamp_us'], dynamic[-1]['timestamp_us'] + 1
    span = end - start
    if span < count:
        raise ValueError('时间跨度不足以切出指定数量的非零长度窗口。')
    if policy == 'equal-time':
        cuts = [start + span*i//count for i in range(count+1)]
    elif policy == 'graph-events':
        # 只在不同真实时间点之间切分，不打乱Facts、不拆开相同时间戳的事件。
        # 用事后观察到的变化时间点安排展示窗口，因此不是固定周期/在线性能实验。
        times = sorted({event['timestamp_us'] for event in (events or [])})
        if any(t < start or t >= end for t in times):
            raise ValueError('图变化事件时间超出动态输入范围。')
        if len(times) < count:
            raise ValueError(f'只有{len(times)}个真实图变化时间点，无法分成{count}个都有更新的窗口。'
                             '请减少窗口数，或选择--window-policy equal-time接受无变化窗口；不会伪造增量。')
        cuts = [start, *[times[len(times)*i//count] for i in range(1, count)], end]
    else:
        raise ValueError(f'未知窗口策略：{policy}')
    groups = [[] for _ in range(count)]
    for row in dynamic:
        groups[bisect_right(cuts, row['timestamp_us']) - 1].append(row)
    windows = [{'window': i+1, 'begin_us': cuts[i], 'end_us_exclusive': cuts[i+1],
                'begin_utc': utc(cuts[i]), 'end_utc_exclusive': utc(cuts[i+1]),
                'duration_seconds': (cuts[i+1]-cuts[i])/1_000_000,
                'new_dynamic_facts': len(groups[i]), 'window_policy': policy,
                'graph_change_events': (sum(cuts[i] <= e['timestamp_us'] < cuts[i+1]
                                             for e in events) if events is not None else None)} for i in range(count)]
    # 检查每条动态事实恰好进入一个窗；所有方案使用完全相同的总输入。
    flattened = [row['fact'] for group in groups for row in group]
    if len(flattened) != len(set(flattened)) or set(flattened) != {r['fact'] for r in dynamic}:
        raise ValueError('分窗出现遗漏或重复。')
    return initial, groups, windows


def discover_graph_events(records: list[dict], rules: Path) -> list[dict]:
    """目标：按真实时间预扫描实际新增推导；输入记录list、规则Path；输出变化时间及触发Facts的list[dict]。"""
    from threat_weaver import analyze
    from tqdm import tqdm
    from tw_common import trace_key
    initial = [r for r in records if r['initial']]
    dynamic = sorted((r for r in records if not r['initial']), key=lambda r: (r['timestamp_us'], r['fact']))
    engine, seen, events = analyze.LogicalAGAnalyzer(yaml_path=str(rules)), set(), []

    def submit(row: dict) -> None:
        """目标：记录一条输入产生的唯一官方推导；输入dict；输出None，更新预扫描状态。"""
        for trace in engine.update(*row['fact']):
            seen.add(trace_key(trace))

    with tqdm(total=len(records), desc='预扫描真实图变化', unit='fact', file=sys.stdout,
              dynamic_ncols=True) as bar:
        for row in initial:
            submit(row)
            bar.update()
        # 唯一的新推导会增加规则实例及其边；同一时间戳的输入作为不可拆分的一组。
        for timestamp, batch in groupby(dynamic, key=lambda r: r['timestamp_us']):
            rows, before = list(batch), len(seen)
            for row in rows:
                submit(row)
                bar.update()
            if len(seen) > before:
                events.append({'timestamp_us': timestamp, 'timestamp_utc': utc(timestamp),
                               'new_derivations': len(seen)-before,
                               'trigger_inputs': [literal(r['fact']) for r in rows]})
    print(f'实际产生图变化的不同时间点：{len(events)}；未改动输入Facts或时间。', flush=True)
    return events


def engine_state(engine, network, seen: set) -> dict:
    """目标：提供与展示颜色无关的比较内容；输入引擎/稳定图/set；输出含三项语义内容的 dict。"""
    return {'known': set(engine.id2prop.values()), 'traces': seen.copy(),
            'graph': {'nodes': sorted((n, d['dtype'], d['fact']) for n,d in network.nodes(data=True)),
                      'edges': sorted(network.edges())}}


def verify_structure(network, seen: set, inputs: set[str]) -> dict:
    """目标：核对图和官方推导记录；输入 DiGraph、推导 set、输入文本 set；输出检查 dict，不是独立规则证明。"""
    actual, supported = set(), True
    for node, data in network.nodes(data=True):
        if data['dtype'] == 'AND':
            parents, children = list(network.predecessors(node)), list(network.successors(node))
            supported &= bool(parents) and bool(children)
            actual.add((tuple(sorted(network.nodes[p]['fact'] for p in parents)), data['fact'],
                        tuple(sorted(network.nodes[c]['fact'] for c in children))))
        elif data['dtype'] == 'LEAF':
            supported &= data['fact'] in inputs
        elif data['dtype'] == 'OR':
            supported &= bool(network.in_degree(node))
        else:
            supported = False
    edge_types = all((network.nodes[a]['dtype'] in {'LEAF', 'OR'} and network.nodes[b]['dtype'] == 'AND')
                     or (network.nodes[a]['dtype'] == 'AND' and network.nodes[b]['dtype'] == 'OR')
                     for a,b in network.edges())
    return {'leaf_and_OR_supported': bool(supported), 'graph_matches_official_traces': actual == seen,
            'edge_types_valid': edge_types}


def graph_hosts(network, selected_hosts: list[str], mapping: dict) -> list[str]:
    """目标：统计真实参与推理的主机；输入图/list[str]/dict；输出 list[str]，不强行补节点。"""
    found = set()
    for _, data in network.nodes(data=True):
        if data['dtype'] == 'AND':
            continue
        pred, values = data['fact'][:-1].split('(', 1)
        args = values.split(',')
        for index in ((0, 1) if pred == 'hacl' else (0,)):
            raw = mapping.get(args[index], args[index])
            if raw in selected_hosts:
                found.add(raw)
    return [host for host in selected_hosts if host in found]


def full_reference(records: list[dict], rules: Path) -> dict:
    """目标：用同一引擎完整重算一次总输入作对照；输入记录 list/规则 Path；输出语义状态 dict。"""
    from threat_weaver import analyze, graph
    from tw_common import trace_key
    from graph_view import stable_graph
    engine, viewer, seen = analyze.LogicalAGAnalyzer(yaml_path=str(rules)), graph.MulVALGraph(), set()
    for row in records:
        engine.add_fact(*row['fact'])
    for trace in engine.generate(initial_predicate='attackerLocated'):
        key = trace_key(trace)
        if key not in seen:
            seen.add(key)
            viewer.insert(trace)
    return engine_state(engine, stable_graph(viewer.graph), seen)


def run_windows(records: list[dict], mapping: dict, hosts: list[str], count: int,
                rules: Path, output: Path, dot: str, direction: str, reference: dict,
                policy: str = 'graph-events', events: list[dict] | None = None) -> dict:
    """目标：逐窗真实增量推理并保存累计图；输入记录/映射/主机/N/路径/样式/对照；输出方案摘要 dict。"""
    from threat_weaver import analyze, graph
    from tqdm import tqdm
    from tw_common import trace_key
    from graph_view import stable_graph, graph_delta, export_snapshot, display_fact
    initial, groups, boundaries = partition_records(records, count, policy, events)
    output.mkdir()
    engine, viewer, seen = analyze.LogicalAGAnalyzer(yaml_path=str(rules)), graph.MulVALGraph(), set()
    prefix, previous, summaries = set(), None, []
    # 共同完整图提供统一显示编号；编号只影响标签，不把未来节点加入当前窗口。
    display_ids = {node: str(index) for index, (node, _dtype, _fact) in
                   enumerate(reference['graph']['nodes'], 1)}

    def update(row: dict) -> None:
        """目标：提交一条实际事实并去重推导；输入记录 dict；输出 None，更新当前引擎/图。"""
        prefix.add(row['fact'])
        for trace in engine.update(*row['fact']):
            key = trace_key(trace)
            if key not in seen:
                seen.add(key)
                viewer.insert(trace)

    with tqdm(total=len(records), desc=f'{count}窗：事实完成', unit='fact', file=sys.stdout,
              dynamic_ncols=True) as bar:
        for row in initial:
            update(row)
            bar.update()
        for index, group in enumerate(groups, 1):
            began = perf_counter()
            previous_inputs = {literal(f) for f in prefix}
            previous_trace_count = len(seen)
            for row in group:
                update(row)
                bar.update()
            network = stable_graph(viewer.graph)
            for node in network:
                network.nodes[node]['display_id'] = display_ids[node]
            delta = graph_delta(previous, network)
            checks = verify_structure(network, seen, {literal(f) for f in prefix})
            checks['monotone_no_removed_nodes_or_edges'] = not delta['removed_nodes'] and not delta['removed_edges']
            grew = bool(delta['new_nodes'] or delta['new_edges'] or delta['changed_nodes'])
            if policy == 'graph-events':
                checks['actual_graph_growth_in_this_window'] = grew
            if not all(checks.values()):
                raise ValueError(f'{count}窗方案第{index}窗结构检查失败：{checks}')
            directory = output / f'window_{index:02d}'
            directory.mkdir()
            title = f'AIT | 10 selected hosts | {count} windows | window {index}/{count} | cumulative graph'
            export_snapshot(network, delta, mapping, directory, dot, title, direction)
            (directory / 'delta_facts.P').write_text(
                ''.join(literal(r['fact'])+'.\n' for r in group), encoding='utf-8')
            # 新节点按稳定语义ID比较；本轮新增标记在下一轮会恢复为已有节点的普通样式。
            additions = [{'node_id': n, 'type': network.nodes[n]['dtype'],
                          'fact': network.nodes[n]['fact'],
                          'input_loaded_before_this_window': network.nodes[n]['fact'] in previous_inputs,
                          'display_fact': display_fact(network.nodes[n]['fact'], mapping)} for n in delta['new_nodes']]
            visible = graph_hosts(network, hosts, mapping)
            row_summary = {**boundaries[index-1], 'cumulative_input_facts': len(prefix),
                           'initial_facts_loaded_once': len(initial), 'nodes': len(network),
                           'edges': network.number_of_edges(), 'visible_hosts': visible,
                           'selected_hosts_not_yet_in_graph': [h for h in hosts if h not in visible],
                           'new_nodes': len(delta['new_nodes']), 'new_edges': len(delta['new_edges']),
                           'changed_nodes': len(delta['changed_nodes']), 'checks': checks,
                           'graph_grew_since_previous': grew if previous is not None else None,
                           'new_derivations': len(seen)-previous_trace_count,
                           'no_growth_reason': (None if grew else 'no_dynamic_inputs' if not group
                                                else 'new_inputs_did_not_trigger_new_derivations'),
                           'new_graph_nodes_from_previously_loaded_inputs': sum(
                               item['input_loaded_before_this_window'] for item in additions),
                           'graphml_roundtrip_equal': True, 'seconds_including_export': perf_counter()-began}
            write_json(directory / 'snapshot.json', {**row_summary, 'delta': delta,
                       'new_node_details': additions,
                       'note': '第一窗为初始图；后续只与前一窗比较。新增颜色表示首次进入推理图，可能使用早前已加载的输入。'})
            summaries.append(row_summary)
            change_text = ('初始快照，无上一窗' if previous is None else
                           f'相对上一窗新增{len(delta["new_nodes"])}节点/{len(delta["new_edges"])}边')
            print(f'\n{count}窗方案 {index}/{count}：图{len(network)}节点/{network.number_of_edges()}边；'
                  f'{change_text}；'
                  f'已保存 {directory}', flush=True)
            previous = network
    final = engine_state(engine, previous, seen)
    checks = {'all_input_facts_used': prefix == {r['fact'] for r in records},
              'final_known_equal_full_recompute': final['known'] == reference['known'],
              'final_traces_equal_full_recompute': final['traces'] == reference['traces'],
              'final_graph_equal_full_recompute': final['graph'] == reference['graph']}
    if policy == 'graph-events':
        checks['every_window_has_actual_graph_growth'] = all(
            row['new_nodes'] or row['new_edges'] or row['changed_nodes'] for row in summaries)
    summary = {'window_count': count, 'window_policy': policy, 'checks': checks, 'windows': summaries,
               'final_graph_semantic_sha256': digest(final['graph']),
               'time_note': ('按真实图变化时间点分组，各窗时长不同；属于离线增量展示，不是等时长性能实验。'
                             if policy == 'graph-events' else
                             '全范围等时长划分；允许没有输入或没有新推导的窗口，不保证每窗图变化。')}
    write_json(output / 'summary.json', summary)
    return summary


def redraw_existing(project: Path, requested: Path | None, direction: str) -> None:
    """目标：只重绘既有窗口图，不重新推理；输入项目/结果 Path或None、方向str；输出 None/原目录新样式图。"""
    import networkx as nx
    from graph_view import graph_delta, export_snapshot
    root = (project / 'ThreatWeaver/AIT_Graph_Check/results').resolve()
    candidates = [requested.resolve()] if requested else sorted(
        root.glob('*'), key=lambda p: p.stat().st_mtime_ns, reverse=True)
    result = next((p for p in candidates if (p / 'atom_mapping.json').is_file()
                   and any(p.glob('windows_*/window_*/attack_graph.graphml'))), None)
    if result is None or not result.is_relative_to(root) or result == root:
        raise FileNotFoundError('未找到AIT_Graph_Check已有图；用 --results-run 指定原结果目录。')
    local_dot = project / '.tools/graphviz/bin/dot'
    dot = str(local_dot) if local_dot.is_file() else shutil.which('dot')
    if not dot:
        raise FileNotFoundError('找不到Graphviz dot。')
    mapping = json.loads((result / 'atom_mapping.json').read_text(encoding='utf-8'))
    paths = sorted(result.glob('windows_*/window_*/attack_graph.graphml'))
    graphs = {path: nx.read_graphml(path) for path in paths}
    # 统一分配紧凑显示编号，所有窗口/方案中的同一事实或规则保留同一编号。
    identities = sorted(set().union(*(set(g) for g in graphs.values())))
    display_ids = {node: str(i) for i,node in enumerate(identities, 1)}
    previous, written = {}, 0
    for path, network in graphs.items():
        for node in network:
            network.nodes[node]['display_id'] = display_ids[node]
        case = path.parent.parent.name
        window = int(path.parent.name.rsplit('_', 1)[1])
        count = int(case.rsplit('_', 1)[1])
        delta = graph_delta(previous.get(case), network)
        if delta['removed_nodes'] or delta['removed_edges']:
            raise ValueError(f'{path}出现删除，不能当作单调新增图重绘。')
        title = f'AIT | 10 selected hosts | {count} windows | window {window}/{count} | cumulative graph'
        export_snapshot(network, delta, mapping, path.parent, dot, title, direction)
        previous[case] = network
        written += 1
        print(f'重绘 {written}/{len(paths)}：{path.parent}', flush=True)
    write_json(result / 'render_update.json', {
        'updated_at_utc': datetime.now(timezone.utc).isoformat(), 'snapshots': written,
        'mode': 'redraw_only_no_reasoning', 'label_style': 'number::fact_or_rule; and/or on edges',
        'display_numbering': 'same semantic node has same number across all existing snapshots',
        'source_code_sha256': {name: file_digest(Path(__file__).parent / name)
                               for name in ('Ait_graph_check.py', 'graph_view.py')}})
    print(f'重绘完成：{result}；没有执行数据处理或攻击推理。', flush=True)


def main() -> None:
    """目标：从终端执行源安装或14张窗口图生成；输入 CLI；输出 None/源码或新结果目录，导入时不运行。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=DEFAULT_PROJECT)
    parser.add_argument('--source-run', type=Path)
    parser.add_argument('--hosts', nargs=10, default=DEFAULT_HOSTS, help='必须恰好10台真实主机，首项为既有攻击起点。')
    parser.add_argument('--window-counts', nargs='+', type=int, default=[2, 4, 8])
    parser.add_argument('--window-policy', choices=['graph-events', 'equal-time'], default='graph-events',
                        help='默认按真实图变化分窗以展示逐窗增长；equal-time保留原等时长模式。')
    parser.add_argument('--direction', choices=['LR', 'TB'], default='TB')
    parser.add_argument('--output', type=Path, help='AIT_Graph_Check/results下的新子目录；默认带运行时间。')
    parser.add_argument('--install-only', action='store_true', help='仅安装本目录四个源码文件，不运行实验。')
    parser.add_argument('--update-code', action='store_true', help='配合--install-only显式更新这四个源码文件。')
    parser.add_argument('--redraw-only', action='store_true', help='仅重绘既有结果中的图，不重新处理数据或推理。')
    parser.add_argument('--results-run', type=Path, help='仅重绘时的既有结果目录；默认最近一个有图的结果。')
    args = parser.parse_args()
    project = args.project_root.resolve()
    if args.install_only and args.redraw_only:
        parser.error('安装源码和重绘图请分别执行。')
    if args.update_code and not args.install_only:
        parser.error('--update-code只能配合--install-only使用。')
    if args.results_run is not None and not args.redraw_only:
        parser.error('--results-run只能配合--redraw-only使用。')
    if args.install_only:
        install_sources(project, args.update_code)
        return
    if args.redraw_only:
        sys.dont_write_bytecode = True
        redraw_existing(project, args.results_run, args.direction)
        return
    if len(set(args.hosts)) != 10:
        parser.error('--hosts 必须是10个不同主机。')
    if not args.window_counts or any(n < 1 or n > 32 for n in args.window_counts):
        parser.error('窗口数需为1～32。')
    if len(args.window_counts) != len(set(args.window_counts)):
        parser.error('窗口数不能重复。')
    sys.dont_write_bytecode = True
    tw_root = project / 'ThreatWeaver'
    sys.path.insert(1, str(tw_root))
    from graph_view import display_fact
    rules = tw_root / 'rules/interaction.yaml'
    if file_digest(rules) != RULE_SHA256:
        raise ValueError('官方 interaction.yaml 与已冻结原始规则不同，停止。')
    version = importlib.metadata.version('threat-weaver')
    if version != '1.0.0':
        raise ValueError(f'预期 threat-weaver 1.0.0，当前为{version}；未运行实验。')
    local_dot = project / '.tools/graphviz/bin/dot'
    dot = str(local_dot) if local_dot.is_file() else shutil.which('dot')
    if not dot:
        raise FileNotFoundError('找不到已安装 Graphviz dot；请检查项目 .tools/graphviz/bin/dot。')
    source = find_source(tw_root, args.source_run)
    print(f'[1/4] 只读源数据：{source}', flush=True)
    records, mapping, coverage = load_selected(source, tw_root, args.hosts)
    events = discover_graph_events(records, rules) if args.window_policy == 'graph-events' else None
    # 先检查所有分窗参数；无效输入时不创建结果文件夹。
    for count in args.window_counts:
        partition_records(records, count, args.window_policy, events)
    root = (tw_root / 'AIT_Graph_Check/results').resolve()
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output = (args.output or root / stamp).resolve()
    if output == root or not output.is_relative_to(root):
        raise ValueError('输出必须是 ThreatWeaver/AIT_Graph_Check/results 下的新子目录。')
    output.mkdir(parents=True, exist_ok=False)
    print(f'[2/4] 10台主机，{len(records)}条输入Facts（含全部匹配漏洞）；单次完整重算作共同对照', flush=True)
    write_json(output / 'hosts.json', {'selected_hosts': args.hosts, 'coverage': coverage,
               'note': '主机数为输入范围；缺证据的主机、漏洞不强行连接到攻击图。'})
    write_json(output / 'atom_mapping.json', mapping)
    if events is not None:
        write_json(output / 'graph_change_events.json', events)
    (output / 'initial_facts.P').write_text(
        ''.join(literal(r['fact'])+'.\n' for r in records if r['initial']), encoding='utf-8')
    with (output / 'selected_facts.jsonl').open('w', encoding='utf-8') as stream:
        for row in records:
            stream.write(json.dumps({**row, 'literal': literal(row['fact']),
                                     'display_fact': display_fact(literal(row['fact']), mapping)}, ensure_ascii=False)+'\n')
    reference = full_reference(records, rules)
    print(f'[3/4] 开始分窗：{args.window_counts}；共保存{sum(args.window_counts)}个累计快照', flush=True)
    cases = [run_windows(records, mapping, args.hosts, count, rules, output / f'windows_{count:02d}',
                         dot, args.direction, reference, args.window_policy, events) for count in args.window_counts]
    same_final = len({case['final_graph_semantic_sha256'] for case in cases}) == 1
    passed = same_final and all(all(case['checks'].values()) for case in cases)
    write_json(output / 'summary.json', {
        'status': 'passed_with_declared_scope' if passed else 'comparison_failed',
        'selected_hosts': args.hosts, 'input_facts': len(records),
        'vulnerability_facts': sum(r['fact'][0] == 'vulExists' for r in records),
        'window_counts': args.window_counts, 'snapshot_count': sum(args.window_counts),
        'window_policy': args.window_policy, 'actual_graph_change_timepoints': len(events) if events is not None else None,
        'same_final_graph_across_window_counts': same_final,
        'cases': [{'window_count': c['window_count'], 'checks': c['checks'],
                   'final_graph_semantic_sha256': c['final_graph_semantic_sha256']} for c in cases],
        'source_run': str(source), 'source_database_sha256': file_digest(source / 'experiment/prepared/evidence.sqlite'),
        'source_CVE_sha256': file_digest(source / 'cve/vulnerability_facts.jsonl'),
        'rules_sha256': RULE_SHA256, 'threat_weaver_version': version, 'python': sys.executable,
        'input_semantic_sha256': digest([(r['fact'], r['timestamp_us'], r['initial']) for r in records]),
        'scope': ['只使用既有匹配漏洞；保留原自动语义假设，不等于实际利用确证；无10%随机分配',
                  '配置/CVE统一作离线初始快照，不声称当时已知；动态事实使用真实首次观察时间',
                  '每窗为累计图，未参与推导的输入不强行加入；等时长模式的无变化窗口照常保存',
                  ('图变化驱动窗口按离线预扫描的真实变化时间点分组，不是固定周期或在线性能评估'
                   if args.window_policy == 'graph-events' else '等时长窗口允许图不变化，不能强行保证每窗有增量'),
                  '每窗核对图结构/官方推导和GraphML读回；仅最终状态对照一次同引擎完整重算',
                  '不属于独立MulVAL验证、漏洞实测或论文性能复现'],
        'source_code_sha256': {name: file_digest(Path(__file__).parent / name) for name in SOURCE_FILES}})
    print(f'[4/4] 完成：{output}\n最终一致性检查：{passed}', flush=True)
    if not passed:
        raise SystemExit(3)


if __name__ == '__main__':
    main()
