"""按 CNS_Workflow.docx 生成完整 AIT Canonical Network State 数据库；只在显式启动时写结果。

用法：python -B -u -m data_preprocessing gnn --window-minutes 30
不运行攻击图推理或模型训练，不划分数据集，不重新分配漏洞。
"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from contextlib import closing
from pathlib import Path

from tqdm import tqdm

from .allocation import vulnerability_files
from .common import iso_us, reference, sha256, utc, write_csv, write_json
from .cns_flow import aggregate_window, ingest_flows
from .cns_graph import FEATURE_SCHEMA, graph_arrays, load_canonical_window, open_readonly
from .cns_state import accessibility, build_state, identifier


SCHEMA = '''
PRAGMA foreign_keys=ON;
CREATE TABLE metadata(key TEXT PRIMARY KEY,payload TEXT NOT NULL);
CREATE TABLE states(state_version TEXT PRIMARY KEY,payload TEXT NOT NULL);
CREATE TABLE windows(window_id INTEGER PRIMARY KEY,start_us INTEGER NOT NULL,end_us INTEGER NOT NULL,
 split TEXT CHECK(split IS NULL),base_state_version TEXT REFERENCES states,state_version TEXT NOT NULL,
 record_count INTEGER,observed_relation_count INTEGER,known_hosts_seen INTEGER,policy_conflicts INTEGER);
CREATE TABLE raw_records(source_record_id TEXT PRIMARY KEY,source_file TEXT NOT NULL,line INTEGER NOT NULL,
 ts INTEGER NOT NULL,window_id INTEGER REFERENCES windows,duplicate_of TEXT,
 raw_fields TEXT NOT NULL,normalized_fields TEXT NOT NULL,content_sha256 TEXT NOT NULL,
 UNIQUE(source_file,line));
CREATE INDEX record_window ON raw_records(window_id,ts);
CREATE TABLE endpoints(host_id TEXT PRIMARY KEY,payload TEXT NOT NULL);
CREATE TABLE temporal_ip_bindings(binding_id TEXT PRIMARY KEY,start_us INTEGER,end_us INTEGER,payload TEXT NOT NULL);
CREATE TABLE accessibility(window_id INTEGER NOT NULL,accessibility_id TEXT NOT NULL,
 src_host_id TEXT NOT NULL,dst_host_id TEXT NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(window_id,accessibility_id));
CREATE TABLE observed_flows(window_id INTEGER REFERENCES windows,flow_id TEXT NOT NULL,
 src_host_id TEXT NOT NULL,dst_host_id TEXT NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(window_id,flow_id));
CREATE TABLE node_index(node_type TEXT NOT NULL,node_id TEXT NOT NULL,node_index INTEGER NOT NULL,
 PRIMARY KEY(node_type,node_id),UNIQUE(node_type,node_index));
CREATE TABLE flow_members(window_id INTEGER,flow_id TEXT,record_id TEXT PRIMARY KEY,src TEXT,dst TEXT,
 protocol TEXT,port INTEGER,sport INTEGER,ts INTEGER,client_bytes REAL,server_bytes REAL,
 client_packets REAL,server_packets REAL);
CREATE INDEX flow_members_window ON flow_members(window_id,flow_id,ts);
'''

NOTES = [
    '当前配置按 initial 离线回顾假设用于全部窗口；采集时间不是已核实生效时间，不能宣称严格历史因果数据。',
    '已冻结的10%候选分配逐字复用，不随模型、窗口重新抽样；包含晚于2022场景的漏洞知识。',
    'observed、allow、deny、unknown 分开；deny同时有流量只标为快照策略冲突，不认定攻击。',
    '静态可达性复用已有IPv4单Shorewall子集；配置端点allow是存在一条支持路径的投影，不是任意地址都允许。',
    '不声称完整路由/动态防火墙还原；path缺乏证据时为null，IPv6策略、VPN路由保留unknown。',
    'VPN租用根据明确分配/超时日志形成区间；未见起点不补造，区间可能右删失，不把隧道IP当永久主机地址。',
    '未知IP保留地址端点；广播/组播/回环不冒充已知主机，不分配虚构漏洞或服务。',
    '完整原始列只在provenance中留存，raw中的label/role等标注和部署分组不作为GNN特征或监督标签。',
    '窗口按记录开始时间归属；完整流量字节/包统计可能跨窗口，只作原始附加统计，默认GNN特征不使用。',
    '未做train/validation/test划分，split与y均为null；不拟合全数据标准化器、文本类别词表。',
    '当前输出是CNS输入状态图，不是规则推导后的攻击图，也不是execCode等攻击结论的监督数据。',
]


def audit_inputs(project: Path, prepared: Path, window_minutes: int) -> tuple[dict, dict, list[dict], int, int, int]:
    """目标：生成前只读核验时间/来源/冻结分配；输入两 Path、窗口分钟 int；输出配置 dict、文件映射 dict、源摘要 list、起止/宽度 int。"""
    if window_minutes <= 0 or 60 % window_minutes:
        raise ValueError('窗口分钟须是60的正因数，以保证自然小时固定对齐')
    config = json.loads((prepared / 'preparation_config.json').read_text())
    summary = json.loads((prepared / 'summary.json').read_text())
    if json.loads((prepared / 'status.json').read_text()).get('status') != 'prepared':
        raise ValueError('公共输入尚未成功完成prepare')
    if config['configuration_time'] != 'initial':
        raise ValueError('本入口需要已有initial离线快照配置；不把snapshot静默提前到场景起点')
    artifacts = vulnerability_files(prepared, project)
    sampling = json.loads(artifacts['sampling'].read_text())
    if sampling.get('repeat_each_window') is not False:
        raise ValueError('需要一次冻结、跨窗口复用的漏洞配置')
    if sampling['probability'] != config['probability'] or sampling['seed'] != config['seed']:
        raise ValueError('漏洞配置的概率/种子与prepared不一致')
    catalog_path = project / 'data/ait/configuration/catalog.json'
    catalog = json.loads(catalog_path.read_text())
    begin, end = iso_us(catalog['simulation']['start']), iso_us(catalog['simulation']['end'])
    width = window_minutes * 60 * 1000000
    if config.get('start_us') is not None:
        begin = max(begin, config['start_us'])
    if config.get('end_us') is not None:
        end = min(end, config['end_us'])
    if begin % width or end % width or end <= begin:
        raise ValueError('输入范围必须在UTC固定窗口边界上；不会静默裁剪不完整窗口')
    expected = {r['path']: r['sha256'] for r in summary['source_manifest']}
    for row in catalog['sources']:
        if row['path'] in expected and expected[row['path']] != row['sha256']:
            raise ValueError('配置索引与冻结prepared记录的源快照不同')
        expected[row['path']] = row['sha256']
    expected[reference(prepared / 'evidence.sqlite', project)] = summary['database_sha256']
    for value in config.get('vulnerability_artifacts', {}).values():
        expected[value['path']] = value['sha256']
    files = []
    for source, checksum in tqdm(sorted(expected.items()), desc='检查已有输入', unit='file'):
        path = project / source
        actual = sha256(path)
        if actual != checksum:
            raise ValueError('输入已经改变，需要先核对公共预处理：' + source)
        files.append({'path': reference(path, project), 'sha256': actual})
    extra = [catalog_path, prepared / 'preparation_config.json', prepared / 'summary.json',
             prepared / 'service_bindings.jsonl', prepared / 'application_routes.jsonl',
             project / 'data/ait/configuration/hosts.jsonl', project / 'data/ait/configuration/topology.json',
             project / 'data/ait/configuration/firewall.json', project / 'CNS_Workflow.docx']
    for path in extra:
        if not path.is_file():
            raise FileNotFoundError(path)
        files.append({'path': reference(path, project), 'sha256': sha256(path)})
    for relative in ('data/ait/raw/logs/gather/vpn/logs/openvpn.log',
                     'data/ait/raw/logs/gather/vpn/configs/openvpn/udp-1194.conf',
                     'data/ait/raw/logs/environment/provisioning/terragrunt/hosts/module/network.svg'):
        path = project / relative
        if path.is_file():
            files.append({'path': reference(path, project), 'sha256': sha256(path)})
    with open_readonly(prepared / 'evidence.sqlite') as db:
        if db.execute('PRAGMA quick_check').fetchone()[0] != 'ok':
            raise ValueError('公共SQLite完整性检查失败')
        outside = db.execute("SELECT COUNT(*) FROM events WHERE kind='flow' AND (ts<? OR ts>=?)", (begin, end)).fetchone()[0]
        if outside:
            raise ValueError('prepared包含所选场景窗口之外的流量；先显式整理输入范围，避免静默丢记录')
    return config, artifacts, files, begin, end, width


def validate_dataset(path: Path, expected_records: int, window_count: int, expected_vulns: int) -> dict:
    """目标：逐窗口核验守恒、引用和图数组；输入 SQLite Path、预期数量 int；输出验证摘要 dict，不运行模型。"""
    with open_readonly(path) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0] != 'ok' or db.execute('PRAGMA foreign_key_check').fetchall():
            raise ValueError('CNS数据库完整性/外键检查失败')
        metrics = db.execute('SELECT window_id,record_count FROM windows ORDER BY window_id').fetchall()
        if len(metrics) != window_count or sum(r[1] for r in metrics) != expected_records:
            raise ValueError('窗口数量或流量总数不守恒')
        if db.execute('SELECT COUNT(*) FROM raw_records WHERE duplicate_of IS NULL').fetchone()[0] != expected_records:
            raise ValueError('原始记录与聚合数量不守恒')
        if db.execute('SELECT COUNT(*) FROM raw_records r JOIN windows w USING(window_id) WHERE r.ts<w.start_us OR r.ts>=w.end_us').fetchone()[0]:
            raise ValueError('记录被分到错误窗口')
        broken = db.execute('''SELECT COUNT(*) FROM observed_flows f,json_each(f.payload,'$.raw_refs') ref
            LEFT JOIN raw_records r ON r.source_record_id=ref.value
            WHERE r.source_record_id IS NULL OR r.duplicate_of IS NOT NULL OR r.window_id!=f.window_id''').fetchone()[0]
        linked = db.execute("SELECT COUNT(*),COUNT(DISTINCT ref.value) FROM observed_flows f,json_each(f.payload,'$.raw_refs') ref").fetchone()
        if broken or linked != (expected_records, expected_records):
            raise ValueError('通信聚合的原始引用缺失、重复或跨窗口')
    for wid, total in tqdm(metrics, desc='验收CNS/GNN窗口', unit='window'):
        snapshot = load_canonical_window(path, wid)
        if len(snapshot['vulnerabilities']) != expected_vulns:
            raise ValueError('窗口漏洞集合没有复用冻结配置')
        hosts = {h['host_id']: h for h in snapshot['hosts']}
        services = {s['service_id']: (h['host_id'], s['program']) for h in snapshot['hosts'] for s in h['services']}
        for vuln in snapshot['vulnerabilities']:
            if vuln['host_id'] not in hosts or any(services.get(sid) != (vuln['host_id'], vuln['program']) for sid in vuln['matched_service'] or []):
                raise ValueError('漏洞主机或服务关联不正确')
        observed = snapshot['observed_flows']
        if sum(f['record_count'] for f in observed) != total or any(len(f['raw_refs']) != f['record_count'] for f in observed):
            raise ValueError('本窗口通信引用不守恒')
        graph = graph_arrays(snapshot)
        if graph['split'] is not None or graph['y'] is not None:
            raise ValueError('本阶段不允许生成数据集划分或伪造监督标签')
        for edge in graph['edges'].values():
            if any(i < 0 or i >= len(graph['nodes'][edge['src_type']]['x']) for i in edge['edge_index'][0]) or any(i < 0 or i >= len(graph['nodes'][edge['dst_type']]['x']) for i in edge['edge_index'][1]):
                raise ValueError('GNN边索引越界')
    return {'status': 'passed', 'windows_checked': window_count, 'records_conserved': expected_records,
            'frozen_vulnerability_count': expected_vulns,
            'checks': ['sqlite_integrity', 'foreign_keys', 'half_open_window_membership', 'raw_to_processed_alignment',
                       'flow_count_conservation', 'host_service_vulnerability_references', 'gnn_index_bounds_and_finite_features',
                       'no_splits_no_labels_no_resampling'],
            'scope': 'structural/data-consistency checks; not independent vulnerability or historical-policy ground truth'}


def generate_ait_gnn(project: Path, prepared: Path, output: Path, *, window_minutes: int = 30, replace: bool = False) -> dict:
    """目标：生成完整CNS输入数据库；输入项目/公共输入/输出 Path、分钟 int、替换 bool；输出 manifest dict。

    先只读核验，再逐条核对流量和逐窗口聚合。无 train/val/test；无随机操作、推理或训练。
    临时SQLite仅用于原子发布，成功或异常时清理；不备份输入、旧结果或中间数据。
    """
    project, prepared, output = project.resolve(), prepared.resolve(), output.resolve()
    root = project / 'data/ait_gnn'
    if output != root and not output.is_relative_to(root):
        raise ValueError('输出必须是data/ait_gnn本身或其子目录')
    marker = output / 'manifest.json'
    if output.exists() and any(output.iterdir()):
        if not replace:
            raise FileExistsError('结果目录已存在；明确重新生成时加 --replace，不会自动备份')
        if not marker.is_file() or json.loads(marker.read_text()).get('generator') != 'data_preprocessing.ait_gnn':
            raise ValueError('拒绝替换不属于本生成器的目录')
    config, artifacts, files, begin, end, width = audit_inputs(project, prepared, window_minutes)
    initial_hashes = {r['path']: r['sha256'] for r in files}
    state, owners, bindings, state_sources = build_state(project, prepared, artifacts, end)
    for path in state_sources:
        ref, checksum = reference(path, project), sha256(path)
        if ref in initial_hashes and initial_hashes[ref] != checksum:
            raise ValueError('组装配置时输入已改变：' + ref)
        files.append({'path': ref, 'sha256': checksum})
    files = sorted({r['path']: r for r in files}.values(), key=lambda r: r['path'])
    sampling = json.loads(artifacts['sampling'].read_text())
    if len(state['hosts']) != len(config['hosts']) or {h['name'] for h in state['hosts']} != set(config['hosts']):
        raise ValueError('本入口要求公共输入覆盖完整场景主机，不能混用子集prepared与全量配置')
    if len(state['vulnerabilities']) != sampling['selected_fact_count']:
        raise ValueError('冻结漏洞计数不一致')
    base_version = identifier('state', state)
    count = (end - begin) // width
    output.mkdir(parents=True, exist_ok=True)
    temporary = output / 'cns.sqlite.writing'
    if temporary.exists():
        raise FileExistsError('存在未清理的cns.sqlite.writing，请检查上次中断后再移除该临时文件')
    provenance = {'preprocessor': 'data_preprocessing.ait_gnn', 'schema_version': 1,
                  'timezone': 'UTC', 'raw_annotations_are_provenance_only': True,
                  'source_file_hashes': 'manifest.json', 'missing_fields': 'null/unknown, never silently filled with certainty',
                  'state_policy': 'initial_retrospective_plus_evidenced_vpn_bindings', 'limitations': NOTES}
    try:
        with closing(sqlite3.connect(temporary)) as db, open_readonly(prepared / 'evidence.sqlite') as source_db:
            db.executescript(SCHEMA)
            db.execute('INSERT INTO metadata VALUES(?,?)', ('provenance', json.dumps(provenance, ensure_ascii=False)))
            db.execute('INSERT INTO states VALUES(?,?)', (base_version, json.dumps(state, ensure_ascii=False)))
            for wid in range(count):
                start, finish = begin + wid * width, begin + (wid + 1) * width
                active = sorted(b['binding_id'] for b in bindings if b['start_us'] <= finish - 1 < b['end_us'])
                version = identifier('window_state', [base_version, active])
                db.execute('INSERT INTO windows VALUES(?,?,?,?,?,?,?,?,?,?)', (wid, start, finish, None, base_version, version, 0, 0, 0, 0))
            for binding in bindings:
                db.execute('INSERT INTO temporal_ip_bindings VALUES(?,?,?,?)',
                           (binding['binding_id'], binding['start_us'], binding['end_us'], json.dumps(binding)))
            known = {h['host_id'] for h in state['hosts']}
            for payload, in source_db.execute('SELECT evidence FROM reachability ORDER BY src_host,dst_host,protocol,port,bind_address'):
                row = json.loads(payload)
                src, dst = identifier('host', row['src_host']), identifier('host', row['dst_host'])
                if src not in known or dst not in known:
                    raise ValueError('配置可达性引用未知主机')
                access = accessibility(row, src, dst, 'configured_service_exists_address_path')
                db.execute('INSERT OR IGNORE INTO accessibility VALUES(?,?,?,?,?)', (-1, access['accessibility_id'], src, dst, json.dumps(access)))
            flow_audit = ingest_flows(source_db, db, project, begin, end, width, owners, bindings, known, state['topology']['subnets'])
            metrics = []
            for wid in tqdm(range(count), desc='构建CNS快照', unit='window'):
                flows = aggregate_window(db, wid)
                for flow in flows:
                    db.execute('INSERT INTO observed_flows VALUES(?,?,?,?,?)',
                               (wid, flow['flow_id'], flow['src_host_id'], flow['dst_host_id'], json.dumps(flow)))
                seen = {f[k] for f in flows for k in ('src_host_id', 'dst_host_id')}
                policies = Counter(json.loads(r[0])['status'] for r in db.execute('SELECT payload FROM accessibility WHERE window_id=?', (wid,)))
                conflicts = db.execute('''SELECT COUNT(*) FROM raw_records WHERE window_id=? AND duplicate_of IS NULL
                    AND json_extract(normalized_fields,'$.policy_accessibility_id') IN
                    (SELECT accessibility_id FROM accessibility WHERE window_id=? AND json_extract(payload,'$.status')='deny')''', (wid, wid)).fetchone()[0]
                n = sum(f['record_count'] for f in flows)
                db.execute('UPDATE windows SET record_count=?,observed_relation_count=?,known_hosts_seen=?,policy_conflicts=? WHERE window_id=?',
                           (n, len(flows), len(seen & known), conflicts, wid))
                metrics.append({'window_id': wid, 'start_time': utc(begin + wid * width), 'end_time': utc(begin + (wid + 1) * width),
                                'records': n, 'observed_relations': len(flows), 'known_hosts_seen': len(seen & known),
                                'known_host_coverage': len(seen & known) / len(known), 'unresolved_endpoints_seen': len(seen - known),
                                'flow_policy_allow_relations': policies['allow'], 'flow_policy_deny_relations': policies['deny'],
                                'flow_policy_unknown_relations': policies['unknown'], 'observed_despite_snapshot_deny_records': conflicts})
            registry = {'host': known | {r[0] for r in db.execute('SELECT host_id FROM endpoints')},
                        'subnet': {s['subnet_id'] for s in state['topology']['subnets']},
                        'vulnerability': {v['vuln_id'] for v in state['vulnerabilities']}}
            for kind, values in registry.items():
                db.executemany('INSERT INTO node_index VALUES(?,?,?)', [(kind, value, i) for i, value in enumerate(sorted(values))])
            db.execute('DROP TABLE flow_members')  # 聚合完即移除工作表，不留中间副本。
            db.commit()
            db.execute('VACUUM')  # 回收工作表占用页，最终库只保留正式数据。
        checks = validate_dataset(temporary, flow_audit['counts']['retained_records'], count, sampling['selected_fact_count'])
        # 原始输入在处理期间若被其他进程修改，停止发布，避免混合版本。
        for row in files:
            if sha256(project / row['path']) != row['sha256']:
                raise ValueError('生成过程中输入改变，结果未发布：' + row['path'])
        manifest = {'generator': 'data_preprocessing.ait_gnn', 'schema_version': 1, 'status': 'complete',
                    'dataset': reference(output / 'cns.sqlite', project),
                    'prepared': reference(prepared, project), 'time': {'start': utc(begin), 'end_exclusive': utc(end),
                    'window_minutes': window_minutes, 'window_count': count, 'empty_windows': sum(m['records'] == 0 for m in metrics),
                    'min_records': min(m['records'] for m in metrics), 'max_records': max(m['records'] for m in metrics)},
                    'counts': flow_audit['counts'], 'known_hosts': len(known), 'vulnerability_facts': len(state['vulnerabilities']),
                    'vulnerability_allocation': {'path': reference(artifacts['facts'], project), 'sha256': sha256(artifacts['facts']),
                    'probability': sampling['probability'], 'seed': sampling['seed'], 'resampled': False},
                    'split': None, 'labels': None, 'feature_schema': FEATURE_SCHEMA, 'validation': checks,
                    'vpn_binding_intervals': len(bindings), 'source_manifest': files,
                    'missingness': {'vulnerabilities_without_service_binding': sum(v['matched_service'] is None for v in state['vulnerabilities']),
                                    'host_roles_not_verified': sum(h['role'] is None for h in state['hosts']),
                                    'topology_issues': state['issues']},
                    'code_sha256': {p.name: sha256(p) for p in sorted(Path(__file__).parent.glob('*.py'))},
                    'limitations': NOTES, 'database_sha256': sha256(temporary)}
        # 正式目录只发布四个有用途的文件，不复制原始数据、不创建备份或逐窗口重复快照。
        temporary.replace(output / 'cns.sqlite')
        write_csv(output / 'window_metrics.csv', metrics, list(metrics[0]))
        (output / 'README.txt').write_text(
            'AIT Canonical Network State 完整输入数据库\n\n'
            'cns.sqlite：唯一主数据集；states保存公共配置，windows关联当前observed_flows/accessibility。\n'
            'raw_records保存原始行、规范五元组及来源；重复行有duplicate_of，不重复进入统计。\n'
            'node_index是身份索引；temporal_ip_bindings保存有日志证据的VPN租约，读取器按窗口截取。\n'
            'window_metrics.csv：逐窗口记录数、关系数、主机覆盖率、策略冲突，便于VS Code查看。\n'
            'manifest.json：时间覆盖、源摘要、冻结漏洞校验、特征定义、验收结果和限制。\n\n'
            '在项目根目录的训练代码中读取（window_id从0开始）：\n'
            'from pathlib import Path\n'
            'from data_preprocessing.cns_graph import load_canonical_window, load_gnn_window\n'
            'path = Path("data/ait_gnn/cns.sqlite")\n'
            'state = load_canonical_window(path, 0)\n'
            'graph = load_gnn_window(path, 0)\n'
            'graph["nodes"][类型]["x"]为数值特征；graph["edges"][关系]["edge_index"]为局部索引。\n'
            '普通list按需转为torch张量，不要求安装GPU/PyG才能完成数据准备。\n'
            'split/y均为None。derived_fact.csv只是规则类型词表，不是窗口监督标签。\n\n'
            + '\n'.join(NOTES) + '\n', encoding='utf-8')
        write_json(marker, manifest)
        return {'status': 'complete', 'output': str(output), 'windows': count,
                'retained_records': flow_audit['counts']['retained_records'], 'vulnerability_facts': len(state['vulnerabilities']),
                'validation': checks['status'], 'split': None, 'details': 'manifest.json / window_metrics.csv'}
    finally:
        for suffix in ('', '-journal', '-wal', '-shm'):
            temporary.with_name(temporary.name + suffix).unlink(missing_ok=True)
