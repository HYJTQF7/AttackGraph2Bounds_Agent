"""只读 CNS/GNN 读取器：SQLite → 完整窗口状态 → 无训练依赖的异构图数组。

仅用固定语义编码；不拟合全数据类别词表、均值或方差，不使用攻击标注。
返回普通 Python list，可在训练代码中按需转为 torch.Tensor / PyG HeteroData。
"""
from __future__ import annotations

import copy
import json
import math
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .common import utc
from .cns_state import identifier


FEATURE_SCHEMA = {
    'host': ['known_inventory_host', 'log1p_service_count', 'has_known_run_as'],
    'subnet': ['ipv4', 'ipv6', 'prefix_length_fraction', 'vpn_pool'],
    'vulnerability': ['remote_exploit', 'local_exploit', 'other_exploit',
                      'privilege_escalation', 'denial_of_service', 'other_impact', 'service_binding_known'],
    'observed': ['tcp', 'udp', 'other_protocol', 'dst_port_div_65535', 'log1p_records',
                 'log1p_source_ports', 'first_start_offset_fraction', 'last_start_offset_fraction'],
    'accessibility': ['tcp', 'udp', 'other_protocol', 'dst_port_div_65535'],
    'membership': ['temporal_membership'], 'has_vulnerability': ['service_binding_known'],
    'normalization': 'fixed port/prefix/time units and log1p counts; no fitted scaler or category vocabulary',
    'not_encoded': ['IP numeric magnitude', 'host name', 'role/group labels', 'raw attack annotations',
                    'CVE/program text categories', 'full-flow bytes/packets that can extend beyond window'],
}


@contextmanager
def open_readonly(path: Path) -> Iterator[sqlite3.Connection]:
    """目标：保护输入并自动关闭连接；输入 Path；输出只读 Connection 的上下文管理器。"""
    db = sqlite3.connect(path.resolve().as_uri() + '?mode=ro', uri=True)
    try:
        yield db
    finally:
        db.close()


def load_canonical_window(path: Path, window_id: int) -> dict:
    """目标：还原 CNS_t；输入数据库 Path、窗口 int；输出含 S_t/O_t/accessibility/provenance 的 dict。

    数据库存一份公共 S；本函数仅关联当前 O，不累计过去流量。VPN 结束时间未到窗口末时隐去，
    防止将未来的注销时间暴露给当前窗口。窗口状态按窗口结束前一微秒读取。
    """
    with open_readonly(path) as db:
        row = db.execute('SELECT start_us,end_us,split,base_state_version,state_version FROM windows WHERE window_id=?', (window_id,)).fetchone()
        if row is None:
            raise KeyError(f'不存在窗口 {window_id}')
        start, end, split, base, version = row
        state = json.loads(db.execute('SELECT payload FROM states WHERE state_version=?', (base,)).fetchone()[0])
        flows = [json.loads(r[0]) for r in db.execute('SELECT payload FROM observed_flows WHERE window_id=? ORDER BY flow_id', (window_id,))]
        access = [json.loads(r[0]) for r in db.execute('SELECT payload FROM accessibility WHERE window_id IN (-1,?) ORDER BY window_id,accessibility_id', (window_id,))]
        known = {h['host_id']: h for h in state['hosts']}
        required = {f[k] for f in flows for k in ('src_host_id', 'dst_host_id')}
        required |= {a[k] for a in access for k in ('src_host_id', 'dst_host_id')}
        for hid in sorted(required - known.keys()):
            payload = db.execute('SELECT payload FROM endpoints WHERE host_id=?', (hid,)).fetchone()
            if payload is None:
                raise ValueError('窗口包含没有实体定义的端点：' + hid)
            known[hid] = json.loads(payload[0])
        visible = []
        for payload, in db.execute('SELECT payload FROM temporal_ip_bindings WHERE start_us<? AND end_us>? ORDER BY start_us,binding_id', (end, start)):
            binding = json.loads(payload)
            active = binding['start_us'] <= end - 1 < binding['end_us']
            binding['active_at_window_end'] = active
            binding['start_time'] = utc(binding['start_us'])
            if binding['end_us'] >= end or binding['end_censored']:
                binding.update(end_us=None, end_reason=None, end_censored=True)
                binding.pop('end_source_ref', None)
            binding['end_time'] = utc(binding['end_us']) if binding['end_us'] is not None else None
            visible.append(binding)
            if active:
                host = known[binding['host_id']]
                host['ips'] = sorted(set(host['ips']) | {binding['ip']})
                import ipaddress
                for subnet in state['topology']['subnets']:
                    if subnet['kind'] == 'vpn_address_pool' and ipaddress.ip_address(binding['ip']) in ipaddress.ip_network(subnet['cidr']):
                        if subnet['subnet_id'] not in host['subnet_ids']:
                            host['subnet_ids'].append(subnet['subnet_id'])
                        state['topology']['links'].append({'host_id': host['host_id'], 'subnet_id': subnet['subnet_id'],
                                                          'kind': 'temporal_vpn_membership', 'ip': binding['ip'],
                                                          'source_refs': [binding['source_ref']]})
                host['subnet_ids'] = sorted(set(host['subnet_ids']))
                host['subnet_id'] = host['subnet_ids'][0] if len(host['subnet_ids']) == 1 else None
        state['hosts'] = sorted(known.values(), key=lambda r: r['host_id'])
        state['topology']['temporal_ip_bindings'] = visible
        provenance = json.loads(db.execute("SELECT payload FROM metadata WHERE key='provenance'").fetchone()[0])
    return {'window': {'window_id': window_id, 'start_time': utc(start), 'end_time': utc(end),
                       'start_us': start, 'end_us': end, 'split': split, 'state_version': version,
                       'base_state_version': base, 'state_as_of': utc(end - 1)},
            **state, 'observed_flows': flows, 'accessibility': access, 'provenance': provenance}


def protocol_features(protocol: str) -> list[float]:
    """目标：按固定协议语义编码；输入 str；输出三维 list[float]，不使用数据拟合。"""
    return [float(protocol == 'tcp'), float(protocol == 'udp'), float(protocol not in ('tcp', 'udp'))]


def graph_arrays(snapshot: dict, global_indices: dict[tuple[str, str], int] | None = None) -> dict:
    """目标：将 CNS 转为 GNN 异构图；输入快照 dict、可选全库身份索引 dict；输出 nodes/edges/features dict。

    edge_index 是当前图各类型的局部零起始索引；global_index 仅作跨窗口身份追踪，不能当作数值特征。
    服务按流程保留在 Host 属性；漏洞为五元组对应的节点，连边表示关联而非已发生利用。
    """
    import ipaddress
    hosts = sorted(snapshot['hosts'], key=lambda r: r['host_id'])
    subnets = sorted(snapshot['topology']['subnets'], key=lambda r: r['subnet_id'])
    vulns = sorted(snapshot['vulnerabilities'], key=lambda r: r['vuln_id'])
    ids = {'host': [h['host_id'] for h in hosts], 'subnet': [s['subnet_id'] for s in subnets],
           'vulnerability': [v['vuln_id'] for v in vulns]}
    indices = {kind: {value: i for i, value in enumerate(values)} for kind, values in ids.items()}
    x = {'host': [[float(h['known_host']), math.log1p(len(h['services'])),
                   float(any(s['run_as'] is not None for s in h['services']))] for h in hosts],
         'subnet': [], 'vulnerability': []}
    for subnet in subnets:
        net = ipaddress.ip_network(subnet['cidr'])
        x['subnet'].append([float(net.version == 4), float(net.version == 6),
                            net.prefixlen / net.max_prefixlen, float(subnet['kind'] == 'vpn_address_pool')])
    for vuln in vulns:
        exploit, impact = vuln['exploit_method'], vuln['impact_type']
        x['vulnerability'].append([float(exploit == 'remoteExploit'), float(exploit == 'localExploit'),
                                  float(exploit not in ('remoteExploit', 'localExploit')),
                                  float(impact == 'privEscalation'), float(impact == 'denialOfService'),
                                  float(impact not in ('privEscalation', 'denialOfService')),
                                  float(vuln['matched_service'] is not None)])
    nodes = {kind: {'node_ids': values, 'x': x[kind],
                    'global_index': [global_indices[(kind, v)] for v in values] if global_indices is not None else None}
             for kind, values in ids.items()}
    nodes['host']['attributes'] = [{'ips': h['ips'], 'entity_kind': h['entity_kind'], 'role': h['role'],
                                  'services': h['services']} for h in hosts]
    nodes['subnet']['attributes'] = [{'cidr': s['cidr'], 'kind': s['kind']} for s in subnets]
    nodes['vulnerability']['attributes'] = [{k: v[k] for k in ('cve_id', 'program', 'exploit_method', 'impact_type',
                                                               'installed_versions', 'matched_service')} for v in vulns]
    edges = {}

    def add(src_type: str, relation: str, dst_type: str, src: str, dst: str, features: list[float], eid: str) -> None:
        """目标：登记单条有类型的边；输入类型/ID str、特征 list；输出 None，未知引用报错。"""
        key = src_type + '__' + relation + '__' + dst_type
        edge = edges.setdefault(key, {'src_type': src_type, 'relation': relation, 'dst_type': dst_type,
                                      'edge_index': [[], []], 'edge_attr': [], 'edge_ids': []})
        edge['edge_index'][0].append(indices[src_type][src])
        edge['edge_index'][1].append(indices[dst_type][dst])
        edge['edge_attr'].append(features)
        edge['edge_ids'].append(eid)

    for link in snapshot['topology']['links']:
        feat = [float(link['kind'] == 'temporal_vpn_membership')]
        eid = identifier('membership', link)
        add('host', 'member_of', 'subnet', link['host_id'], link['subnet_id'], feat, eid)
        add('subnet', 'has_member', 'host', link['subnet_id'], link['host_id'], feat, eid)
    for vuln in vulns:
        feat = [float(vuln['matched_service'] is not None)]
        add('host', 'has_vulnerability', 'vulnerability', vuln['host_id'], vuln['vuln_id'], feat, vuln['vuln_id'])
        add('vulnerability', 'on_host', 'host', vuln['vuln_id'], vuln['host_id'], feat, vuln['vuln_id'])
    start, end = snapshot['window']['start_us'], snapshot['window']['end_us']
    for flow in snapshot['observed_flows']:
        feat = protocol_features(flow['protocol']) + [flow['dst_port'] / 65535, math.log1p(flow['record_count']),
                math.log1p(len(flow['src_ports_seen'])), (flow['first_seen_us'] - start) / (end - start),
                (flow['last_seen_us'] - start) / (end - start)]
        add('host', 'observed', 'host', flow['src_host_id'], flow['dst_host_id'], feat, flow['flow_id'])
    for access in snapshot['accessibility']:
        feat = protocol_features(access['protocol']) + [access['dst_port'] / 65535]
        add('host', 'access_' + access['status'], 'host', access['src_host_id'], access['dst_host_id'], feat, access['accessibility_id'])
    for kind, node in nodes.items():
        if len(node['x']) != len(node['node_ids']) or any(len(row) != len(FEATURE_SCHEMA[kind]) for row in node['x']):
            raise ValueError('节点特征尺寸错误')
        if any(not math.isfinite(v) for row in node['x'] for v in row):
            raise ValueError('节点特征出现 NaN/Inf')
    for edge in edges.values():
        if any(not math.isfinite(v) for row in edge['edge_attr'] for v in row):
            raise ValueError('边特征出现 NaN/Inf')
    return {'window_id': snapshot['window']['window_id'], 'nodes': nodes, 'edges': edges,
            'feature_schema': copy.deepcopy(FEATURE_SCHEMA), 'y': None, 'split': None}


def load_gnn_window(path: Path, window_id: int) -> dict:
    """目标：供后续训练直接读取一张输入图；输入 Path、窗口 int；输出普通 list 构成的异构图 dict，无监督标签。"""
    snapshot = load_canonical_window(path, window_id)
    with open_readonly(path) as db:
        index = {(kind, value): i for kind, value, i in db.execute('SELECT node_type,node_id,node_index FROM node_index')}
    return graph_arrays(snapshot, index)


def load_raw_record(path: Path, source_record_id: str) -> dict:
    """目标：按观测的raw_refs追溯原始行；输入 SQLite Path、ID str；输出含原始列/规范五元组/来源的 dict，只供核对。"""
    with open_readonly(path) as db:
        row = db.execute('SELECT source_file,line,duplicate_of,raw_fields,normalized_fields FROM raw_records WHERE source_record_id=?',
                         (source_record_id,)).fetchone()
    if row is None:
        raise KeyError(source_record_id)
    return {'source_record_id': source_record_id, 'source_file': row[0], 'line': row[1],
            'duplicate_of': row[2], 'raw_fields': json.loads(row[3]), 'normalized_fields': json.loads(row[4]),
            'usage': 'provenance only; raw annotations must not become input features'}
