"""Stage 1 (generation, check only): an in-memory NetworkModel for generated networks, used by
experiments/S1_generation/step5_check_round_trip.py to verify that the generator's reachability
truth table matches the independent NetworkModel decision logic.  (Old path: S1/lib_netmodel.py.)

给现有 NetworkModel 加"从内存读配置"的入口（方案 5.4 第 3 项）。

只替换读取部分：主机地址、防火墙网卡、本机防火墙状态、Shorewall 表都从生成的网络得到；
切分 Shorewall 表的方式照抄 NetworkModel.__init__；判定逻辑（decision、configured_edges 等）完全不改，直接继承。
"""
from __future__ import annotations

import re

from a2b.common import PROJECT
from data_preprocessing.network import NetworkModel


def split_table(text: str, params: dict[str, str]) -> list[dict]:
    """目标：按 NetworkModel 的方式切分一个 Shorewall 表；输入文本、params；输出 [{'tokens','source','line'}]。"""
    rows = []
    for number, line in enumerate(text.splitlines(), 1):
        body = line.split('#', 1)[0].strip()
        if not body or body.startswith('?'):
            continue
        body = re.sub(r'\$(\w+)', lambda m: params.get(m[1], m[0]), body)
        rows.append({'tokens': body.split(), 'source': 'in_memory', 'line': number})
    return rows


class InMemoryNetworkModel(NetworkModel):
    """NetworkModel 的子类：配置来自内存中的生成网络，判定逻辑不变。"""

    def __init__(self, network: dict, files: dict[str, str]):
        """目标：由生成网络和 Shorewall 文本建立模型；输入 network dict、{文件名: 文本}；输出实例。"""
        self.raw, self.project = None, PROJECT
        self.source_files = set()
        self.servers, self.ip_hosts, self.ambiguous, self.zones, self.tables = {}, {}, set(), {}, {}
        self.host_firewalls = {}
        self.assumptions = ['生成网络：配置完整可见（S1）']
        self.firewall = network['firewall']
        zone_order = list(network['zones'])
        for host in network['hosts'] + [network['internet']]:
            if host['id'] == self.firewall:
                interfaces = [{'interface': f'eth{i}', 'address': network['firewall_interfaces'][z],
                               'network': network['zones'][z]} for i, z in enumerate(zone_order)]
            else:
                interfaces = [{'interface': 'eth0', 'address': host['ip'], 'network': network['zones'][host['zone']]}]
            self.servers[host['id']] = {'interfaces': interfaces}
            for item in interfaces:
                if item['address'] in self.ip_hosts and self.ip_hosts[item['address']] != host['id']:
                    self.ambiguous.add(item['address'])
                self.ip_hosts[item['address']] = host['id']
            self.host_firewalls[host['id']] = host.get('host_firewall', 'unknown')
        params = {}
        for line in files.get('params', '').splitlines():
            match = re.fullmatch(r'\s*(\w+)\s*=\s*([^#\s]+)\s*', line)
            if match:
                params[match[1]] = match[2]
        for name in ('interfaces', 'zones', 'policy', 'rules', 'snat'):
            self.tables[name] = split_table(files.get(name, ''), params)
        firewall_interfaces = self.servers[self.firewall]['interfaces']
        for row in self.tables['interfaces']:
            tokens = row['tokens']
            if len(tokens) < 2:
                continue
            interface = next((i for i in firewall_interfaces if i['interface'] == tokens[1]), None)
            if interface:
                self.zones[tokens[0]] = interface['network']


def endpoint_list(network: dict) -> list[dict]:
    """目标：把生成网络的服务端点写成 configured_edges 需要的格式；输入 network；输出 [{'host','protocol','port','bind_address','bind_scope'}]。"""
    return [{'host': host, 'protocol': proto, 'port': int(port), 'bind_address': '0.0.0.0', 'bind_scope': 'wildcard'}
            for host, proto, port in network['endpoints']]


def decisions(model: NetworkModel, endpoints: list[dict]) -> dict[tuple, tuple[str, str]]:
    """目标：用 NetworkModel 判定全部（源主机, 端点）；输入模型、端点 list；输出 {(源,目的,协议,端口): (状态, 原因)}。"""
    result = {}
    for item in model.configured_edges(endpoints):
        result[(item['src_host'], item['dst_host'], item['protocol'], int(item['port']))] = (item['status'], item.get('reason', ''))
    return result
