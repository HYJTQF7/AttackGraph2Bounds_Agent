"""Stage 1 (generation): reachability truth table of a generated network, and rendering of its
firewall rules as Shorewall config text.  "Reachability" = which (source host, destination host,
protocol, port) connections the firewalls allow; these become MulVAL `hacl(...)` facts.
Implemented independently of data_preprocessing.network.NetworkModel so that S1 step 5 can
cross-check the two.  (Old path: S1/lib_reach.py.)

生成器自己的可达真值表（独立于 NetworkModel 的实现），以及把规则写成 Shorewall 配置文本。

真值表按方案 5.4 第 4 项声明的 Shorewall 语义计算：
  1. 源、目的在同一区（且不是防火墙本机）：放行；
  2. 否则按 rules 文件顺序，第一条匹配的非 DNAT 规则决定放行或拒绝；没有匹配时按 policy 第一条匹配的区策略；
  3. 来自 inet 区、上面判为拒绝的流量，再看 DNAT：第一条匹配（源、协议、端口）的 DNAT 规则决定后端，后端正是目的主机时放行。
宏：SSH = tcp 22；DNS = 任意协议 53；Ping 只匹配 icmp（服务端点都是 tcp/udp，所以 Ping 规则不会放行它们）。
生成的规则只用 NetworkModel 支持的写法（ACCEPT/DROP/REJECT/DNAT 和三个宏、不带额外条件、选择器里没有 ! + []）。
"""
from __future__ import annotations

import copy
from collections import Counter

ACCEPT_ACTIONS = {'ACCEPT', 'SSH/ACCEPT', 'DNS/ACCEPT', 'Ping/ACCEPT'}
MACROS = {'SSH/ACCEPT': ('tcp', 22), 'DNS/ACCEPT': (None, 53), 'Ping/ACCEPT': ('icmp', None)}
PROTO_ALIASES = {'6': 'tcp', '17': 'udp', '1': 'icmp'}


def parse_ports(text) -> list[tuple[int, int]] | None:
    """目标：解析端口写法；输入如 '25,587'、'1000:2000'、'-'；输出 [(起, 止)] 或 None（任意端口）。"""
    text = str(text) if text is not None else '-'
    if text in ('-', 'all', ''):
        return None
    result = []
    for token in text.split(','):
        if ':' in token:
            low, high = token.split(':', 1)
            result.append((int(low), int(high)))
        else:
            result.append((int(token), int(token)))
    return result


def normalize_proto(text) -> str | None:
    """目标：统一协议写法；输入如 'tcp'、'6'、'-'、'all'；输出 'tcp'/'udp'/'icmp' 或 None（任意协议）。"""
    text = PROTO_ALIASES.get(str(text), str(text))
    return None if text in ('-', 'all', '') else text


class Reach:
    """一套规则下的可达判定器。主机用编号表示；防火墙本机的区记为 'fw'。"""

    def __init__(self, zone_of: dict[str, str], firewall: str, rules: list[dict], policies: list[list[str]]):
        """目标：编译规则；输入 {主机: 区}、防火墙编号、规则 list、区策略 [[源区, 目的区, 动作]]；输出实例。"""
        self.zone_of = dict(zone_of)
        self.firewall = firewall
        self.direct, self.dnat = [], []
        for rule in rules:
            compiled = {
                'action': rule['action'], 'origin': rule.get('origin', 'template'), 'id': rule.get('id'),
                'src_zone': rule['src']['zone'], 'src_hosts': None if rule['src'].get('hosts') is None else frozenset(rule['src']['hosts']),
                'dst_zone': rule['dst']['zone'], 'dst_hosts': None if rule['dst'].get('hosts') is None else list(rule['dst']['hosts']),
                'macro': MACROS.get(rule['action']), 'proto': normalize_proto(rule.get('proto', '-')),
                'ports': parse_ports(rule.get('dport', '-'))}
            (self.dnat if rule['action'] == 'DNAT' else self.direct).append(compiled)
        self.policies = [list(p[:3]) for p in policies]

    def zone(self, host: str) -> str:
        """目标：取主机在 Shorewall 里的区；输入主机编号；输出区名（防火墙为 'fw'）。"""
        return 'fw' if host == self.firewall else self.zone_of[host]

    @staticmethod
    def _selector(zone_sel: str, hosts_sel, host: str, zone: str, destination: bool = False) -> bool:
        """目标：判断选择器是否命中；输入选择器的区和主机集合、主机、主机所在区；输出 bool。"""
        if zone_sel not in ('all', zone):
            return False
        return hosts_sel is None or host in hosts_sel

    @staticmethod
    def _service(rule: dict, proto: str, port: int) -> bool:
        """目标：判断规则的协议和端口是否命中；输入编译后的规则、协议、端口；输出 bool。"""
        if rule['macro'] is not None:
            macro_proto, macro_port = rule['macro']
            if macro_proto == 'icmp':
                return False
            return (macro_proto is None or macro_proto == proto) and port == macro_port
        if rule['proto'] is not None and rule['proto'] != proto:
            return False
        return rule['ports'] is None or any(low <= port <= high for low, high in rule['ports'])

    def decide(self, src: str, dst: str, proto: str, port: int) -> tuple[bool, str, str]:
        """目标：判定一条访问；输入源主机、目的主机、协议、端口；输出 (是否放行, 依据, 来源)。

        依据为 same_zone / rule / policy / dnat；来源为决定这条判定的规则的 origin（template、exception、misconfig:类型）。
        """
        sz, dz = self.zone(src), self.zone(dst)
        if sz == dz and sz != 'fw':
            return True, 'same_zone', 'template'
        verdict = None
        for rule in self.direct:
            if (self._selector(rule['src_zone'], rule['src_hosts'], src, sz)
                    and self._selector(rule['dst_zone'], rule['dst_hosts'], dst, dz)
                    and self._service(rule, proto, port)):
                verdict = (rule['action'] in ACCEPT_ACTIONS, 'rule', rule['origin'])
                break
        if verdict is None:
            for policy_src, policy_dst, action in self.policies:
                if policy_src in ('all', sz) and policy_dst in ('all', dz):
                    verdict = (action == 'ACCEPT', 'policy', 'template')
                    break
        if verdict is None:
            raise ValueError(f'没有可用的区策略：{sz} -> {dz}')
        if verdict[0] or sz != 'inet':
            return verdict
        for rule in self.dnat:
            if self._selector(rule['src_zone'], rule['src_hosts'], src, sz) and self._service(rule, proto, port):
                if rule['dst_hosts'] and rule['dst_hosts'][0] == dst:
                    return True, 'dnat', rule['origin']
                break                                   # 第一条匹配的 DNAT 已把流量转给别的后端
        return verdict

    def dnat_hit(self, source: str, proto: str, port: int) -> bool:
        """目标：判断来自某个外网主机的（协议, 端口）会不会被某条 DNAT 截走；输入外网源主机、协议、端口；输出 bool。

        用于检查防火墙本机服务是否与 DNAT 冲突：NetworkModel 对这种情况会判成放行（转给后端），而真值表按规则判定。
        """
        zone = self.zone(source)
        return any(self._selector(r['src_zone'], r['src_hosts'], source, zone) and self._service(r, proto, port) for r in self.dnat)

    def table(self, sources: list[str], endpoints: list[tuple[str, str, int]]) -> tuple[dict, Counter]:
        """目标：计算整张真值表；输入源主机 list、服务端点 [(主机, 协议, 端口)]；输出 ({(源,目的,协议,端口): 来源}, 依据计数)。

        只返回放行的条目；不在其中的（源, 端点）组合都是拒绝。
        """
        allowed, reasons = {}, Counter()
        for src in sources:
            for dst, proto, port in endpoints:
                if dst == src:
                    continue
                ok, reason, origin = self.decide(src, dst, proto, port)
                reasons[reason + (':allow' if ok else ':deny')] += 1
                if ok:
                    allowed[(src, dst, proto, port)] = origin
        return allowed, reasons


# ------------------------------------------------------------------ Shorewall 文本
def selector_text(selector: dict, ip_of: dict[str, str]) -> str:
    """目标：写出地址选择器；输入 {'zone', 'hosts'}、{主机: IP}；输出如 'lan' 或 'lan:10.1.2.3,10.1.2.4'。"""
    if selector.get('hosts') is None or selector['zone'] == 'fw':
        return selector['zone']
    return selector['zone'] + ':' + ','.join(ip_of[h] for h in selector['hosts'])


def rule_line(rule: dict, ip_of: dict[str, str]) -> str:
    """目标：把一条规则写成 rules 文件的一行；输入规则 dict、{主机: IP}；输出 str（8 列，不用的列写 '-'）。"""
    src, dst = selector_text(rule['src'], ip_of), selector_text(rule['dst'], ip_of)
    if rule['action'] in MACROS:
        return f"{rule['action']}\t{src}\t{dst}\t-\t-\t-\t-\t-"
    return f"{rule['action']}\t{src}\t{dst}\t{rule.get('proto', '-')}\t{rule.get('dport', '-')}\t-\t-\t-"


def render_shorewall(network: dict, rules: list[dict]) -> dict[str, str]:
    """目标：把一个网络的区、策略和规则写成 Shorewall 配置文本；输入 network dict、规则 list；输出 {文件名: 文本}。"""
    ip_of = {h['id']: h['ip'] for h in network['hosts']}
    ip_of[network['internet']['id']] = network['internet']['ip']
    zones = list(network['zones'])
    files = {
        'zones': 'fw\tfirewall\n' + ''.join(f'{z}\tipv4\n' for z in zones),
        'interfaces': '?FORMAT 2\n' + ''.join(f'{z}\teth{i}\t-\n' for i, z in enumerate(zones)),
        'policy': ''.join(f'{s}\t{d}\t{a}\n' for s, d, a in network['policies']),
        'rules': '?SECTION NEW\n' + ''.join(rule_line(r, ip_of) + '\n' for r in rules),
        'params': ''}
    return files


def equivalent_rules(rules: list[dict], rng) -> list[dict]:
    """目标：写出一份语义等价、写法不同的规则（借鉴 ToDiff 的等价配置差分）；输入规则 list、numpy Generator；输出新规则 list。

    做法：拆开多主机的 ACCEPT 规则；调换非 DNAT 规则的顺序（只有全部是放行动作时才调换）；单端口改写成 'p:p'、
    端口列表换序；再插入一条重复规则。DNAT 规则保持原有先后（DNAT 之间的先后决定后端）。
    """
    dnat = [copy.deepcopy(r) for r in rules if r['action'] == 'DNAT']
    others = []
    for rule in rules:
        if rule['action'] == 'DNAT':
            continue
        rule = copy.deepcopy(rule)
        if rule['action'] not in MACROS:
            ports = str(rule.get('dport', '-'))
            if ports.isdigit() and rng.random() < 0.3:
                rule['dport'] = f'{ports}:{ports}'
            elif ',' in ports:
                tokens = ports.split(',')
                rng.shuffle(tokens)
                rule['dport'] = ','.join(tokens)
        split_side = None
        if rule['action'] == 'ACCEPT':
            for side in ('dst', 'src'):
                if rule[side].get('hosts') and len(rule[side]['hosts']) > 1 and rng.random() < 0.5:
                    split_side = side
                    break
        if split_side:
            for host in rule[split_side]['hosts']:
                part = copy.deepcopy(rule)
                part[split_side]['hosts'] = [host]
                others.append(part)
        else:
            others.append(rule)
    if all(r['action'] in ACCEPT_ACTIONS for r in others):
        order = rng.permutation(len(others))
        others = [others[i] for i in order]
        if others:
            duplicate = copy.deepcopy(others[int(rng.integers(len(others)))])
            others.insert(int(rng.integers(len(others) + 1)), duplicate)
    return dnat + others
