"""AIT静态网络模型：三值判定、显式NAT，不用未观测代表不允许。"""
from __future__ import annotations

import csv
import ipaddress
import json
import re
from decimal import Decimal
from pathlib import Path

import yaml
from tqdm import tqdm

from .common import reference, utc
from .services import config_directory


def normalized_header(value: str) -> str:
    """目标：去除Tstat列编号；输入str；输出str。"""
    return re.sub(r':\d+$', '', re.sub(r'^#(?:\d+#)?', '', value))


def flow_records(raw: Path, project: Path, start_us: int | None = None, end_us: int | None = None,
                 include_incomplete: bool = False):
    """目标：流式提取真实五元组；输入raw/项目Path、时间int|None、bool；输出事件dict生成器。"""
    names = ['tcp_complete.csv', 'udp_complete.csv']
    if include_incomplete:
        names.append('tcp_nocomplete.csv')
    for name in names:
        path = raw/'netflows'/name
        protocol = 'udp' if name.startswith('udp') else 'tcp'
        with path.open(encoding='utf-8', newline='') as stream:
            reader = csv.DictReader(stream)
            reader.fieldnames = [normalized_header(k) for k in reader.fieldnames or []]
            required = {'c_ip','c_port','s_ip','s_port', 'c_first_abs' if protocol == 'udp' else 'first'}
            if not required <= set(reader.fieldnames):
                raise ValueError(f'{path}缺少五元组/时间字段')
            for number, row in enumerate(tqdm(reader, desc=name, unit='flow'), 2):
                try:
                    timestamp = int(Decimal(row['c_first_abs' if protocol == 'udp' else 'first'])*1000)
                    sport, dport = int(row['c_port']), int(row['s_port'])
                    ipaddress.ip_address(row['c_ip']); ipaddress.ip_address(row['s_ip'])
                    if not (0 <= sport <= 65535 and 0 <= dport <= 65535):
                        raise ValueError('端口超界')
                except (ValueError, ArithmeticError) as error:
                    yield {'status':'malformed', 'source':reference(path, project), 'line':number, 'reason':str(error)}
                    continue
                if start_us is not None and timestamp < start_us or end_us is not None and timestamp >= end_us:
                    yield {'status':'outside_time', 'source':reference(path, project), 'line':number}
                    continue
                yield {'status':'accepted', 'event_id':f'{name}:{number}', 'timestamp_us':timestamp,
                       'timestamp':utc(timestamp), 'raw_src':row['c_ip'], 'raw_dst':row['s_ip'],
                       'src_port':sport, 'dst_port':dport, 'protocol':protocol,
                       'source':reference(path, project), 'line':number,
                       'connection_class':path.stem, 'labels_used':False}


class NetworkModel:
    """输入场景Path；提供allow/deny/unknown判定。只解释明确支持的Shorewall子集。"""
    def __init__(self, raw: Path, project: Path):
        """目标：读取拓扑/实际防火墙；输入两个Path；输出初始化实例。"""
        self.raw, self.project = raw, project
        servers_path = raw/'logs/processing/config/servers.yaml'
        self.source_files = {servers_path}
        self.servers = yaml.safe_load(servers_path.read_text())
        self.ip_hosts, self.ambiguous, self.zones, self.tables = {}, set(), {}, {}
        self.firewall = None
        self.host_firewalls = {}
        self.assumptions = ['固定采集快照，不代表所有日志时刻的策略', '同一子网允许直接通信；主机UFW启用或状态未知时不自动放行',
                            '未捕获的其他主机防火墙/动态路由不在模型中', '代理请求单独记录，不展开为任意网络连通']
        for path in sorted((raw/'logs/gather').glob('*/facts.json')):
            self.source_files.add(path)
            host = path.parent.name
            asset = json.loads(path.read_text())['ansible_facts']
            self.servers.setdefault(host, {})['interfaces'] = []
            for ip in asset.get('all_ipv4_addresses', []):
                if ip in self.ip_hosts and self.ip_hosts[ip] != host:
                    self.ambiguous.add(ip)
                self.ip_hosts[ip] = host
            for interface in asset.get('interfaces', []):
                data = asset.get(interface, {}).get('ipv4', {})
                if interface != 'lo' and data.get('address') and data.get('netmask'):
                    self.servers[host]['interfaces'].append({'interface':interface, 'address':data['address'],
                        'network':str(ipaddress.ip_network(f"{data['address']}/{data['netmask']}", strict=False))})
            config = config_directory(raw, host)
            ufw = config/'ufw/ufw.conf'
            if ufw.is_file():
                self.source_files.add(ufw)
            self.host_firewalls[host] = ('disabled' if re.search(r'^\s*ENABLED=no\s*$', ufw.read_text(), re.M) else 'enabled_or_unknown') if ufw.is_file() else 'unknown'
            shorewall = config/'shorewall'
            if not shorewall.is_dir():
                continue
            if self.firewall is not None:
                raise ValueError('当前静态解释器只支持一台Shorewall边界设备，不能忽略多防火墙')
            self.firewall = host
            params = {}
            for line in (shorewall/'params').read_text().splitlines():
                match = re.fullmatch(r'\s*(\w+)\s*=\s*([^#\s]+)\s*', line)
                if match:
                    params[match[1]] = match[2]
            for name in ('interfaces','zones','policy','rules','snat'):
                path = shorewall/name
                if path.is_file():
                    self.source_files.add(path)
                rows = []
                if path.is_file():
                    for number, line in enumerate(path.read_text().splitlines(), 1):
                        text = line.split('#', 1)[0].strip()
                        if not text or text.startswith('?'):
                            continue
                        text = re.sub(r'\$(\w+)', lambda m:params.get(m[1],m[0]), text)
                        rows.append({'tokens':text.split(), 'source':reference(path,project), 'line':number})
                self.tables[name] = rows
            for row in self.tables['interfaces']:
                tokens = row['tokens']
                if len(tokens) < 2:
                    continue
                interface = next((i for i in self.servers[host]['interfaces'] if i['interface']==tokens[1]), None)
                if interface:
                    self.zones[tokens[0]] = interface['network']

    def host(self, address: str) -> str:
        """目标：解析地址身份；输入IP str；输出主机str，歧义不强行映射。"""
        return self.ip_hosts[address] if address in self.ip_hosts and address not in self.ambiguous else 'ip_'+address.replace('.','_').replace(':','_')

    def addresses(self, host: str) -> list[str]:
        """目标：取得已采集的非回环地址；输入主机str；输出list[str]。"""
        return [i['address'] for i in self.servers.get(host,{}).get('interfaces',[])]

    def zone(self, address: str) -> str | None:
        """目标：按实际网卡子网识别区；输入IP str；输出区str|None。"""
        value = ipaddress.ip_address(address)
        for zone, network in self.zones.items():
            if value.version==ipaddress.ip_network(network).version and value in ipaddress.ip_network(network):
                return zone
        # 未声明的外部IP没有完整路由证据，不能只凭“公网地址”猜成同一子网。
        return None

    def selector(self, text: str, zone: str | None, address: str) -> bool | None:
        """目标：判断zone[:IP/CIDR]选择器；输入三个str；输出bool|None。"""
        if '$' in text or any(c in text for c in ('!','+','[',']')):
            return None
        prefix, _, suffix = text.partition(':')
        if zone is None:
            return None
        if prefix not in ('all', zone):
            return False
        if not suffix or suffix=='-':
            return True
        try:
            return any(ipaddress.ip_address(address) in ipaddress.ip_network(x, strict=False) for x in suffix.split(','))
        except ValueError:
            return None

    @staticmethod
    def port_matches(value: str, port: int) -> bool | None:
        """目标：匹配端口集合/闭区间；输入str、int；输出bool|None。"""
        if value in ('-', 'all'):
            return True
        try:
            for token in value.split(','):
                if ':' in token:
                    start,end=map(int,token.split(':'))
                    if start <= port <= end:
                        return True
                elif int(token)==port:
                    return True
            return False
        except ValueError:
            return None

    def rule_matches(self, row: dict, sz: str | None, dz: str | None, src: str, dst: str,
                     protocol: str, port: int, source_port: int | None) -> bool | None:
        """目标：解释单条规则条件；输入规则/区/端点/端口；输出bool|None。"""
        t = row['tokens']
        if len(t)<3:
            return None
        action, source, dest = t[:3]
        matches=[self.selector(source,sz,src),self.selector(dest,dz,dst)]
        macro=action.split('/')[0] if '/' in action else None
        if macro in ('SSH','DNS','Ping'):
            required={'SSH':('tcp',22),'DNS':(protocol,53),'Ping':('icmp',0)}[macro]
            matches.append(protocol==required[0] and port==required[1])
        elif macro:
            matches.append(None)
        else:
            proto=t[3] if len(t)>3 else 'all'
            proto={'6':'tcp','17':'udp','1':'icmp'}.get(proto,proto)
            matches.append(proto in ('all','-',protocol) if proto in ('all','-','tcp','udp','icmp') else None)
            matches.append(self.port_matches(t[4] if len(t)>4 else '-',port))
            if len(t)>5 and t[5]!='-':
                matches.append(None if source_port is None else self.port_matches(t[5],source_port))
            # 源/目标原始地址、限速、连接标志等条件不省略成无条件允许。
            if any(x!='-' for x in t[6:]):
                matches.append(None)
        return False if False in matches else (None if None in matches else True)

    def decision(self, src: str, dst: str, protocol: str, port: int,
                 source_port: int | None = None) -> dict:
        """目标：静态路径三值判断；输入真实IP/协议/端口；输出含证据的dict。"""
        sh,dh=self.host(src),self.host(dst)
        sz='fw' if sh==self.firewall else self.zone(src)
        dz='fw' if dh==self.firewall else self.zone(dst)
        base={'logical_src':sh,'logical_dst':dh,'dst_port':port,'protocol':protocol}
        def answer(status: str, reason: str, evidence=None) -> dict:
            """目标：统一三值判定结构；输入状态/原因str与证据；输出dict。"""
            return {**base,'status':status,'reason':reason,'evidence':evidence or []}
        if ipaddress.ip_address(dst).is_loopback:
            return answer('deny','loopback_not_remote')
        if not self.firewall or sz is None or dz is None:
            return answer('unknown','unresolved_route_or_zone')
        if dh in self.host_firewalls and dh!=self.firewall and self.host_firewalls[dh]!='disabled':
            return answer('unknown','host_firewall_not_proven_disabled')
        # 边界外部地址的DNAT：保留实际入口IP，输出逻辑后端而不是复制其漏洞到防火墙。
        if sz=='inet' and dh==self.firewall:
            for row in self.tables.get('rules',[]):
                t=row['tokens']
                if t[0]!='DNAT':
                    continue
                probe=self.rule_matches(row,sz,t[2].split(':')[0],src,t[2].split(':',1)[-1],protocol,port,source_port)
                if probe is None:
                    return answer('unknown','unsupported_dnat_condition',[row])
                if probe:
                    backend=t[2].split(':',1)[1]
                    if self.host(backend) not in self.servers:
                        return answer('unknown','unresolved_dnat_backend',[row])
                    if self.host_firewalls.get(self.host(backend))!='disabled':
                        return answer('unknown','backend_host_firewall_unknown',[row])
                    return {**answer('allow','explicit_dnat',[row]),'logical_dst':self.host(backend),
                            'backend_ip':backend,'ingress_ip':dst,'projection':'host_identity_after_dnat'}
        if sz==dz and sz!='fw':
            return answer('allow','same_subnet_under_recorded_host_policy')
        for row in self.tables.get('rules',[]):
            action=row['tokens'][0]
            if action=='DNAT':
                continue
            matched=self.rule_matches(row,sz,dz,src,dst,protocol,port,source_port)
            if matched is None:
                return answer('unknown','unsupported_earlier_rule',[row])
            if matched:
                return answer('allow' if action in ('ACCEPT','SSH/ACCEPT','DNS/ACCEPT','Ping/ACCEPT') else ('deny' if action in ('DROP','REJECT') else 'unknown'),'explicit_rule',[row])
        for row in self.tables.get('policy',[]):
            t=row['tokens']
            if len(t)>=3 and t[0] in ('all',sz) and t[1] in ('all',dz):
                return answer('allow' if t[2]=='ACCEPT' else ('deny' if t[2] in ('DROP','REJECT') else 'unknown'),'zone_policy',[row])
        return answer('unknown','no_supported_policy')

    def configured_edges(self, endpoints: list[dict]):
        """目标：对已知服务计算有向可达关系；输入端点list；输出含判定的dict生成器。"""
        seen=set()
        for src in sorted(self.servers):
            for endpoint in endpoints:
                dst=endpoint['host']
                key=(src,dst,endpoint['protocol'],endpoint['port'],endpoint['bind_address'])
                if key in seen or src==dst or endpoint['bind_scope'] in ('loopback','unknown'):
                    continue
                seen.add(key)
                try:
                    if ipaddress.ip_address(endpoint['bind_address']).version!=4:
                        continue
                except ValueError:
                    continue
                targets=self.addresses(dst) if endpoint['bind_scope']=='wildcard' else [endpoint['bind_address']]
                decisions=[self.decision(a,b,endpoint['protocol'],endpoint['port']) for a in self.addresses(src) for b in targets]
                allowed=next((d for d in decisions if d['status']=='allow'),None)
                # 对外部主机，显式DNAT提供到逻辑后端的入口投影。
                if not allowed:
                    for gateway in self.addresses(self.firewall or ''):
                        if self.zone(gateway)!='inet':
                            continue
                        for address in self.addresses(src):
                            item=self.decision(address,gateway,endpoint['protocol'],endpoint['port'])
                            if (item['status']=='allow' and item['logical_dst']==dst and item.get('projection')
                                    and item.get('backend_ip') in targets):
                                allowed=item
                                break
                result=allowed or next((d for d in decisions if d['status']=='unknown'),None) or (decisions[0] if decisions else {'status':'unknown','reason':'no_address'})
                yield {**result,'src_host':src,'dst_host':dst,'protocol':endpoint['protocol'],
                       'port':endpoint['port'],'bind_address':endpoint['bind_address']}
