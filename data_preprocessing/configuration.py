"""从本场景原始快照导出公共配置索引；不生成攻击结论。"""
import ipaddress
import json
import re
from pathlib import Path
import yaml
from .common import digest, reference, write_json, write_jsonl


def configuration_indexes(project: Path) -> dict:
    """目标：导出拓扑和主机/服务配置；输入项目 Path；输出索引统计 dict，不生成引擎 Facts。"""
    data, raw = project/'data', project/'data/ait/raw/logs'
    output = data/'ait/configuration'
    output.mkdir(parents=True, exist_ok=True)
    server_path = raw/'processing/config/servers.yaml'
    servers = yaml.safe_load(server_path.read_text(encoding='utf-8'))
    sources = {}

    def evidence(path: Path, pointer: str = '') -> dict:
        """目标：登记配置来源；输入文件 Path、字段 str；输出可追溯 dict。"""
        ref = reference(path, project)
        if ref not in sources:
            sources[ref] = {'path': ref, 'sha256': digest(path), 'bytes': path.stat().st_size}
        return {'source': ref, 'field': pointer}

    evidence(server_path)
    hosts, listeners, applications, declarations, memberships = [], [], [], [], []
    networks, issues = {}, []
    for path in sorted((raw/'gather').glob('*/facts.json')):
        document = json.loads(path.read_text(encoding='utf-8'))
        facts, host = document.get('ansible_facts', {}), path.parent.name
        snapshot = facts.get('date_time', {}).get('iso8601', '')
        topology = servers.get(host, {})
        interfaces = []
        for name in facts.get('interfaces', []):
            config = facts.get(name, {})
            ipv4 = config.get('ipv4', {})
            if name == 'lo' or not ipv4.get('address') or not ipv4.get('netmask'):
                continue
            network = str(ipaddress.ip_network(f"{ipv4['address']}/{ipv4['netmask']}", strict=False))
            interfaces.append({'interface': name, 'address': ipv4['address'], 'network': network,
                               'active': config.get('active'), 'evidence': evidence(path, f'ansible_facts.{name}.ipv4')})
            networks.setdefault(network, {'network': network, 'meaning': 'observed_interface_subnet'})
            memberships.append({'host': host, 'interface': name, 'network': network,
                                'address': ipv4['address'], 'snapshot': snapshot})
        services = facts.get('services', {})
        hosts.append({'host': host, 'hostname': facts.get('hostname'), 'distribution': facts.get('distribution'),
                      'release': facts.get('distribution_release'), 'os_version': facts.get('distribution_version'),
                      'kernel': facts.get('kernel'), 'ipv4_addresses': facts.get('all_ipv4_addresses', []),
                      'groups': topology.get('groups', []), 'interfaces': interfaces, 'snapshot': snapshot,
                      'service_states': services, 'package_name_count': len(facts.get('packages', {})),
                      'package_inventory': 'data/ait/inventory/installed_packages.csv',
                      'evidence': [evidence(path, 'ansible_facts'), evidence(server_path, host)]})
        for protocol in ('tcp', 'udp'):
            for index, item in enumerate(facts.get(protocol+'_listen', [])):
                address = str(item.get('address', ''))
                try:
                    bind = ipaddress.ip_address(address)
                    scope = 'loopback' if bind.is_loopback else ('wildcard' if bind.is_unspecified else 'interface')
                except ValueError:
                    scope = 'unknown'
                listeners.append({'host': host, 'protocol': protocol, 'bind_address': address,
                                  'port': item.get('port'), 'process_name': item.get('name'), 'pid': item.get('pid'),
                                  'listener_process_user': item.get('user'), 'bind_scope': scope, 'snapshot': snapshot,
                                  'evidence': evidence(path, f'ansible_facts.{protocol}_listen[{index}]'),
                                  'meaning': 'snapshot_listener_not_exploit_privilege_or_end_to_end_reachability'})
        for plugin in document.get('wp_plugins', []):
            if not plugin.get('name'):
                continue
            applications.append({'host': host, 'program': plugin['name'], 'version': str(plugin.get('version', '')),
                                 'enabled': plugin.get('activate'), 'snapshot': snapshot, 'level': 'declared_application_configuration',
                                 'evidence': evidence(path, 'wp_plugins'), 'runtime_installation_confirmed': False})
        if document.get('owncloud_version'):
            applications.append({'host': host, 'program': 'owncloud', 'version': str(document['owncloud_version']),
                                 'enabled': None, 'snapshot': snapshot, 'level': 'declared_application_configuration',
                                 'evidence': evidence(path, 'owncloud_version'), 'runtime_installation_confirmed': False})
        # 只保留需要的声明键，不把密码、私钥和攻击配置复制进公共索引。
        allowed = {'wp_plugins','wp_plugins_update','wp_version','wp_apache_ssl','wp_path','wp_apache_hostname','owncloud_version'}
        host_vars = raw/'environment/provisioning/ansible/host_vars'/host
        if host_vars.is_dir():
            for config in sorted(host_vars.glob('*.y*ml')):
                text = config.read_text(encoding='utf-8')
                if not any(re.search(r'^'+re.escape(key)+r':', text, re.M) for key in allowed):
                    continue
                try:
                    values = yaml.safe_load(text) or {}
                    chosen = {key: values[key] for key in sorted(allowed & values.keys())}
                except yaml.YAMLError:
                    issues.append({'source': reference(config, project), 'issue': 'YAML/Jinja未求值，保留原始配置供核对'})
                    continue
                declarations.append({'host': host, 'values': chosen, 'level': 'deployment_declaration',
                                     'evidence': evidence(config), 'templates_executed': False,
                                     'independent_of_snapshot_declarations': False})
    write_jsonl(output/'hosts.jsonl', hosts)
    write_jsonl(output/'services.jsonl', listeners)
    write_jsonl(output/'applications.jsonl', applications)
    write_json(output/'deployment_declarations.json', {'declarations': declarations, 'unresolved': issues})
    topology = {'scenario': 'russellmitchell', 'host_count': len(hosts),
                'hosts': [{'host': h['host'], 'groups': h['groups'], 'ipv4_addresses': h['ipv4_addresses']} for h in hosts],
                'networks': list(networks.values()), 'host_network_memberships': memberships,
                'meaning': '主机与子网成员关系；不表示任意端口相互可达',
                'environment_definition': 'data/ait/raw/logs/environment/provisioning/terragrunt/hosts/module',
                'attack_labels_used_as_facts': False}
    write_json(output/'topology.json', topology)
    firewalls = []
    for host in hosts:
        folder = raw/'gather'/host['host']/'configs/shorewall'
        if not folder.is_dir():
            continue
        parameters = {}
        if (folder/'params').is_file():
            for line in (folder/'params').read_text().splitlines():
                match = re.fullmatch(r'\s*([A-Za-z_][A-Za-z_0-9]*)\s*=\s*([^#\s]+)\s*', line)
                if match:
                    parameters[match[1]] = match[2]
        tables = {}
        for name in ('params','zones','interfaces','policy','rules','snat','conntrack'):
            path = folder/name
            if not path.is_file():
                continue
            rows = []
            for number, line in enumerate(path.read_text(encoding='utf-8').splitlines(), 1):
                text = line.split('#', 1)[0].strip()
                if not text:
                    continue
                expanded = re.sub(r'\$([A-Za-z_][A-Za-z_0-9]*)', lambda m: parameters.get(m[1], m[0]), text)
                rows.append({'line': number, 'statement': text, 'resolved_parameters': expanded,
                             'tokens': expanded.split(), 'kind': 'directive' if text.startswith('?') else 'row'})
            tables[name] = {'evidence': evidence(path), 'rows': rows}
        firewalls.append({'host': host['host'], 'tables': tables,
                          'semantics': '仅解析显式配置和params；未展开宏、连接状态或计算最终hacl'})
    write_json(output/'firewall.json', {'firewalls': firewalls, 'effective_reachability_computed': False})
    # 这些路径指向唯一原始数据，不复制配置树。
    catalog = {'schema_version': 1, 'scenario': 'russellmitchell',
               'simulation': yaml.safe_load((raw/'dataset.yaml').read_text()),
               'counts': {'hosts': len(hosts), 'listeners': len(listeners), 'applications': len(applications),
                          'subnets': len(networks), 'firewalls': len(firewalls)},
               'paths': {'raw': 'data/ait/raw', 'environment': 'data/ait/raw/logs/environment',
                         'host_snapshots_and_configs': 'data/ait/raw/logs/gather',
                         'inventory': 'data/ait/inventory', 'archives': 'data/ait/archives',
                         'nvd': 'data/cve', 'ubuntu_oval': 'data/Ubuntu_18.04_CVE'},
               'sources': list(sources.values()), 'source_files_verified': True,
               'limitations': ['采集时快照不等于每个日志时刻的配置', '声明版本不等于扫描或利用确证',
                              '监听进程用户不等于漏洞利用后的权限', '拓扑和防火墙索引尚不是完整可达性模型',
                              '没有执行Kyoushi部署或攻击脚本，没有运行CVE匹配和建图']}
    write_json(output/'catalog.json', catalog)
    return catalog['counts']
