"""S1 第 6 步：复现真实网络（方案 5.4 第 2 项），与网络族无关，只需运行一次。

生成器一侧：关掉全部随机性和新增部分（数据库、误配置、主机例外），用模板的角色级规则加上真实网络自己的主机、地址和服务，
            由生成器的真值表代码（a2b/generation/reach.py）算可达；
NetworkModel 一侧：直接读真实的原始配置（russellmitchell 用 data/ait/raw；AttackBed 每次运行解到临时目录，不改判定逻辑）。
比较范围：防火墙以内的主机加 internet 节点（AIT 取 attacker_0，AttackBed 取 attacker）；比较到原始端口。
真实数据缺的本机防火墙信息按证据补齐后交给 NetworkModel（证据见配置 checks.reproduce_real.host_firewall_evidence）。
NetworkModel 不支持的写法（如带端口转换的 DNAT）造成的 unknown 单独列出，不算生成器错误；场景 4、7 多出的规则不在标准模板里，会单独标注。
输出：generate_network/common/checks/reproduce_real.json
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step6_check_reproduce.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import json
import tempfile
import zipfile
from collections import Counter
from pathlib import Path

import yaml
from tqdm import tqdm

from a2b.common import COMMON_DIR, PROJECT, load_catalog, load_config, read_json, write_json
from a2b.generation.network import instantiate_template_rules
from a2b.generation.reach import Reach
from step1_extract_templates import (LOOPBACK, SHOREWALL_FILES, ait_role, listen_records, loopback_only_programs,
                                     mail_configs, parse_params, parse_table, services_from_units, zip_members,
                                     zone_networks, zone_of)
from data_preprocessing.network import NetworkModel
from data_preprocessing.services import config_directory


def compare(model: NetworkModel, reach: Reach, sources: list[str], endpoints: list[dict], label: str) -> dict:
    """目标：逐条对照 NetworkModel 与生成器真值；输入模型、判定器、源主机、端点、标签；输出比较结果 dict。"""
    observed = {}
    for item in model.configured_edges(endpoints):
        observed[(item['src_host'], item['dst_host'], item['protocol'], int(item['port']))] = (item['status'], item.get('reason', ''))
    counts, unknown, examples = Counter(), Counter(), []
    for src in sources:
        for e in endpoints:
            if e['host'] == src:
                continue
            key = (src, e['host'], e['protocol'], int(e['port']))
            expected = 'allow' if reach.decide(src, e['host'], e['protocol'], int(e['port']))[0] else 'deny'
            status, reason = observed.get(key, ('missing', 'not_returned'))
            if status == 'unknown':
                unknown[reason] += 1
                counts['networkmodel_unknown'] += 1
            elif status == expected:
                counts['agree'] += 1
            else:
                counts['disagree'] += 1
                if len(examples) < 30:
                    examples.append({'src': key[0], 'dst': key[1], 'protocol': key[2], 'port': key[3],
                                     'generator': expected, 'networkmodel': status, 'reason': reason})
    decisive = counts['agree'] + counts['disagree']
    return {'network': label, 'compared': sum(counts.values()), **counts,
            'agreement_on_decisive': counts['agree'] / decisive if decisive else None,
            'unknown_reasons': dict(unknown), 'disagreements': examples}


def apply_evidence(model: NetworkModel, roles: dict[str, str], facts: dict, evidence: dict, internet: str) -> list[dict]:
    """目标：按证据补齐 NetworkModel 缺的本机防火墙状态；输入模型、{主机: 角色}、facts、证据配置、internet 主机；输出补齐记录 list。"""
    records = []
    for host, role in roles.items():
        before = model.host_firewalls.get(host, 'missing')
        if before == 'disabled':
            continue
        packages = facts[host].get('ansible_facts', {}).get('packages', {}) or {}
        if role == 'mail' and evidence.get('mail') == 'no_ufw_no_iptables_loader':
            ok = 'ufw' not in packages and not ({'iptables-persistent', 'netfilter-persistent'} & set(packages))
            basis = '没装 ufw，也没有开机加载 iptables 规则的软件包' if ok else '证据不足：装了 ufw 或 iptables 加载器'
        elif role == 'vpn' and evidence.get('vpn') == 'iptables_all_accept':
            ok, basis = True, 'iptables 规则全部放行（S1 审核时人工核对过）'
        elif role == 'internal_employee' and evidence.get('workstations') == 'assumed_disabled':
            ok, basis = True, '工作站 ufw 未采集；版本与服务状态同已关闭的服务器，按关闭处理（论文写明）'
        elif before == 'unknown' and evidence.get('missing_ufw') == 'no_ufw_no_iptables_loader':
            ok = 'ufw' not in packages and not ({'iptables-persistent', 'netfilter-persistent'} & set(packages))
            basis = '没有 ufw.conf；也没装 ufw 和开机加载 iptables 规则的软件包' if ok else '没有 ufw.conf，但装了 ufw 或 iptables 加载器，证据不足'
        else:
            ok, basis = False, '没有证据，保持原状态'
        if ok:
            model.host_firewalls[host] = 'disabled'
        records.append({'host': host, 'role': role, 'before': before, 'after': model.host_firewalls.get(host), 'basis': basis})
    model.host_firewalls[internet] = 'disabled'
    records.append({'host': internet, 'role': 'internet', 'before': 'n/a', 'after': 'disabled',
                    'basis': 'internet 节点是外部网站的抽象，不建模其本机防火墙'})
    return records


def reproduce_ait(config: dict, template: dict) -> dict:
    """目标：复现 russellmitchell；输入配置、模板 A；输出比较结果 dict。"""
    raw = PROJECT / 'data/ait/raw'
    spec = config['templates']['ait']
    model = NetworkModel(raw, PROJECT)
    gather = raw / 'logs/gather'
    facts = {p.parent.name: json.loads(p.read_text(encoding='utf-8')) for p in sorted(gather.glob('*/facts.json'))}
    shorewall = config_directory(raw, 'inet-firewall') / 'shorewall'
    params = parse_params((shorewall / 'params').read_text())
    networks = zone_networks(facts['inet-firewall']['ansible_facts'], parse_table((shorewall / 'interfaces').read_text(), params))
    template_roles = set(spec['fixed_roles']) | set(spec['server_roles']) | set(spec['workstation_roles'])
    roles, zone_map = {}, {}
    for host, document in facts.items():
        role = ait_role(host)
        if role not in template_roles or role == spec['firewall_role']:
            continue
        zones = {zone_of(a, networks) for a in document['ansible_facts'].get('all_ipv4_addresses', [])} - {None, 'inet'}
        if zones:
            roles[host], zone_map[host] = role, sorted(zones)[0]
    internet = 'attacker_0'
    zone_map[internet] = 'inet'
    rules = instantiate_template_rules(template['rules'], lambda rs: [h for h in sorted(roles) if roles[h] in set(rs)])
    reach = Reach(zone_map, 'inet-firewall', rules, template['policies'])
    zone_map_with_fw = dict(zone_map)
    endpoints = {}
    for host in list(roles) + ['inet-firewall']:
        for record in listen_records(facts[host]['ansible_facts']):
            address = record['address']
            if LOOPBACK.match(address) or ':' in address and address != '::':
                continue
            wildcard = address in ('0.0.0.0', '::')
            key = (host, record['protocol'], record['port'])
            if key not in endpoints or wildcard:
                endpoints[key] = {'host': host, 'protocol': record['protocol'], 'port': record['port'],
                                  'bind_address': '0.0.0.0' if wildcard else address,
                                  'bind_scope': 'wildcard' if wildcard else 'interface'}
    for port in (80, 443):
        endpoints[(internet, 'tcp', port)] = {'host': internet, 'protocol': 'tcp', 'port': port, 'bind_address': '0.0.0.0',
                                             'bind_scope': 'wildcard'}
    evidence = apply_evidence(model, roles, facts, config['checks']['reproduce_real']['host_firewall_evidence'], internet)
    sources = sorted(roles) + ['inet-firewall', internet]
    result = compare(model, reach, sources, list(endpoints.values()), 'russellmitchell')
    result['host_firewall_evidence'] = evidence
    result['zone_map'] = zone_map_with_fw
    return result


def reproduce_attackbed(config: dict, template: dict, catalog: dict) -> list[dict]:
    """目标：逐次复现 CAM-LDS 的运行；输入配置、模板 B、服务目录；输出每次运行的比较结果 list。"""
    spec = config['templates']['attackbed']
    template_roles = set(spec['fixed_roles']) | set(spec['server_roles']) | set(spec['workstation_roles'])
    results = []
    for path in tqdm(sorted(PROJECT.glob(spec['dataset_glob'])), desc='AttackBed 复现', unit='次'):
        run = path.stem
        with tempfile.TemporaryDirectory(prefix='s1-camlds-') as folder, zipfile.ZipFile(path) as archive:
            raw = Path(folder)
            facts_members = {g[0]: n for g, n in zip_members(archive, r'^[^/]+/([^/]+)/facts\.json$').items()}
            facts = {}
            for host, member in facts_members.items():
                target = raw / 'logs/gather' / host / 'facts.json'
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(member))
                facts[host] = json.loads(target.read_text(encoding='utf-8', errors='replace'))
            for (host,), member in zip_members(archive, r'^[^/]+/([^/]+)/configs/etc/ufw/ufw\.conf$').items():
                target = raw / 'logs/gather' / host / 'configs/etc/ufw/ufw.conf'
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(member))
            firewall = spec['firewall_role']
            pattern = rf'^[^/]+/{firewall}/configs/etc/shorewall/(' + '|'.join(SHOREWALL_FILES + ('snat',)) + r')$'
            for (name,), member in zip_members(archive, pattern).items():
                target = raw / 'logs/gather' / firewall / 'configs/etc/shorewall' / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(member))
            mails = mail_configs(archive)
            (raw / 'logs/processing/config').mkdir(parents=True, exist_ok=True)
            (raw / 'logs/processing/config/servers.yaml').write_text(yaml.safe_dump({h: {} for h in facts}))
            model = NetworkModel(raw, raw)
            shorewall = raw / 'logs/gather' / firewall / 'configs/etc/shorewall'
            params = parse_params((shorewall / 'params').read_text())
            networks = zone_networks(facts[firewall]['ansible_facts'], parse_table((shorewall / 'interfaces').read_text(), params))
            roles, zone_map = {}, {}
            for host, document in facts.items():
                if host not in template_roles or host == firewall:
                    continue
                zones = {zone_of(a, networks) for a in document['ansible_facts'].get('all_ipv4_addresses', [])} - {None, 'inet'}
                if zones:
                    roles[host], zone_map[host] = host, sorted(zones)[0]
            # internet 节点取位于外网区的外部主机（场景 5 的 attacker 在 lan 区，此时改用 corpdns）
            outside = [h for h in sorted(facts, key=lambda x: (x != 'attacker', x)) if h not in template_roles
                       and any(zone_of(a, networks) == 'inet' for a in facts[h]['ansible_facts'].get('all_ipv4_addresses', []))]
            if not outside:
                results.append({'network': run, 'skipped': '没有位于外网区的外部主机', 'unknown_reasons': {}})
                continue
            internet = outside[0]
            zone_map[internet] = 'inet'
            inside_externals = sorted(h for h in facts if h not in template_roles and h != internet
                                      and any(zone_of(a, networks) not in (None, 'inet')
                                              for a in facts[h]['ansible_facts'].get('all_ipv4_addresses', [])))
            rules = instantiate_template_rules(template['rules'], lambda rs: [h for h in sorted(roles) if roles[h] in set(rs)])
            reach = Reach(zone_map, firewall, rules, template['policies'])
            endpoints = []
            for host in list(roles) + [firewall]:
                loopback = loopback_only_programs(mails.get(host, {}))
                for service in services_from_units(facts[host]['ansible_facts'], catalog, host, spec.get('vpn_roles', []), loopback):
                    endpoints.append({'host': host, 'protocol': service['protocol'], 'port': service['port'],
                                      'bind_address': '0.0.0.0', 'bind_scope': 'wildcard'})
            endpoints = list({(e['host'], e['protocol'], e['port']): e for e in endpoints}.values())
            endpoints += [{'host': internet, 'protocol': 'tcp', 'port': p, 'bind_address': '0.0.0.0', 'bind_scope': 'wildcard'}
                          for p in (80, 443)]
            evidence = apply_evidence(model, roles, facts, {'missing_ufw': 'no_ufw_no_iptables_loader'}, internet)
            result = compare(model, reach, sorted(roles) + [firewall, internet], endpoints, run)
            result['host_firewall_evidence'] = evidence
            result['internet_node'] = internet
            result['inside_external_hosts_not_compared'] = inside_externals
            result['standard_rule_set'] = run not in ('scenario_4', 'scenario_7')
            results.append(result)
    return results


def main() -> None:
    """目标：复现 russellmitchell 和 AttackBed 各次运行并写出结果；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', default='fitted', help='读哪份配置（两份配置的模板与检查设置相同）')
    args = parser.parse_args()
    config, catalog = load_config(args.family), load_catalog()
    templates = read_json(COMMON_DIR / 'templates.json')['templates']
    results = [reproduce_ait(config, templates['ait'])] + reproduce_attackbed(config, templates['attackbed'], catalog)
    report = {'note': '生成器一侧不含数据库、误配置、主机例外和任何随机抽样；internet 节点的本机防火墙不建模',
              'results': results,
              'summary': [{'network': r['network'], 'skipped': r.get('skipped'), 'agree': r.get('agree', 0), 'disagree': r.get('disagree', 0),
                           'networkmodel_unknown': r.get('networkmodel_unknown', 0),
                           'standard_rule_set': r.get('standard_rule_set', True),
                           'unknown_reasons': r['unknown_reasons']} for r in results]}
    write_json(COMMON_DIR / 'checks' / 'reproduce_real.json', report)
    for row in report['summary']:
        print(json.dumps(row, ensure_ascii=False))


if __name__ == '__main__':
    main()
