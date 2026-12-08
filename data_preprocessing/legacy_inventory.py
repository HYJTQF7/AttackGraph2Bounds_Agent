"""AIT 软件证据清点；只读 facts.json，不执行归档内的代码。"""
from __future__ import annotations

import csv
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'ThreatWeaver'
RAW = ROOT / 'data/ait/raw'

# 产品身份经过显式映射；没有列出的包仍保留在完整清单，不谎称已查询。
PRODUCTS = {
    'apache': ('apache', 'http_server', r'^apache2$'),
    'openssh': ('openbsd', 'openssh', r'^openssh-server$'),
    'openssl': ('openssl', 'openssl', r'^openssl$'),
    'php': ('php', 'php', r'^php[0-9]+\.[0-9]+$'),
    'mariadb': ('mariadb', 'mariadb', r'^mariadb-server-[0-9.]+$'),
    'samba': ('samba', 'samba', r'^(samba|samba-common-bin)$'),
    'bind': ('isc', 'bind', r'^bind9$'),
    'dnsmasq': ('thekelleys', 'dnsmasq', r'^dnsmasq-base$'),
    'openvpn': ('openvpn', 'openvpn', r'^openvpn$'),
    'postfix': ('postfix', 'postfix', r'^postfix$'),
    'dovecot': ('dovecot', 'dovecot', r'^dovecot-core$'),
    'nginx': ('f5', 'nginx', r'^nginx-core$'),
    'wpdiscuz': ('gvectors', 'wpdiscuz', r'(?!)'),
    'owncloud': ('owncloud', 'owncloud', r'(?!)'),
}


def save_json(path: Path, value: object) -> None:
    """目标：保存 JSON；输入 Path、JSON 兼容对象；输出 None/UTF-8 文件。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')


def save_csv(path: Path, rows: list[dict], fields: list[str]) -> None:
    """目标：保存表格；输入 Path、list[dict]、list[str]；输出 None/带表头 CSV。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('w', encoding='utf-8-sig', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(rows)


def upstream_version(version: str) -> str:
    """目标：提取上游版本供候选检索；输入 str；输出 str，不能据此忽略发行版补丁。"""
    return version.split(':')[-1].split('-')[0].split('+')[0].split('~')[0]


def inventory(raw: Path = RAW, output: Path | None = None) -> tuple[list[dict], list[dict]]:
    """目标：清点每台主机的包和应用配置；输入 Path、可选输出 Path；输出 (主机列表,重点软件列表)。"""
    output = output or ROOT / 'reports/ait'
    hosts, packages, software = [], [], []
    for path in sorted((raw / 'logs/gather').glob('*/facts.json')):
        document = json.loads(path.read_text(encoding='utf-8'))
        facts = document['ansible_facts']
        host = path.parent.name
        common = {'host': host, 'distribution': facts.get('distribution', ''),
                  'release': facts.get('distribution_release', ''),
                  'os_version': facts.get('distribution_version', ''),
                  'snapshot_time': facts.get('date_time', {}).get('iso8601', ''),
                  'evidence': str(path.relative_to(ROOT))}
        hosts.append({**common, 'ips': facts.get('all_ipv4_addresses', []),
                      'hostname': facts.get('hostname', ''),
                      'services': facts.get('services', {})})
        # 一个包可能有多个架构/版本，逐项保留，不能只取第一个值。
        for name, installations in sorted(facts.get('packages', {}).items()):
            for item in installations:
                row = {**common, 'package': name, 'package_version': item.get('version', ''),
                       'arch': item.get('arch', ''), 'evidence_kind': 'ansible_installed_package'}
                packages.append(row)
                for product, (vendor, cpe_product, pattern) in PRODUCTS.items():
                    if re.fullmatch(pattern, name):
                        software.append({**row, 'product': product, 'cpe_vendor': vendor,
                                         'cpe_product': cpe_product,
                                         'upstream_version': upstream_version(row['package_version'])})
        declared = []
        for plugin in document.get('wp_plugins', []):
            if plugin.get('name') == 'wpdiscuz' and plugin.get('activate'):
                declared.append(('wpdiscuz', str(plugin.get('version', ''))))
        if document.get('owncloud_version'):
            declared.append(('owncloud', str(document['owncloud_version'])))
        for product, version in declared:
            vendor, cpe_product, _ = PRODUCTS[product]
            software.append({**common, 'package': product, 'package_version': version, 'arch': '',
                             'evidence_kind': 'declared_application_configuration', 'product': product,
                             'cpe_vendor': vendor, 'cpe_product': cpe_product, 'upstream_version': version})
    if not hosts:
        raise FileNotFoundError(f'未找到 {raw}/logs/gather/*/facts.json；请先解包。')
    save_json(output / 'hosts.json', hosts)
    fields = list(packages[0]) if packages else []
    save_csv(output / 'installed_packages.csv', packages, fields)
    save_csv(output / 'software_inventory.csv', software,
             fields + ['product', 'cpe_vendor', 'cpe_product', 'upstream_version'])
    save_json(output / 'inventory_summary.json', {'hosts': len(hosts), 'installed_package_rows': len(packages),
              'selected_software_rows': len(software), 'products': sorted({s['product'] for s in software}),
              'unqueried_packages_are_not_proven_safe': True,
              'configuration_versions_are_not_runtime_verification': True})
    return hosts, software
