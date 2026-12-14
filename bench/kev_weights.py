"""训练基准第 2 步：把 CISA KEV（已知被利用漏洞目录）按"服务类别 × 攻击步骤类型"分类计数，作为模拟漏洞组合的权重 n_c。

KEV 没有"远程/本地"和"服务类别"字段，这里按厂商和产品名称的关键词分类；规则全部写在 RULES 里，可复现。
只统计与本基准相关的 Linux 软件（匹配不到任何规则的条目不计入）。分类结果逐条写出，供人工复核。
输入：KEV JSON（cisagov/kev-data 仓库的 known_exploited_vulnerabilities.json）。
输出：generate_network/bench/data/kev_counts.json（计数、目录版本）和 kev_classified.csv（逐条分类，供复核）。
运行：python3 -B bench/kev_weights.py --kev /tmp/kev/kev.json
"""
from __future__ import annotations

import argparse
import csv
import json
import re
from collections import Counter
from pathlib import Path

OUT = Path(__file__).resolve().parents[1] / 'generate_network' / 'bench' / 'data'

# (正则, 类别, 步骤类型)。按顺序匹配，先匹配到的生效。step: remote / local / library
RULES = [
    (r'linux.*kernel|\bsudo\b|polkit|pkexec', 'local', 'local'),
    (r'gnu c library|glibc', 'library', 'library'),
    (r'openssl|log4j|zlib|xz utils|libwebp|\bcurl\b|gnutls|libxml2|apache commons text', 'library', 'library'),
    (r'apache.*http server|\bnginx\b|zoneminder|wordpress|drupal|joomla|apache.*tomcat|nextcloud|owncloud', 'web', 'remote'),
    (r'\bexim\b|postfix|dovecot|roundcube|zimbra|sendmail', 'mail', 'remote'),
    (r'\bsamba\b', 'file', 'remote'),
    (r'\bnfs\b|rpcbind', 'nfs', 'remote'),
    (r'openssh', 'login', 'remote'),
    (r'openvpn', 'vpn', 'remote'),
    (r'\bsquid\b', 'proxy', 'remote'),
    (r'mysql|mariadb|postgresql|\bredis\b|mongodb', 'db', 'remote'),
    (r'isc.*bind|\bbind\b', 'dns', 'remote'),
    (r'elasticsearch|kibana|logstash|grafana|zabbix|nagios|wazuh', 'monitor', 'remote'),
    (r'\bvnc\b|xrdp', 'remote_desktop', 'remote'),
    (r'ollama|open webui|langflow', 'ai_app', 'remote'),
    (r'\bntp\b|puppet|jenkins|gitlab', 'other', 'remote'),
]


def classify(vendor: str, product: str) -> tuple[str, str] | None:
    """目标：给一条 KEV 记录分类；输入厂商、产品；输出 (类别, 步骤类型) 或 None（不相关）。"""
    text = f'{vendor} {product}'.lower()
    if 'microsoft' in text or 'windows' in text:
        return None
    for pattern, category, step in RULES:
        if re.search(pattern, text):
            return category, step
    return None


def main() -> None:
    """目标：分类计数并写出；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kev', type=Path, required=True)
    args = parser.parse_args()
    data = json.loads(args.kev.read_text(encoding='utf-8'))
    counts, rows = Counter(), []
    for item in data['vulnerabilities']:
        label = classify(item['vendorProject'], item['product'])
        if label:
            counts[label] += 1
            rows.append([item['cveID'], item['vendorProject'], item['product'], label[0], label[1], item['dateAdded']])
    OUT.mkdir(parents=True, exist_ok=True)
    with (OUT / 'kev_classified.csv').open('w', newline='', encoding='utf-8') as stream:
        writer = csv.writer(stream)
        writer.writerow(['cve', 'vendor', 'product', 'category', 'step', 'date_added'])
        writer.writerows(sorted(rows))
    result = {'catalog_version': data.get('catalogVersion'), 'total_entries': data.get('count'), 'matched': len(rows),
              'counts': {f'{c}|{s}': n for (c, s), n in sorted(counts.items())},
              'rules': [[p, c, s] for p, c, s in RULES]}
    (OUT / 'kev_counts.json').write_text(json.dumps(result, indent=1, ensure_ascii=False), encoding='utf-8')
    print(json.dumps(result['counts'], indent=1), result['matched'])


if __name__ == '__main__':
    main()
