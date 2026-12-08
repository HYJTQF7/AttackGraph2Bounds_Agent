"""S1 第 2 步：建漏洞库（版本序列 + 版本→CVE 条目 + CVE 效果）并拟合补丁滞后 k。

输入：Ubuntu OVAL（bionic、jammy、noble）、Debian OSV（9、11、12）、Debian 安全追踪器的 urgency、NVD 2.0 年度文件、
      第 1 步的 templates.json（参照主机实际安装的版本）。
输出（generate_network/common/）：
  vulndb/<发行版>.json.gz   每个相关包的版本序列（带发布日近似）和受影响条目 [CVE, 修复版本, 引入版本, 优先级, 来源编号]
  vulndb/cve_info.json.gz   每个 CVE 的描述、CVSS 向量、规则效果、remoteClient 判定信号（假设 A1）
  patch_lag_fit.json        每个模板的 k 分布（经验分布，或 95% 以上为 0 时改用几何分布）
只看服务目录里与 MulVAL 程序有关的包；只用有修复版本的条目。
运行：PYTHONHASHSEED=0 "/home/hongyi/下载/.venv/bin/python" -B -u experiments/S1_generation/step2_build_vulndb.py
"""
from __future__ import annotations

import sys as _sys
from pathlib import Path as _Path
_sys.path.insert(0, str(_Path(__file__).resolve().parents[2]))  # repository root, so that `a2b` is importable

import argparse
import bz2
import gzip
import json
import zipfile
from collections import Counter, defaultdict
from pathlib import Path
from xml.etree import ElementTree as ET

from tqdm import tqdm

from a2b.common import (COMMON_DIR, PROJECT, catalog_packages, debian_source, is_debian, load_catalog, load_config,
                        read_json, sort_versions, write_json)
from data_preprocessing.common import local_name
from data_preprocessing.vulnerabilities import choose_effects, effects


def earlier(day_a: str | None, day_b: str | None) -> str | None:
    """目标：取两个日期中较早的一个（忽略 None）；输入两个 'YYYY-MM-DD' 或 None；输出较早者或 None。"""
    days = [d for d in (day_a, day_b) if d]
    return min(days) if days else None


def later(day_a: str | None, day_b: str | None) -> str | None:
    """目标：取两个日期中较晚的一个（忽略 None）；输入两个 'YYYY-MM-DD' 或 None；输出较晚者或 None。

    版本发布日的近似：一个修复版本不会早于它修复的 CVE 中最晚公开的那个，所以取最晚的公开日。
    """
    days = [d for d in (day_a, day_b) if d]
    return max(days) if days else None


# ------------------------------------------------------------------ Ubuntu OVAL
def open_xml(path: Path):
    """目标：打开 .xml 或 .xml.bz2；输入 Path；输出可读文件对象。"""
    return bz2.open(path, 'rb') if path.suffix == '.bz2' else path.open('rb')


def parse_ubuntu(path: Path, relevant: set[str]) -> tuple[dict, dict, int]:
    """目标：从 Ubuntu CVE OVAL 取出相关二进制包的修复条目；输入 OVAL 路径、相关包集合；输出 (包表, CVE 文本, 跳过的无修复条目数)。

    结构：definition → criterion(test_ref) → dpkginfo_test → object(变量里列出二进制包) + state(版本 less than 修复版)。
    """
    with open_xml(path) as stream:
        root = ET.parse(stream).getroot()
    sections = {local_name(x.tag): {e.get('id'): e for e in x if e.get('id')} for x in root}
    variables = {i: [v.text or '' for v in e if local_name(v.tag) == 'value']
                 for i, e in sections.get('variables', {}).items() if local_name(e.tag) == 'constant_variable'}
    objects = {}
    for i, e in sections.get('objects', {}).items():
        if local_name(e.tag) != 'dpkginfo_object':
            continue
        field = next((x for x in e if local_name(x.tag) == 'name'), None)
        if field is None:
            continue
        objects[i] = set(variables.get(field.get('var_ref'), [])) if field.get('var_ref') else {field.text or ''}
    states = {}
    for i, e in sections.get('states', {}).items():
        evr = next((x for x in e if local_name(x.tag) == 'evr'), None)
        if local_name(e.tag) == 'dpkginfo_state' and evr is not None:
            states[i] = (evr.get('operation', 'equals'), evr.text or '')
    tests = {}
    for i, e in sections.get('tests', {}).items():
        if local_name(e.tag) != 'dpkginfo_test':
            continue
        obj = next((x.get('object_ref') for x in e if local_name(x.tag) == 'object'), None)
        tests[i] = (obj, [x.get('state_ref') for x in e if local_name(x.tag) == 'state'])
    packages = defaultdict(lambda: {'entries': [], 'fix_dates': {}})
    texts, unfixed = {}, 0
    for definition in tqdm(sections.get('definitions', {}).values(), desc=path.name, unit='def', leave=False):
        if definition.get('class') != 'vulnerability':
            continue
        cves, priority, day, description, vector = [], None, None, '', ''
        for e in definition.iter():
            name = local_name(e.tag)
            if name == 'reference' and e.get('source') == 'CVE':
                cves.append(e.get('ref_id'))
            elif name == 'cve':
                priority = priority or e.get('priority')
                vector = vector or e.get('cvss_vector', '')
                public = e.get('public', '')
                if len(public) == 8 and not day:
                    day = f'{public[:4]}-{public[4:6]}-{public[6:]}'
            elif name == 'public_date' and e.text:
                day = e.text.strip()[:10]
            elif name == 'description' and e.text:
                description = e.text
        if not cves:
            continue
        for cve in cves:
            texts.setdefault(cve, {'description': description, 'vector': vector})
        for criterion in definition.iter():
            if local_name(criterion.tag) != 'criterion':
                continue
            test = tests.get(criterion.get('test_ref'))
            if not test:
                continue
            names = objects.get(test[0], set()) & relevant
            if not names:
                continue
            fixed = next((states[s][1] for s in test[1] if s in states and states[s][0] == 'less than'), None)
            if not fixed:
                unfixed += 1
                continue
            for package in names:
                record = packages[package]
                for cve in cves:
                    record['entries'].append([cve, fixed, None, priority, criterion.get('test_ref')])
                if 'esm' not in fixed:
                    record['fix_dates'][fixed] = later(record['fix_dates'].get(fixed), day)
    # 同一 CVE 既有标准仓库的修复、又有 ESM 的修复时，只保留标准仓库的条目（生成的主机不用 ESM 仓库）
    for record in packages.values():
        standard = {e[0] for e in record['entries'] if 'esm' not in e[1]}
        record['entries'] = [e for e in record['entries'] if 'esm' not in e[1] or e[0] not in standard]
    return dict(packages), texts, unfixed


# ------------------------------------------------------------------ Debian OSV
def load_tracker(path: Path) -> dict:
    """目标：读 Debian 安全追踪器（只为 urgency）；输入 Path；输出 dict，文件不存在时为空。"""
    return json.loads(path.read_text(encoding='utf-8')) if path.is_file() else {}


def osv_ranges(affected: dict) -> list[tuple[str | None, str]]:
    """目标：从 OSV 的 ECOSYSTEM 区间取 (引入版本, 修复版本) 对；输入 affected dict；输出 list。"""
    pairs = []
    for block in affected.get('ranges', []):
        if block.get('type') != 'ECOSYSTEM':
            continue
        introduced = None
        for event in block.get('events', []):
            if 'introduced' in event:
                introduced = event['introduced']
            elif 'fixed' in event:
                pairs.append((introduced, event['fixed']))
                introduced = None
    return pairs


def parse_debian(path: Path, number: str, codename: str, relevant: set[str], catalog: dict, tracker: dict) -> tuple[dict, dict]:
    """目标：从 Debian OSV 取相关包的修复条目和修复日期；输入 zip 路径、版本号、代号、相关包、目录、追踪器；输出 (包表, CVE 发布日)。

    CVE-*.json 给条目；没有单独 CVE 记录的 CVE 用 DSA/DLA 公告里的修复版本。DSA/DLA 的发布日优先作为修复版本的发布日近似。
    """
    ecosystem = f'Debian:{number}'
    by_source = defaultdict(list)
    for binary in relevant:
        by_source[debian_source(catalog, binary)].append(binary)
    packages = defaultdict(lambda: {'entries': [], 'fix_dates': {}})
    advisory_dates, advisory_entries, cve_days = defaultdict(dict), defaultdict(list), {}
    with zipfile.ZipFile(path) as archive:
        for name in tqdm(archive.namelist(), desc=path.name, unit='rec', leave=False):
            if not name.endswith('.json'):
                continue
            record = json.loads(archive.read(name))
            identifier, day = record.get('id', ''), (record.get('published') or '')[:10] or None
            is_cve = identifier.startswith('CVE-')
            if is_cve:
                cve_days[identifier] = day
            for affected in record.get('affected', []):
                package = affected.get('package', {})
                if package.get('ecosystem') != ecosystem or package.get('name') not in by_source:
                    continue
                source = package['name']
                for introduced, fixed in osv_ranges(affected):
                    for binary in by_source[source]:
                        target = packages[binary]
                        if is_cve:
                            urgency = ((affected.get('ecosystem_specific') or {}).get('urgency')
                                       or tracker.get(source, {}).get(identifier, {}).get('releases', {})
                                       .get(codename, {}).get('urgency'))
                            target['entries'].append([identifier, fixed, introduced if introduced not in (None, '0') else None,
                                                      urgency, identifier])
                            target['fix_dates'][fixed] = later(target['fix_dates'].get(fixed), day)
                        else:
                            advisory_dates[binary][fixed] = earlier(advisory_dates[binary].get(fixed), day)
                            related = [c for c in record.get('related', []) + record.get('aliases', []) if c.startswith('CVE-')]
                            for cve in related:
                                urgency = ((affected.get('ecosystem_specific') or {}).get('urgency')
                                           or tracker.get(source, {}).get(cve, {}).get('releases', {})
                                           .get(codename, {}).get('urgency'))
                                advisory_entries[binary].append([cve, fixed, introduced if introduced not in (None, '0') else None,
                                                                 urgency, identifier])
    for binary, dates in advisory_dates.items():
        for fixed, day in dates.items():
            packages[binary]['fix_dates'][fixed] = day      # DSA/DLA 的发布日更接近修复版本真正的发布日
    # 只有公告、没有单独 CVE 记录的 CVE（Debian 9 的 OSV 只含 DSA/DLA），用公告里的修复版本
    for binary, entries in advisory_entries.items():
        own = {e[0] for e in packages[binary]['entries']}
        packages[binary]['entries'].extend(e for e in entries if e[0] not in own)
    return dict(packages), cve_days


# ------------------------------------------------------------------ NVD
def iter_nvd(path: Path):
    """目标：逐条流式读出 NVD 2.0 年度文件里的 vulnerabilities，避免一次载入整个文件；输入 .json.gz 路径；输出 dict 生成器。"""
    decoder = json.JSONDecoder()
    with gzip.open(path, 'rt', encoding='utf-8') as stream:
        buffer = ''
        while True:
            chunk = stream.read(1 << 20)
            if not chunk:
                return
            buffer += chunk
            start = buffer.find('"vulnerabilities"')
            if start >= 0 and buffer.find('[', start) >= 0:
                buffer = buffer[buffer.find('[', start) + 1:]
                break
        while True:
            position = 0
            while True:
                while position < len(buffer) and buffer[position] in ' \t\r\n,':
                    position += 1
                if position < len(buffer):
                    break
                chunk = stream.read(1 << 20)
                if not chunk:
                    return
                buffer, position = buffer[position:] + chunk, 0
            buffer = buffer[position:]
            if buffer[0] == ']':
                return
            try:
                item, end = decoder.raw_decode(buffer)
            except json.JSONDecodeError:
                chunk = stream.read(1 << 20)
                if not chunk:
                    raise
                buffer += chunk
                continue
            yield item
            buffer = buffer[end:]


def nvd_record(item: dict) -> tuple[str, str, str]:
    """目标：取一条 NVD 记录的 CVE 编号、英文描述、CVSS 向量（v3.1 > v3.0 > v2，优先 Primary）；输入 dict；输出三元组。"""
    cve = item.get('cve', {})
    description = next((d.get('value', '') for d in cve.get('descriptions', []) if d.get('lang') == 'en'), '')
    vector = ''
    metrics = cve.get('metrics', {})
    for key in ('cvssMetricV31', 'cvssMetricV30', 'cvssMetricV2'):
        rows = metrics.get(key) or []
        rows = sorted(rows, key=lambda r: r.get('type') != 'Primary')
        if rows:
            vector = rows[0].get('cvssData', {}).get('vectorString', '')
            break
    return cve.get('id', ''), description, vector


def cve_effects(description: str, vector: str, keywords: list[str]) -> dict:
    """目标：由描述和向量得到规则效果与 remoteClient 信号；输入描述、向量、关键词表；输出 {'effects', 'signals'}。

    effects 复用 data_preprocessing.vulnerabilities.effects；描述里带额外配置前提的，按 choose_effects 的保守规则不生成效果。
    """
    proposed = effects(description, vector)
    chosen, _level, _note = choose_effects({'host': '-'}, '-', '-', proposed, {}, description, False)
    text = description.lower()
    return {'effects': [list(e) for e in chosen],
            'signals': {'av_n': 'AV:N' in vector, 'ui_r': 'UI:R' in vector,
                        'keyword': any(k in text for k in keywords)}}


# ------------------------------------------------------------------ 补丁滞后拟合
def fit_patch_lag(templates: dict, databases: dict, fallback: dict) -> dict:
    """目标：用参照主机实际所处的补丁位置拟合每个模板的 k 分布；输入模板、各发行版包表、回退设置；输出 {模板: 分布 dict}。

    对每台参照主机的每个相关包：序列 = 不晚于该主机采集日的版本 ∪ 实际版本；k = 实际版本到序列最新版的步数。
    """
    result = {}
    for name, template in templates.items():
        ks = []
        for profiles in template['references'].values():
            for profile in profiles:
                table = databases.get(profile['os'], {})
                cutoff = profile['collection_date']
                for package, observed in profile['packages'].items():
                    versions = [v for v, day in table.get(package, {}).get('versions', []) if day and day <= cutoff]
                    if not versions:
                        continue
                    sequence = sort_versions(versions + [observed])
                    ks.append(len(sequence) - 1 - sequence.index(observed))
        counts = Counter(ks)
        zero_share = counts.get(0, 0) / len(ks) if ks else 1.0
        if not ks or zero_share >= fallback['zero_share_threshold']:
            spec = {'mode': 'geometric', 'geometric_p': fallback['geometric_p']}
        else:
            values = sorted(counts)
            spec = {'mode': 'empirical', 'values': values, 'probs': [counts[v] / len(ks) for v in values]}
        spec.update({'n_observations': len(ks), 'zero_share': round(zero_share, 4),
                     'observed_counts': {str(k): v for k, v in sorted(counts.items())}})
        result[name] = spec
    return result


def main() -> None:
    """目标：建漏洞库、CVE 信息和补丁滞后拟合；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--family', default='fitted')
    args = parser.parse_args()
    config, catalog = load_config(args.family), load_catalog()
    templates = read_json(COMMON_DIR / 'templates.json')['templates']
    relevant = catalog_packages(catalog)
    sources = config['vulnerability_sources']
    os_names = sorted(k for k in sources if k.startswith(('ubuntu-', 'debian-')))
    tracker = load_tracker(PROJECT / sources['debian_tracker'])
    databases, texts, days, summary = {}, {}, {}, {}
    for os_name in tqdm(os_names, desc='发行版', unit='个'):
        path = PROJECT / sources[os_name]
        if is_debian(os_name):
            codename = os_name.split('-', 1)[1]
            table, cve_days = parse_debian(path, str(config['debian_versions'][os_name]), codename, relevant, catalog, tracker)
            days.update({k: v for k, v in cve_days.items() if v})
            skipped = 0
        else:
            table, os_texts, skipped = parse_ubuntu(path, relevant)
            for cve, text in os_texts.items():
                texts.setdefault(cve, text)
        databases[os_name] = table
        summary[os_name] = {'packages': len(table), 'entries': sum(len(r['entries']) for r in table.values()),
                            'unfixed_skipped': skipped}
    # 参照主机实际安装的版本也进入版本序列（日期取最早一次观察的采集日）
    for template in templates.values():
        for profiles in template['references'].values():
            for profile in profiles:
                table = databases.setdefault(profile['os'], {})
                for package, version in profile['packages'].items():
                    record = table.setdefault(package, {'entries': [], 'fix_dates': {}})
                    record['fix_dates'][version] = earlier(record['fix_dates'].get(version), profile['collection_date'])
    for os_name, table in databases.items():
        for record in table.values():
            dates = record.pop('fix_dates')
            record['versions'] = [[v, dates[v]] for v in sort_versions(dates)]
    needed = {entry[0] for table in databases.values() for record in table.values() for entry in record['entries']}
    keywords = config['vulnerabilities']['remote_client']['description_keywords']
    info = {}
    for path in tqdm(sorted(PROJECT.glob(sources['nvd_glob'])), desc='NVD', unit='年'):
        for item in iter_nvd(path):
            cve, description, vector = nvd_record(item)
            if cve in needed and cve not in info:
                info[cve] = {'description': description, 'vector': vector, 'source': 'nvd',
                             **cve_effects(description, vector, keywords)}
    for cve in needed - set(info):
        text = texts.get(cve)
        if text and text.get('description'):
            info[cve] = {'description': text['description'], 'vector': text.get('vector', ''), 'source': 'ubuntu_oval',
                         **cve_effects(text['description'], text.get('vector', ''), keywords)}
        else:
            info[cve] = {'description': '', 'vector': '', 'source': 'none', 'effects': [], 'signals': {}}
    out = COMMON_DIR / 'vulndb'
    for os_name, table in databases.items():
        write_json(out / f'{os_name}.json.gz', {'os': os_name, 'source': sources.get(os_name), 'packages': table})
    write_json(out / 'cve_info.json.gz', info)
    lag = fit_patch_lag(templates, databases, config['versions']['k_fallback'])
    write_json(COMMON_DIR / 'patch_lag_fit.json', lag)
    summary['cves'] = {'needed': len(needed), 'from_nvd': sum(1 for v in info.values() if v['source'] == 'nvd'),
                       'with_effects': sum(1 for v in info.values() if v['effects'])}
    summary['patch_lag'] = {k: {x: v[x] for x in ('mode', 'n_observations', 'zero_share')} for k, v in lag.items()}
    write_json(out / 'summary.json', summary)
    print(json.dumps(summary, ensure_ascii=False, indent=1))


if __name__ == '__main__':
    main()
