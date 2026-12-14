"""训练基准（bench）第 1 步：建统一的版本与漏洞数据。

对每个系统大版本（Ubuntu 20.04/22.04/24.04，Debian 11/12）：
  - 发布当天的版本（base）：Ubuntu 取 archive.ubuntu.com 发布仓库的 Sources.xz；Debian 取"不带 +debNu/~debNu 后缀的最高版本"
    （Debian 的发布后更新都带这个后缀），并且只保留该大版本自己的版本，修正 S1 漏洞库混入旧版本的问题。
  - 版本序列：base + 发布后的每个安全修复版本（带近似发布日：优先 USN/DSA/DLA 公告日，否则取它修复的 CVE 中最晚的公开日）。
  - 漏洞条目：只保留修复版本晚于 base 的条目（发布前已修复的对该大版本的任何版本都不成立），丢弃 negligible/unimportant。
对 2022 年后的新软件（Ollama、Open WebUI、Langflow）：版本和发布日取 PyPI / Go 模块代理，漏洞取 OSV。
CVE 的 MulVAL 效果：优先沿用 S1 的 cve_info（NVD 描述和 CVSS 向量），没有的用 OSV 的描述和向量，判定规则与 S1 相同。
库依赖（dependsOn）：从 Ubuntu 发布仓库 Packages.xz 的 Depends 字段取被跟踪的共享库。

输入（下载到 --raw，不进仓库）：<codename>.zip（OSV）、Sources_/Packages_<codename>_<main|universe>.xz、PyPI_all.zip、Go_all.zip。
输出：generate_network/bench/data/ 下的 os_<codename>.json.gz、apps.json.gz、cve_effects.json.gz、depends.json、summary.json。
运行：python3 -B bench/build_vulndata.py --raw /tmp/dl --osv-extra /tmp/osvdl
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import json
import lzma
import re
import sys
import urllib.request
import zipfile
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / 'S1'), str(ROOT)]
from lib_common import COMMON_DIR, debian_compare, load_catalog, read_json, sort_versions, write_json  # noqa: E402
from step2_build_vulndb import cve_effects  # noqa: E402
from packaging.version import InvalidVersion, Version  # noqa: E402

OUT = ROOT / 'generate_network' / 'bench' / 'data'

# 系统大版本：OSV 生态名、发布日（官方发布公告）
RELEASES = {
    'focal': {'family': 'ubuntu', 'eco': 'Ubuntu:20.04:LTS', 'released': '2020-04-23'},
    'jammy': {'family': 'ubuntu', 'eco': 'Ubuntu:22.04:LTS', 'released': '2022-04-21'},
    'noble': {'family': 'ubuntu', 'eco': 'Ubuntu:24.04:LTS', 'released': '2024-04-25'},
    'bullseye': {'family': 'debian', 'eco': 'Debian:11', 'released': '2021-08-14', 'suffix': r'[+~]deb11u'},
    'bookworm': {'family': 'debian', 'eco': 'Debian:12', 'released': '2023-06-10', 'suffix': r'[+~]deb12u'},
}
# Debian 二进制包 -> 源码包的补充（S1 目录里缺的 MariaDB 版本）
DEBIAN_EXTRA_SOURCE = {'mariadb-server-10.5': 'mariadb-10.5', 'mariadb-server': 'mariadb',
                       'mariadb-server-10.11': 'mariadb', 'mariadb-server-10.6': 'mariadb-10.6'}
EXTRA_BINARIES = ['mariadb-server', 'mariadb-server-10.6', 'mariadb-server-10.11', 'mariadb-server-10.5']
# 被跟踪的共享库：Depends 字段里的二进制包名（正则） -> 库在 MulVAL 里的程序名
TRACKED_LIBRARIES = {r'^libssl(1\.1|3|3t64)?$': 'openssl', r'^libc6$': 'glibc', r'^zlib1g$': 'zlib',
                     r'^libgnutls30(t64)?$': 'gnutls', r'^libxml2$': 'libxml2', r'^libpcre2-8-0$': 'pcre2',
                     r'^libcurl[34](t64)?(-gnutls)?$': 'curl', r'^liblzma5$': 'xz'}
DROP = ('negligible', 'unimportant')
APPS = {
    'open-webui': {'eco': 'PyPI', 'zip': 'PyPI_all.zip', 'program': 'open_webui', 'port': 8080, 'run_as': 'root'},
    'langflow': {'eco': 'PyPI', 'zip': 'PyPI_all.zip', 'program': 'langflow', 'port': 7860, 'run_as': 'langflow'},
    'github.com/ollama/ollama': {'eco': 'Go', 'zip': 'Go_all.zip', 'program': 'ollama', 'port': 11434, 'run_as': 'ollama'},
}


def stanzas(path: Path):
    """目标：逐段读 Debian 控制文件（Sources/Packages）；输入 .xz 路径；输出 {字段: 值} 生成器。"""
    with lzma.open(path, 'rt', encoding='utf-8', errors='replace') as stream:
        block = {}
        key = None
        for line in stream:
            if line == '\n':
                if block:
                    yield block
                block, key = {}, None
            elif line[0] in ' \t' and key:
                block[key] += ' ' + line.strip()
            elif ':' in line:
                key, value = line.split(':', 1)
                block[key] = value.strip()
        if block:
            yield block


def ubuntu_sources(raw: Path, codename: str) -> tuple[dict, dict]:
    """目标：取 Ubuntu 发布仓库里每个源码包的版本和二进制包；输入下载目录、代号；输出 ({源码: 版本}, {二进制: 源码})。"""
    version, binary_to_source = {}, {}
    for component in ('main', 'universe'):
        path = raw / f'Sources_{codename}_{component}.xz'
        for block in stanzas(path):
            source = block.get('Package')
            if not source or source in version:
                continue
            version[source] = block.get('Version')
            for binary in block.get('Binary', '').split(','):
                binary_to_source.setdefault(binary.strip(), source)
    return version, binary_to_source


def depends(raw: Path, codename: str, binaries: set[str]) -> dict:
    """目标：取二进制包依赖的被跟踪库；输入下载目录、代号、二进制包集合；输出 {二进制: [库名]}。"""
    result = {}
    for component in ('main', 'universe'):
        for block in stanzas(raw / f'Packages_{codename}_{component}.xz'):
            name = block.get('Package')
            if name not in binaries or name in result:
                continue
            found = set()
            for item in re.split(r'[,|]', block.get('Depends', '') + ',' + block.get('Pre-Depends', '')):
                package = item.strip().split(' ')[0].split(':')[0]
                for pattern, library in TRACKED_LIBRARIES.items():
                    if re.match(pattern, package):
                        found.add(library)
            result[name] = sorted(found)
    return result


def osv_pairs(affected: dict) -> list[tuple[str | None, str | None]]:
    """目标：取 OSV 区间里的 (引入, 修复) 对，修复为 None 表示截至数据日未修复；输入 affected；输出 list。"""
    pairs = []
    for block in affected.get('ranges', []):
        if block.get('type') not in ('ECOSYSTEM', 'SEMVER'):
            continue
        introduced = None
        for event in block.get('events', []):
            if 'introduced' in event:
                if introduced is not None:
                    pairs.append((introduced, None))
                introduced = event['introduced']
            elif 'fixed' in event:
                pairs.append((introduced, event['fixed']))
                introduced = None
            elif 'last_affected' in event:
                pairs.append((introduced, '<=' + event['last_affected']))
                introduced = None
        if introduced is not None:
            pairs.append((introduced, None))
    return pairs


def vector_of(record: dict) -> str:
    """目标：取 OSV 记录里的 CVSS 向量（v3 优先）；输入记录；输出 str。"""
    rows = {s.get('type'): s.get('score', '') for s in record.get('severity', [])}
    return rows.get('CVSS_V3') or rows.get('CVSS_V4') or ''


def cve_id(record: dict) -> str | None:
    """目标：取记录对应的 CVE 编号；输入 OSV 记录；输出 'CVE-…' 或 None。"""
    identifier = record.get('id', '')
    if identifier.startswith('UBUNTU-CVE-'):
        return identifier[len('UBUNTU-'):]
    if identifier.startswith('CVE-'):
        return identifier
    for alias in record.get('aliases', []) + record.get('related', []):
        if alias.startswith('CVE-'):
            return alias
    return None


def build_release(raw: Path, codename: str, relevant: set[str], catalog: dict, texts: dict) -> dict:
    """目标：建一个系统大版本的版本序列和漏洞条目；输入下载目录、代号、相关二进制包、服务目录、CVE 文本表（就地补充）；输出包表。"""
    spec = RELEASES[codename]
    if spec['family'] == 'ubuntu':
        base_of, binary_to_source = ubuntu_sources(raw, codename)
    else:
        base_of = {}
        binary_to_source = {**catalog['debian_source'], **DEBIAN_EXTRA_SOURCE}
    sources = {binary_to_source[b] for b in relevant if b in binary_to_source}
    entries, fix_days, advisory_days, seen_versions = defaultdict(list), defaultdict(dict), defaultdict(dict), defaultdict(set)
    with zipfile.ZipFile(raw / f'{codename}.zip') as archive:
        for name in archive.namelist():
            record = json.loads(archive.read(name))
            day = (record.get('published') or '')[:10] or None
            identifier = record.get('id', '')
            is_advisory = identifier.startswith(('USN-', 'DSA-', 'DLA-'))
            cve = None if is_advisory else cve_id(record)
            for affected in record.get('affected', []):
                package = affected.get('package', {})
                if package.get('ecosystem') != spec['eco'] or package.get('name') not in sources:
                    continue
                source = package['name']
                seen_versions[source].update(affected.get('versions', []))
                specific = affected.get('ecosystem_specific') or {}
                priority = specific.get('ubuntu_priority') or specific.get('urgency')
                for introduced, fixed in osv_pairs(affected):
                    if not fixed or fixed.startswith('<=') or 'esm' in fixed:
                        continue
                    seen_versions[source].add(fixed)
                    if is_advisory:
                        advisory_days[source][fixed] = min(filter(None, [advisory_days[source].get(fixed), day]), default=None)
                    elif cve:
                        entries[source].append([cve, fixed, introduced if introduced not in (None, '0') else None, priority])
                        if day:
                            fix_days[source][fixed] = max(filter(None, [fix_days[source].get(fixed), day]))
            if cve and record.get('details'):
                texts.setdefault(cve, {'description': record.get('details', ''), 'vector': vector_of(record)})
    table = {}
    for binary in sorted(relevant):
        source = binary_to_source.get(binary)
        if source not in sources:
            continue
        base = base_of.get(source)
        if spec['family'] == 'debian':
            suffix = re.compile(spec['suffix'])
            updates = [v for v in seen_versions[source] if suffix.search(v)]
            plain = [v for v in seen_versions[source] if not suffix.search(v) and not re.search(r'deb\d+u', v)]
            if updates:
                first = sort_versions(updates)[0]
                below = [v for v in plain if debian_compare(v, first) < 0]
                base = sort_versions(below)[-1] if below else None
            elif plain:
                base = sort_versions(plain)[-1]
        if not base:
            continue
        fixes = sort_versions({e[1] for e in entries[source] if debian_compare(e[1], base) > 0})
        versions = [[base, spec['released']]]
        for fixed in fixes:
            day = advisory_days[source].get(fixed) or fix_days[source].get(fixed) or spec['released']
            versions.append([fixed, max(day, spec['released'])])
        kept = [e for e in entries[source] if debian_compare(e[1], base) > 0 and e[3] not in DROP]
        unique = {}
        for e in kept:
            unique.setdefault((e[0], e[1]), e)
        table[binary] = {'source': source, 'base': base, 'versions': versions, 'entries': sorted(unique.values())}
    return table


# ------------------------------------------------------------------ 新软件
def fetch_json(url: str):
    """目标：下载并解析 JSON；输入 URL；输出对象，失败返回 None。"""
    try:
        with urllib.request.urlopen(url, timeout=30) as response:
            return json.loads(response.read())
    except Exception:  # noqa: BLE001 - 单个版本取不到日期时跳过该版本
        return None


def app_versions(name: str, eco: str) -> list[list[str]]:
    """目标：取新软件的正式版本及发布日；输入包名、生态；输出 [[版本, 日期]]（升序，不含预发布版）。"""
    rows = []
    if eco == 'PyPI':
        data = fetch_json(f'https://pypi.org/pypi/{name}/json') or {}
        for version, files in data.get('releases', {}).items():
            try:
                parsed = Version(version)
            except InvalidVersion:
                continue
            if parsed.is_prerelease or not files:
                continue
            rows.append([version, min(f['upload_time'][:10] for f in files)])
    else:
        with urllib.request.urlopen(f'https://proxy.golang.org/{name}/@v/list', timeout=30) as response:
            tags = [t.strip() for t in response.read().decode().split() if re.fullmatch(r'v0\.\d+\.\d+', t.strip())]
        with cf.ThreadPoolExecutor(16) as pool:
            infos = list(pool.map(lambda t: (t, fetch_json(f'https://proxy.golang.org/{name}/@v/{t}.info')), tags))
        rows = [[t[1:], info['Time'][:10]] for t, info in infos if info]
    rows.sort(key=lambda r: Version(r[0]))
    # 去掉日期倒挂的标签（如误打的大版本号）：版本序列的日期须不减
    clean = []
    for version, day in rows:
        if clean and day < clean[-1][1]:
            continue
        clean.append([version, day])
    return clean


def build_apps(extra: Path, keywords: list[str]) -> tuple[dict, dict]:
    """目标：建新软件的版本序列、漏洞条目和 CVE 效果；输入 OSV 生态 zip 目录、remoteClient 关键词；输出 (软件表, 效果表)。"""
    table, effects = {}, {}
    for name, spec in APPS.items():
        records = {}
        with zipfile.ZipFile(extra / spec['zip']) as archive:
            for member in archive.namelist():
                record = json.loads(archive.read(member))
                for affected in record.get('affected', []):
                    if affected.get('package', {}).get('name') == name and affected['package'].get('ecosystem') == spec['eco']:
                        key = cve_id(record) or record['id']
                        if key not in records or record['id'].startswith('GHSA'):
                            records[key] = (record, affected)
        entries = []
        for key, (record, affected) in sorted(records.items()):
            for introduced, fixed in osv_pairs(affected):
                if fixed and fixed.startswith('<='):
                    continue
                entries.append([key, fixed, introduced if introduced not in (None, '0') else None, None])
            text = (record.get('summary', '') + '. ' + record.get('details', '')).strip()
            effects[key] = {'description': text[:2000], 'vector': vector_of(record), 'source': 'osv',
                            **cve_effects(text, vector_of(record), keywords)}
        table[name] = {**spec, 'versions': app_versions(name, spec['eco']), 'entries': entries}
    return table, effects


def main() -> None:
    """目标：建全部数据并写出摘要；输入命令行参数；输出 None。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, default=Path('/tmp/dl'))
    parser.add_argument('--osv-extra', type=Path, default=Path('/tmp/osvdl'))
    args = parser.parse_args()
    catalog = load_catalog()
    relevant = {p for s in catalog['services'] for p in s['packages']}
    relevant |= set(catalog['client_packages']) | set(catalog['local_packages']) | set(EXTRA_BINARIES)
    keywords = ['crafted', 'malicious', 'specially', 'web page', 'website', 'email', 'file']
    old = read_json(COMMON_DIR / 'vulndb' / 'cve_info.json.gz')
    texts, summary, dependency = {}, {}, {}
    for codename in RELEASES:
        table = build_release(args.raw, codename, relevant, catalog, texts)
        write_json(OUT / f'os_{codename}.json.gz', {'codename': codename, **RELEASES[codename], 'packages': table})
        summary[codename] = {'packages': len(table), 'entries': sum(len(r['entries']) for r in table.values()),
                             'k_max_at_data_date': {b: len(r['versions']) - 1 for b, r in sorted(table.items())}}
    for codename, fallback in (('focal', 'focal'), ('jammy', 'jammy'), ('noble', 'noble')):
        dependency[codename] = depends(args.raw, fallback, relevant)
    dependency['bullseye'], dependency['bookworm'] = dependency['focal'], dependency['jammy']   # Debian 借用同期 Ubuntu
    write_json(OUT / 'depends.json', dependency)
    needed = {e[0] for c in RELEASES for r in read_json(OUT / f'os_{c}.json.gz')['packages'].values() for e in r['entries']}
    info = {}
    for cve in sorted(needed):
        if cve in old and old[cve].get('source') != 'none':
            info[cve] = {k: old[cve][k] for k in ('effects', 'signals', 'vector')} | {'source': old[cve]['source']}
        elif cve in texts:
            text = texts[cve]
            info[cve] = {'vector': text['vector'], 'source': 'osv', **cve_effects(text['description'], text['vector'], keywords)}
        else:
            info[cve] = {'vector': '', 'source': 'none', 'effects': [], 'signals': {}}
    apps, app_effects = build_apps(args.osv_extra, keywords)
    info.update(app_effects)
    write_json(OUT / 'apps.json.gz', apps)
    write_json(OUT / 'cve_effects.json.gz', info)
    summary['cves'] = {'needed_os': len(needed), 'with_effects_os': sum(1 for c in needed if info[c]['effects']),
                       'source_counts': {s: sum(1 for v in info.values() if v['source'] == s) for s in ('nvd', 'ubuntu_oval', 'osv', 'none')}}
    summary['apps'] = {n: {'versions': len(a['versions']), 'first': a['versions'][0] if a['versions'] else None,
                           'advisories': len({e[0] for e in a['entries']}),
                           'with_effects': sum(1 for k in {e[0] for e in a['entries']} if info[k]['effects'])} for n, a in apps.items()}
    write_json(OUT / 'summary.json', summary)
    print(json.dumps({k: v for k, v in summary.items() if k not in RELEASES}, indent=1))
    print({c: (summary[c]['packages'], summary[c]['entries']) for c in RELEASES})


if __name__ == '__main__':
    main()
