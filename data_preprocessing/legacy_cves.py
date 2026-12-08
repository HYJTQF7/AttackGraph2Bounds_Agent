"""下载 NVD 产品记录并输出保守的版本候选；候选不等于漏洞扫描确证。"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from .legacy_inventory import save_csv, save_json
from .cpe import version_key, cpe_matches


def get_json(url: str, path: Path, offline: bool = False) -> dict:
    """目标：缓存公开 JSON；输入 URL str、Path、bool；输出 dict；失败抛异常、不伪造空结果。"""
    if path.is_file():
        return json.loads(path.read_text(encoding='utf-8'))
    if offline:
        raise FileNotFoundError(f'缺少离线快照：{path}')
    last = None
    for attempt in range(3):
        try:
            request = urllib.request.Request(url, headers={'User-Agent': 'AIT-ThreatWeaver-research/1.0'})
            with urllib.request.urlopen(request, timeout=45) as response:
                payload = response.read()
            result = json.loads(payload)
            path.parent.mkdir(parents=True, exist_ok=True)
            temporary = path.with_suffix('.part')
            temporary.write_bytes(payload)
            temporary.replace(path)
            save_json(path.with_suffix('.source.json'), {'url': url,
                      'downloaded_utc': datetime.now(timezone.utc).isoformat(),
                      'sha256': hashlib.sha256(payload).hexdigest()})
            return result
        except (OSError, ValueError) as error:
            last = error
            if attempt < 2:
                time.sleep(7 * (attempt + 1))
    raise RuntimeError(f'{url}: {last}')


def collect(software: list[dict], root: Path, offline: bool, page_limit: int) -> None:
    """目标：查询重点产品并生成匹配报告；输入软件 list[dict]、Path、bool、int；输出 None/JSON/CSV/TXT。"""
    cache, report = root / 'data/cve', root / 'reports/ait'
    products = {s['product']: s for s in software}
    coverage, candidates, reviewed = [], [], []
    all_records = {}
    for product, example in sorted(products.items()):
        cpe = f"cpe:2.3:a:{example['cpe_vendor']}:{example['cpe_product']}:*:*:*:*:*:*:*:*"
        entries, total, error = {}, None, ''
        for page in range(page_limit):
            query = urllib.parse.urlencode({'virtualMatchString': cpe, 'resultsPerPage': 2000,
                                            'startIndex': page * 2000})
            url = 'https://services.nvd.nist.gov/rest/json/cves/2.0?' + query
            target = cache / 'nvd_queries' / f'{product}_{page:03d}.json'
            if not offline and not target.exists():
                time.sleep(6.5)  # NVD 无 API key 的请求间隔；重跑优先使用缓存。
            try:
                response = get_json(url, target, offline)
                if 'vulnerabilities' not in response or 'totalResults' not in response:
                    raise ValueError('NVD 响应缺少必须字段')
                total = response['totalResults']
                for entry in response['vulnerabilities']:
                    cve = entry['cve']
                    entries[cve['id']] = cve
                    save_json(cache / 'nvd_records' / f"{cve['id']}.json", cve)
                if (page + 1) * 2000 >= total:
                    break
            except Exception as exception:
                error = f'{type(exception).__name__}: {exception}'
                break
        coverage.append({'product': product, 'cpe': cpe, 'api_total': total,
                         'downloaded': len(entries), 'complete': not error and len(entries) == total,
                         'error': error})
        all_records.update(entries)
        for asset in (s for s in software if s['product'] == product):
            for cve in sorted(entries.values(), key=lambda c: c['id']):
                if cve.get('vulnStatus') == 'Rejected':
                    continue
                status, cpes = cpe_matches(cve, asset)
                if status == 'version_outside_range':
                    continue
                published = cve.get('published', '')
                post_snapshot = not published or published[:10] > asset['snapshot_time'][:10]
                distro = asset['evidence_kind'] == 'ansible_installed_package'
                verdict = 'needs_distribution_security_check' if distro else 'configured_version_candidate'
                if status != 'upstream_version_candidate':
                    verdict = 'needs_product_or_version_review'
                if post_snapshot:
                    verdict += ';published_after_snapshot_or_date_unknown'
                description = next((d['value'] for d in cve.get('descriptions', []) if d['lang'] == 'en'), '')
                row = {**asset, 'cve_id': cve['id'], 'published': published, 'nvd_status': cve.get('vulnStatus', ''),
                       'version_match': status, 'assessment': verdict,
                       'historical_candidate': status == 'upstream_version_candidate' and not post_snapshot,
                       'cpe_evidence': json.dumps(cpes, ensure_ascii=False), 'description': description,
                       'source': 'https://nvd.nist.gov/vuln/detail/' + cve['id'],
                       'raw_record': str((cache / 'nvd_records' / f"{cve['id']}.json").relative_to(root))}
                candidates.append(row)
                if row['historical_candidate']:
                    reviewed.append({'enabled': 'false', 'host': asset['host'], 'program': product,
                                     'cve_id': cve['id'], 'range': '', 'impact': '',
                                     'package_version': asset['package_version'],
                                     'evidence': asset['evidence'] + ';' + row['raw_record'],
                                     'review_note': verdict})
        print(f"CVE {product}: 已下载 {len(entries)}/{total} 条产品记录；{error or '完成'}", flush=True)
        save_json(report / 'cve_download_coverage.json', coverage)
    # 另存 CVE Program 原始记录用于核对本场景中配置明确的 wpDiscuz 7.0.4。
    cna_error = ''
    if 'wpdiscuz' in products:
        try:
            get_json('https://cveawg.mitre.org/api/cve/CVE-2020-24186',
                     cache / 'cve_program/CVE-2020-24186.json', offline)
        except Exception as exception:
            cna_error = str(exception)
    fields = list(candidates[0]) if candidates else ['host', 'product', 'cve_id', 'assessment']
    save_csv(report / 'cve_candidates.csv', candidates, fields)
    template = root / 'configs/ait_cve_review.csv'
    # 用户已审批的表绝不被再次下载覆盖；新的自动候选单独保存。
    review_fields = ['enabled', 'host', 'program', 'cve_id', 'range', 'impact', 'package_version', 'evidence', 'review_note']
    save_csv(report / 'cve_review_candidates.csv', reviewed, review_fields)
    if not template.exists():
        save_csv(template, reviewed, review_fields)
    summary = {'asset_rows': len(software), 'queried_products': len(products), 'unique_cve_records': len(all_records),
               'candidate_asset_cve_rows': len(candidates), 'historical_candidate_rows': len(reviewed),
               'query_coverage_complete': all(c['complete'] for c in coverage),
               'confirmed_vulnerable_hosts': None, 'cve_program_download_error': cna_error,
               'snapshot_note': '按发布时间筛选历史候选；记录为当前 NVD 快照，并非 2022 年数据库重建。'}
    save_json(report / 'cve_summary.json', summary)
    text = ('AIT 软件与 CVE 候选报告\n\n' + json.dumps(summary, ensure_ascii=False, indent=2) +
            '\n\ninstalled_packages.csv：全部已安装包，未查询的包不表示安全。\n'
            'software_inventory.csv：显式映射的重点服务软件和声明的应用版本。\n'
            'cve_candidates.csv：每行=一个主机软件版本和一个 CVE 候选。不是扫描确证。\n'
            'cve_download_coverage.json：API 查询完整性、错误和分页上限。\n'
            'configs/ait_cve_review.csv：enabled 默认 false，未审批不会注入图。\n'
            'Ubuntu/Debian 包可能回移安全补丁，不能只看上游版本判断存在漏洞。\n'
            '应用配置版本不等于运行时确认；CPE AND/环境条件仍需人工核对完整 JSON。\n'
            '发布日晚于主机采集时间的漏洞不用于默认历史实验。\n'
            '本程序不下载利用代码，不运行攻击、不运行 ThreatWeaver。\n')
    (report / 'CVE报告.txt').write_text(text, encoding='utf-8')
