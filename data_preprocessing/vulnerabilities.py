"""全量遍历AIT资产，使用本地Ubuntu CVE/USN匹配并输出独立漏洞事实。

包版本匹配不等于真实利用确证。自动语义映射属于明确声明的实验假设，
不会把信息泄露、SSRF、身份枚举等不支持的类型强行改成RCE。
"""
from __future__ import annotations

import csv
import json
import re
from collections import Counter, defaultdict
from pathlib import Path

from tqdm import tqdm

from .common import sha256, write_csv, write_json, write_jsonl, atom, read_jsonl, stable_hash, source_path, reference
from .oval import HostEvaluator, OvalDocument, input_documents, local_name
from .cpe import cpe_matches, has_extra_cpe_conditions
from .services import program_name


def assets(raw: Path) -> list[dict]:
    """目标：读取全部主机及全部已安装包；输入AIT目录Path；输出list[dict]，不按软件白名单过滤。"""
    result = []
    for path in sorted((raw / 'logs/gather').glob('*/facts.json')):
        document = json.loads(path.read_text(encoding='utf-8'))
        data = document.get('ansible_facts', {})
        result.append({'host': path.parent.name, 'distribution': data.get('distribution', ''),
                       'release': data.get('distribution_release', ''), 'os_version': data.get('distribution_version', ''),
                       'kernel': data.get('kernel', ''), 'packages': data.get('packages', {}),
                       'snapshot': data.get('date_time', {}).get('iso8601', ''),
                       'source': str(path), 'source_sha256': sha256(path), 'document': document})
    if not result:
        raise FileNotFoundError(f'没有AIT主机快照：{raw / "logs/gather"}')
    return result


def effects(description: str, vector: str = '') -> list[tuple[str, str]]:
    """目标：提出规则支持的漏洞类型；输入描述/CVSS向量str；输出list[(range,impact)]，空列表交审核。"""
    # 补丁安装说明不是漏洞行为；不从这一部分抽取exec/权限语义。
    text = re.split(r'update instructions:', description, flags=re.I)[0].lower()
    code = bool(re.search(r'remote code execution|arbitrary (?:code|commands?)|execute (?:arbitrary )?(?:code|commands?)|code execution', text))
    escalation = bool(re.search(r'privilege escalation|escalate (?:their )?privileges|gain root|elevat\w* privileges', text))
    dos = bool(re.search(r'denial[- ]of[- ]service|\bdenial of service\b', text))
    # CVSS AV:N本身并不证明RCE；这里必须同时有描述中的代码执行或DoS依据。
    remote = bool(re.search(r'\bremote (?:attacker|user)|over the network|on the network|unauthenticated', text)) or 'AV:N' in vector
    local = bool(re.search(r'\blocal (?:attacker|user|privilege)|locally|setuid', text)) or 'AV:L' in vector
    if re.search(r'(?:not|no) (?:allow |permit |lead to |result in )?(?:remote )?(?:code execution|arbitrary code)', text):
        code = False
    mapped = []
    if remote and code:
        mapped.append(('remoteExploit', 'privEscalation'))
    elif local and escalation:
        mapped.append(('localExploit', 'privEscalation'))
    if remote and dos:
        mapped.append(('remoteExploit', 'denialOfService'))
    return mapped




def load_review(path: Path | None) -> dict:
    """目标：读取可选人工覆盖，不自动批准；输入Path|None；输出(host,package,CVE)→list[dict]。"""
    rows = defaultdict(list)
    if path:
        with path.open(encoding='utf-8-sig', newline='') as stream:
            for row in csv.DictReader(stream):
                rows[(row['host'], row['package'], row['cve_id'])].append(row)
    return rows


def choose_effects(asset: dict, package: str, cve: str, proposed: list, review: dict,
                   description: str, manual_only: bool) -> tuple[list, str, str]:
    """目标：应用明确审核或保守自动建议；输入资产/包/CVE/建议/审核/描述/bool；输出类型列表、依据级别、备注。"""
    key = (asset['host'], package, cve)
    if key in review:
        approved = []
        for row in review[key]:
            if row.get('enabled', '').lower() != 'true':
                continue
            effect = row.get('range', ''), row.get('impact', '')
            if effect not in [('remoteExploit','privEscalation'), ('localExploit','privEscalation'), ('remoteExploit','denialOfService')]:
                raise ValueError(f'审核表包含规则不支持的类型：{key}/{effect}')
            if not row.get('evidence', '').strip():
                raise ValueError(f'人工启用必须填写evidence：{key}')
            approved.append(effect)
        return sorted(set(approved)), 'manual_review', '已应用显式审核记录'
    if manual_only:
        return [], 'pending_review', '未人工启用'
    # 会改变利用前提的配置/权限不能从包版本推定。自动输出仅保留为待审核候选。
    conditional = bool(re.search(r'non.default|authorizedkeyscommand|authorizedprincipalscommand|requires? (?:a |the )?(?:specific|certain|special)|when (?:certain|specific|configured)|only (?:if|when)', description, re.I))
    if conditional:
        return [], 'pending_configuration_review', '描述包含额外配置条件；版本匹配保留，但不自动生成规则事实'
    return proposed, 'automatic_model_assumption', '包版本适用+描述支持；运行配置和可利用性未扫描确证'


def match_all(raw: Path, oval_dir: Path, data_root: Path, output: Path,
              review_path: Path | None = None, manual_only: bool = False,
              detailed_output: bool = False) -> dict:
    """目标：全量匹配并生成漏洞文件；输入四个Path、审核Path|None、bool；输出统计dict，只有调用后才写文件。"""
    output.mkdir(parents=True, exist_ok=False)
    paths, source_manifest = input_documents(oval_dir)
    documents = [OvalDocument(p) for p in paths]
    host_assets, review = assets(raw), load_review(review_path)
    records, fact_map, coverage, review_rows, unresolved = [], {}, [], [], []
    counts = Counter()
    # CVE记录提供单漏洞语义；USN只核对补丁适用性，不把USN的多个CVE无条件展开。
    cve_doc, usn_doc = documents
    usn_metadata = {i: usn_doc.metadata(d) for i,d in usn_doc.definitions.items() if d.get('class') == 'patch'}
    cve_metadata = {i: cve_doc.metadata(d) for i,d in cve_doc.definitions.items() if d.get('class') == 'vulnerability'}
    per_package = Counter()

    def accept(asset: dict, package: str, version: str, cve: str, program: str,
               description: str, vector: str, evidence: dict) -> None:
        """目标：记录一条资产漏洞匹配并决定能否表达；输入str/dict字段；输出None，累积CSV/事实。"""
        proposed = effects(description, vector)
        mapped, level, note = choose_effects(asset, package, cve, proposed, review, description, manual_only)
        record = {'host': asset['host'], 'distribution': asset['distribution'], 'package': package,
                  'version': version, 'program': program, 'cve_id': cve, 'matching_basis': evidence['basis'],
                  'mapping_status': level if mapped else (level if level.startswith('pending') else 'unsupported_effect'),
                  'mapped_effects': json.dumps(mapped), 'definition': evidence.get('definition', ''),
                  'usn_references': json.dumps(evidence.get('usn_references', [])),
                  'description_excerpt': description[:500], 'note': note, 'public_date_filter': False}
        records.append(record)
        per_package[(asset['host'], package)] += 1
        counts['matched_package_cve_rows'] += 1
        if not mapped: counts['matched_but_not_encoded'] += 1
        review_rows.append({'enabled': 'false', 'host': asset['host'], 'package': package, 'cve_id': cve,
                            'range': proposed[0][0] if len(proposed) == 1 else '',
                            'impact': proposed[0][1] if len(proposed) == 1 else '', 'evidence': '',
                            'suggested_effects': json.dumps(proposed), 'note': record['mapping_status']})
        for exploit, impact in mapped:
            key = ('vulExists', (asset['host'], cve, program, exploit, impact))
            support = {'asset_file': asset['source'], 'asset_sha256': asset['source_sha256'],
                       'package': package, 'installed_version': version, 'snapshot': asset['snapshot'],
                       'mapping_level': level, 'assumption': note, 'description': description,
                       'review_records':review.get((asset['host'],package,cve),[]), **evidence}
            if key not in fact_map:
                fact_map[key] = {'predicate': key[0], 'arguments': list(key[1]),
                                 'snapshot': asset['snapshot'], 'evidence': []}
            fact_map[key]['evidence'].append(support)

    for asset in tqdm(host_assets, desc='CVE 全部AIT主机', unit='host'):
        bionic = asset['distribution'].lower() == 'ubuntu' and asset['release'] == 'bionic'
        evaluator = HostEvaluator(cve_doc, asset)
        matched, unknown, unrelated = 0, 0, 0
        host_records_before = len(records)
        if bionic:
            for identifier in tqdm(cve_metadata, desc=asset['host'] + ' CVE定义', leave=False, unit='definition'):
                verdict = evaluator.definition(identifier)
                if verdict.value is None:
                    unknown += 1
                    unresolved.append({'host':asset['host'], 'xml':str(cve_doc.path), 'definition':identifier,
                                       'cves':json.dumps(cve_metadata[identifier]['cves']), 'issues':';'.join(sorted(set(verdict.issues)))})
                    continue
                if not verdict.value:
                    unrelated += 1
                    continue
                metadata = cve_metadata[identifier]
                witnesses = {(w['name'], w['evr']): w for w in verdict.evidence}
                if not witnesses:
                    counts['true_definition_without_asset_witness'] += 1
                    continue
                matched += 1
                for witness in witnesses.values():
                    for cve in metadata['cves']:
                        accept(asset, witness['name'], witness['evr'], cve,
                               program_name(witness.get('source_package', witness['name'])),
                               metadata['description'], metadata['vectors'].get(cve, ''),
                               {'basis':'ubuntu_oval_criteria', 'xml':str(cve_doc.path), 'definition':identifier,
                                'oval_test_evidence':witness, 'usn_references':metadata['usns']})
            usn_evaluator = HostEvaluator(usn_doc, asset)
            usn_status = Counter()
            usn_rows = []
            usn_by_id = defaultdict(list)
            for identifier, metadata in tqdm(usn_metadata.items(), desc=asset['host'] + ' USN核对', leave=False):
                verdict = usn_evaluator.definition(identifier)
                usn_status[str(verdict.value)] += 1
                for usn in metadata['usns']: usn_by_id[usn].append(verdict.value)
                if verdict.value is None:
                    unresolved.append({'host':asset['host'], 'xml':str(usn_doc.path), 'definition':identifier,
                                       'cves':json.dumps(metadata['cves']), 'issues':';'.join(sorted(set(verdict.issues)))})
                if verdict.value is True:
                    usn_rows.append({'host':asset['host'], 'definition':identifier,
                                     'usn':metadata['usns'], 'associated_cves':metadata['cves'],
                                     'package_evidence':verdict.evidence,
                                     'meaning':'patch_definition_satisfied_not_every_CVE_individually_confirmed'})
            if detailed_output:
                with (output / 'usn_matches.jsonl').open('a', encoding='utf-8') as stream:
                    for row in usn_rows: stream.write(json.dumps(row, ensure_ascii=False) + '\n')
            for record in records[host_records_before:]:
                refs = json.loads(record['usn_references'])
                record['usn_assessment'] = json.dumps({u:usn_by_id.get(u,[]) for u in refs})
            for fact in fact_map.values():
                if fact['arguments'][0] == asset['host']:
                    for support in fact['evidence']:
                        support['usn_xml'] = str(usn_doc.path)
                        support['usn_assessment'] = {u:usn_by_id.get(u,[]) for u in support.get('usn_references',[])}
        else:
            usn_status = Counter()
            counts['hosts_outside_bionic_feed'] += 1
        # 应用插件不属于Ubuntu二进制包；改用已有本地NVD记录逐一匹配，无时间截断。
        applications = [(p['name'], str(p['version']), 'gvectors', 'wpdiscuz')
                        for p in asset['document'].get('wp_plugins', [])
                        if p.get('name') == 'wpdiscuz' and p.get('activate') and p.get('version')]
        if asset['document'].get('owncloud_version'):
            applications.append(('owncloud', str(asset['document']['owncloud_version']), 'owncloud', 'owncloud'))
        for product, version, vendor, cpe_product in applications:
            software = {'cpe_vendor':vendor, 'cpe_product':cpe_product, 'upstream_version':version}
            for path in sorted((data_root / 'cve/nvd_records').glob('CVE-*.json')):
                cve = json.loads(path.read_text(encoding='utf-8'))
                if cve.get('vulnStatus') == 'Rejected' or cpe_matches(cve, software)[0] != 'upstream_version_candidate':
                    continue
                if has_extra_cpe_conditions(cve):
                    counts['application_candidates_with_unresolved_platform_conditions'] += 1
                    unresolved.append({'host':asset['host'],'xml':str(path),'definition':cve['id'],
                                       'cves':json.dumps([cve['id']]),'issues':'extra_NVD_platform_conditions_require_review'})
                    continue
                description = next((d['value'] for d in cve.get('descriptions', []) if d.get('lang') == 'en'), '')
                vector = next((m['cvssData'].get('vectorString', '') for values in cve.get('metrics', {}).values() for m in values), '')
                accept(asset, product, version, cve['id'], product, description, vector,
                       {'basis':'declared_application_NVD_CPE', 'cve_record':str(path), 'cve_sha256':sha256(path)})
        coverage.append({'host':asset['host'], 'distribution':asset['distribution'], 'release':asset['release'],
                         'asset_source':asset['source'], 'asset_sha256':asset['source_sha256'],
                         'package_names':len(asset['packages']), 'ubuntu_feed_applies':bionic,
                         'cve_true_definitions':matched, 'cve_false_definitions':unrelated, 'cve_unknown_definitions':unknown,
                         'matched_rows':len(records)-host_records_before, 'usn_true':usn_status['True'],
                         'usn_unknown':usn_status['None'],
                         'limitation':'' if bionic else 'Ubuntu18.04数据不适用于该发行版；不能解释为没有漏洞'})
    package_coverage = [{'host':a['host'], 'distribution':a['distribution'], 'package':name,
                         'installed_versions':json.dumps([p.get('version', '') for p in versions]),
                         'feed_applies':a['distribution'].lower() == 'ubuntu' and a['release'] == 'bionic',
                         'matched_rows':per_package[(a['host'], name)],
                         'meaning':'0表示本次未匹配，不等于安全'}
                        for a in host_assets for name, versions in sorted(a['packages'].items())]
    facts = [fact_map[key] for key in sorted(fact_map)]
    with (output / 'vulnerability_facts.jsonl').open('w', encoding='utf-8') as stream:
        for fact in facts: stream.write(json.dumps(fact, ensure_ascii=False) + '\n')
    fields = list(dict.fromkeys(key for row in records for key in row))
    if detailed_output:
        write_csv(output / 'cve_matches.csv', records, fields or ['host','package','cve_id','mapping_status'])
        write_csv(output / 'host_coverage.csv', coverage, list(coverage[0]))
        write_csv(output / 'package_coverage.csv', package_coverage, list(package_coverage[0]) if package_coverage else ['host','package'])
        write_csv(output / 'review_template.csv', review_rows, ['enabled','host','package','cve_id','range','impact','evidence','suggested_effects','note'])
    if unresolved:
        write_csv(output / 'unresolved_definitions.csv',unresolved,['host','xml','definition','cves','issues'])
    # .P使用与既有AIT适配器一致的安全编码，原始CVE编号保留在JSONL和映射表。
    mapping = {}
    if detailed_output:
        with (output / 'vulnerability_facts.P').open('w', encoding='utf-8') as stream:
            for fact in facts:
                stream.write('vulExists(' + ','.join(atom(a, mapping) for a in fact['arguments']) + ').\n')
        write_json(output / 'atom_mapping.json', mapping)
    fact_checks = audit_vulnerability_facts(facts,host_assets,cve_doc)
    if detailed_output or any(not r['passed'] for r in fact_checks):
        write_csv(output/'vulnerability_fact_checks.csv',fact_checks if detailed_output else [r for r in fact_checks if not r['passed']],['host','cve_id','program','passed','issues'])
    result = {'counts':dict(counts), 'hosts_scanned':len(host_assets), 'installed_package_names':len(package_coverage),
              'vulnerability_facts':len(facts), 'public_date_filter':False, 'manual_only':manual_only,
              'fact_checks_passed':all(row['passed'] for row in fact_checks), 'unresolved_definitions':len(unresolved),
              'scope':'遍历全部AIT快照；Ubuntu18.04包用CVE OVAL，USN独立核对，声明应用用本地NVD；其他发行版未覆盖',
              'automatic_semantics_are_explicit_assumptions':not manual_only,
              'confirmed_exploitation':False, 'source_manifest':source_manifest,
              'unsupported_effects_are_not_relabelled_as_RCE':True}
    write_json(output / 'matching_summary.json', result)
    if not result['fact_checks_passed']: raise ValueError('漏洞事实证据复核失败，请查看vulnerability_fact_checks.csv')
    return result


def audit_vulnerability_facts(facts: list[dict], host_assets: list[dict], document: OvalDocument) -> list[dict]:
    """目标：逐条复核实际输出的主机/版本/CVE引用及类型来源；输入事实/资产list和文档；输出检查list[dict]。"""
    assets_by_host = {a['host']:a for a in host_assets}
    current_hashes = {a['host']:sha256(Path(a['source'])) for a in host_assets}
    record_cache = {}
    results = []
    for fact in facts:
        host,cve,program,exploit,impact = fact['arguments']
        asset,issues = assets_by_host[host],[]
        if not fact['evidence']: issues.append('missing_evidence')
        for support in fact['evidence']:
            package,version = support['package'],support['installed_version']
            if current_hashes[host] != support['asset_sha256']:
                issues.append('asset_changed')
            if support['basis'] == 'ubuntu_oval_criteria':
                installed = [p.get('version') for p in asset['packages'].get(package,[])]
                if package == 'linux': installed.append(asset.get('kernel'))
                if version not in installed: issues.append('package_version_not_in_snapshot')
                node = document.definitions.get(support['definition'])
                if node is None or cve not in document.metadata(node)['cves']:
                    issues.append('CVE_not_in_definition')
            else:
                record_path = Path(support['cve_record'])
                if record_path not in record_cache:
                    record_cache[record_path] = json.loads(record_path.read_text()),sha256(record_path)
                record,record_hash = record_cache[record_path]
                if record.get('id') != cve or record_hash != support['cve_sha256']:
                    issues.append('CVE_record_mismatch')
            if support['mapping_level'] != 'manual_review':
                # 映射审计只检查描述中有对应能力，不把CVSS高分当作执行代码依据。
                if impact == 'privEscalation' and not re.search(r'code|command|privilege|root',support['description'],re.I):
                    issues.append('missing_effect_evidence')
            elif not any(r.get('enabled','').lower() == 'true' and r.get('evidence') for r in support['review_records']):
                issues.append('missing_manual_review')
        results.append({'host':host,'cve_id':cve,'program':program,'passed':not issues,'issues':';'.join(sorted(set(issues)))})
    return results
