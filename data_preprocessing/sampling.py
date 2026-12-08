"""固定候选身份的概率分配；纳入概率不是攻击成功概率。"""
from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

from .common import iso_us, read_jsonl, reference, sha256, source_path, stable_hash, write_json, write_jsonl
from .services import program_name


def candidate_id(host: str, program: str, version: str, cve: str) -> str:
    """目标：固定抽样单位；输入四个str；输出稳定SHA256 str，不含影响类型。"""
    return stable_hash([host, program_name(program), version, cve])


def selected(identifier: str, probability: float, seed: int) -> bool:
    """目标：顺序无关的Bernoulli抽样；输入ID str、概率float、种子int；输出bool。"""
    if not 0 <= probability <= 1:
        raise ValueError('纳入概率必须位于[0,1]')
    return int(stable_hash([seed, identifier]),16) < int(probability*(1<<256))


def sample_facts(source: Path, output: Path, project: Path, endpoints: list[dict],
                 probability: float = 0.1, seed: int = 42, hosts: set[str] | None = None,
                 configuration_time: str = 'initial', end_us: int | None = None) -> dict:
    """目标：复用候选并导出抽样facts与服务关联；输入路径/端点/概率/种子/主机集；输出统计dict。"""
    cache, facts, chosen, units = {}, {}, set(), set()
    def verify_support(support: dict) -> dict:
        """目标：核验缓存候选与当前资产相同；输入证据dict；输出公共路径证据dict。"""
        result = dict(support)
        required = [('asset_file','asset_sha256')]
        if support.get('cve_record'):
            required.append(('cve_record','cve_sha256'))
        for path_key, hash_key in required:
            path=source_path(support[path_key],project)
            key=str(path)
            if key not in cache:
                cache[key]=sha256(path)
            if cache[key] != support.get(hash_key):
                raise ValueError(f'候选引用的源文件已改变，请重新匹配：{path}')
            result[path_key]=reference(path,project)
        for key in ('xml','usn_xml'):
            if result.get(key):
                result[key]=reference(source_path(result[key],project),project)
        return result
    # 重用的OVAL结果须对应相同XML快照，缺少来源摘要时不冒称已核验。
    manifest=source.with_name('matching_summary.json')
    if not manifest.is_file():
        raise FileNotFoundError(f'候选库缺少matching_summary.json：{source.parent}')
    origins=json.loads(manifest.read_text())
    for row in origins.get('source_manifest',[]):
        if sha256(source_path(row['xml'],project)) != row['xml_sha256']:
            raise ValueError('OVAL已改变，应重新运行公共match命令')
    if not origins.get('fact_checks_passed'):
        raise ValueError('候选库没有通过来源核验记录')
    for fact in read_jsonl(source):
        if fact.get('predicate')!='vulExists' or len(fact.get('arguments',[]))!=5:
            raise ValueError('非法漏洞事实格式')
        host,cve,program,exploit,impact=map(str,fact['arguments'])
        program=program_name(program)
        if hosts is not None and host not in hosts:
            continue
        if configuration_time=='snapshot':
            if not fact.get('snapshot'):
                raise ValueError('snapshot策略需要每个漏洞候选的资产快照时间')
            if end_us is not None and iso_us(fact['snapshot'])>=end_us:
                continue
        accepted=[]; identifiers=[]
        for support in fact.get('evidence',[]):
            version=str(support.get('installed_version',''))
            if not version:
                raise ValueError('候选缺少软件版本，不能定义抽样单位')
            verified=verify_support(support)
            ident=candidate_id(host,program,version,cve)
            units.add(ident)
            if selected(ident,probability,seed):
                chosen.add(ident);identifiers.append(ident);accepted.append(verified)
        if not fact.get('evidence'):
            raise ValueError('候选没有来源证据')
        if accepted:
            key=(host,cve,program,exploit,impact)
            old=facts.setdefault(key,{'predicate':'vulExists','arguments':list(key),'evidence':[],
                'snapshot':fact.get('snapshot'),'candidate_ids':[], 'assignment':'synthetic_candidate_sampling'})
            old['evidence'].extend(accepted);old['candidate_ids'].extend(identifiers)
    output.mkdir(parents=True,exist_ok=True)
    output_facts=[];bindings=[]
    for key,fact in sorted(facts.items()):
        fact['candidate_ids']=sorted(set(fact['candidate_ids']))
        fact['evidence']=list({stable_hash(e):e for e in fact['evidence']}.values())
        output_facts.append(fact)
        relevant=[e for e in endpoints if (e['host'],e['program'])==(key[0],key[2])]
        bindings.append({'host':key[0],'cve_id':key[1],'program':key[2],'range':key[3],'impact':key[4],
                         'service_endpoints':[{'protocol':e['protocol'],'port':e['port'],'bind_address':e['bind_address'],
                             'bind_scope':e['bind_scope'],'execution_user':e['execution_user']} for e in relevant],
                         'binding_status':'matched_program' if relevant else 'no_service_binding',
                         'no_service_is_not_no_vulnerability':True})
    write_jsonl(output/'vulnerability_facts.jsonl',output_facts)
    write_jsonl(output/'vulnerability_bindings.jsonl',bindings)
    report={'probability':probability,'seed':seed,'unit':'host,program,installed_version,CVE',
            'candidate_units':len(units),'selected_units':len(chosen),'selected_unit_ids':sorted(chosen),
            'selected_fact_count':len(facts),'candidate_source':reference(source,project),'candidate_source_sha256':sha256(source),
            'binding_counts':dict(Counter(r['binding_status'] for r in bindings)),
            'scope':'已有版本候选的概率纳入；不等于漏洞确证或攻击成功概率；不按可达性删除漏洞',
            'configuration_time':configuration_time,'end_us':end_us,
            'repeat_each_window':False,'verified_source_files':len(cache)}
    write_json(output/'sampling.json',report)
    return report
