"""公共冻结输入的只读核验；不运行推理，不把静态检查当作真实漏洞确证。"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .common import ARITIES, atom, iso_us, read_jsonl, sha256
from .allocation import vulnerability_files
from .sampling import candidate_id, selected
from .services import program_name


def verify(prepared: Path, project: Path) -> dict:
    """目标：检查来源、参数、抽样和导出一致性；输入两个Path；输出dict，失败时抛异常。"""
    summary=json.loads((prepared/'summary.json').read_text())
    status=json.loads((prepared/'status.json').read_text())
    config=json.loads((prepared/'preparation_config.json').read_text())
    mapping=json.loads((prepared/'atom_mapping.json').read_text())
    if status.get('status')!='prepared':
        raise ValueError('前处理未完整结束，不能使用残缺输入')
    changed=[r['path'] for r in summary['source_manifest'] if not (project/r['path']).is_file() or sha256(project/r['path'])!=r['sha256']]
    if changed:
        raise ValueError(f'源文件缺失或已改变：{changed[:5]}')
    database=prepared/'evidence.sqlite'
    if sha256(database)!=summary['database_sha256']:
        raise ValueError('冻结数据库已改变')
    with sqlite3.connect(database.resolve().as_uri()+'?mode=ro',uri=True) as db:
        if db.execute('PRAGMA integrity_check').fetchone()[0]!='ok':
            raise ValueError('SQLite完整性检查失败')
        for literal,predicate,args,ev in db.execute('SELECT literal,predicate,args,evidence FROM facts'):
            args=json.loads(args)
            evidence=json.loads(ev)
            if predicate not in ARITIES or len(args)!=ARITIES[predicate] or not evidence:
                raise ValueError(f'事实契约无效：{literal}')
            if predicate=='hacl' and config['reachability']=='configured' and evidence.get('network_model',{}).get('status')!='allow':
                raise ValueError('配置hacl缺少allow判定')
            if predicate=='hacl' and config['reachability']=='observed-allowed' and evidence.get('configuration_decision',{}).get('status')!='allow':
                raise ValueError('观测hacl缺少配置allow判定')
            if predicate=='hacl' and config['reachability']=='observed-allowed':
                decision=evidence['configuration_decision']
                if [mapping.get(a,a) for a in args[:2]]!=[decision['logical_src'],decision['logical_dst']]:
                    raise ValueError('hacl的端点与实际NAT/配置判定不一致')
        literals=[r[0]+'.' for r in db.execute('SELECT literal FROM facts ORDER BY ts,literal')]
    if literals!=(prepared/'base_facts.P').read_text().splitlines():
        raise ValueError('base_facts.P与冻结数据库不同')
    files=vulnerability_files(prepared,project)
    sample=json.loads(files['sampling'].read_text())
    for key in ('probability','seed','configuration_time'):
        if sample.get(key)!=config.get(key):
            raise ValueError(f'共享漏洞配置与本轮前处理参数不一致：{key}')
    for key in ('probability','seed','unit','candidate_units','selected_units','selected_fact_count',
                'candidate_source','candidate_source_sha256'):
        if sample.get(key)!=summary['sampling'].get(key):
            raise ValueError(f'共享漏洞配置与冻结摘要不一致：{key}')
    if sha256(project/sample['candidate_source'])!=sample['candidate_source_sha256']:
        raise ValueError('共享漏洞配置引用的候选库已改变')
    recorded=set(sample['selected_unit_ids']); found=set()
    expected_units=set();expected_facts=set();all_units=set()
    for row in read_jsonl(project/sample['candidate_source']):
        host,cve,program,exploit,impact=row['arguments']
        if host not in config['hosts']:
            continue
        if config['configuration_time']=='snapshot' and config['end_us'] is not None and iso_us(row['snapshot'])>=config['end_us']:
            continue
        program=program_name(program)
        for support in row['evidence']:
            ident=candidate_id(host,program,str(support['installed_version']),cve)
            all_units.add(ident)
            if selected(ident,sample['probability'],sample['seed']):
                expected_units.add(ident)
                expected_facts.add((host,cve,program,exploit,impact))
    if recorded!=expected_units or len(all_units)!=sample['candidate_units']:
        raise ValueError('抽样集合与完整候选库不一致，可能漏选或多选')
    exported=[]; semantic=set()
    for row in read_jsonl(files['facts']):
        host,cve,program,_,_=row['arguments']
        semantic.add(tuple(row['arguments']))
        for support in row['evidence']:
            ident=candidate_id(host,program,str(support['installed_version']),cve)
            if ident not in recorded or not selected(ident,sample['probability'],sample['seed']):
                raise ValueError('输出包含未被确定性抽中的漏洞')
            found.add(ident)
        exported.append('vulExists('+','.join(atom(str(a),mapping) for a in row['arguments'])+').')
    if found!=recorded or semantic!=expected_facts or len(semantic)!=sample['selected_fact_count']:
        raise ValueError('抽样集合或漏洞去重计数不一致')
    if exported!=files['prolog'].read_text().splitlines():
        raise ValueError('漏洞JSONL和.P不一致')
    if not recorded and sample['probability']>0:
        note='本次抽样没有选中漏洞；这是允许的随机结果'
    else:
        note='只核验前处理输入，不执行攻击图'
    return {'passed':True,'source_files_checked':len(summary['source_manifest']),
            'base_facts':len(literals),'vulnerability_facts':len(semantic),'sampling_units':len(recorded),'note':note}
