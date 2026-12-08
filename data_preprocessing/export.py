"""将同一公共事实导出到不同引擎；不启动引擎、不补造凭据或攻击结论。"""
from __future__ import annotations

import json
import sqlite3
from collections import Counter
from pathlib import Path

from .common import atom, read_jsonl, sha256, stable_hash, write_json
from .allocation import vulnerability_files


def export(prepared: Path, engine: str, output: Path, *, goal_host: str | None = None,
           goal_user: str | None = None, observed_access_as_permission: bool = False) -> dict:
    """目标：适配谓词并保存输入；输入路径/引擎str/可选目标/权限假设bool；输出报告dict。"""
    if engine not in ('threatweaver','mulval'):
        raise ValueError('不支持的引擎')
    if bool(goal_host)!=bool(goal_user):
        raise ValueError('攻击目标必须同时指定主机和用户')
    status=json.loads((prepared/'status.json').read_text())
    if status.get('status')!='prepared':
        raise ValueError('公共输入尚未成功生成')
    mapping=json.loads((prepared/'atom_mapping.json').read_text())
    accepted,skipped,principals=set(),Counter(),{}
    def transform(predicate: str, args: tuple[str,...]) -> None:
        """目标：映射单条事实；输入谓词str、编码参数tuple；输出None，累积去重集合。"""
        if engine=='mulval':
            if predicate=='hostServiceInfo':
                predicate='networkServiceInfo'
            elif predicate=='hasAccount':
                host,user=args
                principal=atom('principal_'+stable_hash([host,user]),mapping)
                principals[principal]={'host':mapping.get(host,host),'account':mapping.get(user,user),
                                       'assumption':'host_local_identity_not_shared_across_hosts'}
                args=(principal,host,user)
            elif predicate=='filesWithAccess':
                if not observed_access_as_permission:
                    skipped['observed_access_requires_permission_assumption']+=1
                    return
                predicate='localFileProtection'
            elif predicate=='illegalLogIn':
                skipped['illegalLogIn_has_no_default_mulval_equivalent']+=1
                return
        accepted.add(predicate+'('+','.join(args)+').')
    with sqlite3.connect((prepared/'evidence.sqlite').resolve().as_uri()+'?mode=ro',uri=True) as db:
        for predicate,args in db.execute('SELECT predicate,args FROM facts'):
            transform(predicate,tuple(json.loads(args)))
    files=vulnerability_files(prepared)
    for row in read_jsonl(files['facts']):
        transform('vulExists',tuple(atom(str(a),mapping) for a in row['arguments']))
    if goal_host:
        accepted.add('attackGoal(execCode('+atom(goal_host,mapping)+','+atom(goal_user,mapping)+')).')
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text('% Generated from one frozen AIT input. See export.json for projection assumptions.\n'+'\n'.join(sorted(accepted))+'\n',encoding='utf-8')
    report={'engine':engine,'facts':len(accepted),'skipped':dict(skipped),
            'principal_mapping':principals,'observed_access_as_permission':observed_access_as_permission,
            'vulnerability_file':str(files['facts']),'vulnerability_sha256':sha256(files['facts']),
            'goal':{'host':goal_host,'user':goal_user} if goal_host else None,
            'limitations':['引擎默认规则不同，不保证两种引擎图相同','IPv4/host级事实不表达完整URL和代理路由',
                           '默认不把观测文件访问冒充静态文件权限']}
    write_json(output.with_name('export.json'),report)
    write_json(output.with_name('atom_mapping.json'),mapping)
    return report
