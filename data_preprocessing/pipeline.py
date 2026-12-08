"""冻结公共AIT输入；数据处理仅在显式调用prepare时发生。"""
from __future__ import annotations

import ipaddress
import json
import shutil
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml
from tqdm import tqdm

from .common import ARITIES, atom, iso_us, read_jsonl, reference, sha256, source_path, utc, write_json, write_jsonl
from .allocation import publish_allocation
from .configuration import configuration_indexes
from .network import NetworkModel, flow_records
from .sampling import sample_facts
from .services import build_services, config_directory
from .storage import add_fact, connect


def prepare(project: Path, output: Path, vulnerability_source: Path, *, probability: float = 0.1,
            seed: int = 42, reachability: str = 'configured', attacker: str = 'attacker_0',
            start: str | None = None, end: str | None = None, hosts: list[str] | None = None,
            include_host_logs: bool = False, include_incomplete: bool = False,
            configuration_time: str = 'initial', replace: bool = False) -> dict:
    """目标：生成一次公共冻结输入；输入路径和显式配置；输出统计dict，不调用任何建图引擎。"""
    project, output = project.resolve(), output.resolve()
    root = (project/'data/ait/processed').resolve()
    if output==root or not output.is_relative_to(root):
        raise ValueError('输出必须是data/ait/processed/下的子目录')
    if reachability not in ('observed','configured','observed-allowed'):
        raise ValueError('未知可达性模式')
    if not 0 <= probability <= 1:
        raise ValueError('概率必须位于[0,1]')
    begin, finish = iso_us(start) if start else None, iso_us(end) if end else None
    if begin is not None and finish is not None and finish<=begin:
        raise ValueError('结束时间必须晚于起点')
    raw=project/'data/ait/raw'
    if not vulnerability_source.is_file() or not vulnerability_source.with_name('matching_summary.json').is_file():
        raise FileNotFoundError('缺少完整候选库或matching_summary.json；先执行match，或指定既有候选文件')
    model=NetworkModel(raw,project)
    selected_hosts=set(hosts or model.servers)
    if not selected_hosts <= set(model.servers) or attacker not in selected_hosts:
        raise ValueError('主机集合必须来自本场景并包含显式攻击起点')
    if output.exists():
        if not replace:
            raise FileExistsError('输出已存在；确认替换时显式使用--replace，或另指定--output')
        marker=output/'preparation_config.json'
        if not marker.is_file() or json.loads(marker.read_text()).get('preprocessor') not in ('data_preprocessing','ait_preprocessing'):
            raise ValueError('只允许替换本公共模块生成的目录，拒绝删除未知目录')
        shutil.rmtree(output)
    output.mkdir(parents=True)
    config={'preprocessor':'data_preprocessing','schema_version':1,'project':str(project),'raw':str(raw),
            'reachability':reachability,'probability':probability,'seed':seed,'attacker_host':attacker,
            'hosts':sorted(selected_hosts),'start_us':begin,'end_us':finish,'configuration_time':configuration_time,
            'include_incomplete':include_incomplete,'include_host_logs':include_host_logs,
            'code_sha256':{p.name:sha256(p) for p in sorted(Path(__file__).parent.glob('*.py'))},
            'note':'配置静态快照；initial是显式离线回顾假设。未知网络条件不自动放行。'}
    write_json(output/'preparation_config.json',config)
    write_json(output/'status.json',{'status':'preparing'})
    try:
        configuration_indexes(project)
        endpoints,routes=build_services(raw,project)
        endpoints=[e for e in endpoints if e['host'] in selected_hosts]
        write_jsonl(output/'service_bindings.jsonl',endpoints)
        write_jsonl(output/'application_routes.jsonl',[r for r in routes if r['frontend_host'] in selected_hosts])
        counts=Counter(); mapping={}
        simulation=yaml.safe_load((raw/'logs/dataset.yaml').read_text())
        origin=begin if begin is not None else iso_us(simulation['start'])
        with connect(output/'evidence.sqlite') as db:
            db.executescript('''CREATE TABLE reachability(src_host TEXT,dst_host TEXT,protocol TEXT,port INTEGER,
                bind_address TEXT,status TEXT,reason TEXT,evidence TEXT);
                CREATE INDEX reachability_endpoint ON reachability(src_host,dst_host,protocol,port);''')
            add_fact(db,'attackerLocated',[attacker],origin,{'assumption':'explicit_user_selected_initial_host'},mapping)
            # 静态服务/账户作为同一快照；未知权限服务不冒充可利用用户。
            for endpoint in endpoints:
                ts=origin if configuration_time=='initial' else iso_us(endpoint['snapshot'])
                if configuration_time=='snapshot' and finish is not None and ts>=finish:
                    counts['service_snapshot_after_end']+=1
                    continue
                try:
                    ipv4=ipaddress.ip_address(endpoint['bind_address']).version==4
                except ValueError:
                    ipv4=False
                if not ipv4 or endpoint['bind_scope'] in ('loopback','unknown') or not endpoint['execution_user']:
                    counts['service_bindings_not_projected']+=1
                    continue
                add_fact(db,'hostServiceInfo',[endpoint['host'],endpoint['program'],endpoint['protocol'],str(endpoint['port']),endpoint['execution_user']],ts,
                         {**endpoint['evidence'],'confidence':'snapshot_configuration','identity_basis':endpoint['execution_user_basis'],
                          'configuration_time_policy':configuration_time,
                          'application_binding':endpoint['application_binding'],'snapshot':endpoint['snapshot']},mapping)
            for host in sorted(selected_hosts):
                source=config_directory(raw,host)/'passwd'
                snap=json.loads((raw/'logs/gather'/host/'facts.json').read_text())['ansible_facts']
                ts=origin if configuration_time=='initial' else iso_us(snap['date_time']['iso8601'])
                if not source.is_file() or configuration_time=='snapshot' and finish is not None and ts>=finish:
                    continue
                for number,line in enumerate(source.read_text(errors='replace').splitlines(),1):
                    fields=line.split(':')
                    if len(fields)==7:
                        add_fact(db,'hasAccount',[host,fields[0]],ts,{'raw_ref':reference(source,project),'line':number,
                            'confidence':'snapshot_configuration','configuration_time_policy':configuration_time,
                            'meaning':'account_exists_not_unauthorized_login'},mapping)
            # 不论哪种实验模式，都保存配置判定；hacl导出策略由配置明确选择。
            for row in tqdm(model.configured_edges(endpoints),desc='配置可达性',unit='endpoint'):
                if row['src_host'] not in selected_hosts or row['dst_host'] not in selected_hosts:
                    continue
                counts['configured_'+row['status']]+=1
                db.execute('INSERT INTO reachability VALUES(?,?,?,?,?,?,?,?)',(row['src_host'],row['dst_host'],row['protocol'],row['port'],row['bind_address'],row['status'],row['reason'],json.dumps(row,ensure_ascii=False)))
                if reachability=='configured' and row['status']=='allow':
                    target_time=next(e['snapshot'] for e in endpoints if e['host']==row['dst_host'])
                    ts=origin if configuration_time=='initial' else iso_us(target_time)
                    if configuration_time=='snapshot' and finish is not None and ts>=finish:
                        continue
                    add_fact(db,'hacl',[row['src_host'],row['dst_host'],row['protocol'],str(row['port'])],ts,
                             {'confidence':'snapshot_configuration','configuration_time_policy':configuration_time,
                              'network_model':row,'projection':'IPv4_host_protocol_port'},mapping)
            # 真实五元组不覆盖原始138列；ML可凭source+line再关联原始统计特征。
            for record in flow_records(raw,project,begin,finish,include_incomplete):
                counts['flow_'+record['status']]+=1
                if record['status']!='accepted':
                    if record['status']=='malformed':
                        with (output/'flow_errors.jsonl').open('a',encoding='utf-8') as errors:
                            errors.write(json.dumps(record,ensure_ascii=False)+'\n')
                    continue
                sh,dh=model.host(record['raw_src']),model.host(record['raw_dst'])
                if any(h in model.servers and h not in selected_hosts for h in (sh,dh)):
                    counts['flow_outside_hosts']+=1
                    continue
                decision=model.decision(record['raw_src'],record['raw_dst'],record['protocol'],record['dst_port'],record['src_port'])
                record.update(logical_src=sh,logical_dst=dh,configuration_decision=decision,
                              translated_dst_host=decision['logical_dst'],
                              raw_ref=record['source'],meaning='observed_traffic_not_proof_of_attack_or_current_policy')
                ts=record['timestamp_us']
                db.execute('INSERT INTO events VALUES(?,?,?,?,?)',(ts,'flow',record['source'],record['line'],json.dumps(record,ensure_ascii=False)))
                counts['observed_vs_policy_'+decision['status']]+=1
                if reachability=='observed':
                    add_fact(db,'hacl',[sh,dh,record['protocol'],str(record['dst_port'])],ts,record,mapping)
                elif reachability=='observed-allowed' and decision['status']=='allow':
                    add_fact(db,'hacl',[sh,decision['logical_dst'],record['protocol'],str(record['dst_port'])],ts,record,mapping)
                if counts['flow_accepted']%10000==0:
                    db.commit()
            if include_host_logs:
                from .host_events import ingest_host_records,iter_host_events,derive_host_facts
                host_config={'hosts':sorted(selected_hosts),'start_us':begin,'end_us':finish,
                             'max_audit_lines':0,'max_auth_lines':0,'auth_year':2022}
                host_counts=Counter(ingest_host_records(raw,db,host_config,output))
                for fact in derive_host_facts(iter_host_events(db,host_counts),raw,host_config,db,host_counts):
                    fact.validate()
                    add_fact(db,fact.predicate,list(fact.arguments),fact.timestamp_us,fact.evidence,mapping)
                counts.update(host_counts)
            distribution=dict(db.execute('SELECT predicate,COUNT(*) FROM facts GROUP BY predicate'))
            event_count=db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            if not distribution.get('hacl'):
                raise ValueError('当前范围无可导出的hacl，请检查模式、未知策略与时间范围')
            # 不触发引擎；这里只导出同一公共事实集合。
            with (output/'base_facts.P').open('w',encoding='utf-8') as stream:
                for literal, in db.execute('SELECT literal FROM facts ORDER BY ts,literal'):
                    stream.write(literal+'.\n')
            db.commit()
        # 临时目录仅组装本次文件，退出即清除；正式分配只保存一份在项目data下。
        with TemporaryDirectory(prefix='.vulnerability_',dir=output) as temporary:
            staging=Path(temporary)
            sampled=sample_facts(vulnerability_source.resolve(),staging,project,endpoints,probability,seed,selected_hosts,
                                 configuration_time=configuration_time,end_us=finish)
            with (staging/'vulnerability_facts.P').open('w',encoding='utf-8') as stream:
                for row in read_jsonl(staging/'vulnerability_facts.jsonl'):
                    stream.write('vulExists('+','.join(atom(str(x),mapping) for x in row['arguments'])+').\n')
            config['vulnerability_artifacts']=publish_allocation(staging,output,project,replace=replace)
        write_json(output/'preparation_config.json',config)
        write_json(output/'atom_mapping.json',mapping)
        source_files=set(model.source_files)|{raw/'logs/dataset.yaml',vulnerability_source.resolve(),vulnerability_source.with_name('matching_summary.json').resolve()}
        for name in ('tcp_complete.csv','udp_complete.csv',*(['tcp_nocomplete.csv'] if include_incomplete else [])):
            source_files.add(raw/'netflows'/name)
        for host in selected_hosts:
            passwd=config_directory(raw,host)/'passwd'
            if passwd.is_file():
                source_files.add(passwd)
        for item in endpoints:
            if item['evidence'].get('worker_user_config'):
                source_files.add(project/item['evidence']['worker_user_config'])
        for item in routes:
            source_files.add(project/item['evidence']['source'])
        if include_host_logs:
            ledger=json.loads((output/'host_source_manifest.json').read_text())
            source_files.update(project/r['source'] for r in ledger['files'] if r.get('read'))
            source_files.update(project/r['source'] for r in ledger['config_files'])
        for row in read_jsonl(output/'vulnerability_facts.jsonl'):
            source_files.update(source_path(e['cve_record'],project) for e in row['evidence'] if e.get('cve_record'))
        candidate_manifest=json.loads(vulnerability_source.with_name('matching_summary.json').read_text())
        source_files.update(source_path(r['xml'],project) for r in candidate_manifest.get('source_manifest',[]))
        source_manifest=[{'path':reference(p,project),'sha256':sha256(p)} for p in sorted(source_files)]
        checked={'source_hashes_recorded':True,'base_fact_arities_validated':True,
                 'vulnerability_source_hashes_checked':True,'deterministic_sampling':True,
                 'no_cve_removed_due_to_reachability':True,'graph_inference_executed':False}
        summary={'status':'prepared_with_declared_scope','facts_without_cve':distribution,'events':event_count,
                 'counts':dict(counts),'sampling':{k:v for k,v in sampled.items() if k!='selected_unit_ids'},
                 'source_manifest':source_manifest,'vulnerability_artifacts':config['vulnerability_artifacts'],
                 'network_assumptions':model.assumptions,
                 'limitations':['IPv4静态单Shorewall模型；unknown不放行','端口投影不保留域名/URL和监听地址差异',
                                'ProxyPass仅保存应用路由，不假装直接网络访问','非Ubuntu18.04漏洞候选覆盖沿用原来源限制',
                                '不把root监听父进程当作登录/利用权限','没有运行建图或增量一致性实验'],
                 'checks':checked,'database_sha256':sha256(output/'evidence.sqlite')}
        write_json(output/'summary.json',summary)
        write_json(output/'status.json',{'status':'prepared','database_sha256':summary['database_sha256']})
        return summary
    except Exception as error:
        write_json(output/'status.json',{'status':'failed','error':str(error)})
        raise
