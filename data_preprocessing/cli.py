"""VS Code公共入口；只在用户终端启动后读写数据。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .common import PROJECT


def main() -> int:
    """目标：选择整理/匹配/冻结/核验/标签提取/CNS；输入CLI；输出退出码int。"""
    if len(sys.argv)>1 and sys.argv[1] in ('organize','extract'):
        if sys.argv[1]=='organize':
            from .organize import main as delegated
        else:
            from .archives import main as delegated
        sys.argv.pop(1)
        delegated()
        return 0
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=PROJECT)
    sub=parser.add_subparsers(dest='stage',required=True)
    matched=sub.add_parser('match',help='需要新软件/版本时，重新匹配本地OVAL/NVD；不建图')
    matched.add_argument('--output',type=Path)
    matched.add_argument('--review-csv',type=Path)
    matched.add_argument('--manual-only',action='store_true')
    matched.add_argument('--detailed-output',action='store_true')
    prepared=sub.add_parser('prepare',help='复用候选；更新网络、服务及10%概率输入；不建图')
    prepared.add_argument('--output',type=Path)
    prepared.add_argument('--vulnerability-source',type=Path)
    prepared.add_argument('--probability',type=float,default=0.1)
    prepared.add_argument('--seed',type=int,default=42)
    prepared.add_argument('--reachability',choices=['configured','observed','observed-allowed'],default='configured')
    prepared.add_argument('--attacker-host',default='attacker_0')
    prepared.add_argument('--hosts',nargs='+')
    prepared.add_argument('--start');prepared.add_argument('--end')
    prepared.add_argument('--include-host-logs',action='store_true')
    prepared.add_argument('--include-incomplete',action='store_true')
    prepared.add_argument('--configuration-time',choices=['initial','snapshot'],default='initial')
    prepared.add_argument('--replace',action='store_true',help='替换指定的公共processed子目录，允许更新共享漏洞配置；不备份')
    verified=sub.add_parser('verify',help='只读检查已有公共冻结输入')
    verified.add_argument('--prepared',type=Path)
    gnn=sub.add_parser('gnn',help='按CNS流程生成完整窗口数据库，复用冻结漏洞，不划分数据集或训练')
    gnn.add_argument('--prepared',type=Path,help='默认data/ait/processed/current')
    gnn.add_argument('--output',type=Path,help='默认data/ait_gnn，仅允许该目录或其子目录')
    gnn.add_argument('--window-minutes',type=int,default=30)
    gnn.add_argument('--replace',action='store_true',help='明确重建本生成器的既有结果，不备份')
    labels=sub.add_parser('derived-fact',help='更新MulVAL规则头参数CSV及data/derived_fact_schema.yaml绑定规范')
    labels.add_argument('--rules',type=Path,help='默认MulVAL/upstream/kb/interaction_rules.P')
    labels.add_argument('--binding-spec',type=Path,help='可选人工参数规范，默认data_preprocessing/mulval_binding_spec.yaml')
    exported=sub.add_parser('export',help='导出引擎输入；不启动引擎')
    exported.add_argument('--prepared',type=Path)
    exported.add_argument('--engine',choices=['threatweaver','mulval'],required=True)
    exported.add_argument('--output',type=Path)
    exported.add_argument('--goal-host');exported.add_argument('--goal-user')
    exported.add_argument('--observed-access-as-permission',action='store_true')
    args=parser.parse_args()
    project=args.project_root.resolve()
    if args.stage=='match':
        from .vulnerabilities import match_all
        if args.manual_only and not args.review_csv:
            parser.error('--manual-only需要--review-csv')
        output=args.output or project/'data/ait/vulnerabilities/matched'
        result=match_all(project/'data/ait/raw',project/'data/Ubuntu_18.04_CVE',project/'data',output,
                         args.review_csv,args.manual_only,args.detailed_output)
    elif args.stage=='prepare':
        from .pipeline import prepare
        output=args.output or project/'data/ait/processed/current'
        source=args.vulnerability_source or project/'data/ait/vulnerabilities/candidates/vulnerability_facts.jsonl'
        print(f'公共输入将保存到：{output}\n仅前处理，不执行攻击图实验。',flush=True)
        result=prepare(project,output,source,probability=args.probability,seed=args.seed,
                       reachability=args.reachability,attacker=args.attacker_host,start=args.start,end=args.end,
                       hosts=args.hosts,include_host_logs=args.include_host_logs,include_incomplete=args.include_incomplete,
                       configuration_time=args.configuration_time,replace=args.replace)
    elif args.stage=='gnn':
        from .ait_gnn import generate_ait_gnn
        source=args.prepared or project/'data/ait/processed/current'
        output=args.output or project/'data/ait_gnn'
        print(f'CNS完整输入数据库将保存到：{output}\n仅生成数据；不划分train/validation/test，不运行推理或训练。',flush=True)
        result=generate_ait_gnn(project,source,output,window_minutes=args.window_minutes,replace=args.replace)
    elif args.stage=='derived-fact':
        from .derived_fact import generate_derived_fact_csv
        source=args.rules or project/'MulVAL/upstream/kb/interaction_rules.P'
        output=project/'data/derived_fact.csv'
        print(f'读取规则：{source}\n标签CSV：{output}',flush=True)
        result=generate_derived_fact_csv(source,output,spec_path=args.binding_spec,project_root=project)
    elif args.stage=='export':
        from .export import export
        source=args.prepared or project/'data/ait/processed/current'
        output=args.output or source/args.engine/'input.P'
        result=export(source,args.engine,output,goal_host=args.goal_host,goal_user=args.goal_user,
                      observed_access_as_permission=args.observed_access_as_permission)
    else:
        from .verify import verify
        result=verify(args.prepared or project/'data/ait/processed/current',project)
    if args.stage=='prepare':
        display={'status':result['status'],'output':str(output),'facts_without_cve':result['facts_without_cve'],
                 'events':result['events'],'selected_vulnerability_facts':result['sampling']['selected_fact_count'],
                 'probability':result['sampling']['probability'],'seed':result['sampling']['seed'],
                 'configured_decisions':{k:v for k,v in result['counts'].items() if k.startswith('configured_')},
                 'vulnerability_file':str(project/'data/vulnerability_facts.jsonl'),
                 'details':'summary.json及data/vulnerability_sampling.json；未运行攻击图'}
    elif args.stage=='export':
        display={'engine':result['engine'],'output':str(output),'facts':result['facts'],
                 'skipped':result['skipped'],'details':'export.json'}
    else:
        display=result
    print(json.dumps(display,ensure_ascii=False,indent=2),flush=True)
    return 0
