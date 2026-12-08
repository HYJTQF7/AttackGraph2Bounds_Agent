"""ThreatWeaver图实验入口；默认读取根目录公共前处理的冻结输入。"""
from __future__ import annotations

import argparse
import json
import os
import random
import sys
import traceback
from datetime import datetime, timezone
from pathlib import Path

PROJECT = Path(__file__).resolve().parents[2]
if str(PROJECT) not in sys.path:
    sys.path.insert(0,str(PROJECT))
from data_preprocessing.common import sha256, write_json


class ConsoleLog:
    """实时终端+简洁运行日志；丢弃进度条重绘内容，保留阶段打印与错误。"""
    def __init__(self, terminal, logfile):
        """目标：绑定两个文本流；输入TextIO、TextIO；输出ConsoleLog对象。"""
        self.terminal, self.logfile = terminal, logfile

    def write(self,text: str) -> int:
        """目标：实时显示并保存普通日志；输入str；输出字符数int。"""
        self.terminal.write(text)
        if '\r' not in text: self.logfile.write(text)
        self.flush()
        return len(text)

    def flush(self) -> None:
        """目标：避免缓冲延迟；无额外输入；输出None。"""
        self.terminal.flush()
        self.logfile.flush()

    def isatty(self) -> bool:
        """目标：保留集成终端能力；无额外输入；输出bool。"""
        return self.terminal.isatty()

    def __getattr__(self,name: str):
        """目标：转发encoding等流属性；输入str；输出对象。"""
        return getattr(self.terminal,name)


def arguments() -> argparse.Namespace:
    """目标：解析测试/CVE/完整复现模式；输入CLI；输出Namespace。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root',type=Path,default=Path('/home/hongyi/桌面/Incremental_AttackGraph_Hypergame'))
    parser.add_argument('--oval-dir',type=Path,help='默认读取ThreatWeaver/data/Ubuntu_18.04_CVE下已解压XML')
    parser.add_argument('--stage',choices=['tests','cve','all'],default='all')
    parser.add_argument('--prepared',type=Path,help='默认data/ait/processed/current；图实验不重复前处理')
    parser.add_argument('--legacy-preprocessing',action='store_true',help='显式复核旧版输入方法；新实验推荐公共prepared')
    parser.add_argument('--windows',type=int,choices=[2,4,8],default=2)
    parser.add_argument('--repeats',type=int,default=2)
    parser.add_argument('--review-csv',type=Path)
    parser.add_argument('--manual-only',action='store_true',help='仅把审核表enabled=true的匹配转为漏洞事实')
    parser.add_argument('--attacker-host',default='attacker_0')
    parser.add_argument('--hosts',nargs='*',default=[],help='仅限制建图范围；CVE匹配始终遍历全部AIT主机')
    parser.add_argument('--start',help='可选日志起点；不限制CVE公开日期')
    parser.add_argument('--end',help='可选日志终点，不包含；不限制CVE公开日期')
    parser.add_argument('--render-max-nodes',type=int,default=300)
    args = parser.parse_args()
    if args.repeats < 2: parser.error('重复性检查至少需要--repeats 2')
    if args.render_max_nodes < 0: parser.error('绘图节点上限不能为负')
    if args.manual_only and args.review_csv is None: parser.error('--manual-only需要--review-csv')
    return args


def main() -> int:
    """目标：先测试，再匹配，再按需复现；输入CLI；输出退出码int，结果只在项目AIT_reproduce下。"""
    args = arguments()
    tw_root = args.project_root.resolve() / 'ThreatWeaver'
    if not (tw_root/'ait/facts.py').is_file(): raise FileNotFoundError(f'不是预期项目：{tw_root}')
    sys.path.insert(1,str(tw_root))
    source = args.oval_dir or args.project_root/'data/Ubuntu_18.04_CVE'
    shared = args.stage=='all' and not args.legacy_preprocessing
    prepared = (args.prepared or args.project_root/'data/ait/processed/current').resolve()
    if shared and not (prepared/'preparation_config.json').is_file():
        raise FileNotFoundError('请先在项目根目录运行 python -B -u -m data_preprocessing prepare，或用--prepared指定公共输入')
    if not shared:
        for kind in ('cve','usn'):
            if not (source/f'com.ubuntu.bionic.{kind}.oval.xml').is_file():
                raise FileNotFoundError(f'缺少已解压的{kind} XML：{source}')
    random.seed(0)
    if args.start and args.end:
        from ait.facts import iso_us
        if iso_us(args.end) <= iso_us(args.start): raise ValueError('--end必须晚于--start')
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S_%fZ')
    output = tw_root/'AIT_reproduce/results'/stamp
    output.mkdir(parents=True,exist_ok=False)
    write_json(output/'run_config.json',{'arguments':vars(args), 'python':sys.executable,
               'python_version':sys.version, 'PYTHONHASHSEED':os.environ.get('PYTHONHASHSEED'),
               'code_sha256':{p.name:sha256(p) for p in sorted(Path(__file__).parent.glob('*.py'))},
               'shared_preprocessing':shared,'prepared':str(prepared) if shared else None,
               'shared_code_sha256':{p.name:sha256(p) for p in sorted((args.project_root/'data_preprocessing').glob('*.py'))},
               'CVE_publication_date_filter':False, 'input_XML_not_duplicated':True})
    os.environ.setdefault('MPLCONFIGDIR',str(output/'.cache/matplotlib'))
    stdout,stderr = sys.stdout,sys.stderr
    with (output/'console.log').open('w',encoding='utf-8',buffering=1) as log:
        sys.stdout,sys.stderr = ConsoleLog(stdout,log),ConsoleLog(stderr,log)
        try:
            print(f'本次结果：{output}',flush=True)
            if shared:
                from reproduction import reproduce
                args.prepared = prepared
                print(f'直接读取公共冻结输入：{prepared}；不重新匹配CVE或重建输入库。',flush=True)
                summary = reproduce(args.project_root/'data/ait/raw',tw_root,prepared,output/'experiment',args)
                write_json(output/'summary.json',summary)
                print(json.dumps(summary,ensure_ascii=False,indent=2),flush=True)
                return 0 if summary['status']=='passed_with_declared_scope' else 3
            args.prepared = None
            print(f'读取现有XML：{source}；不重复解压，不按CVE公开日期过滤。',flush=True)
            from data_preprocessing.test_matching import run_tests
            tested = run_tests(source)
            write_json(output/'tests.json',tested)
            if not tested['passed']:
                write_json(output/'summary.json',{'status':'failed_tests','tests':tested})
                return 2
            if args.stage == 'tests':
                write_json(output/'summary.json',{'status':'tests_passed','scope':'仅运行测试，未运行匹配或建图'})
                return 0
            from matching import match_all
            matched = match_all(tw_root/'data/ait/raw',source,tw_root,output/'cve',args.review_csv,args.manual_only)
            print(f'CVE完成：扫描{matched["hosts_scanned"]}台主机，生成{matched["vulnerability_facts"]}条漏洞事实。',flush=True)
            if args.stage == 'cve':
                write_json(output/'summary.json',{'status':'cve_matching_completed','matching':matched,
                           'scope':'匹配及漏洞事实生成完成；未执行图验收'})
                return 0
            from reproduction import reproduce
            summary = reproduce(tw_root/'data/ait/raw',tw_root,output/'cve',output/'experiment',args)
            summary['matching'] = matched
            write_json(output/'summary.json',summary)
            print(json.dumps({'status':summary['status'],'conditions':summary.get('conditions')},ensure_ascii=False,indent=2),flush=True)
            return 0 if summary['status'] == 'passed_with_declared_scope' else 3
        except Exception as error:
            traceback.print_exc()
            write_json(output/'summary.json',{'status':'failed','error':str(error)})
            return 2
        finally:
            sys.stdout,sys.stderr = stdout,stderr


if __name__ == '__main__':
    raise SystemExit(main())
