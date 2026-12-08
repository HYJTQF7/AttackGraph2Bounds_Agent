"""整理共享 AIT 数据和配置索引；不运行漏洞匹配、攻击图或实验。

默认只清点。--apply 移动数据、建立兼容链接、按 SHA256 去重并导出配置索引。
不执行归档中的 Ansible/Terraform/攻击脚本，不把配置直接当作攻击结论。
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path

import yaml
from .common import digest, reference, write_json, write_jsonl
from .configuration import configuration_indexes

ARCHIVES = {
    'russellmitchell_no-pcaps.zip': ('abb43a46c70939ad9f98669e3510d2b7', 'https://zenodo.org/records/19483937'),
    'russellmitchell_netflows.zip': ('290aa5b8b0a9d0515b7e99329c467364', 'https://zenodo.org/records/13168643'),
}


def existing_data(project: Path) -> Path:
    """目标：选择现有数据位置；输入项目 Path；输出数据根 Path。"""
    shared = project / 'data'
    return shared if shared.is_dir() else project / 'ThreatWeaver/data'


def duplicates(project: Path, data: Path) -> list[dict]:
    """目标：逐文件 SHA256 比较重复解包；输入项目/数据 Path；输出比较记录 list[dict]。"""
    pairs = [(project/'dataset/AIT/russellmitchell_no-pcaps', data/'ait/raw/logs'),
             (project/'dataset/AIT/russellmitchell_netflows', data/'ait/raw/netflows')]
    rows = []
    for source, target in pairs:
        if not source.is_dir() or source.is_symlink():
            continue
        for path in sorted(source.rglob('*')):
            if not path.is_file() or path.is_symlink():
                continue
            relative = path.relative_to(source)
            if relative.parts[0] == 'russellmitchell_netflows':
                relative = Path(*relative.parts[1:])
            other = target / relative
            same = (other.is_file() and path.stat().st_size == other.stat().st_size
                    and digest(path) == digest(other))
            rows.append({'source': str(path), 'canonical': str(other), 'same_sha256': same,
                         'bytes': path.stat().st_size})
            if len(rows) % 1000 == 0:
                print(f'已逐文件校验 {len(rows)} 项', flush=True)
    return rows


def relocate(source: Path, target: Path, project: Path) -> dict:
    """目标：移动唯一数据并保留旧路径；输入三个 Path；输出操作 dict，冲突时停止。"""
    if source.is_symlink():
        if source.resolve() != target.resolve() or not target.is_dir():
            raise ValueError(f'不符合预期的兼容链接：{source}')
        return {'source': reference(source, project), 'target': reference(target, project), 'already_linked': True}
    if target.exists():
        raise FileExistsError(f'目标已存在，禁止覆盖：{target}')
    if not source.is_dir():
        raise FileNotFoundError(source)
    target.parent.mkdir(parents=True, exist_ok=True)
    source.rename(target)
    source.symlink_to(os.path.relpath(target, source.parent), target_is_directory=True)
    return {'source': str(source.relative_to(project)), 'target': reference(target, project)}


def organize(project: Path, comparisons: list[dict]) -> dict:
    """目标：集中数据并删除已核对重复；输入项目 Path、比较 list；输出整理记录 dict。"""
    data, old = project/'data', project/'ThreatWeaver/data'
    # 在改变目录前先确认两份原始归档，避免缺失或同名冲突造成半完成迁移。
    for name, (expected, _) in ARCHIVES.items():
        archive = data/'ait/archives'/name
        if not archive.is_file():
            archive = project/'dataset/AIT'/name
        if not archive.is_file() or digest(archive, 'md5') != expected:
            raise ValueError(f'缺少官方校验一致的原始归档：{archive}')
    moves = [relocate(old, data, project)] if old.exists() or old.is_symlink() else []
    # 预处理清单也是共享输入；原来的报告路径继续通过链接工作。
    inventory = project/'ThreatWeaver/reports/ait'
    if inventory.exists():
        moves.append(relocate(inventory, data/'ait/inventory', project))
    archives = data/'ait/archives'
    archives.mkdir(parents=True, exist_ok=True)
    for name, (expected, _) in ARCHIVES.items():
        source, target = project/'dataset/AIT'/name, archives/name
        if target.is_file():
            if digest(target, 'md5') != expected:
                raise ValueError(f'归档不匹配官方 MD5：{target}')
            if source.is_symlink() and source.resolve() == target.resolve():
                continue
            if source.exists() and digest(source) == digest(target):
                source.unlink()
            elif source.exists():
                raise ValueError(f'归档同名但内容不同：{source}')
        else:
            if digest(source, 'md5') != expected:
                raise ValueError(f'归档不匹配官方 MD5：{source}')
            source.rename(target)
        if not source.exists():
            # 仅为已有旧归档目录保留兼容路径，新项目不要求存在ThreatWeaver/dataset。
            if source.parent.is_dir():
                source.symlink_to(os.path.relpath(target, source.parent))
    write_json(archives/'sources.json', {'archives': [
        {'file': name, 'source_record': url, 'md5': expected,
         'sha256': digest(archives/name), 'bytes': (archives/name).stat().st_size}
        for name, (expected, url) in ARCHIVES.items()],
        'netflow_note': '该NetFlow ZIP在官方v1与v2记录中摘要相同，来源版本不能仅凭ZIP区分'})
    removed, retained, saved = 0, [], 0
    for row in comparisons:
        path = Path(row['source'])
        if not row['same_sha256']:
            retained.append({'path': str(path.relative_to(project)), 'reason': '未证明与保留副本相同，不删除'})
            continue
        # 原 target 在移动前可能属于旧路径；兼容链接保持其可访问。
        other = Path(row['canonical'])
        if not path.is_file() or not other.is_file() or path.stat().st_size != other.stat().st_size:
            raise ValueError(f'比较后文件已改变，停止清理：{path}')
        if digest(path) != digest(other):
            raise ValueError(f'比较后摘要改变，停止清理：{path}')
        saved += path.stat().st_size
        path.unlink()
        removed += 1
        if removed % 1000 == 0:
            print(f'已删除 {removed} 个已核对的重复文件；保留副本仍在data中', flush=True)
    residuals = []
    for folder in [project/'dataset/AIT/russellmitchell_no-pcaps', project/'dataset/AIT/russellmitchell_netflows']:
        if not folder.is_dir() or folder.is_symlink():
            continue
        for directory in sorted((p for p in folder.rglob('*') if p.is_dir() and not p.is_symlink()), key=lambda p: len(p.parts), reverse=True):
            if not any(directory.iterdir()):
                directory.rmdir()
        if not any(folder.iterdir()):
            folder.rmdir()
        else:
            # 未匹配文件（例如编辑器锁文件）也移入共享data，保留旧路径链接，不删除。
            target = data/'ait/manual_extraction_residuals'/folder.name
            moves.append(relocate(folder, target, project))
            residuals.append(reference(target, project))
    # 清空后保留便于浏览的旧解包路径，不再保留第二份真实内容。
    alias = project/'dataset/AIT/russellmitchell_no-pcaps'
    if alias.parent.is_dir() and not alias.exists():
        alias.symlink_to(os.path.relpath(data/'ait/raw/logs', alias.parent), target_is_directory=True)
    return {'moves': moves, 'duplicate_files_removed': removed, 'duplicate_bytes_removed': saved,
            'retained_unmatched_files': retained, 'residual_directories': residuals,
            'original_archives_retained': True}


def verify(project: Path) -> dict:
    """目标：只读检查共享索引和来源；输入项目 Path；输出核验 dict，失败时抛异常。"""
    data = project/'data'
    catalog = json.loads((data/'ait/configuration/catalog.json').read_text())
    missing = [r['path'] for r in catalog['sources'] if not (project/r['path']).is_file()]
    changed = [r['path'] for r in catalog['sources'] if (project/r['path']).is_file() and digest(project/r['path']) != r['sha256']]
    legacy_data=project/'ThreatWeaver/data'
    legacy_inventory=project/'ThreatWeaver/reports/ait'
    links_ok = ((not legacy_data.exists() or legacy_data.resolve()==data.resolve())
                and (not legacy_inventory.exists() or legacy_inventory.resolve()==(data/'ait/inventory').resolve()))
    counts = {}
    for name in ('hosts','services','applications'):
        with (data/f'ait/configuration/{name}.jsonl').open() as stream:
            counts[name] = sum(1 for line in stream if line.strip())
    expected = catalog['counts']
    counts_ok = counts == {'hosts': expected['hosts'], 'services': expected['listeners'], 'applications': expected['applications']}
    if missing or changed or not links_ok or not counts_ok:
        raise ValueError({'missing': missing, 'changed': changed, 'links_ok': links_ok, 'counts_ok': counts_ok})
    return {'passed': True, 'checked_source_files': len(catalog['sources']), 'counts': counts, 'legacy_links_ok': links_ok}


def documentation(project: Path, cleanup: dict) -> None:
    """目标：说明正式目录及清理范围；输入项目 Path、整理 dict；输出 None/TXT和JSON。"""
    (project/'data/README.txt').write_text('''共享实验数据（AIT / CVE）

本目录保存跨 ThreatWeaver、MulVAL-based 方法复用的输入，不存放攻击图实验结果。
ait/archives/：两个官方RussellMitchell原始ZIP，各保留一份。
ait/raw/logs/：日志、主机快照、实际配置、labels和随场景发布的Kyoushi environment。
ait/raw/netflows/：三个网络流CSV。
ait/inventory/：已有的软件包清单、软件/CVE候选及下载完整性报告。
ait/configuration/：可直接读取的主机、监听服务、声明应用、拓扑及防火墙索引。
cve/：已有NVD查询、单CVE JSON和来源摘要。
Ubuntu_18.04_CVE/：已有Ubuntu18.04 CVE/USN OVAL XML及其原始压缩文件。
derived_fact.csv：MulVAL有效规则头及参数schema；复杂列为JSON，不含signature，不是攻击标签。
derived_fact_schema.yaml：同版本的CNS data binding规范、label_id及原始规则的头/体/变量/常量映射。
两者由python -B -u -m data_preprocessing derived-fact统一更新；原始MulVAL规则不变。
vulnerability_facts.jsonl/.P：各模型共用的已分配漏洞事实。
vulnerability_bindings.jsonl：漏洞与主机服务的关联。
vulnerability_sampling.json：概率、种子、候选来源与入选ID。
公共代码统一位于../data_preprocessing/；processed中的旧漏洞路径只保留兼容链接。

旧ThreatWeaver/data和ThreatWeaver/reports/ait为兼容软链接，不占第二份数据空间。
dataset/AIT中的两个ZIP也是指向本目录归档的链接。
既有实验及其历史清单保持原样；不改变官方推理实现或规则。
''', encoding='utf-8')
    (project/'data/ait/README.txt').write_text('''AIT RussellMitchell 共享数据

来源：AIT-LDS v2.1 https://zenodo.org/records/19483937
配套NetFlow：https://zenodo.org/records/13168643
两份原始ZIP的MD5与官方一致。NetFlow ZIP在官方v1/v2记录中内容相同。
场景时间：2022-01-21 00:00 至 2022-01-25 00:00；采集快照可能更晚。
无需再次下载通用Kyoushi仓库或重建虚拟网络；使用raw/logs/environment的本场景定义。

configuration/hosts.jsonl：每行一台主机；系统、网卡、服务状态及包清单引用。
configuration/services.jsonl：每行一个实际监听记录；协议、地址、端口、进程和进程用户。
  root监听进程不代表漏洞利用后一定获得root；loopback监听不代表远程可达。
configuration/applications.jsonl：每行一个声明应用/插件版本，保留配置证据级别。
configuration/deployment_declarations.json：host_vars中的相关声明，不执行Jinja或Ansible。
configuration/topology.json：主机与子网成员关系；不能直接作为全互通hacl。
configuration/firewall.json：实际Shorewall规则/默认策略/NAT及参数解析，尚未计算最终可达性。
configuration/catalog.json：输入路径、逐文件SHA256、规模及限制。
organization.json：本次整理、去重与保留的唯一文件说明，不备份原始内容。

后续需根据目标规则分别适配Host/Service/Vulnerability Facts；这里不生成攻击结论。
标签和攻击脚本仅供独立验证，不能自动注入execCode等推导结论。
再次清点（不改文件）：python -B -m data_preprocessing organize
只读核验：python -B -m data_preprocessing organize --verify-only
明确重新整理/刷新配置索引：python -B -m data_preprocessing organize --apply
这些命令不执行漏洞匹配、实验或攻击图。
''', encoding='utf-8')
    # 脚本随数据整理直接保存到用户项目；没有实验结果拷贝步骤。
    path = project/'data/ait/organization.json'
    previous = json.loads(path.read_text()) if path.is_file() else None
    cleanup['previous_duplicate_files_removed'] = ((previous or {}).get('duplicate_files_removed', 0)
                                                   + (previous or {}).get('previous_duplicate_files_removed', 0))
    cleanup['previous_duplicate_bytes_removed'] = ((previous or {}).get('duplicate_bytes_removed', 0)
                                                   + (previous or {}).get('previous_duplicate_bytes_removed', 0))
    write_json(path, {'updated_utc': datetime.now(timezone.utc).isoformat(), **cleanup})


def main() -> None:
    """目标：清点或执行用户授权的数据整理；输入CLI；输出None/实时状态，不运行实验。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--project-root', type=Path, default=Path(__file__).resolve().parents[1])
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--apply', action='store_true')
    mode.add_argument('--verify-only', action='store_true')
    args = parser.parse_args()
    project = args.project_root.resolve()
    if not (project/'data/ait/raw/logs/gather').is_dir():
        raise ValueError('不是预期的实验项目，停止整理')
    if args.verify_only:
        print(json.dumps(verify(project), ensure_ascii=False, indent=2), flush=True)
        return
    print('开始逐文件核对重复解包；不执行实验。', flush=True)
    compared = duplicates(project, existing_data(project))
    summary = {'identical_duplicate_files': sum(r['same_sha256'] for r in compared),
               'identical_duplicate_bytes': sum(r['bytes'] for r in compared if r['same_sha256']),
               'unmatched_files_retained': [r['source'] for r in compared if not r['same_sha256']]}
    print(json.dumps(summary, ensure_ascii=False, indent=2), flush=True)
    if not args.apply:
        return
    cleanup = organize(project, compared)
    print('唯一原始数据已集中到项目data；正在建立配置索引。', flush=True)
    counts = configuration_indexes(project)
    documentation(project, cleanup)
    print(json.dumps({'configuration': counts, 'verification': verify(project),
                      'removed_duplicate_files': cleanup['duplicate_files_removed'],
                      'removed_duplicate_bytes': cleanup['duplicate_bytes_removed']}, ensure_ascii=False, indent=2), flush=True)


if __name__ == '__main__':
    main()
