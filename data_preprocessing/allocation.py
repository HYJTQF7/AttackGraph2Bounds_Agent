"""共享漏洞配置的路径、摘要和发布；不重新匹配或抽样。"""
from __future__ import annotations

import json
import os
from pathlib import Path

from .common import PROJECT, reference, sha256


PUBLIC_NAMES = {
    'facts': 'vulnerability_facts.jsonl',
    'prolog': 'vulnerability_facts.P',
    'bindings': 'vulnerability_bindings.jsonl',
    'sampling': 'vulnerability_sampling.json',
}
LEGACY_NAMES = {**PUBLIC_NAMES, 'sampling': 'sampling.json'}


def public_vulnerability_files(project: Path = PROJECT) -> dict[str, Path]:
    """目标：确定独立共享文件位置；输入项目Path；输出文件角色str到Path的dict，不读写文件。"""
    return {key: project/'data'/name for key, name in PUBLIC_NAMES.items()}


def vulnerability_files(prepared: Path, project: Path = PROJECT) -> dict[str, Path]:
    """目标：读取某次前处理绑定的漏洞文件；输入两个Path；输出角色到Path的dict，有摘要时核验。"""
    config = json.loads((prepared/'preparation_config.json').read_text(encoding='utf-8'))
    manifest = config.get('vulnerability_artifacts')
    if not manifest:
        # 历史输入只解析自身原路径，绝不静默换用另一轮的全局漏洞配置。
        return {key: (prepared/name).resolve() for key, name in LEGACY_NAMES.items()}
    if set(manifest) != set(PUBLIC_NAMES):
        raise ValueError('共享漏洞配置清单缺少文件角色')
    paths = {}
    for key, item in manifest.items():
        path = (project/item['path']).resolve()
        if not path.is_file() or sha256(path) != item['sha256']:
            raise ValueError(f'共享漏洞配置缺失或已改变，不能混用不同分配：{path}')
        paths[key] = path
    return paths


def allocation_manifest(files: dict[str, Path], project: Path = PROJECT) -> dict:
    """目标：冻结本轮实际使用的共享配置；输入角色到Path的dict、项目Path；输出路径和SHA256清单dict。"""
    return {key: {'path': reference(path, project), 'sha256': sha256(path)}
            for key, path in files.items()}


def publish_allocation(staging: Path, prepared: Path, project: Path, *, replace: bool = False) -> dict:
    """目标：发布到data并保留旧入口链接；输入三个Path和替换bool；输出共享配置清单dict。"""
    sources = {key: staging/name for key, name in LEGACY_NAMES.items()}
    targets = public_vulnerability_files(project)
    for path in sources.values():
        if not path.is_file():
            raise FileNotFoundError(f'本次漏洞配置未完整生成：{path}')
    changed = [key for key, target in targets.items()
               if target.exists() and sha256(target) != sha256(sources[key])]
    if changed and not replace:
        raise FileExistsError('data下已有不同的共享漏洞配置；请复用原配置，或确认重建时使用prepare --replace')
    (project/'data').mkdir(parents=True, exist_ok=True)
    # 仅发布这四个文件，不复制历史数据；相同内容直接复用原文件。
    for key, target in targets.items():
        if not target.is_file() or sha256(target) != sha256(sources[key]):
            sources[key].replace(target)
        link = prepared/LEGACY_NAMES[key]
        if link.exists() or link.is_symlink():
            raise FileExistsError(f'新前处理目录中出现未知的漏洞输出：{link}')
        link.symlink_to(os.path.relpath(target, link.parent))
    return allocation_manifest(targets, project)
