"""S1 各脚本共用的工具：读配置、路径、随机数、文件读写、Debian 版本比较。

本模块只定义函数，导入时不读数据、不运行任何步骤。
"""
from __future__ import annotations

import copy
import functools
import gzip
import hashlib
import json
import sys
from pathlib import Path

import numpy as np
import yaml

PROJECT = Path(__file__).resolve().parents[1]
S1_DIR = PROJECT / 'S1'
CONFIG_DIR = S1_DIR / 'config'
for _path in (str(PROJECT), str(PROJECT / 'MulVAL')):
    if _path not in sys.path:
        sys.path.insert(0, _path)

from data_preprocessing.oval import debian_compare  # noqa: E402  现有的 Debian 版本比较（含 epoch、修订号）

FAMILY_FILES = {'fitted': 'family_v1.yaml', 'random': 'family_random_v1.yaml'}
COMMON_DIR = PROJECT / 'generate_network' / 'common'


def deep_merge(base: dict, override: dict) -> dict:
    """目标：把覆盖配置逐层合并进基础配置；输入两个 dict；输出新的 dict（不修改输入）。"""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = deep_merge(result[key], value)
        else:
            result[key] = copy.deepcopy(value)
    return result


def load_config(family: str) -> dict:
    """目标：读取一个网络族的完整配置；输入 'fitted' 或 'random'；输出 dict，含 family 和 config_files 字段。

    random 配置只写与 fitted 不同的部分（base + overrides），这里合并成完整配置。
    """
    if family not in FAMILY_FILES:
        raise ValueError(f'未知网络族：{family}，只支持 {sorted(FAMILY_FILES)}')
    path = CONFIG_DIR / FAMILY_FILES[family]
    raw = yaml.safe_load(path.read_text(encoding='utf-8'))
    files = [path.name]
    if 'base' in raw:
        base_path = CONFIG_DIR / raw['base']
        base = yaml.safe_load(base_path.read_text(encoding='utf-8'))
        files.insert(0, base_path.name)
        config = deep_merge(base, raw.get('overrides', {}))
    else:
        config = raw
    config['family'] = family
    config['config_files'] = files
    return config


def load_catalog() -> dict:
    """目标：读取服务目录；输入无；输出 dict（services、client_packages、local_packages 等）。"""
    return yaml.safe_load((CONFIG_DIR / 'service_catalog.yaml').read_text(encoding='utf-8'))


def family_dir(config: dict) -> Path:
    """目标：给出网络族的输出目录；输入配置 dict；输出 Path（项目根目录下的 generate_network/<族>）。"""
    return PROJECT / config['output_dir']


def stable_int(*keys) -> int:
    """目标：由任意可 JSON 化的键得到稳定的 64 位整数；输入若干键；输出 int（与运行环境无关）。"""
    text = json.dumps(keys, ensure_ascii=False, sort_keys=True, separators=(',', ':'), default=str)
    return int(hashlib.sha256(text.encode('utf-8')).hexdigest()[:16], 16)


def rng_for(*keys) -> np.random.Generator:
    """目标：为一个网络（或一个检查）建立独立、可复现的随机数生成器；输入若干键；输出 numpy Generator。"""
    return np.random.default_rng(stable_int(*keys))


def write_json(path: Path, data, compress: bool | None = None) -> None:
    """目标：原子写出 JSON（.gz 结尾时压缩）；输入路径 Path、可 JSON 化对象、可选是否压缩；输出 None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    compress = path.suffix == '.gz' if compress is None else compress
    temporary = path.with_name(path.name + '.writing')
    text = json.dumps(data, ensure_ascii=False, indent=None if compress else 1, default=str)
    if compress:
        with gzip.open(temporary, 'wt', encoding='utf-8', compresslevel=6) as stream:
            stream.write(text)
    else:
        temporary.write_text(text + '\n', encoding='utf-8')
    temporary.replace(path)


def read_json(path: Path):
    """目标：读取 JSON 或 JSON.gz；输入 Path；输出解析后的对象。"""
    if path.suffix == '.gz':
        with gzip.open(path, 'rt', encoding='utf-8') as stream:
            return json.load(stream)
    return json.loads(path.read_text(encoding='utf-8'))


def write_text(path: Path, text: str) -> None:
    """目标：原子写出文本（.gz 结尾时压缩）；输入 Path、str；输出 None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + '.writing')
    if path.suffix == '.gz':
        with gzip.open(temporary, 'wt', encoding='utf-8', compresslevel=6) as stream:
            stream.write(text)
    else:
        temporary.write_text(text, encoding='utf-8')
    temporary.replace(path)


def read_text(path: Path) -> str:
    """目标：读取文本或 .gz 文本；输入 Path；输出 str。"""
    if path.suffix == '.gz':
        with gzip.open(path, 'rt', encoding='utf-8') as stream:
            return stream.read()
    return path.read_text(encoding='utf-8')


def append_jsonl(path: Path, rows: list[dict]) -> None:
    """目标：向 JSONL 追加若干行；输入 Path、dict 列表；输出 None。"""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('a', encoding='utf-8') as stream:
        for row in rows:
            stream.write(json.dumps(row, ensure_ascii=False, default=str) + '\n')


def read_jsonl(path: Path) -> list[dict]:
    """目标：读取 JSONL；输入 Path；输出 dict 列表（文件不存在时为空列表）。"""
    if not path.is_file():
        return []
    return [json.loads(line) for line in path.read_text(encoding='utf-8').splitlines() if line.strip()]


def version_key():
    """目标：给出按 Debian 规则排序版本号的 key 函数；输入无；输出可传给 sorted 的 key。"""
    return functools.cmp_to_key(debian_compare)


def sort_versions(values) -> list[str]:
    """目标：按 Debian 版本规则升序排列并去重；输入版本号可迭代对象；输出 list[str]。"""
    return sorted(set(values), key=version_key())


def version_less(left: str, right: str) -> bool:
    """目标：判断 left 是否早于 right（Debian 规则）；输入两个版本 str；输出 bool。"""
    return debian_compare(left, right) < 0


def os_key(distribution: str, release: str) -> str:
    """目标：把发行版名和代号拼成配置里用的键；输入如 ('Ubuntu', 'bionic')；输出如 'ubuntu-bionic'。"""
    return f'{distribution.strip().lower()}-{release.strip().lower()}'


def is_debian(os_name: str) -> bool:
    """目标：判断发行版键是否属于 Debian（用 OSV）而非 Ubuntu（用 OVAL）；输入如 'debian-stretch'；输出 bool。"""
    return os_name.startswith('debian-')


def catalog_packages(catalog: dict) -> set[str]:
    """目标：列出生成器关心的全部二进制包；输入服务目录 dict；输出包名集合。

    只看与 MulVAL 程序有关的包：网络服务、客户端程序、本地提权软件。其余几百个系统包与规则无关，不建模。
    """
    names = set(catalog['client_packages']) | set(catalog['local_packages'])
    for service in catalog['services']:
        names.update(service.get('packages', []))
    return names


def debian_source(catalog: dict, package: str) -> str:
    """目标：把二进制包名换成 Debian 源码包名（OSV 按源码包登记）；输入目录 dict、包名 str；输出源码包名 str。"""
    return catalog.get('debian_source', {}).get(package, package)
