"""Build project-local XSB/MulVAL tools; preserve the upstream source checkout."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile

PROJECT = Path(__file__).resolve().parents[1]
RUNTIME = PROJECT / '.tools/mulval-runtime'
XSB_URL = 'https://downloads.sourceforge.net/project/xsb/xsb/5.0%20%28Green%20Tea%29/XSB-5.0.tar.gz'


def digest(path: Path) -> str:
    """目标：计算来源摘要；输入 Path；输出 SHA256 str。"""
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def run(command: list[str], cwd: Path, env: dict | None = None) -> None:
    """目标：执行编译并保留可见输出；输入命令 list[str]/目录 Path/环境 dict；输出 None。"""
    print('Running:', ' '.join(command), flush=True)
    subprocess.run(command, cwd=cwd, env=env, check=True)


def setup() -> None:
    """目标：安装项目内运行时并记录版本；输入现有源码/下载文件；输出 None，仅写 .tools。"""
    downloads = RUNTIME / 'downloads'
    downloads.mkdir(parents=True, exist_ok=True)
    archive = downloads / 'XSB-5.0.tar.gz'
    if not archive.is_file():
        run(['curl', '-fsSL', '--connect-timeout', '15', '--max-time', '600',
             XSB_URL, '-o', str(archive)], PROJECT)
    xsb_root = RUNTIME / 'XSB'
    if not (xsb_root / '.source_ready').is_file():
        with tarfile.open(archive) as stream:
            # The official archive contains stale object-file symlinks to its
            # release machine. They are build artifacts, not source inputs.
            def source_filter(member: tarfile.TarInfo, destination: str):
                """目标：跳过发行机器的绝对构建链接；输入 TarInfo/str；输出安全 TarInfo 或 None。"""
                if member.issym() and Path(member.linkname).is_absolute():
                    return None
                return tarfile.data_filter(member, destination)
            stream.extractall(RUNTIME, filter=source_filter)
        (xsb_root / '.source_ready').touch()
    # Only the packages' files are extracted; no sudo/system installation is used.
    dependencies = RUNTIME / 'dependencies'
    if not (dependencies / 'usr/bin/bison').is_file():
        run(['apt-get', 'download', 'bison', 'flex', 'm4'], downloads)
        for package in sorted(downloads.glob('*.deb')):
            run(['dpkg-deb', '-x', str(package), str(dependencies)], PROJECT)
    env = dict(os.environ)
    env['PATH'] = str(dependencies / 'usr/bin') + os.pathsep + env.get('PATH', '')
    env['BISON_PKGDATADIR'] = str(dependencies / 'usr/share/bison')
    env['M4'] = str(dependencies / 'usr/bin/m4')
    if not list((xsb_root / 'config').glob('*/bin/xsb')):
        run(['./configure', '--without-pcre', '--without-curl'], xsb_root / 'build', env)
        run(['./makexsb'], xsb_root / 'build', env)
    source = PROJECT / 'MulVAL/upstream'
    build = RUNTIME / 'attack_graph'
    build.mkdir(exist_ok=True)
    for name in ('attack_graph.cpp', 'attack_graph.h', 'Queue.h', 'graphit.l', 'graphit.y'):
        shutil.copy2(source / 'src/attack_graph' / name, build / name)
    cpp = build / 'attack_graph.cpp'
    cpp.write_text(cpp.read_text().replace('fa >0;', 'fa != NULL;'))
    lexer = build / 'graphit.l'
    lexer.write_text(lexer.read_text().replace('YYSTYPE* mylval;', 'extern YYSTYPE* mylval;'))
    if not (build / 'attack_graph').is_file():
        run([str(dependencies / 'usr/bin/bison'), '-dv', '-o', 'y.tab.cpp',
             '--defines=y.tab.cpp.h', 'graphit.y'], build, env)
        run([str(dependencies / 'usr/bin/flex'), '-olex.yy.c', 'graphit.l'], build, env)
        run(['gcc', '-g', '-c', 'lex.yy.c', '-o', 'lex.yy.o'], build, env)
        run(['g++', '-std=c++98', '-fpermissive', '-DLINUX', '-Wno-deprecated',
             'lex.yy.o', 'y.tab.cpp', 'attack_graph.cpp', '-o', 'attack_graph'], build, env)
    # XSB may compile .P modules. Compile the runtime copy, not the upstream tree.
    modules = RUNTIME / 'analyzer'
    modules.mkdir(exist_ok=True)
    originals = {'libmulval.P': source / 'lib/libmulval.P'}
    originals.update({name: source / 'src/analyzer' / name for name in
                      ('translate.P', 'attack_trace.P', 'auxiliary.P', 'advances_notrim.P')})
    for name, path in originals.items():
        target = modules / name
        if not target.is_file() or digest(target) != digest(path):
            shutil.copy2(path, target)
    metadata = {'xsb_release': '5.0', 'xsb_source': XSB_URL,
                'xsb_archive_sha256': digest(archive),
                'upstream_rules_sha256': digest(source / 'kb/interaction_rules.P'),
                'analyzer_source_sha256': {name: digest(path) for name, path in originals.items()},
                'attack_graph_source_sha256': {name: digest(source / 'src/attack_graph' / name)
                                              for name in ('attack_graph.cpp', 'attack_graph.h', 'graphit.l', 'graphit.y')},
                'build_options': 'g++ -std=c++98 -fpermissive; upstream sources unchanged',
                'runtime_compatibility_patch': [
                    'build copy only: fa >0 becomes fa != NULL (pointer iteration)',
                    'build copy only: extern declaration for lexer mylval (modern GCC linking)']}
    (RUNTIME / 'runtime.json').write_text(json.dumps(metadata, indent=2) + '\n')
    print('Runtime ready:', RUNTIME, flush=True)


if __name__ == '__main__':
    argparse.ArgumentParser(description=__doc__).parse_args()
    setup()
