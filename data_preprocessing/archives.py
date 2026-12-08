"""解包 AIT 原始归档并保存逐文件清单；不执行归档中的任何代码。"""
import argparse
import hashlib
import json
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath

SOURCES = {
    'russellmitchell_no-pcaps.zip': ('logs', 'abb43a46c70939ad9f98669e3510d2b7'),
    'russellmitchell_netflows.zip': ('netflows', '290aa5b8b0a9d0515b7e99329c467364'),
}


def extract_archive(archive: Path, destination: Path, expected_md5: str) -> dict:
    """目标：校验并安全解包一个 AIT ZIP。
    输入：archive/destination 为 Path，expected_md5 为公开归档摘要 str。
    输出：dict 清单；逐成员验证 ZIP CRC，不执行文件，拒绝路径越界及特殊文件。
    """
    with archive.open('rb') as source:
        md5 = hashlib.file_digest(source, 'md5').hexdigest()
    with archive.open('rb') as source:
        sha256 = hashlib.file_digest(source, 'sha256').hexdigest()
    if md5 != expected_md5:
        raise ValueError(f'Archive checksum differs from the published dataset: {archive}')
    manifest_path = destination.parent / (destination.name + '_extraction.json')
    if manifest_path.is_file():
        previous = json.loads(manifest_path.read_text(encoding='utf-8'))
        if previous.get('archive_sha256') == sha256 and previous.get('completed'):
            if all((destination / item['path']).is_file() and (destination / item['path']).stat().st_size == item['bytes']
                   for item in previous['files']):
                print(f'Reuse verified extraction: {destination}', flush=True)
                return previous
    destination.mkdir(parents=True, exist_ok=True)
    records, skipped = [], []
    with zipfile.ZipFile(archive) as zipped:
        entries = zipped.infolist()
        for index, item in enumerate(entries, 1):
            relative = PurePosixPath(item.filename)
            if relative.is_absolute() or '..' in relative.parts or '\\' in item.filename:
                raise ValueError(f'Unsafe archive path: {item.filename}')
            target = destination.joinpath(*relative.parts)
            if not target.resolve().is_relative_to(destination.resolve()):
                raise ValueError('Extraction target escapes its destination')
            if item.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            mode = item.external_attr >> 16
            if stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in (0, stat.S_IFREG):
                skipped.append({'path': item.filename, 'reason': 'Archive symlink or special file is not materialized'})
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            temporary = target.with_name(target.name + '.extracting')
            with zipped.open(item) as source, temporary.open('wb') as output:
                shutil.copyfileobj(source, output, length=1024 * 1024)
            temporary.replace(target)
            records.append({'path': item.filename, 'bytes': item.file_size, 'zip_crc32': f'{item.CRC:08x}'})
            if index % 500 == 0 or index == len(entries):
                print(f'{archive.name}: {index}/{len(entries)} entries processed', flush=True)
    report = {'archive': str(archive), 'archive_sha256': sha256, 'published_md5': expected_md5,
              'actual_md5': md5, 'destination': str(destination), 'files': records, 'skipped': skipped,
              'completed': True, 'bytes_extracted': sum(item['bytes'] for item in records),
              'validation': 'Published MD5 plus ZIP member CRC during complete extraction; no archived code executed'}
    manifest_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    return report


def main() -> None:
    """目标：解包两个已下载的 russellmitchell 归档。
    输入：命令行 --source 为目录 Path，可选 --destination 为目录 Path。
    输出：None；原始数据与清单保存在 data/ait/raw 下。
    """
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, default=root / 'data/ait/archives')
    parser.add_argument('--destination', type=Path, default=root / 'data/ait/raw')
    args = parser.parse_args()
    args.destination.mkdir(parents=True, exist_ok=True)
    for name, (directory, md5) in SOURCES.items():
        report = extract_archive(args.source / name, args.destination / directory, md5)
        print(f'{name}: extracted {len(report["files"])} files, {report["bytes_extracted"]} bytes', flush=True)


if __name__ == '__main__':
    main()
