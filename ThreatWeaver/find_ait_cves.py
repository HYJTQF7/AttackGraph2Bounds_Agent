"""AIT 软件/CVE 数据准备入口。此程序不调用 ThreatWeaver 推理、不运行实验。"""
import argparse
from pathlib import Path
from ait.inventory import ROOT, RAW, inventory
from ait.cves import collect


def main() -> None:
    """目标：按命令行清点软件并下载候选 CVE；输入 CLI 参数；输出 None/报告及原始 JSON。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--raw', type=Path, default=RAW)
    parser.add_argument('--offline', action='store_true', help='只读已下载的 NVD 查询快照')
    parser.add_argument('--page-limit', type=int, default=3, help='每产品最多页数；每页2000，截断会写入报告')
    args = parser.parse_args()
    if args.page_limit < 1:
        parser.error('--page-limit 必须为正整数')
    hosts, software = inventory(args.raw)
    print(f'已清点 {len(hosts)} 台主机、{len(software)} 条重点软件版本证据', flush=True)
    collect(software, ROOT, offline=args.offline, page_limit=args.page_limit)


if __name__ == '__main__':
    main()
