"""检查并按需补齐固定版本的 ThreatWeaver 官方 E0 文件。

默认只做本地校验；只有显式传入 --download-missing 才下载缺失文件。
固定 COMMIT 与四个 SHA256；不会安装 Python 包，也不会运行 E0 或 CybORG。
现有文件内容不匹配时拒绝覆盖；manifest.json 记录来源和校验信息。"""

import argparse
import hashlib
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

# 固定仓库、提交和哈希，保证多次获取的是同一个官方示例。
REPOSITORY = "https://github.com/GchlDev/ThreatWeaver"
COMMIT = "8b51f8df93e2944096b9aef5701dad79409a3cb5"
EXPECTED_FILES = {
    "main.py": "69b7d0f48f2f3ee8906d65fe5b13748690f66020ecdb7059d19e0ee436f89c23",
    "3H1G.P": "2a01080b5acf18ddab4a39ba9c75c1095e9c892c5878342edc208a32531925bb",
    "interaction.yaml": "5f06be0c8c731bcbdbf5796065b927947c90670bf822ed1ab3022ed51658e4d0",
    "README.md": "5a4751f30bc50a39ce682529c967fa37b9f52d90766366d9865c849a0318c559",
}


def verify_files(directory):
    """只读取本地文件，检查官方示例是否完整且版本一致。

    输入：directory (pathlib.Path) 官方示例目录。
    返回：dict；repository、commit (str)，files (list[dict]) 为逐文件检查，
          manifest_valid、passed (bool) 表示来源清单和总校验是否通过。
    逻辑：循环核对四个文件的 SHA256，再检查 manifest 的提交与仓库；不下载或执行文件。
    注意：普通缺失或清单无效会写入报告；其他未处理的文件访问错误仍可能抛出异常。"""
    checks = []
    # 逐个读取四个官方文件，比较实际 SHA256 与预期值。
    for name, expected in EXPECTED_FILES.items():
        path = directory / name
        payload = path.read_bytes() if path.is_file() else None
        actual = hashlib.sha256(payload).hexdigest() if payload is not None else None
        checks.append({"file": name, "exists": payload is not None,
                       "bytes": len(payload) if payload is not None else 0,
                       "expected_sha256": expected, "actual_sha256": actual,
                       "passed": actual == expected})
    manifest_path = directory / "manifest.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest_ok = manifest["commit"] == COMMIT and manifest["repository"] == REPOSITORY
    except (OSError, ValueError, KeyError):
        manifest = None
        manifest_ok = False
    return {"repository": REPOSITORY, "commit": COMMIT, "files": checks,
            "manifest_valid": manifest_ok,
            "passed": manifest_ok and all(check["passed"] for check in checks)}


def download_missing(directory):
    """从固定提交下载缺失文件，检查哈希并写来源清单。

    输入：directory (pathlib.Path) 保存官方示例的目录。
    返回：dict，与 verify_files 的报告结构相同。
    逻辑：循环处理四个文件；已有文件只读校验，缺失文件经网络读取并验证后保存。
    副作用：创建目录、补齐文件并重写 manifest.json；此操作不是 Python 包安装。
    注意：现有文件哈希不匹配则抛出 ValueError 并保留该文件；网络失败也会抛出异常。"""
    directory.mkdir(parents=True, exist_ok=True)
    records = []
    # 逐个检查四个官方文件；只对缺失文件发起下载。
    for name, expected in EXPECTED_FILES.items():
        path = directory / name
        url = f"https://raw.githubusercontent.com/GchlDev/ThreatWeaver/{COMMIT}/{name}"
        if path.is_file():
            payload = path.read_bytes()
        else:
            request = urllib.request.Request(url, headers={"User-Agent": "ThreatWeaver-E0-reproduction"})
            with urllib.request.urlopen(request, timeout=30) as response:
                payload = response.read()
        actual = hashlib.sha256(payload).hexdigest()
        if actual != expected:
            raise ValueError(f"Checksum mismatch for {path}; original file was not overwritten")
        if not path.is_file():
            path.write_bytes(payload)
        # Git blob 摘要用于来源记录；文件完整性仍由上面的 SHA256 校验。
        blob = hashlib.sha1(b"blob " + str(len(payload)).encode() + b"\0" + payload).hexdigest()
        records.append({"path": name, "bytes": len(payload), "sha256": actual,
                        "git_blob_sha1": blob, "source_url": url})
    manifest = {"repository": REPOSITORY, "commit": COMMIT,
                "downloaded_at_utc": datetime.now(timezone.utc).isoformat(),
                "verification": "Pinned SHA256 verified", "files": records}
    (directory / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return verify_files(directory)


def main():
    """选择本地校验或下载模式，在终端打印 JSON 报告。

    输入：无函数参数；命令行 --directory 指定 Path，--download-missing 为 bool 开关。
    返回：不返回给调用者，而是使用 SystemExit 退出；报告通过退出码为 0，不通过为 2。
    默认：只调用 verify_files；下载模式才调用 download_missing，下载异常可能直接终止。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--download-missing", action="store_true")
    parser.add_argument("--directory", type=Path,
                        default=Path(__file__).resolve().parents[1] / "baselines/threatweaver/upstream")
    args = parser.parse_args()
    report = download_missing(args.directory) if args.download_missing else verify_files(args.directory)
    print(json.dumps(report, ensure_ascii=False, indent=2))
    raise SystemExit(0 if report["passed"] else 2)


if __name__ == "__main__":
    main()
