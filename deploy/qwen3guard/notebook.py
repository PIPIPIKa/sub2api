"""Build a standalone T4 notebook with a pinned public key and HTTPS endpoint."""

import argparse
import json
import re
from pathlib import Path
from urllib.parse import urlsplit


INTRO = """# Qwen3Guard · 生产异步审计

选择 **全部运行**。程序会使用 GPU 和已有算力额度，在本次会话中校验官方权重并运行两条合成样本。自检通过后，请在 15 分钟内将输出的**本次配对公钥**登记到生产端。每次重新启动都要重新配对。

配对成功后，Colab 将解密生产提示词并批量分类。请保持笔记本私有，不要在运行时查看变量。程序仅输出状态、公钥和计数，不挂载云盘。点击停止可提前结束。无任务 30 分钟、运行 12 小时或处理 10 万条分片时结束，Colab 也可能提前收回运行时。
"""

SETUP = """#@title 1 · 准备依赖
import subprocess
import sys
from importlib.metadata import PackageNotFoundError, version
from packaging.version import Version

packages = []
try:
    compatible = Version("4.51") <= Version(version("transformers")) < Version("6")
except PackageNotFoundError:
    compatible = False
if not compatible:
    packages.append("transformers==4.57.6")
try:
    version("PyNaCl")
except PackageNotFoundError:
    packages.append("PyNaCl==1.6.2")
if packages:
    subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", *packages])
"""


def cell(name, source, kind="code"):
    result = {"cell_type": kind, "id": name, "metadata": {"id": name},
              "source": source.splitlines(keepends=True)}
    if kind == "code":
        compile(source, name, "exec")
        result.update(execution_count=None, outputs=[])
    return result


def build(server_key, url):
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username is not None
            or parsed.query or parsed.fragment or any(c.isspace() for c in url)):
        raise ValueError("Expected a credential-free HTTPS endpoint")
    if not re.fullmatch("[0-9a-fA-F]{64}", server_key) or int(server_key, 16) == 0:
        raise ValueError("Expected a 32-byte hex public key")
    worker = Path(__file__).with_name("worker.py").read_text(encoding="utf-8")
    return {
        "nbformat": 4, "nbformat_minor": 5,
        "metadata": {
            "colab": {"provenance": [], "gpuType": "T4"},
            "accelerator": "GPU",
            "kernelspec": {"display_name": "Python 3", "name": "python3"},
        },
        "cells": [
            cell("intro", INTRO, "markdown"),
            cell("setup", SETUP),
            cell("worker", "#@title 2 · 加载审计程序\n" + worker),
            cell("run", f"#@title 3 · 自检、配对并执行本次审计\nrun_audit({url!r}, {server_key!r})\n"),
        ],
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server_key")
    parser.add_argument("url")
    args = parser.parse_args()
    notebook = build(args.server_key, args.url)
    path = Path(__file__).resolve().parents[2] / "output/qwen-lab/Qwen3Guard-Production.ipynb"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(notebook, ensure_ascii=False, indent=1), encoding="utf-8")
    print(path)
