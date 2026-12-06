#!/usr/bin/env python3
"""Deterministic release archive builder for Antigravity for Chrome (macOS, Linux, Windows)."""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tarfile
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

INCLUDED_PATHS = [
    "extension",
    "server",
    "plugin",
    "scripts/test.py",
    "scripts/test.sh",
    "install.sh",
    "uninstall.sh",
    "install.ps1",
    "uninstall.ps1",
    "README.md",
    "SECURITY.md",
    "CONTRIBUTING.md",
    "LICENSE",
]

EXECUTABLE_SUFFIXES = (".sh", ".py", ".mjs")


def _read_version() -> str:
    with open(os.path.join(REPO_ROOT, "extension", "manifest.json"), "r", encoding="utf-8") as fh:
        return str(json.load(fh)["version"]).strip()


def _iter_clean_files(rel_target: str) -> list[str]:
    abs_target = os.path.join(REPO_ROOT, rel_target)
    if os.path.isfile(abs_target):
        return [rel_target]
    collected: list[str] = []
    for root, dirs, files in os.walk(abs_target):
        dirs[:] = sorted(d for d in dirs if d not in ("__pycache__", ".git", "node_modules"))
        for fn in sorted(files):
            if fn in (".DS_Store",) or fn.endswith((".pyc", ".pyo")):
                continue
            full = os.path.join(root, fn)
            collected.append(os.path.relpath(full, REPO_ROOT).replace("\\", "/"))
    return collected


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(131072), b""):
            h.update(chunk)
    return h.hexdigest()


def build_release_artifacts(out_dir: str | None = None) -> list[str]:
    version = _read_version()
    tag = f"v{version}"
    dist_dir = out_dir or os.path.join(REPO_ROOT, "dist")
    if os.path.isdir(dist_dir):
        shutil.rmtree(dist_dir)
    os.makedirs(dist_dir, exist_ok=True)

    all_rel_files: list[str] = []
    for item in INCLUDED_PATHS:
        all_rel_files.extend(_iter_clean_files(item))

    prefix = f"antigravity-chrome-{tag}"
    zip_path = os.path.join(dist_dir, f"{prefix}.zip")
    tar_path = os.path.join(dist_dir, f"{prefix}.tar.gz")
    ext_zip_path = os.path.join(dist_dir, f"antigravity-chrome-extension-{tag}.zip")
    sums_path = os.path.join(dist_dir, "SHA256SUMS.txt")

    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        for rel in all_rel_files:
            src = os.path.join(REPO_ROOT, rel)
            info = zipfile.ZipInfo(f"{prefix}/{rel}", date_time=(2026, 1, 1, 0, 0, 0))
            mode = 0o755 if rel.endswith(EXECUTABLE_SUFFIXES) else 0o644
            info.external_attr = (mode & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(src, "rb") as fh:
                zf.writestr(info, fh.read())

    with tarfile.open(tar_path, "w:gz") as tf:
        for rel in all_rel_files:
            src = os.path.join(REPO_ROOT, rel)
            tinfo = tf.gettarinfo(src, arcname=f"{prefix}/{rel}")
            tinfo.uid = 0
            tinfo.gid = 0
            tinfo.uname = "root"
            tinfo.gname = "root"
            tinfo.mtime = 1767225600
            tinfo.mode = 0o755 if rel.endswith(EXECUTABLE_SUFFIXES) else 0o644
            with open(src, "rb") as fh:
                tf.addfile(tinfo, fh)

    ext_files = _iter_clean_files("extension")
    with zipfile.ZipFile(ext_zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as ezf:
        for rel in ext_files:
            arc = rel[len("extension/") :]
            src = os.path.join(REPO_ROOT, rel)
            info = zipfile.ZipInfo(f"antigravity-extension/{arc}", date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = (0o644 & 0xFFFF) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(src, "rb") as fh:
                ezf.writestr(info, fh.read())

    artifacts = [zip_path, tar_path, ext_zip_path]
    with open(sums_path, "w", encoding="utf-8") as sfh:
        for art in artifacts:
            sfh.write(f"{_sha256_file(art)}  {os.path.basename(art)}\n")

    return [*artifacts, sums_path]


if __name__ == "__main__":
    built = build_release_artifacts()
    for p in built:
        print(p)
