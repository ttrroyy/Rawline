"""Xray of the official release with what Rawline needs from Throne's fork on top (core/xray-throne.patch).

The fork adds the wiring between Xray and sing-box (dials, DNS, interface binding), and keeps nodes of old
subscriptions working. It follows Xray's releases late, so the module is the release of XTLS itself (core/go.mod,
checked by go.sum), and the fork's commits are a patch on it. To update Xray: merge the release tag into the fork's
newest wip branch and save `git diff <tag> <merge> -- '*.go' '*.proto' ':!testing'` as the patch.

Run from core/ for a build that edits go.mod itself (Android, iOS):  python3 ../script/patch_xray.py
"""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys

MODULE = "github.com/xtls/xray-core"
MARKER = "rawline-patched"


def prepared(work):
    return (work / "xray-core" / MARKER).is_file()


def patch_xray(work, modfile=None, core=Path(".")):
    core = core.resolve()
    target = (work / "xray-core").resolve()
    if target.exists():
        shutil.rmtree(target, onerror=lambda remove, path, _: (os.chmod(path, stat.S_IWRITE), remove(path)))
    flags = [f"-modfile={modfile.as_posix()}"] if modfile else []
    listed = json.loads(subprocess.check_output(["go", "mod", "edit", "-json", str(modfile or "go.mod")], text=True, cwd=core))
    version = next(item["Version"] for item in listed["Require"] if item["Path"] == MODULE)
    # Xray asks for Go 1.27, which the patched Go 1.26 of the legacy builds refuses: the build machine's own Go fetches it.
    info = json.loads(subprocess.check_output(["go", "mod", "download", *flags, "-json", f"{MODULE}@{version}"], text=True, cwd=core))
    shutil.copytree(info["Dir"], target, copy_function=shutil.copyfile)
    for directory in [target, *(path for path in target.rglob("*") if path.is_dir())]:
        directory.chmod(directory.stat().st_mode | stat.S_IWUSR)
    subprocess.run(["git", "apply", str(core / "xray-throne.patch")], cwd=target, check=True,
                   env={**os.environ, "GIT_CEILING_DIRECTORIES": str(target.parent)})
    (target / MARKER).write_text(version + "\n", encoding="utf-8", newline="\n")
    path = target.as_posix() if modfile else "./.rawline/xray-core"
    subprocess.check_call(["go", "mod", "edit", f"-replace={MODULE}={path}", *([str(modfile)] if modfile else [])], cwd=core)
    return target


if __name__ == "__main__":
    work = Path(".rawline").resolve()
    work.mkdir(exist_ok=True)
    patch_xray(work)
