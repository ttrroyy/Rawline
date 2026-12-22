"""Let wireguard-go send a batch one datagram at a time when UDP GSO does not fit the path."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess


MODULE = "github.com/sagernet/wireguard-go"


def patch_wireguard(work, modfile=None, cwd=None):
    go = os.environ.get("GOCMD", "go")
    flags = [f"-modfile={modfile.as_posix()}"] if modfile else []
    # The replaced fork is what the core builds with; .Dir is empty until it is in the cache.
    subprocess.check_call([go, "mod", "download", *flags, MODULE], cwd=cwd)
    info = json.loads(subprocess.check_output([go, "list", "-m", *flags, "-json", MODULE], text=True, cwd=cwd))
    target = (work / "wireguard-go").resolve()
    if target.exists():
        shutil.rmtree(target, onerror=lambda remove, path, _: (os.chmod(path, stat.S_IWRITE), remove(path)))
    shutil.copytree(info["Dir"], target, copy_function=shutil.copyfile)
    errors = target / "conn/errors_linux.go"
    text = errors.read_text(encoding="utf-8")
    old = "\t\treturn serr.Err == unix.EIO\n"
    if text.count(old) != 1:
        raise ValueError("wireguard-go errShouldDisableUDPGSO changed upstream")
    # The kernel never fragments a GSO batch: with a path MTU below the segment it fails with EMSGSIZE (EINVAL before
    # Linux 6.9), every time, and the packets were lost. Sent one by one they are fragmented as usual.
    errors.write_text(text.replace(old, "\t\treturn serr.Err == unix.EIO || serr.Err == unix.EMSGSIZE || serr.Err == unix.EINVAL\n"),
                      encoding="utf-8", newline="\n")
    subprocess.check_call([go, "mod", "edit", f"-replace={MODULE}={target.as_posix()}", *([str(modfile)] if modfile else [])], cwd=cwd)
