"""Xray for the Go 1.26 of the Windows 7 and macOS 10.15 builds.

Xray 26.12 and its REALITY server need Go 1.27, only for crypto/mldsa of the standard library. The legacy builds take
the same Xray with the ML-DSA-65 it used before (circl) and the REALITY server of that time; the client is Xray's own.
"""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess

MODULE = "github.com/xtls/xray-core"
REALITY = "github.com/xtls/reality@v0.0.0-20260908062103-8cdf7bf9c7f0"
CIRCL = "github.com/cloudflare/circl"
IMPORT = f'\t"{CIRCL}/sign/mldsa/mldsa65"\n'


def replace(path: Path, *changes):
    text = path.read_text(encoding="utf-8")
    for before, after in changes:
        if text.count(before) != 1:
            raise ValueError(f"{path} changed upstream; review script/patch_legacy_xray.py: {before!r}")
        text = text.replace(before, after)
    path.write_text(text, encoding="utf-8", newline="\n")


def patch_legacy_xray(work, modfile):
    go = os.environ.get("GOCMD", "go")
    current = json.loads(subprocess.check_output([go, "mod", "edit", "-json", str(modfile)]))
    pin = next(item["New"] for item in current["Replace"] if item["Old"]["Path"] == MODULE)
    # The legacy Go refuses a module that asks for 1.27, so the build machine's own Go fetches it.
    info = json.loads(subprocess.check_output(["go", "mod", "download", f"-modfile={modfile.as_posix()}", "-json",
                                               f'{pin["Path"]}@{pin["Version"]}'], text=True))
    target = (work / "xray-core").resolve()
    if target.exists():
        shutil.rmtree(target, onerror=lambda remove, path, _: (os.chmod(path, stat.S_IWRITE), remove(path)))
    shutil.copytree(info["Dir"], target, copy_function=shutil.copyfile)
    replace(target / "go.mod", ("\ngo 1.27\n", "\ngo 1.26.0\n"))
    replace(target / "transport/internet/reality/config.go",
            ('\t"crypto/ecdh"\n\t"crypto/mldsa"\n', ""),
            ('\t"github.com/xtls/reality"\n', IMPORT + '\t"github.com/xtls/reality"\n'),
            ("\tvar err error\n\tif config.PrivateKey, err = ecdh.X25519().NewPrivateKey(c.PrivateKey); err != nil {\n\t\tpanic(err)\n\t}\n",
             "\tconfig.PrivateKey = c.PrivateKey\n"),
            ("\t\tif config.Mldsa65Key, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), c.Mldsa65Seed); err != nil {\n\t\t\tpanic(err)\n\t\t}\n",
             "\t\t_, key := mldsa65.NewKeyFromSeed((*[32]byte)(c.Mldsa65Seed))\n\t\tconfig.Mldsa65Key = key.Bytes()\n"))
    replace(target / "transport/internet/reality/reality.go",
            ('\t"crypto/mldsa"\n', ""),
            ('\tutls "github.com/refraction-networking/utls"\n', IMPORT + '\tutls "github.com/refraction-networking/utls"\n'),
            ("mldsa.NewPublicKey(mldsa.MLDSA65(), c.Config.Mldsa65Verify)", "mldsa65.Scheme().UnmarshalBinaryPublicKey(c.Config.Mldsa65Verify)"),
            ("if mldsa.Verify(verify, h.Sum(nil), certs[0].Extensions[0].Value, nil) == nil {",
             "if mldsa65.Verify(verify.(*mldsa65.PublicKey), h.Sum(nil), nil, certs[0].Extensions[0].Value) {"))
    replace(target / "main/commands/all/mldsa65.go",
            ('\t"crypto/mldsa"\n', ""),
            ('\t"github.com/xtls/xray-core/main/commands/base"\n', IMPORT + '\t"github.com/xtls/xray-core/main/commands/base"\n'),
            ("key, _ := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[:])", "pub, _ := mldsa65.NewKeyFromSeed(&seed)"),
            ("key.PublicKey().Bytes()", "pub.Bytes()"))
    # The uTLS of these builds (LEGACY_UTLS of script/reality_overlay.py) ends at Chrome 133.
    replace(target / "transport/internet/tls/tls.go", ("&utls.HelloChrome_155,", "&utls.HelloChrome_Auto,"))
    subprocess.check_call([go, "mod", "edit", f"-replace={MODULE}={target.as_posix()}",
                           f"-replace={REALITY.split('@')[0]}={REALITY}", f"-require={CIRCL}@v1.6.5", str(modfile)])
    # -mod=mod adds these to the graph, but the sums of new modules have to be in place first.
    subprocess.check_call([go, "mod", "download", f"-modfile={modfile.as_posix()}", REALITY.split("@")[0], CIRCL])
