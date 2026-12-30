#!/usr/bin/env bash
# psiphon-tunnel-core (CluvexStudio/psiphon-tunnel-core) for WARP MASQUE region handover.
set -euo pipefail

revision=83aa73b9b982e7421e00117f5b0c5aceb5dda452
case "$RUNNER_OS:$ARCH" in
    Windows:x64)   goos=windows; goarch=amd64 ;;
    Windows:arm64) goos=windows; goarch=arm64 ;;
    Windows:x86)   goos=windows; goarch=386 ;;
    macOS:x86_64)  goos=darwin;  goarch=amd64 ;;
    macOS:arm64)   goos=darwin;  goarch=arm64 ;;
    Linux:x86_64)  goos=linux;   goarch=amd64 ;;
    Linux:aarch64) goos=linux;   goarch=arm64 ;;
    *) echo "Unsupported Psiphon build target: $RUNNER_OS:$ARCH" >&2; exit 1 ;;
esac

python3 script/fetch_pinned_source.py https://github.com/CluvexStudio/psiphon-tunnel-core.git "$revision" psiphon-source

# Go 1.27 added LocalCertificate [][]byte to crypto/tls.ConnectionState; psiphon-tls asserts exact struct match in init().
if go version | grep -Eq 'go1\.(2[7-9]|[3-9][0-9])'; then
    python3 - <<'PY'
from pathlib import Path
p = Path("psiphon-source/vendor/github.com/Psiphon-Labs/psiphon-tls/common.go")
text = p.read_text(encoding="utf-8")
if "LocalCertificate [][]byte" not in text:
    anchor = "\tHelloRetryRequest bool\n\n\t// ekm is a closure exposed via ExportKeyingMaterial.\n"
    assert text.count(anchor) == 1, "psiphon-tls ConnectionState anchor changed"
    p.write_text(text.replace(anchor, "\tHelloRetryRequest bool\n\n\tLocalCertificate [][]byte\n\n\t// ekm is a closure exposed via ExportKeyingMaterial.\n", 1), encoding="utf-8", newline="\n")
PY
fi

mkdir -p csqtt-artifact
ext=''
if [ "$goos" = windows ]; then ext=.exe; fi

(
    cd psiphon-source
    export GOOS="$goos" GOARCH="$goarch" CGO_ENABLED=0 GOFLAGS=-mod=vendor
    go build -trimpath -ldflags "-s -w" -o "../csqtt-artifact/psiphon-tunnel-core$ext" ./ConsoleClient
)

if [ -f psiphon-source/LICENSE ]; then
    cp psiphon-source/LICENSE csqtt-artifact/PSIPHON-LICENSE
fi
printf '%s\n' 'Original source: https://github.com/CluvexStudio/psiphon-tunnel-core' "Revision: $revision" > csqtt-artifact/PSIPHON-SOURCE
ls -l "csqtt-artifact/psiphon-tunnel-core$ext"
