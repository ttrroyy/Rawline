#!/usr/bin/env bash
# MRTT 2.4's go_client and its MDTT client (TURN over DNS for server bindings).
# Rawline only adds the desktop launch and packet path: script/prepare_mrtt.py.
set -euo pipefail
suffix=$([[ "$GOOS" == windows ]] && echo '.exe' || true)

mrtt_revision=57ffa81a7545d405689f5513fa99e36124a4787f
if [ ! -d mrtt-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/ttrroyy/MRTT.git "$mrtt_revision" mrtt-source
fi
test "$(git -C mrtt-source rev-parse HEAD)" = "$mrtt_revision"
# Idempotent: a reused checkout keeps the patch from the previous build.
grep -q applyMRTTConfig mrtt-source/go_client/main.go || GOFLAGS= python3 script/prepare_mrtt.py mrtt-source/go_client
pushd mrtt-source/go_client
CGO_ENABLED=0 "$GOCMD" build -buildvcs=false -trimpath -ldflags='-s -w -checklinkname=0' -o "$DEST/mrtt-transport$suffix" .
popd
pushd mrtt-source/mdtt
CGO_ENABLED=0 "$GOCMD" build -buildvcs=false -mod=readonly -trimpath -ldflags='-s -w' -o "$DEST/mdtt-client$suffix" ./cmd/client
popd
cp mrtt-source/LICENSE "$DEST/MRTT-LICENSE"
printf '%s\n' 'Original source: https://github.com/ttrroyy/MRTT' "Revision: $mrtt_revision" 'Desktop changes: script/prepare_mrtt.py and mrtt/ in Rawline' > "$DEST/MRTT-SOURCE"
tar -czf "$DEST/mrtt-source.tar.gz" -C mrtt-source go_client mdtt LICENSE
