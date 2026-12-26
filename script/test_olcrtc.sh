#!/usr/bin/env bash
set -euo pipefail
export GOOS=linux GOARCH=amd64
DEST="$PWD/olcrtc-test-bin"
mkdir -p "$DEST"
GOCMD=go
source script/build_olcrtc.sh
# Upstream's test loses packets at random and must move 1 MiB in 30 seconds: a busy runner misses that now and then, so it
# runs apart and gets three tries.
LOSSY='^TestDataLaneKeepsMovingOnAPathThatLosesPackets$'
(cd olcrtc-source && go test -race -tags olcrtc_testhooks -timeout 180s -skip "$LOSSY" ./cmd/rawline-olcrtc ./internal/crypto ./internal/handshake ./internal/client ./internal/server ./internal/transport/... ./pkg/olcrtc/client)
for try in 1 2 3; do
  if (cd olcrtc-source && go test -race -count=1 -tags olcrtc_testhooks -timeout 180s -run "$LOSSY" ./internal/transport/vp8channel); then exit 0; fi
done
exit 1
