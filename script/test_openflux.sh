#!/usr/bin/env bash
set -euo pipefail
export GOOS=linux GOARCH=amd64
DEST="$PWD/openflux-test-bin"
mkdir -p "$DEST"
GOCMD=go
source script/build_openflux.sh
# The local exit is OpenFlux's own command line; the client is the bundled helper.
(cd openflux-source && CGO_ENABLED=0 go build -trimpath -o "$DEST/openflux-exit" .)
# TestReorderBufferOrderAndSkip rewrites a package tunable that goroutines left by earlier
# tests still read, and TestParityMendsWhatTheLanesLose logs a counter of a running sender
# without its lock: races in the upstream tests only, so both run on their own without -race.
(cd openflux-source && go test -race -skip '^(TestReorderBufferOrderAndSkip|TestParityMendsWhatTheLanesLose)$' ./share ./socks5 ./transport ./tunnel)
(cd openflux-source && go test -run '^(TestReorderBufferOrderAndSkip|TestParityMendsWhatTheLanesLose)$' ./transport)
(cd openflux-source/mobile && go test -race -run 'ShareLink|SessionContext|ClassicShare|BuildSession' .)
python3 script/test_openflux.py "$DEST/openflux" "$DEST/openflux-exit"
