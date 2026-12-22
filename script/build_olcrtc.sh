#!/usr/bin/env bash
set -euo pipefail
olcrtc_revision=af62c02284588d5ab54bde6dd1eda9f4de66322a
if [ ! -d olcrtc-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/ghostlane-project/olcrtc.git "$olcrtc_revision" olcrtc-source
fi
test "$(git -C olcrtc-source rev-parse HEAD)" = "$olcrtc_revision"
# Lets olcRTC make a VK Teams call itself (script/olcrtc/patch/hook.py).
python3 script/olcrtc/patch/hook.py olcrtc-source
mkdir -p olcrtc-source/cmd/rawline-olcrtc
cp script/olcrtc/*.go olcrtc-source/cmd/rawline-olcrtc/
pushd olcrtc-source
CGO_ENABLED=0 "$GOCMD" build -trimpath -ldflags='-s -w' -o "$DEST/olcrtc$([[ "$GOOS" == windows ]] && echo '.exe')" ./cmd/rawline-olcrtc
cp LICENSE "$DEST/OLCRTC-LICENSE"
printf '%s\n' 'https://github.com/ghostlane-project/olcrtc' 'Source: pinned proofkit snapshot' "Revision: $olcrtc_revision" 'Desktop integration: script/olcrtc in Rawline' '' > "$DEST/OLCRTC-SOURCE"
cat NOTICE >> "$DEST/OLCRTC-SOURCE"
tar -czf "$DEST/olcrtc-source.tar.gz" --exclude=.git --exclude=.github .
popd
