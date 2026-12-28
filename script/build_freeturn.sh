#!/usr/bin/env bash
# FreeTurn's client session behind the authenticated SOCKS bridge in freeturn/, built inside its pinned source for its internal packages.
set -euo pipefail
suffix=$([[ "$GOOS" == windows ]] && echo '.exe' || true)

freeturn_revision=f254ba7ba83985fd30452254fc314df9b096dac9
gvisor_version=v0.0.0-20260906120324-45bde0d1defa
if [ ! -d freeturn-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/hackdiaz-dev/free-turn-proxy.git "$freeturn_revision" freeturn-source
fi
test "$(git -C freeturn-source rev-parse HEAD)" = "$freeturn_revision"
mkdir -p freeturn-source/cmd/rawline
cp freeturn/*.go qwdtt/reorder.go freeturn-source/cmd/rawline/
# FreeTurn 5 joins calls from an account: the lab's OAuth token goes in as its web token.
cp freeturn/patch/vkauth/*.go freeturn-source/internal/provider/vk/internal/vkauth/
cp freeturn/patch/vk/*.go freeturn-source/internal/provider/vk/
# VK Teams: a loopback TURN helper replaces the account when the bridge names one (freeturn/teams.go).
cp freeturn/patch/session/*.go freeturn-source/internal/session/
python3 freeturn/patch/session/hook.py freeturn-source/internal/session/provider.go
pushd freeturn-source
# FreeTurn 5 needs Go 1.27.4. This file is sourced, so the toolchain is set per command: cgo builds fail on 1.27.4.
freeturn_go=go1.27.4
if [[ "${IS_LEGACY:-false}" == true && "$GOOS" == windows ]]; then
    # The Windows 7 Go is 1.27 without its later point releases: an official toolchain must not be fetched instead.
    freeturn_go=local
    "$GOCMD127" mod edit -go="$("$GOCMD127" env GOVERSION | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)"
fi
GOTOOLCHAIN=$freeturn_go "${GOCMD127:-$GOCMD}" get "gvisor.dev/gvisor@$gvisor_version"
GOTOOLCHAIN=$freeturn_go CGO_ENABLED=0 "${GOCMD127:-$GOCMD}" build -mod=mod -buildvcs=false -trimpath -ldflags='-s -w -checklinkname=0' -o "$DEST/freeturn-client$suffix" ./cmd/rawline
cp LICENSE "$DEST/FreeTurn-LICENSE"
printf '%s\n' 'https://github.com/hackdiaz-dev/free-turn-proxy' "Revision: $freeturn_revision" 'Desktop integration: freeturn/' > "$DEST/FreeTurn-SOURCE"
tar -czf "$DEST/freeturn-source.tar.gz" --exclude=.git .
popd
