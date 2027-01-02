#!/usr/bin/env bash
# DNSTT, VayDNS and the Slipstream front run through VayDNS's client library,
# MasterDNS (and StormDNS) through MasterDnsVPN's own client, CottenDNS through
# its own client, Soar through Lantern's client library, S3 Bypass through the
# fedarisha outbound of Xray-core-fedarisha. Each is the original project's code
# behind an authenticated loopback SOCKS5 listener (script/dnstun, masterdns,
# cottendns, soar, s3bypass).
set -euo pipefail
suffix=$([[ "$GOOS" == windows ]] && echo '.exe' || true)

vaydns_revision=56d744083cfbb4b96d7c9b81f740e29e67ad2a59
if [ ! -d vaydns-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/net2share/vaydns.git "$vaydns_revision" vaydns-source
fi
test "$(git -C vaydns-source rev-parse HEAD)" = "$vaydns_revision"
mkdir -p vaydns-source/cmd/rawline-dnstun
cp script/dnstun/*.go vaydns-source/cmd/rawline-dnstun/
git -C vaydns-source checkout -q -- client
python3 script/dnstun/old_records.py vaydns-source
pushd vaydns-source
# Its go.mod asks for Go 1.27, its code builds with the 1.26 of the packages for old macOS and Windows.
"$GOCMD" mod edit -go="$("$GOCMD" env GOVERSION | grep -oE '[0-9]+(\.[0-9]+)+' | head -1)" -toolchain=none
# The SSH and Shadowsocks backends of the dnst:// format.
"$GOCMD" get github.com/shadowsocks/go-shadowsocks2@v0.1.5
CGO_ENABLED=0 "$GOCMD" build -trimpath -ldflags='-s -w' -o "$DEST/dnstun$suffix" ./cmd/rawline-dnstun
cp COPYING "$DEST/VayDNS-LICENSE"
printf '%s\n' 'https://github.com/net2share/vaydns' "Revision: $vaydns_revision" 'Desktop integration: script/dnstun in Rawline' > "$DEST/VayDNS-SOURCE"
tar -czf "$DEST/vaydns-source.tar.gz" --exclude=.git --exclude=.github .
popd

masterdns_revision=7198b45b86c7def2e226e41bcca3eca8ca2ea502
if [ ! -d masterdns-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/masterking32/MasterDnsVPN.git "$masterdns_revision" masterdns-source
fi
test "$(git -C masterdns-source rev-parse HEAD)" = "$masterdns_revision"
mkdir -p masterdns-source/cmd/rawline-masterdns
cp script/masterdns/*.go masterdns-source/cmd/rawline-masterdns/
pushd masterdns-source
git checkout -q -- internal
python3 ../script/masterdns/patch/prepare_masterdns.py
env -u GOARM GOOS= GOARCH= CGO_ENABLED=0 "$GOCMD" test ./internal/arq -run 'Retransmit'
CGO_ENABLED=0 "$GOCMD" build -trimpath -ldflags='-s -w' -o "$DEST/masterdns$suffix" ./cmd/rawline-masterdns
cp LICENSE "$DEST/MasterDnsVPN-LICENSE"
printf '%s\n' 'https://github.com/masterking32/MasterDnsVPN' "Revision: $masterdns_revision" 'Desktop integration: script/masterdns in Rawline' > "$DEST/MasterDnsVPN-SOURCE"
tar -czf "$DEST/masterdns-source.tar.gz" --exclude=.git --exclude=.github .
popd

cottendns_revision=ac8e86ed83a5006ab320468daaebe759d9574da6
if [ ! -d cottendns-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/TaJirax/cottenDNS.git "$cottendns_revision" cottendns-source
fi
test "$(git -C cottendns-source rev-parse HEAD)" = "$cottendns_revision"
mkdir -p cottendns-source/cmd/rawline-cottendns
cp script/cottendns/*.go cottendns-source/cmd/rawline-cottendns/
pushd cottendns-source
git checkout -q -- internal
python3 ../script/cottendns/patch/prepare_cottendns.py
env -u GOARM GOOS= GOARCH= CGO_ENABLED=0 "$GOCMD" test ./internal/client -run 'PingLeavesReset'
CGO_ENABLED=0 "$GOCMD" build -trimpath -ldflags='-s -w' -o "$DEST/cottendns$suffix" ./cmd/rawline-cottendns
cp LICENSE "$DEST/CottenDNS-LICENSE"
printf '%s\n' 'https://github.com/TaJirax/cottenDNS' "Revision: $cottendns_revision" 'Desktop integration: script/cottendns in Rawline' > "$DEST/CottenDNS-SOURCE"
tar -czf "$DEST/cottendns-source.tar.gz" --exclude=.git --exclude=.github .
popd

soar_revision=5beedbb3b14b966fff8045ee0892b66ca035dcfb
if [ ! -d soar-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/getlantern/soar.git "$soar_revision" soar-source
fi
test "$(git -C soar-source rev-parse HEAD)" = "$soar_revision"
mkdir -p soar-source/cmd/rawline-soar
cp script/soar/*.go soar-source/cmd/rawline-soar/
pushd soar-source
CGO_ENABLED=0 "$GOCMD" build -trimpath -ldflags='-s -w' -o "$DEST/soar$suffix" ./cmd/rawline-soar
cp LICENSE "$DEST/Soar-LICENSE"
printf '%s\n' 'https://github.com/getlantern/soar' "Revision: $soar_revision" 'Desktop integration: script/soar in Rawline' > "$DEST/Soar-SOURCE"
tar -czf "$DEST/soar-source.tar.gz" --exclude=.git --exclude=.github .
popd

# Profiles of the wlruscfd/openflux-server fork (its openflux://import links): the fork's
# exit nodes frame traffic their own way, so they run through the fork's bridge, not OpenFlux's.
openfluxkey_revision=be7482d04eb7f80d87530226243cf86030225a0e
if [ ! -d openfluxkey-source/.git ]; then
    python3 script/fetch_pinned_source.py https://github.com/wlruscfd/openflux-server.git "$openfluxkey_revision" openfluxkey-source
fi
test "$(git -C openfluxkey-source rev-parse HEAD)" = "$openfluxkey_revision"
# DION, Kontur.Talk and OK come from the fork's current version, which dropped the older carriers.
python3 script/openfluxkey/graft.py openfluxkey-source
mkdir -p openfluxkey-source/cmd/rawline-openfluxkey
cp script/openfluxkey/*.go openfluxkey-source/cmd/rawline-openfluxkey/
cp script/openfluxkey/bridge/*.go openfluxkey-source/bridge/
pushd openfluxkey-source
"$GOCMD" get github.com/chromedp/chromedp@v0.14.2
# pion/dtls before 3.1.13 has known holes (GHSA-7c2r-jhm9-43vf, GHSA-jm57-r6vj-mwg9), upstream still pins 3.1.9.
"$GOCMD" get github.com/pion/dtls/v3@v3.1.16
CGO_ENABLED=0 "$GOCMD" build -trimpath -ldflags='-s -w -checklinkname=0' -o "$DEST/openfluxkey$suffix" ./cmd/rawline-openfluxkey
cp LICENSE "$DEST/OpenFluxKey-LICENSE"
printf '%s\n' 'https://github.com/wlruscfd/openflux-server' "Revision: $openfluxkey_revision" 'Desktop integration: script/openfluxkey in Rawline' > "$DEST/OpenFluxKey-SOURCE"
tar -czf "$DEST/openfluxkey-source.tar.gz" --exclude=.git --exclude=.github .
popd

# Xray-core-fedarisha needs Go 1.27, which has no build for macOS 10.15: S3 Bypass is not part of that package.
if [[ "${IS_LEGACY:-false}" == true && "$GOOS" != windows ]]; then
    echo "S3 Bypass is not built for macOS 10.15"
else
    fedarisha_revision=5a3184e175b4126f585060f6a991d749844bdd56
    if [ ! -d fedarisha-source/.git ]; then
        python3 script/fetch_pinned_source.py https://github.com/Fedarisha/Xray-core-fedarisha.git "$fedarisha_revision" fedarisha-source
    fi
    test "$(git -C fedarisha-source rev-parse HEAD)" = "$fedarisha_revision"
    mkdir -p fedarisha-source/main/rawline-s3bypass
    cp script/s3bypass/*.go fedarisha-source/main/rawline-s3bypass/
    pushd fedarisha-source
    # Upstream pins 3.1.5, see OpenFlux Key above.
    "${GOCMD127:-$GOCMD}" get github.com/pion/dtls/v3@v3.1.16
    CGO_ENABLED=0 "${GOCMD127:-$GOCMD}" build -trimpath -ldflags='-s -w -buildid= -checklinkname=0' -o "$DEST/s3bypass$suffix" ./main/rawline-s3bypass
    cp LICENSE "$DEST/Xray-fedarisha-LICENSE"
    printf '%s\n' 'https://github.com/Fedarisha/Xray-core-fedarisha' "Revision: $fedarisha_revision" 'Desktop integration: script/s3bypass in Rawline' > "$DEST/Xray-fedarisha-SOURCE"
    tar -czf "$DEST/fedarisha-source.tar.gz" --exclude=.git --exclude=.github .
    popd
fi
