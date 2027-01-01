#!/bin/bash
set -e

TAGS="with_gvisor,with_clash_api,with_quic,with_wireguard,with_utls,with_dhcp,with_tailscale,with_netbird,with_openvpn,with_openconnect,badlinkname,tfogo_checklinkname0"

rm -rf $DEST
mkdir -p $DEST

[[ "$GOOS" =~ legacy$ ]] && IS_LEGACY=true && GOCMD="$PWD/golang.org/go/bin/go" && GOOS="${GOOS%legacy}" || { IS_LEGACY=false; GOCMD="go"; }
# a go.mod newer than the patched toolchain must fail the build, not auto-fetch an unpatched official Go
if $IS_LEGACY; then
  export GOTOOLCHAIN=local
  if [[ "$GOOS" == "windows" ]]; then
    for tree in golang.org/go golang127/go; do
      patch -s -f -R --dry-run -p1 -d $tree < script/legacy_go_windows_ip_san.patch > /dev/null 2>&1 ||
        patch -s -f -p1 -d $tree < script/legacy_go_windows_ip_san.patch
    done
  fi
fi
# FreeTurn and S3 Bypass need Go 1.27: on Windows 7 its patched build, which the core stays off (macOS 10.15 has none).
GOCMD127="$GOCMD"
if $IS_LEGACY && [[ "$GOOS" == "windows" ]]; then GOCMD127="$PWD/golang127/go/bin/go"; fi

if [[ "$GOOS" == "windows" || "$GOOS" == "linux" ]]; then
    pushd updater
    CGO_ENABLED=0 $GOCMD build -trimpath -ldflags="-s -w" -o "$DEST/RawlineUpdater$([[ "$GOOS" == "windows" ]] && echo ".exe")" .
    popd
fi

case "$GOOS" in
  windows)
    export CGO_ENABLED=0
    if ! $IS_LEGACY; then
      TAGS+=",with_purego,with_naive_outbound"
    fi
    ;;
  darwin)
    TAGS+=",with_naive_outbound"
    export CGO_ENABLED=1 CGO_LDFLAGS="-weak_framework UniformTypeIdentifiers"
    # cgo otherwise builds for the runner's SDK and hard-links every API newer than the app's floor
    if $IS_LEGACY; then
      export MACOSX_DEPLOYMENT_TARGET=10.15
    else
      export MACOSX_DEPLOYMENT_TARGET=14.4
    fi
    ;;
  linux)
    TAGS+=",with_naive_outbound"
    export CGO_ENABLED=1
    ;;
esac

cp LICENSE "$DEST/LICENSE"
cp res/font/FONTS-LICENSE.txt "$DEST/FONTS-LICENSE.txt"

#### qWDTT: portable userspace bridge (RAW/WG, no host WireGuard interface) ####
pushd qwdtt
CGO_ENABLED=0 $GOCMD build -trimpath -ldflags="-s -w" -o "$DEST/qwdtt$([[ "$GOOS" == "windows" ]] && echo ".exe")" .
cp LICENSE "$DEST/qwdtt-LICENSE"
popd

#### SSTP: the same userspace PPP/TLS/SOCKS client as RawlineMobile ####
pushd sstp
CGO_ENABLED=0 $GOCMD build -mod=readonly -trimpath -ldflags="-s -w" -o "$DEST/sstp-client$([[ "$GOOS" == "windows" ]] && echo ".exe")" .
cp LICENSE "$DEST/SSTP-LICENSE"
cp SOURCE "$DEST/SSTP-SOURCE"
tar -czf "$DEST/sstp-source.tar.gz" --exclude=target --exclude=.git --exclude=*.exe .
popd

#### Go: core ####
source script/build_openflux.sh
source script/build_olcrtc.sh
source script/build_dnstunnels.sh
source script/build_wdttplus.sh
source script/build_mrtt.sh
source script/build_freeturn.sh
pushd core
pushd gen
protoc -I . --go_out=. --go-grpc_out=. libcore.proto
popd
if [[ "$GOOS" == "windows" ]] && ! $IS_LEGACY; then
  # The lib module ships the DLL, so it is always the binding's generation.
  CRONET_LIB=github.com/sagernet/cronet-go/lib/windows_$GOARCH
  go mod download $CRONET_LIB
  install -m 644 "$(go list -m -f '{{.Dir}}' $CRONET_LIB)/libcronet.dll" $DEST/
fi
if [[ "$GOOS" == "darwin" ]]; then
  # cgo cannot detect a binding/lib ABI skew, so compare the headers the darwin lib was built against.
  CRONET_LIB=github.com/sagernet/cronet-go/lib/darwin_$GOARCH
  go mod download github.com/sagernet/cronet-go $CRONET_LIB
  CRONET_LIB_INCLUDE="$(go list -m -f '{{.Dir}}' $CRONET_LIB)/include"
  for header in "$(go list -m -f '{{.Dir}}' github.com/sagernet/cronet-go)"/include/*.h; do
    cmp -s "$header" "$CRONET_LIB_INCLUDE/${header##*/}" || { echo "cronet-go binding and $CRONET_LIB differ in ${header##*/}" >&2; exit 1; }
  done
fi
VERSION_SINGBOX=$(go list -m -f '{{.Version}}' github.com/sagernet/sing-box)
# sing-box's REALITY client keeps X25519MLKEM768, which REALITY servers since Xray 26.7 require.
# Not "export X=$(...)": that hides a failed patch (a download error) and the build goes on without it.
GOFLAGS="$(GOCMD="$GOCMD" python3 ../script/reality_overlay.py)"
export GOFLAGS
# The SSTP and FreeTurn helpers take UDP only from a loopback source port fixed before authentication, as on Android:
# the core's SOCKS client is built with the same patch (a copy of the pinned sing in .rawline/sing), or UDP ASSOCIATE
# is refused and DNS, QUIC and calls through those transports fail. It edits the -modfile copy the build reads.
GOCMD="$GOCMD" GOFLAGS= python3 ../script/patch_socks_udp.py . .rawline/go.mod
# multipathtcp=0: no Multipath TCP unless a profile asks for it.
# tlsdemote256ecc=0: later Go 1.27 releases move the default TLS key share from X25519 to P-384; keep the ClientHello unchanged.
# x509sslcertoverrideplatform=0: since Go 1.27 SSL_CERT_FILE and SSL_CERT_DIR would replace the Windows and macOS certificate store.
$GOCMD build -v -o "$DEST/RawlineCore$([[ "$GOOS" == "windows" ]] && echo ".exe")" -trimpath -ldflags "-w -s -X 'github.com/sagernet/sing-box/constant.Version=${VERSION_SINGBOX}' -X 'runtime.godebugDefault=multipathtcp=0,tlsdemote256ecc=0,x509sslcertoverrideplatform=0' -checklinkname=0" -tags "$TAGS"
popd
