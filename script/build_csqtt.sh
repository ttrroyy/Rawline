#!/usr/bin/env bash
set -euo pipefail

revision=2066156119a5afe7d63e104aefdc8e0849999d03
python3 script/fetch_pinned_source.py https://github.com/ttrroyy/MRTT.git "$revision" csqtt-source
python3 script/prepare_csqtt.py csqtt-source
# CSQTT 2.1.9, the original device-bound protocol, for profiles that pick it.
compat_revision=446293aa2e873ac5323ef6fd2316d9b81d966c11
python3 script/fetch_pinned_source.py https://github.com/ttrroyy/MRTT.git "$compat_revision" csqtt-compat-source
python3 script/prepare_csqtt_compat.py csqtt-compat-source
community_revision=cdea5ccda317a5c2398b89b135cd47719ecca81d
python3 script/fetch_pinned_source.py https://github.com/Afteroid/csqttr.git "$community_revision" csqttr-source
python3 script/prepare_csqtt.py csqttr-source
# csqttr 3.0.0 speaks another handshake than 2.5.3, so each has a client of its own.
csqttr3_revision=8cc217a2c486c5bd69ae845be1d8f9f33e332c26
python3 script/fetch_pinned_source.py https://github.com/Afteroid/csqttr.git "$csqttr3_revision" csqttr3-source
python3 script/prepare_csqttr3.py csqttr3-source
# Sanity: CSQTT 2.6 by SanityProtocol (swg-panel): its server answers only DTLS sessions whose keys are bound to the password.
sanity_revision=2f2b8554effc9ca076aa5fa37bea84dcd21f5f7d
python3 script/fetch_pinned_source.py https://github.com/SanityProtocol/csqtt.git "$sanity_revision" csqtt26-source
python3 script/prepare_csqtt.py csqtt26-source
rustup toolchain install 1.97.1 --profile minimal

case "$RUNNER_OS:$ARCH" in
    Windows:x64) target=x86_64-pc-windows-msvc ;;
    Windows:arm64) target=aarch64-pc-windows-msvc ;;
    Windows:x86) target=i686-pc-windows-msvc ;;
    macOS:x86_64) target=x86_64-apple-darwin ;;
    macOS:arm64) target=aarch64-apple-darwin ;;
    Linux:x86_64) target=x86_64-unknown-linux-gnu ;;
    Linux:aarch64) target=aarch64-unknown-linux-gnu ;;
    *) echo 'Unsupported CSQTT build target' >&2; exit 1 ;;
esac
source script/rust_target.sh
if [ "$RUNNER_OS" = Windows ]; then
    # Git Bash prepends its own link.exe; Rust must use the MSVC linker.
    msvc_bin="$(cygpath -u "$VCToolsInstallDir")/bin/Host${VSCMD_ARG_HOST_ARCH}/${VSCMD_ARG_TGT_ARCH}"
    test -f "$msvc_bin/link.exe"
    export PATH="$msvc_bin:$PATH"
    # The C runtime goes inside: a PC may have no Visual C++ package (script/check_static_crt.sh).
    export RUSTFLAGS='-C target-feature=+crt-static'
fi
if [ "$RUNNER_OS" = macOS ]; then export MACOSX_DEPLOYMENT_TARGET=10.15; fi
cargo +1.97.1 build $build_std --release --locked --target "$target" --manifest-path csqtt-source/rust-client/Cargo.toml
cargo +1.97.1 build $build_std --release --locked --target "$target" --manifest-path csqtt-compat-source/rust-client/Cargo.toml
cargo +1.97.1 build $build_std --release --locked --target "$target" --manifest-path csqttr-source/rust-client/Cargo.toml
cargo +1.97.1 build $build_std --release --locked --target "$target" --manifest-path csqttr3-source/rust-client/Cargo.toml
cargo +1.97.1 build $build_std --release --locked --target "$target" --manifest-path csqtt26-source/rust-client/Cargo.toml
mkdir -p csqtt-artifact
extension=''
if [ "$RUNNER_OS" = Windows ]; then extension=.exe; fi
cp "csqtt-source/rust-client/target/$target/release/client$extension" "csqtt-artifact/csqtt-transport$extension"
cp csqtt-source/LICENSE csqtt-artifact/CSQTT-LICENSE
printf '%s\n' 'Original source: https://github.com/ttrroyy/MRTT (legacy-2.5.0)' "Revision: $revision" 'Desktop changes: script/prepare_csqtt.py in Rawline' > csqtt-artifact/CSQTT-SOURCE
tar -czf csqtt-artifact/csqtt-source.tar.gz --exclude=target --exclude=.git -C csqtt-source rust-client shared LICENSE
cp "csqtt-compat-source/rust-client/target/$target/release/client$extension" "csqtt-artifact/csqtt-compat$extension"
cp csqtt-compat-source/LICENSE csqtt-artifact/CSQTT-Compat-LICENSE
printf '%s
' 'Original source: https://github.com/ttrroyy/MRTT (legacy-2.1.9)' "Revision: $compat_revision" 'Desktop changes: script/prepare_csqtt_compat.py in Rawline' > csqtt-artifact/CSQTT-Compat-SOURCE
tar -czf csqtt-artifact/csqtt-compat-source.tar.gz --exclude=target --exclude=.git -C csqtt-compat-source rust-client shared LICENSE

cp "csqttr-source/rust-client/target/$target/release/client$extension" "csqtt-artifact/csqttr-transport$extension"
cp csqttr-source/LICENSE csqtt-artifact/CSQTTR-LICENSE
printf '%s\n' 'Original source: https://github.com/Afteroid/csqttr' "Revision: $community_revision" 'Desktop changes: script/prepare_csqtt.py' > csqtt-artifact/CSQTTR-SOURCE
tar -czf csqtt-artifact/csqttr-source.tar.gz --exclude=target --exclude=.git -C csqttr-source rust-client shared LICENSE

cp "csqttr3-source/rust-client/target/$target/release/client$extension" "csqtt-artifact/csqttr3-transport$extension"
# The release carries no licence file; its sources name the licence of 2.5.3.
cp csqttr-source/LICENSE csqtt-artifact/CSQTTR3-LICENSE
printf '%s\n' 'Original source: https://github.com/Afteroid/csqttr (3.0.0)' "Revision: $csqttr3_revision" 'Desktop changes: script/prepare_csqttr3.py' > csqtt-artifact/CSQTTR3-SOURCE
tar -czf csqtt-artifact/csqttr3-source.tar.gz --exclude=target --exclude=.git -C csqttr3-source rust-client

cp "csqtt26-source/rust-client/target/$target/release/client$extension" "csqtt-artifact/csqtt26-transport$extension"
if [ "$RUNNER_OS" = Windows ]; then
    bash script/check_static_crt.sh csqtt-artifact/{csqtt-transport,csqtt-compat,csqttr-transport,csqttr3-transport,csqtt26-transport}.exe
    if [ "${RAWLINE_WIN7:-}" = 1 ]; then bash script/check_win7_imports.sh csqtt-artifact/{csqtt-transport,csqtt-compat,csqttr-transport,csqttr3-transport,csqtt26-transport}.exe; fi
fi
cat csqtt26-source/LICENSE csqtt26-source/NOTICE > csqtt-artifact/CSQTT26-LICENSE
printf '%s\n' 'Original source: https://github.com/SanityProtocol/csqtt (2.6.1)' "Revision: $sanity_revision" 'Desktop changes: script/prepare_csqtt.py' > csqtt-artifact/CSQTT26-SOURCE
tar -czf csqtt-artifact/csqtt26-source.tar.gz --exclude=target --exclude=.git -C csqtt26-source rust-client shared LICENSE NOTICE
