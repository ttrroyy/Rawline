# Sourced by the Rust transport scripts once $target is set: installs its standard library. For the Windows 7 package
# (RAWLINE_WIN7=1) that library is built from source for Rust's own win7 target: the ready-made one takes randomness and
# locks from Windows 10 only. The C code (aws-lc) picks its Windows 7 random source by _WIN32_WINNT.
build_std=''
if [ "${RAWLINE_WIN7:-}" = 1 ]; then
    target="${target/-pc-windows-/-win7-windows-}"
    rustup component add rust-src --toolchain 1.97.1
    export RUSTC_BOOTSTRAP=1
    export CFLAGS='-D_WIN32_WINNT=0x0601 -DWINVER=0x0601' CXXFLAGS='-D_WIN32_WINNT=0x0601 -DWINVER=0x0601'
    build_std='-Zbuild-std=std,panic_abort'
else
    rustup target add --toolchain 1.97.1 "$target"
fi
