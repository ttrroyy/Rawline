#!/usr/bin/env bash
# Rawline's Windows package has no Visual C++ runtime, and a PC may not have it either: a bundled
# program that needs VCRUNTIME140.dll does not start there. Run with MSVC's tools on PATH.
set -euo pipefail
for program in "$@"; do
    test -f "$program"
    imports=$(dumpbin -nologo -dependents "$program")
    grep -qi 'kernel32\.dll' <<< "$imports"
    if grep -iE '(vcruntime|msvcp|ucrtbase|api-ms-win-crt)' <<< "$imports"; then
        echo "$program needs the Visual C++ runtime" >&2
        exit 1
    fi
done
