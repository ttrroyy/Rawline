#!/usr/bin/env bash
# A program that imports a function Windows 7 does not have stops there with a system "entry point not found" box.
# Nothing in CI runs Windows 7, so the import table is what can be checked. Run with MSVC's tools on PATH.
set -euo pipefail
for program in "$@"; do
    test -f "$program"
    imports=$(dumpbin -nologo -imports "$program")
    grep -qi 'kernel32\.dll' <<< "$imports"
    if grep -iE 'bcryptprimitives|api-ms-win-|ProcessPrng|WaitOnAddress|WakeByAddress|GetSystemTimePreciseAsFileTime|GetHostNameW|GetTempPath2|SetThreadDescription|GetThreadDescription|CreateFile2|GetOverlappedResultEx|SetFileInformationByHandleEx2|GetCurrentThreadStackLimits|PrefetchVirtualMemory|GetProcessMitigationPolicy' <<< "$imports"; then
        echo "$program needs a newer Windows than 7" >&2
        exit 1
    fi
done
