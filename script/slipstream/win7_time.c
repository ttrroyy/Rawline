/* GetSystemTimePreciseAsFileTime for Windows 7, which lacks it: picoquic paces and measures round trips by this clock,
 * and GetSystemTimeAsFileTime alone moves in steps of up to 15.6 ms. The step-free performance counter runs on from the
 * system time of the first call. build_slipstream.sh renames the calls to this function in the Windows 7 package. */
#include <windows.h>

static volatile LONG64 offset;

void rawline_precise_file_time(FILETIME *out) {
    LARGE_INTEGER count, frequency;
    ULARGE_INTEGER value;
    LONG64 ticks, known;
    QueryPerformanceFrequency(&frequency);
    QueryPerformanceCounter(&count);
    ticks = count.QuadPart / frequency.QuadPart * 10000000 + count.QuadPart % frequency.QuadPart * 10000000 / frequency.QuadPart;
    known = InterlockedCompareExchange64(&offset, 0, 0);
    if (known == 0) {
        FILETIME now;
        GetSystemTimeAsFileTime(&now);
        value.LowPart = now.dwLowDateTime;
        value.HighPart = now.dwHighDateTime;
        known = (LONG64) value.QuadPart - ticks;
        {
            const LONG64 first = InterlockedCompareExchange64(&offset, known, 0);
            if (first != 0) known = first;
        }
    }
    value.QuadPart = (ULONG64) (ticks + known);
    out->dwLowDateTime = value.LowPart;
    out->dwHighDateTime = value.HighPart;
}
