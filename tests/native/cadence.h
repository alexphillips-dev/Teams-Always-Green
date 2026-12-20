#pragma once
#include <windows.h>

// Test-only summary. Each actual run starts the next interval. A late
// delivery therefore shifts the next expected time, but a whole missing
// interval must still fail the trial.
struct Cadence {
    ULONGLONG next = 0, interval = 0;
    ULONGLONG drift = 0, maxDelay = 0, missed = 0;
    unsigned delivered = 0;
    bool interrupted = false, early = false;

    void record(ULONGLONG now) {
        if (!interval) return;
        if (now < next) {
            early = true;
            return;
        }
        const auto delay = now - next;
        if (delay > maxDelay) maxDelay = delay;
        drift += delay;
        missed += delay / interval;
        ++delivered;
        next = now + interval;
    }

    bool finish(ULONGLONG now, unsigned batches) {
        if (!interval) return false;
        // Allow a final WM_TIMER up to one second to dispatch at the boundary.
        if (now > next && now - next > 1000) missed += 1 + (now - next - 1001) / interval;
        interval = 0;
        return !early && !interrupted && !missed && delivered && delivered == batches;
    }
};
