#define TAG_TEST
#include "tray.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <vector>
#include <psapi.h>

namespace {
void check(bool ok, const char* message) {
    if (!ok) throw message;
}

template<class Predicate>
void until(Predicate done, const char* failure, DWORD timeout = 5000) {
    const auto end = GetTickCount64() + timeout;
    while (!done()) {
        check(GetTickCount64() < end, failure);
        Sleep(2);
    }
}

struct Tray {
    Handle process;
    HWND window = nullptr;
    DWORD pid = 0;

    LRESULT query(Probe op, LPARAM arg = 0) const {
        DWORD_PTR value = 0;
        check(SendMessageTimeoutW(window, probeMessage, op, arg, SMTO_ABORTIFHUNG, 2000, &value) != 0,
              "test tray unresponsive");
        return static_cast<LRESULT>(value);
    }

    void attach() {
        until([this] {
            window = FindWindowW(windowClass, nullptr);
            DWORD owner = 0;
            GetWindowThreadProcessId(window, &owner);
            return window && owner == pid && query(IsReady);
        }, "test tray did not initialize");
    }

    void start(const wchar_t* path, bool duplicate = false) {
        STARTUPINFOW startup{sizeof(startup)};
        PROCESS_INFORMATION info{};
        check(CreateProcessW(path, nullptr, nullptr, nullptr, FALSE, 0, nullptr, nullptr,
                             &startup, &info) != FALSE, "could not start tag_probe.exe");
        process.reset(info.hProcess);
        pid = info.dwProcessId;
        CloseHandle(info.hThread);
        if (!duplicate) attach();
    }

    void wait() {
        DWORD code = 1;
        check(WaitForSingleObject(process.get(), 5000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(process.get(), &code) && !code, "unclean tray exit");
        window = nullptr;
        process.reset();
    }

    void close() {
        query(Action, Exit);
        wait();
        Handle leftover(OpenMutexW(SYNCHRONIZE, FALSE, instanceName));
        check(!leftover, "single-instance handle leaked");
    }

    ~Tray() {
        if (!process || WaitForSingleObject(process.get(), 0) == WAIT_OBJECT_0) return;
        if (window) PostMessageW(window, WM_CLOSE, 0, 0);
        if (WaitForSingleObject(process.get(), 2000) == WAIT_TIMEOUT)
            TerminateProcess(process.get(), 2);
    }
};

void unitTests() {
    Schedule s;
    s.reset(100);
    check(s.seconds(100) == 60 && s.seconds(60099) == 1 && !s.ready(60099) && s.ready(60100), "deadline");
    s.locked = true;
    s.reset(60100);
    check(!s.ready(200000) && !s.due, "locked schedule");
    for (int held : {VK_SCROLL, VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN}) {
        check(!tap([=](int key) { return key == held; },
                   [](UINT, INPUT*) -> UINT { throw "held key was ignored"; }), "held key");
    }
    for (bool initial : {true, false}) {
        for (unsigned first = 0; first <= 4; ++first) {
            bool down = false, enabled = initial;
            unsigned calls = 0;
            bool ok = tap([](int) { return false; }, [&](UINT count, INPUT* data) {
                const auto n = calls++ == 0 ? first : 1u;
                check(n <= count && calls <= 4, "partial input loop");
                for (unsigned i = 0; i < n; ++i) {
                    check(data[i].type == INPUT_KEYBOARD && data[i].ki.wVk == VK_SCROLL &&
                          data[i].ki.dwFlags == (down ? KEYEVENTF_KEYUP : 0u), "input order");
                    down = !down;
                    if (down) enabled = !enabled;
                }
                return n;
            });
            check(ok == (first == 4) && !down && enabled == initial, "original toggle");
        }
    }
    unsigned calls = 0;
    check(!tap([](int) { return false; }, [&](UINT, INPUT*) { return ++calls == 1 ? 2u : 0u; }) &&
          calls == 2, "blocked recovery must terminate");
    puts("PASS deadline, held keys, blocked and partial input, both toggle states");
}

void integrationTests(const wchar_t* path) {
    Tray app;
    app.start(path);
    check(app.query(IsRunning) && !app.query(IsPaused) && !app.query(HasLast), "initial status");
    Tray other;
    other.start(path, true);
    other.wait();
    check(app.query(IsReady) != 0, "duplicate disturbed incumbent");
    app.query(Action, Toggle);
    check(!app.query(IsRunning) && !app.query(Remaining), "stop");
    app.query(Action, RunOnce);
    check(app.query(Batches) == 1 && app.query(HasLast) && !app.query(IsRunning), "manual run while stopped");

    auto session = [&](WPARAM code) { SendMessageW(app.window, WM_WTSSESSION_CHANGE, code, 0); };
    auto power = [&](WPARAM code) { SendMessageW(app.window, WM_POWERBROADCAST, code, 0); };
    power(PBT_APMSUSPEND);
    power(PBT_APMRESUMEAUTOMATIC);
    check(!app.query(IsRunning), "resume lost manual stop");
    app.query(Action, Toggle);
    session(WTS_SESSION_LOCK);
    power(PBT_APMSUSPEND);
    power(PBT_APMRESUMEAUTOMATIC);
    app.query(Action, RunOnce);
    check(app.query(IsPaused) && app.query(Batches) == 1, "wake while locked");
    session(WTS_SESSION_UNLOCK);
    check(!app.query(IsPaused) && app.query(Remaining) == 60, "resume did not reset deadline");
    session(WTS_REMOTE_DISCONNECT);
    check(app.query(IsPaused), "disconnect");
    session(WTS_REMOTE_CONNECT);
    check(!app.query(IsPaused), "reconnect");
    puts("PASS duplicate, manual stop, run once, lock, suspend, resume, reconnect");

    PostMessageW(app.window, probeMessage, OpenMenu, 0);
    until([&] { return app.query(MenuOpen) && app.query(NextDraws); }, "menu did not render");
    until([&] { return app.query(MenuTicks) && app.query(NextDraws) >= 2; }, "countdown did not repaint");
    app.query(CloseMenu);
    until([&] { return !app.query(MenuOpen); }, "menu did not close");
    auto ticks = app.query(MenuTicks);
    Sleep(1100);
    check(ticks == app.query(MenuTicks), "countdown active with menu closed");
    SendMessageW(app.window, RegisterWindowMessageW(L"TaskbarCreated"), 0, 0);
    check(app.query(ShellRestored) > 0, "taskbar recovery");
    puts("PASS live menu paint, countdown, closed menu idle, shell restore");

    app.query(FailRestart, 1);
    app.query(Action, Restart);
    until([&] { return !app.query(RestartPending); }, "failed restart hung");
    check(app.query(IsRunning) && app.query(HasLast), "failed replacement lost original");
    app.query(FailRestart, 0);
    app.query(Action, Restart);
    app.wait();
    other.window = FindWindowW(windowClass, nullptr);
    check(other.window && GetWindowThreadProcessId(other.window, &other.pid) && other.pid != app.pid,
          "no replacement");
    other.process.reset(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, other.pid));
    check(other.process != nullptr, "cannot observe replacement");
    other.attach();
    check(!other.query(HasLast) && other.query(IsRunning), "replacement was not fresh");
    other.query(Accelerate);
    until([&] { return other.query(Batches) >= 10; }, "timer failed");
    other.close();
    puts("PASS failed replacement, live restart, timer and clean exit");
}

struct Sample {
    double cpuMs, privateMiB, workingMiB;
    DWORD handles, gdi, user;
};

Sample sample(HANDLE process) {
    PROCESS_MEMORY_COUNTERS_EX memory{};
    FILETIME created{}, exited{}, kernel{}, user{};
    DWORD handles = 0;
    check(GetProcessMemoryInfo(process, reinterpret_cast<PROCESS_MEMORY_COUNTERS*>(&memory), sizeof(memory))
        && GetProcessTimes(process, &created, &exited, &kernel, &user)
        && GetProcessHandleCount(process, &handles), "process counters unavailable");
    auto ticks = [](FILETIME t) { return (static_cast<ULONGLONG>(t.dwHighDateTime) << 32) | t.dwLowDateTime; };
    auto gdi = GetGuiResources(process, GR_GDIOBJECTS);
    auto objects = GetGuiResources(process, GR_USEROBJECTS);
    check(gdi && objects, "no GUI objects measured");
    return {(ticks(kernel) + ticks(user)) / 10000.0, memory.PrivateUsage / 1048576.0,
            memory.WorkingSetSize / 1048576.0, handles, gdi, objects};
}

void measure(const wchar_t* path, Command mode, unsigned seconds) {
    Tray app;
    app.start(path);
    if (mode == Toggle) app.query(Action, Toggle);
    if (mode == RunOnce) app.query(Accelerate);
    Sleep(3000);
    auto first = sample(app.process.get()), peak = first, last = first;
    const auto start = GetTickCount64();
    const auto end = start + seconds * 1000ULL;
    for (auto now = start; now < end; now = GetTickCount64()) {
        Sleep(static_cast<DWORD>(std::min(5000ULL, end - now)));
        last = sample(app.process.get());
        peak.privateMiB = std::max(peak.privateMiB, last.privateMiB);
        peak.workingMiB = std::max(peak.workingMiB, last.workingMiB);
        peak.handles = std::max(peak.handles, last.handles);
        peak.gdi = std::max(peak.gdi, last.gdi);
        peak.user = std::max(peak.user, last.user);
    }
    const double elapsed = (GetTickCount64() - start) / 1000.0;
    auto batches = app.query(Batches);
    const char* name = mode == Toggle ? "stopped" : mode == RunOnce ? "stress" : "running";
    printf("%s %.2fs, %lld batches, CPU %.3f ms (%.5f%% of one core)\n", name, elapsed, batches,
           last.cpuMs - first.cpuMs, (last.cpuMs - first.cpuMs) / (elapsed * 10));
    printf("start/end/peak: private %.3f/%.3f/%.3f MiB, resident %.3f/%.3f/%.3f MiB, "
           "handles %lu/%lu/%lu, GDI %lu/%lu/%lu, USER %lu/%lu/%lu\n",
           first.privateMiB, last.privateMiB, peak.privateMiB, first.workingMiB, last.workingMiB,
           peak.workingMiB, first.handles, last.handles, peak.handles, first.gdi, last.gdi, peak.gdi,
           first.user, last.user, peak.user);
    fflush(stdout);
    check(!app.query(IsPaused) && !app.query(MenuTicks), "session or menu changed workload");
    if (mode == Toggle) check(!app.query(IsRunning) && batches == 0, "stopped timer fired");
    else if (mode == RunOnce) check(batches >= seconds * 10, "stress cadence");
    else check(batches >= seconds / 60 && batches <= (seconds + 4) / 60, "normal cadence");
    app.close();
}

void benchmark(const wchar_t* path, unsigned seconds) {
    std::vector<double> times;
    LARGE_INTEGER hz, start, end;
    QueryPerformanceFrequency(&hz);
    for (int i = 0; i < 100; ++i) {
        Tray app;
        QueryPerformanceCounter(&start);
        app.start(path);
        QueryPerformanceCounter(&end);
        times.push_back(1000.0 * (end.QuadPart - start.QuadPart) / hz.QuadPart);
        app.close();
    }
    std::sort(times.begin(), times.end());
    printf("100 launches: min %.2f, median %.2f, p95 %.2f, max %.2f ms\n",
           times.front(), (times[49] + times[50]) / 2, times[94], times.back());
    fflush(stdout);
    measure(path, Status, seconds);
    measure(path, Toggle, 75);
    measure(path, RunOnce, 180);
}
} // namespace

int wmain(int argc, wchar_t** argv) {
    try {
        if (argc == 2 && std::wstring_view(argv[1]) == L"--unit") {
            unitTests();
            return 0;
        }
        check(argc == 2 || argc == 3, "usage: tag_tests tag_probe.exe [running-seconds]");
        check(std::filesystem::path(argv[1]).filename() == L"tag_probe.exe", "use the isolated probe");
        check(!FindWindowW(windowClass, nullptr), "test process already running");
        if (argc == 3) {
            auto seconds = wcstoul(argv[2], nullptr, 10);
            check(seconds >= 65 && seconds <= 604800, "duration must be 65 to 604800 seconds");
            benchmark(argv[1], seconds);
        } else {
            integrationTests(argv[1]);
        }
        return 0;
    } catch (const char* error) {
        fprintf(stderr, "FAIL: %s (Windows error %lu)\n", error, GetLastError());
        return 1;
    }
}
