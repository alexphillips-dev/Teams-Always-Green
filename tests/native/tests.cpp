#define TAG_TEST
#include "tray.h"
#include "cadence.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <vector>
#include <psapi.h>
#include <shellapi.h>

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

    void restart(bool expectedRunning, RestartFault fault = RestartFault::none) {
        query(FailRestart, static_cast<LPARAM>(fault));
        query(Action, Restart);
        if (fault == RestartFault::delayed)
            check(query(TrayVisible) && query(RestartPending), "original tray lost during preparation");
        finishRestart(expectedRunning);
    }

    HWND replacementWindow() const {
        HWND next = nullptr;
        until([&] {
            next = FindWindowW(windowClass, nullptr);
            if (next == window) next = FindWindowExW(nullptr, window, windowClass, nullptr);
            return next != nullptr;
        }, "replacement window missing");
        return next;
    }

    void attachReplacement() {
        wait();
        const auto previous = pid;
        window = FindWindowW(windowClass, nullptr);
        check(window && GetWindowThreadProcessId(window, &pid) && pid != previous, "no replacement");
        process.reset(OpenProcess(SYNCHRONIZE | PROCESS_QUERY_INFORMATION, FALSE, pid));
        check(process != nullptr, "cannot observe replacement");
        attach();
    }

    void finishRestart(bool expectedRunning) {
        attachReplacement();
        check(!query(HasLast) && query(TrayVisible) && (query(IsRunning) != 0) == expectedRunning,
              "replacement lost state or tray");
        check(query(Remaining) == (expectedRunning ? 60 : 0), "replacement schedule");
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

void cadenceTests() {
    constexpr ULONGLONG period = 60'000, end = 72ULL * 3600 * 1000 + 3000;
    Cadence slow{period, period};
    for (auto now = period + 1; now <= end; now += period + 1) slow.record(now);
    check(slow.finish(end, 4319) && slow.maxDelay == 1 && slow.drift == 4319 && !slow.missed,
          "72 hours of 1 ms jitter rejected");
    Cadence skipped{period, period};
    skipped.record(period);
    skipped.record(3 * period);
    check(!skipped.finish(3 * period, 2) && skipped.missed == 1 && skipped.maxDelay == period,
          "missed interval accepted");
    Cadence single{period, period};
    single.record(period);
    auto late = single, early = single, paused = single;
    check(single.finish(2 * period + 500, 1), "final dispatch grace");
    check(!late.finish(2 * period + 5000, 1) && late.missed == 1, "missing final run accepted");
    early.record(period + 1);
    check(!early.finish(period + 2, 2), "early batch accepted");
    paused.interrupted = true;
    check(!paused.finish(period + 100, 1), "interrupted trial accepted");
    puts("PASS simulated 72-hour drift, skipped, overdue, early and interrupted deliveries");
}

void unitTests() {
    cadenceTests();
    MenuClickHistory clicks;
    auto accept = [&](DWORD when, LONG x = 50, LONG y = 50) {
        return clicks.accept(Toggle, WM_LBUTTONUP, when, {x, y}, 500, 6, 6);
    };
    check(accept(100) && !accept(200, 51) && accept(250), "double-click pair");
    check(accept(751) && accept(800, 60) && accept(850, 60, 60), "separate click boundaries");
    check(accept(0xfffffff0u) && !accept(25), "double click at tick wrap");
    Schedule s;
    s.reset(100);
    check(s.seconds(100) == 60 && s.seconds(60099) == 1 && !s.ready(60099) && s.ready(60100), "deadline");
    check(s.remainingMs(1000) == 59100 && s.remainingMs(1033) == 59067 &&
          s.seconds(1000) == s.seconds(1033), "subsecond progress");
    s.locked = true;
    s.reset(23123);
    s.sleeping = true;
    s.reset(50000);
    check(s.remainingMs(100000) == 36977 && !s.due && s.showingPause(), "overlapping pause moved bar");
    s.locked = s.sleeping = false;
    s.reset(100000);
    check(s.remainingMs(100000) == 60000, "resume must start fresh");
    s.locked = true;
    s.reset(160000);
    check(shellRetryMs(1) == 1000 && shellRetryMs(5) > shellRetryMs(1) &&
          shellRetryMs(13) == 30000 && shellRetryMs(1000) == 30000, "shell backoff");
    check(!s.ready(200000) && !s.due, "locked schedule");
    for (int held : {VK_SCROLL, VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN}) {
        check(tap([=](int key) { return key == held; },
                  [](UINT, INPUT*) -> UINT { throw "held key was ignored"; }) == TapResult::skipped, "held key");
    }
    // Enumerate the possible accepted prefixes for each attempted submission.
    for (bool initial : {false, true}) {
        for (UINT first = 0; first <= 4; ++first) {
            for (UINT blockAt = 1; blockAt <= 5; ++blockAt) {
                bool down = false, enabled = initial;
                UINT calls = 0, sent = 0;
                auto result = tap([](int) { return false; }, [&](UINT count, INPUT* data) {
                    check(++calls <= 6, "unbounded recovery");
                    const UINT n = calls == 1 ? first : (sent >= blockAt ? 0u : 1u);
                    check(n <= count, "invalid suffix");
                    for (UINT i = 0; i < n; ++i) {
                        check(data[i].type == INPUT_KEYBOARD && data[i].ki.wVk == VK_SCROLL &&
                              data[i].ki.dwFlags == (down ? KEYEVENTF_KEYUP : 0u), "input order");
                        down = !down;
                        if (down) enabled = !enabled;
                    }
                    sent += n;
                    return n;
                });
                if (sent == 4) {
                    check(result == (first == 4 ? TapResult::complete : TapResult::recovered),
                          "full sequence not reported");
                    check(!down && enabled == initial, "toggle changed after complete recovery");
                } else {
                    check(result == (sent ? TapResult::interrupted : TapResult::skipped),
                          "incorrect incomplete result");
                    if (down) check(calls >= 4, "missing final release attempt");
                }
            }
        }
    }
    for (UINT prefix = 1; prefix <= 3; ++prefix) {
        unsigned calls = 0;
        auto result = tap([](int) { return false; }, [&](UINT count, INPUT*) {
            if (++calls == 1) return prefix;
            return calls == 2 ? 0u : count;
        });
        check(result == TapResult::recovered && calls == 3, "transient rejection");
        if (prefix == 2) continue;
        calls = 0;
        result = tap([](int) { return false; }, [&](UINT count, INPUT* events) {
            if (++calls == 1) return prefix;
            if (calls < 4) return 0u;
            check(count == 1 && events->ki.dwFlags == KEYEVENTF_KEYUP, "release only");
            return 1u;
        });
        check(calls == 4 && result == (prefix == 3 ? TapResult::recovered : TapResult::interrupted),
              "final release result");
    }
    puts("PASS deadlines, held keys, all interrupted prefixes, temporary denial, final key-up");
}

HWND findPopup(HWND owner) {
    HWND popup = nullptr;
    EnumThreadWindows(GetWindowThreadProcessId(owner, nullptr), [](HWND w, LPARAM parameter) -> BOOL {
        wchar_t name[32]{};
        GetClassNameW(w, name, ARRAYSIZE(name));
        if (wcscmp(name, L"#32768") != 0) return TRUE;
        *reinterpret_cast<HWND*>(parameter) = w;
        return FALSE;
    }, reinterpret_cast<LPARAM>(&popup));
    return popup;
}

auto accessibleMenu(HWND owner) {
    auto popup = findPopup(owner);
    if (!popup) throw "missing popup";
    IAccessible* menu = nullptr;
    check(SUCCEEDED(AccessibleObjectFromWindow(popup, static_cast<DWORD>(OBJID_CLIENT), IID_PPV_ARGS(&menu))) && menu,
          "no accessible menu");
    return std::unique_ptr<IAccessible, decltype([](IAccessible* p) { p->Release(); })>(menu);
}

bool disabled(HWND owner, long index) {
    VARIANT id{}, state{};
    id.vt = VT_I4;
    id.lVal = index;
    check(SUCCEEDED(accessibleMenu(owner)->get_accState(id, &state)) && state.vt == VT_I4,
          "no accessible menu state");
    return (state.lVal & STATE_SYSTEM_UNAVAILABLE) != 0;
}

std::wstring accessibleName(HWND owner, long index) {
    VARIANT id{};
    id.vt = VT_I4;
    id.lVal = index;
    BSTR value = nullptr;
    const auto result = accessibleMenu(owner)->get_accName(id, &value);
    std::wstring text(value ? value : L"");
    SysFreeString(value);
    if (FAILED(result) || text.empty()) {
        fprintf(stderr, "item %ld, HRESULT 0x%08lx\n", index, static_cast<unsigned long>(result));
        throw "blank accessible name";
    }
    return text;
}

void openMenu(const Tray& app) {
    const auto draws = app.query(NextDraws);
    PostMessageW(app.window, probeMessage, OpenMenu, 0);
    until([&] { return app.query(MenuOpen) && app.query(NextDraws) > draws; }, "menu did not render");
    check(app.query(MenuFonts) != 0, "missing menu fonts");
}
void closeMenu(const Tray& app) {
    app.query(CloseMenu);
    until([&] { return !app.query(MenuOpen); }, "menu did not close");
    check(!app.query(MenuFonts) && !app.query(CountdownActive), "closed menu kept fonts or timer");
}

void displayTests(const Tray& app) {
    LONG previous = 0;
    for (unsigned dpi : {96u, 120u, 144u, 168u, 192u}) {
        app.query(TestDpi, dpi);
        openMenu(app);
        RECT r{};
        check(GetWindowRect(findPopup(app.window), &r) && r.bottom - r.top > previous,
              "menu height did not scale with DPI");
        previous = r.bottom - r.top;
        closeMenu(app);
    }
    app.query(TestDpi, 0);
    std::vector<RECT> screens;
    EnumDisplayMonitors(nullptr, nullptr, [](HMONITOR, HDC, LPRECT rect, LPARAM output) -> BOOL {
        reinterpret_cast<std::vector<RECT>*>(output)->push_back(*rect);
        return TRUE;
    }, reinterpret_cast<LPARAM>(&screens));
    check(!screens.empty(), "no desktop monitor");
    for (auto screen : screens) {
        for (auto x : {screen.left + 2, screen.right - 2}) {
            for (auto y : {screen.top + 2, screen.bottom - 2}) {
                const auto draws = app.query(NextDraws);
                PostMessageW(app.window, probeMessage, OpenAtPoint, MAKELPARAM(x, y));
                until([&] { return app.query(NextDraws) > draws; }, "corner menu did not open");
                RECT r{};
                check(GetWindowRect(findPopup(app.window), &r) && r.left >= screen.left &&
                      r.top >= screen.top && r.right <= screen.right && r.bottom <= screen.bottom,
                      "menu crossed monitor bounds");
                closeMenu(app);
            }
        }
    }
    printf("PASS 100-200%% simulated DPI and four corners on %zu monitor(s)\n", screens.size());
}

void inlineMenuTests(const Tray& app) {
    openMenu(app);
    const HWND popup = findPopup(app.window);
    auto click = [&](Command id, Probe button = MenuClick) {
        VARIANT child{};
        child.vt = VT_I4;
        child.lVal = id;
        long x{}, y{}, width{}, height{};
        check(SUCCEEDED(accessibleMenu(app.window)->accLocation(&x, &y, &width, &height, child)),
              "missing command bounds");
        check(app.query(button, MAKELPARAM(x + width/2, y + height/2)), "click dismissed popup");
        check(app.query(MenuOpen) && findPopup(app.window) == popup, "popup was replaced");
    };
    click(Toggle);
    check(!app.query(IsRunning) && !app.query(CountdownActive) &&
          accessibleName(app.window, Toggle) == L"Start", "inline stop");
    click(Toggle);
    check(!app.query(IsRunning), "double click undid Stop");
    const auto batches = app.query(Batches);
    click(RunOnce);
    click(RunOnce);
    check(app.query(Batches) == batches + 1 && !app.query(IsRunning), "inline manual run");
    click(Toggle);
    check(app.query(IsRunning) && app.query(CountdownActive) &&
          accessibleName(app.window, Toggle) == L"Stop", "inline start");
    click(Toggle, MenuRightClick);
    check(!app.query(IsRunning), "right-click Stop");
    click(Toggle, MenuRightClick);
    check(!app.query(IsRunning), "double right click undid Stop");
    click(Toggle, MenuRightClick);
    check(app.query(IsRunning), "right-click Start");
    closeMenu(app);

    openMenu(app);
    for (unsigned i = 0; i < Toggle; ++i) PostMessageW(app.window, WM_KEYDOWN, VK_DOWN, 1);
    PostMessageW(app.window, WM_KEYDOWN, VK_RETURN, 1);
    until([&] { return !app.query(IsRunning); }, "keyboard stop");
    check(app.query(MenuOpen), "Enter dismissed the popup");
    PostMessageW(app.window, WM_KEYDOWN, VK_SPACE, 1);
    until([&] { return app.query(IsRunning); }, "keyboard start");
    check(app.query(MenuOpen), "Space dismissed the popup");
    PostMessageW(app.window, WM_KEYDOWN, VK_ESCAPE, 1);
    until([&] { return !app.query(MenuOpen); }, "Escape after inline actions");
    // Let the native menu process Enter without the filter, then check the
    // returned command is applied once and the menu is immediately restored.
    app.query(NativeMenuOnce);
    openMenu(app);
    const auto before = app.query(NextDraws);
    for (unsigned i = 0; i < Toggle; ++i) PostMessageW(app.window, WM_KEYDOWN, VK_DOWN, 1);
    PostMessageW(app.window, WM_KEYDOWN, VK_RETURN, 1);
    until([&] { return !app.query(IsRunning) && app.query(MenuOpen) &&
                       app.query(NextDraws) > before; }, "native Stop dismissed the menu");
    check(accessibleName(app.window, Toggle) == L"Start", "stale label after native Stop");
    closeMenu(app);
    app.query(Action, Toggle);
    puts("PASS left and right clicks, manual run, Enter, Space, Escape and native command fallback");
}

void menuTests(const Tray& app) {
    openMenu(app);
    check(accessibleName(app.window, Status) == L"Status: Running" &&
          accessibleName(app.window, Last).starts_with(L"Last run: ") &&
          accessibleName(app.window, Toggle) == L"Stop" &&
          accessibleName(app.window, RunOnce) == L"Run Once Now" &&
          accessibleName(app.window, Restart) == L"Restart" &&
          accessibleName(app.window, Exit) == L"Exit", "wrong accessible names");
    const auto next = accessibleName(app.window, Next);
    const auto draws = app.query(LastDraws);
    until([&] { return app.query(MenuTicks) && accessibleName(app.window, Next) != next; },
          "countdown did not repaint");
    if (app.query(AnimatedMenu))
        until([&] { return app.query(LastDraws) >= draws + 3; }, "no subsecond progress frames", 1500);
    check(next.starts_with(L"Next run: ") && accessibleName(app.window, Next) != next,
          "accessible countdown stale");
    PostMessageW(app.window, WM_KEYDOWN, VK_ESCAPE, 1);
    until([&] { return !app.query(MenuOpen); }, "Escape did not dismiss the menu");
    check(app.query(IsRunning) && !app.query(CountdownActive), "Escape changed state or left timer active");
    auto ticks = app.query(MenuTicks);
    Sleep(1100);
    check(ticks == app.query(MenuTicks), "countdown active with menu closed");
    const auto due = app.query(Deadline);
    app.query(FailCountdown, 1);
    openMenu(app);
    check(!app.query(CountdownActive) && accessibleName(app.window, Next) == L"Next run: scheduled" &&
          app.query(Deadline) == due, "failed countdown lied or changed the schedule");
    closeMenu(app);
    app.query(FailCountdown, 0);
    openMenu(app);
    check(app.query(CountdownActive) && app.query(Deadline) == due, "countdown did not recover");
    app.query(FailCountdown, 1);
    SendMessageW(app.window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0);
    check(!app.query(CountdownActive), "countdown active during lock");
    SendMessageW(app.window, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK, 0);
    check(!app.query(CountdownActive) && accessibleName(app.window, Next) == L"Next run: scheduled" &&
          app.query(Remaining) == 60, "countdown failure during unlock");
    closeMenu(app);
    app.query(FailCountdown, 0);
    puts("PASS countdown failure at open and unlock, recovery and unchanged deadline");
    openMenu(app);
    SendMessageW(app.window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0);
    auto frozen = app.query(BarMilliseconds);
    check(frozen > 0 && frozen < 60000 && !app.query(CountdownActive) &&
          accessibleName(app.window, Status) == L"Status: Paused", "pause did not freeze open menu");
    closeMenu(app);
    Sleep(120);
    openMenu(app);
    check(frozen == app.query(BarMilliseconds), "bar moved while paused");
    SendMessageW(app.window, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK, 0);
    check(app.query(CountdownActive) && app.query(Remaining) == 60 &&
          accessibleName(app.window, Status) == L"Status: Running", "menu failed to resume");
    closeMenu(app);
    openMenu(app);
    if (app.query(AnimatedMenu)) {
        app.query(FailFrame, 1);
        until([&] { return !app.query(AnimatedMenu); }, "failed renderer remained active");
        const auto fallbackTicks = app.query(MenuTicks);
        Sleep(1200);
        const auto elapsedTicks = app.query(MenuTicks) - fallbackTicks;
        check(elapsedTicks >= 1 && elapsedTicks <= 2, "fallback refresh rate");
        SendMessageW(app.window, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, 0);
        check(accessibleName(app.window, Status) == L"Status: Paused" && !app.query(CountdownActive),
              "fallback pause state");
        SendMessageW(app.window, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK, 0);
        app.query(FailFrame, 0);
        closeMenu(app);
        openMenu(app);
        check(app.query(AnimatedMenu), "graphics did not recover on reopen");
        puts("PASS failed frame, slow fallback, pause and graphics recovery");
    }
    closeMenu(app);
    app.query(ForceContrast, 1);
    openMenu(app);
    check(!app.query(AnimatedMenu) && accessibleName(app.window, Toggle) == L"Stop", "contrast fallback");
    closeMenu(app);
    app.query(ForceContrast, 0);
    app.query(Action, Toggle);
    openMenu(app);
    check(accessibleName(app.window, Status) == L"Status: Stopped" &&
          accessibleName(app.window, Next) == L"Next run: stopped" &&
          accessibleName(app.window, Toggle) == L"Start", "stopped labels");
    closeMenu(app);
    app.query(Action, Toggle);
    auto resources = [&] {
        return GetGuiResources(app.process.get(), GR_GDIOBJECTS) + GetGuiResources(app.process.get(), GR_USEROBJECTS);
    };
    const auto before = resources();
    for (unsigned i = 0; i < 40; ++i) {
        openMenu(app);
        closeMenu(app);
    }
    check(before && resources() <= before + 4, "menu object growth");
    SendMessageW(app.window, WM_TIMER, graphicsTimer, 0);
    check(!app.query(AnimatedMenu), "idle graphics cache was retained");
    displayTests(app);
    inlineMenuTests(app);
    puts("PASS MSAA names, countdown, stopped labels and font cleanup over 40 menu cycles");
}

void restartWithMenu(Tray& app) {
    app.query(FailRestart, static_cast<LPARAM>(RestartFault::delayed));
    app.query(Action, Restart);
    openMenu(app);
    check(disabled(app.window, Restart), "Restart enabled while pending");
    const HWND prepared = app.replacementWindow();
    DWORD_PTR response = 0;
    check(SendMessageTimeoutW(prepared, WM_NULL, 0, 0, SMTO_BLOCK, 1000, &response) != 0,
          "replacement unresponsive while menu open");
    check(SendMessageTimeoutW(prepared, probeMessage, IsReady, 0, SMTO_BLOCK, 1000, &response) &&
          !response && app.query(RestartPending) && app.query(TrayVisible),
          "child took over before the popup closed");
    closeMenu(app);
    app.finishRestart(true);
    puts("PASS responsive replacement during open menu, handoff after close");
}

void restartDuringShellLoss(Tray& app, bool delayed) {
    app.query(HoldCommit, 1);
    app.query(Action, Restart);
    until([&] { return app.query(RestartStage); }, "tray transfer did not start");
    Tray next;
    next.window = app.replacementWindow();
    until([&] { return next.query(TrayVisible); }, "replacement never registered");
    check(!next.query(IsReady), "replacement committed too soon");

    // Remove only the probe's icon. Check Explorer directly so a stale
    // internal flag cannot make this test pass.
    NOTIFYICONDATAW icon{sizeof(icon)};
    icon.hWnd = next.window;
    icon.uID = 1;
    check(Shell_NotifyIconW(NIM_DELETE, &icon) && !Shell_NotifyIconW(NIM_MODIFY, &icon),
          "could not simulate lost tray registration");
    const auto created = RegisterWindowMessageW(L"TaskbarCreated");
    SendMessageW(next.window, created, 0, 0);
    SendMessageW(app.window, created, 0, 0);
    check(!next.query(TrayVisible) && !app.query(TrayVisible), "lost icon still marked visible");
    if (delayed) next.query(ShellFailures, 1);
    app.query(HoldCommit, 0);
    app.attachReplacement();
    check(app.window == icon.hWnd, "wrong tray owner");
    if (delayed) {
        app.query(Action, RunOnce);
        SendMessageW(app.window, WM_TIMER, scheduleTimer, 0);
        check(!app.query(TrayVisible) && !app.query(Deadline) && !app.query(Batches),
              "unconfirmed replacement scheduled input");
        app.query(RetryShell);
    }
    check(app.query(TrayVisible) && Shell_NotifyIconW(NIM_MODIFY, &icon) &&
          app.query(Remaining) == 60 && !app.query(Batches), "replacement tray recovery failed");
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
    auto duplicateNotifications = [&] {
        const auto due = app.query(Deadline);
        Sleep(50); // Separate successive GetTickCount64 readings.
        session(WTS_SESSION_UNLOCK);
        session(WTS_CONSOLE_CONNECT);
        session(WTS_REMOTE_CONNECT);
        power(PBT_APMRESUMEAUTOMATIC);
        power(PBT_APMRESUMESUSPEND);
        check(due && app.query(Deadline) == due, "duplicate notification moved deadline");
    };
    duplicateNotifications();
    const auto beforeSleep = app.query(Deadline);
    power(PBT_APMSUSPEND);
    check(app.query(IsPaused) && !app.query(Deadline), "suspend kept deadline");
    power(PBT_APMRESUMEAUTOMATIC);
    check(app.query(Deadline) > beforeSleep && app.query(Remaining) == 60, "resume lost fresh minute");
    duplicateNotifications();
    puts("PASS duplicate unlock, reconnect and resume preserve deadline after real transitions");
    puts("PASS duplicate, manual stop, run once, lock, suspend, resume, reconnect");

    menuTests(app);
    SendMessageW(app.window, RegisterWindowMessageW(L"TaskbarCreated"), 0, 0);
    check(app.query(ShellRestored) > 0, "taskbar recovery");
    const auto batches = app.query(Batches);
    const auto beforeLoss = app.query(Deadline);
    openMenu(app);
    app.query(ShellFailures, 2);
    until([&] { return !app.query(MenuOpen) && !app.query(CountdownActive); }, "stale menu after shell loss");
    app.query(Action, RunOnce);
    check(!app.query(TrayVisible) && app.query(Batches) == batches && app.query(Deadline) == beforeLoss,
          "manual run changed schedule without a tray");
    app.query(ExpireDeadline);
    const auto expired = app.query(Deadline);
    SendMessageW(app.window, WM_TIMER, scheduleTimer, 0);
    check(app.query(Deadline) == expired && app.query(Batches) == batches, "stale timer ran without a tray");
    app.query(RetryShell);
    check(!app.query(TrayVisible), "tray retry ended too soon");
    until([&] { return app.query(TrayVisible); }, "tray registration retry failed");
    check(app.query(Remaining) == 60 && app.query(Batches) == batches, "tray recovery replayed a tap");
    openMenu(app);
    app.query(ExpireDeadline);
    app.query(ShellFailures, 20);
    until([&] { return !app.query(MenuOpen); }, "expired menu survived shell loss");
    for (unsigned n = 1; n < 20; ++n) app.query(RetryShell);
    check(!app.query(TrayVisible) && app.query(Batches) == batches, "extended shell outage");
    app.query(RetryShell);
    check(app.query(TrayVisible) && app.query(Batches) == batches, "extended shell recovery");
    puts("PASS delayed registration and extended shell recovery");

    app.query(SessionFault, static_cast<LPARAM>(SessionMode::locked));
    check(app.query(SessionFallback) && app.query(IsPaused) && !app.query(Remaining), "lock on fallback");
    power(PBT_APMSUSPEND);
    check(!app.query(SessionPolling), "polling while asleep and locked");
    power(PBT_APMRESUMEAUTOMATIC);
    check(app.query(SessionPolling) && !app.query(Deadline), "wake while locked lost session retry");
    app.query(Action, RunOnce);
    check(app.query(Batches) == batches, "fallback allowed input while locked");
    app.query(SessionSample, static_cast<LPARAM>(SessionMode::unlocked));
    until([&] { return !app.query(IsPaused); }, "session retry timer did not fire", 7500);
    check(app.query(Remaining) == 60 && app.query(Batches) == batches,
          "unlock did not start a fresh interval");
    const auto due = app.query(Deadline);
    check(app.query(SessionPolling) != 0, "missing session retry");
    app.query(SessionSample, static_cast<LPARAM>(SessionMode::normal));
    until([&] { return !app.query(SessionFallback); }, "automatic registration recovery", 7500);
    check(!app.query(SessionPolling) && app.query(Deadline) == due && app.query(Batches) == batches,
          "registration reset an uninterrupted deadline");
    app.query(SessionFault, static_cast<LPARAM>(SessionMode::unlocked));
    app.query(SessionRetry, static_cast<LPARAM>(SessionMode::unknown));
    check(app.query(IsPaused) && !app.query(Remaining), "unknown session allowed input");
    app.query(SessionRetry, static_cast<LPARAM>(SessionMode::normal));
    check(!app.query(SessionFallback) && app.query(Remaining) == 60, "registration not recovered");
    app.query(Action, Toggle);
    app.query(SessionFault, static_cast<LPARAM>(SessionMode::locked));
    check(!app.query(SessionPolling), "session polling while stopped");
    app.query(Action, RunOnce);
    check(app.query(Batches) == batches, "manual input while locked");
    app.query(SessionSample, static_cast<LPARAM>(SessionMode::unlocked));
    app.query(Action, RunOnce);
    check(app.query(Batches) == batches + 1 && !app.query(IsRunning) && !app.query(SessionPolling) &&
          !app.query(Remaining), "first manual run after unlock failed or started the schedule");
    app.query(SessionRetry, static_cast<LPARAM>(SessionMode::normal));
    check(!app.query(IsRunning) && !app.query(Remaining), "manual stop lost during fallback");
    app.query(Action, Toggle);
    check(app.query(Remaining) == 60 && !app.query(SessionFallback), "registration on start");
    puts("PASS session recovery preserves deadline, first manual run after unlock, stopped polling");

    for (auto failure : {RestartFault::early, RestartFault::timer, RestartFault::tray,
                         RestartFault::icon, RestartFault::stalled, RestartFault::lateStall}) {
        const auto original = app.query(Deadline);
        app.query(FailRestart, static_cast<LPARAM>(failure));
        app.query(Action, Restart);
        check(app.query(RestartPending), "restart fault was not exercised");
        if (failure == RestartFault::stalled) {
            openMenu(app);
            check(disabled(app.window, Restart), "Restart enabled while replacement stalled");
            until([&] { return !app.query(RestartPending); }, "timeout ignored during popup");
            check(!disabled(app.window, Restart) && accessibleName(app.window, Restart) == L"Retry Restart",
                  "failed restart did not allow a retry");
            closeMenu(app);
        }
        if (failure == RestartFault::lateStall) {
            until([&] { return app.query(RestartStage); }, "handoff never entered transfer");
            check(!app.query(TrayVisible), "original icon still registered during transfer");
            const auto count = app.query(Batches);
            app.query(Action, RunOnce);
            check(app.query(Batches) == count, "old owner still submitting input");
        }
        until([&] { return !app.query(RestartPending) && app.query(TrayVisible); },
              "failed restart did not restore the tray");
        check(app.query(TrayVisible) && app.query(IsRunning) && app.query(HasLast) &&
              app.query(Deadline) == original && original, "failed replacement changed the schedule");
    }
    auto stallTransfer = [&] {
        app.query(FailRestart, static_cast<LPARAM>(RestartFault::lateStall));
        app.query(Action, Restart);
        until([&] { return app.query(RestartStage); }, "late failure did not enter transfer");
    };
    const auto beforeRollback = app.query(Batches);
    stallTransfer();
    app.query(ExpireDeadline);
    until([&] { return app.query(TrayVisible); }, "expired rollback lost tray");
    check(app.query(Remaining) == 60 && app.query(Batches) == beforeRollback,
          "expired deadline replayed or not renewed");
    stallTransfer();
    session(WTS_SESSION_LOCK);
    until([&] { return app.query(TrayVisible); }, "locked rollback lost tray");
    check(!app.query(Deadline) && app.query(IsPaused), "rollback ignored session lock");
    session(WTS_SESSION_UNLOCK);
    check(app.query(Remaining) == 60, "unlock after rollback lost fresh minute");
    puts("PASS rollback preserves future deadlines, renews expired deadlines and honors lock");
    app.query(FailRestart, static_cast<LPARAM>(RestartFault::delayed));
    app.query(Action, Restart);
    app.query(Action, Toggle);
    check(!app.query(RestartPending) && !app.query(IsRunning), "Stop during restart was ignored");
    Sleep(500);
    check(app.query(TrayVisible) && !app.query(IsRunning), "cancelled child took over");
    openMenu(app);
    check(accessibleName(app.window, Restart) == L"Restart", "manual cancellation flagged as failure");
    closeMenu(app);
    app.query(FailRestart, static_cast<LPARAM>(RestartFault::tray));
    app.query(Action, Restart);
    until([&] { return !app.query(RestartPending) && app.query(TrayVisible); }, "stopped rollback lost tray");
    check(!app.query(IsRunning) && !app.query(Deadline), "rollback lost manual stop");
    app.restart(false, RestartFault::delayed);
    app.query(Action, Toggle);
    restartWithMenu(app);
    puts("PASS early, icon, timer, tray and timeout rollback, stopped and running restart");
    restartDuringShellLoss(app, false);
    restartDuringShellLoss(app, true);
    puts("PASS Explorer icon loss during transfer, immediate and delayed re-registration");

    app.query(InputFault, static_cast<LPARAM>(InputFaultMode::blocked));
    app.query(Action, RunOnce);
    check(!app.query(HasLast) && app.query(IsRunning) && !app.query(KeyboardWarning),
          "blocked manual run changed status or recorded success");
    app.query(InputFault, static_cast<LPARAM>(InputFaultMode::partial));
    app.query(Action, RunOnce);
    check(app.query(HasLast), "recovery did not update last run");
    app.query(InputFault, static_cast<LPARAM>(InputFaultMode::interrupted));
    openMenu(app);
    for (unsigned i = 0; i < Toggle; ++i) PostMessageW(app.window, WM_KEYDOWN, VK_DOWN, 1);
    until([&] {
        VARIANT id{}, value{};
        id.vt = VT_I4;
        id.lVal = Toggle;
        return SUCCEEDED(accessibleMenu(app.window)->get_accState(id, &value)) &&
               (value.lVal & STATE_SYSTEM_FOCUSED);
    }, "could not focus Stop");
    app.query(ExpireDeadline);
    SendMessageW(app.window, WM_TIMER, scheduleTimer, 0);
    until([&] { return !app.query(MenuOpen); }, "interruption left Stop selected");
    PostMessageW(app.window, WM_KEYDOWN, VK_RETURN, 1);
    Sleep(50);
    check(app.query(KeyboardWarning) && !app.query(IsRunning) && !app.query(Remaining), "unsafe schedule");
    const auto interrupted = app.query(Batches);
    openMenu(app);
    check(accessibleName(app.window, Next) == L"Check Scroll Lock" &&
          accessibleName(app.window, Toggle) == L"Start", "keyboard warning not accessible");
    closeMenu(app);
    app.query(Action, RunOnce);
    check(app.query(Batches) == interrupted, "repeated interrupted input");
    app.restart(false);
    check(app.query(KeyboardWarning), "restart lost keyboard protection");
    app.query(Action, Toggle);
    check(!app.query(KeyboardWarning), "manual acknowledgement failed");
    app.query(Accelerate);
    until([&] { return app.query(Batches) >= 10; }, "timer failed");
    app.close();
    puts("PASS blocked, recovered and interrupted taps, focused Stop, explicit restart and clean shutdown");
    for (auto timer : {shellTimer, scheduleTimer, sessionTimer}) {
        Tray failed;
        failed.start(path);
        failed.query(FailTimer, static_cast<LPARAM>(timer));
        if (timer == shellTimer) failed.query(ShellFailures, 1);
        if (timer == scheduleTimer) {
            failed.query(Action, Toggle);
            failed.query(Action, Toggle);
        }
        if (timer == sessionTimer)
            failed.query(SessionFault, static_cast<LPARAM>(SessionMode::unknown));
        DWORD code = 0;
        check(WaitForSingleObject(failed.process.get(), 5000) == WAIT_OBJECT_0 &&
              GetExitCodeProcess(failed.process.get(), &code) && code == 1, "timer failure exit status");
    }
    puts("PASS nonzero failure exit for tray, schedule and session polling timers");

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
    if (mode == Status) check(app.query(BeginTiming) != 0, "normal schedule unavailable");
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
    const bool cadenceOk = mode != Status || app.query(EndTiming) != 0;
    auto batches = app.query(Batches);
    const char* name = mode == Toggle ? "stopped" : mode == RunOnce ? "stress" : "running";
    printf("%s %.2fs, %lld batches, CPU %.3f ms (%.5f%% of one core)\n", name, elapsed, batches,
           last.cpuMs - first.cpuMs, (last.cpuMs - first.cpuMs) / (elapsed * 10));
    printf("start/end/peak: private %.3f/%.3f/%.3f MiB, resident %.3f/%.3f/%.3f MiB, "
           "handles %lu/%lu/%lu, GDI %lu/%lu/%lu, USER %lu/%lu/%lu\n",
           first.privateMiB, last.privateMiB, peak.privateMiB, first.workingMiB, last.workingMiB,
           peak.workingMiB, first.handles, last.handles, peak.handles, first.gdi, last.gdi, peak.gdi,
           first.user, last.user, peak.user);
    if (mode == Status)
        printf("Normal timing: drift %lld ms, maximum delay %lld ms, missed %lld, interrupted %lld\n",
               app.query(TotalDrift), app.query(MaxDelay), app.query(MissedRuns), app.query(TimingInterrupted));
    fflush(stdout);
    check(!app.query(IsPaused) && !app.query(MenuTicks), "session or menu changed workload");
    if (mode == Toggle) check(!app.query(IsRunning) && batches == 0, "stopped timer fired");
    else if (mode == RunOnce) check(batches >= seconds * 10, "stress cadence");
    else check(cadenceOk, "normal cadence");
    app.close();
}

void resourceTests(const wchar_t* path) {
    std::vector<ULONGLONG> startup;
    for (int i = 0; i < 11; ++i) {
        Tray app;
        const auto start = GetTickCount64();
        app.start(path);
        startup.push_back(GetTickCount64() - start);
        app.close();
    }
    std::sort(startup.begin(), startup.end());
    printf("Median startup %llu ms\n", startup[5]);
    check(startup[5] <= 1000, "median startup exceeds 1 second");

    Tray app;
    app.start(path);
    auto cycle = [&] {
        openMenu(app);
        closeMenu(app);
        SendMessageW(app.window, WM_TIMER, graphicsTimer, 0);
        check(!app.query(AnimatedMenu) && !app.query(CountdownActive), "idle resources retained");
    };
    for (int i = 0; i < 5; ++i) cycle();
    const auto baseline = sample(app.process.get());
    unsigned overBudget = 0;
    for (int round = 0; round < 3; ++round) {
        for (int i = 0; i < 20; ++i) cycle();
        const auto now = sample(app.process.get());
        printf("Idle private %.2f MiB, handles %lu, GDI %lu, USER %lu\n",
               now.privateMiB, now.handles, now.gdi, now.user);
        const bool growth = now.privateMiB > baseline.privateMiB + 12 ||
            now.handles > baseline.handles + 16 || now.gdi > baseline.gdi + 4 ||
            now.user > baseline.user + 4;
        overBudget = growth ? overBudget + 1 : 0;
        check(overBudget < 2, "sustained resource growth after menu cleanup");
    }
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
        if (argc == 3 && std::wstring_view(argv[2]) == L"--resources") {
            resourceTests(argv[1]);
        } else if (argc == 3) {
            auto seconds = wcstoul(argv[2], nullptr, 10);
            check(seconds >= 65 && seconds <= 604800, "duration must be 65 to 604800 seconds");
            benchmark(argv[1], seconds);
        } else {
            SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
            check(SUCCEEDED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED)), "COM initialization");
            integrationTests(argv[1]);
            CoUninitialize();
        }
        return 0;
    } catch (const char* error) {
        fprintf(stderr, "FAIL: %s (Windows error %lu)\n", error, GetLastError());
        return 1;
    }
}
