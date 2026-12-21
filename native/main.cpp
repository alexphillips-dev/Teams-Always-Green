#include "tray.h"
#include "resource.h"
#include <shellapi.h>
#include <windowsx.h>
#include <wtsapi32.h>
#include <optional>
#include <string_view>
#ifdef TAG_TEST
#include "cadence.h"
#endif

namespace {
struct StatusIcons {
    Icon running, stopped, paused;
};

StatusIcons makeStatusIcons() {
    // Render the base once. CreateIconIndirect copies the bitmaps, so the
    // same BGRA surface and mask can be reused for the second color.
    constexpr int side = 32;
    Icon base(static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_TRAY),
                                           IMAGE_ICON, side, side, LR_DEFAULTCOLOR)));
    Owned<HDC, DeleteDC> dc(CreateCompatibleDC(nullptr));
    if (!base || !dc) return {};
    BITMAPINFO info{};
    constexpr DWORD bytes = side * side * sizeof(DWORD);
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), side, -side, 1, 32, BI_RGB};
    info.bmiHeader.biSizeImage = bytes;
    void* pixels = nullptr;
    Owned<HBITMAP, DeleteObject> image(CreateDIBSection(dc.get(), &info, DIB_RGB_COLORS, &pixels, nullptr, 0));
    std::array<BYTE, side * side / 8> zeros{};
    Owned<HBITMAP, DeleteObject> mask(CreateBitmap(side, side, 1, 1, zeros.data()));
    if (!image || !pixels || !mask) return {};
    BITMAP actual{};
    if (!GetObjectW(image.get(), sizeof(actual), &actual) || actual.bmBits != pixels ||
        actual.bmWidthBytes != side * sizeof(DWORD) || actual.bmHeight != side) return {};
    const auto old = SelectObject(dc.get(), image.get());
    if (!old) return {};
    ZeroMemory(actual.bmBits, info.bmiHeader.biSizeImage);
    const BOOL drawn = DrawIconEx(dc.get(), 0, 0, base.get(), side, side, 0, nullptr, DI_NORMAL);
    SelectObject(dc.get(), old);
    if (!drawn) return {};
    GdiFlush();
    ICONINFO icon{TRUE, 0, 0, mask.get(), image.get()};
    auto make = [&](COLORREF color) {
        const DWORD dot = 0xff000000u | RGB(GetBValue(color), GetGValue(color), GetRValue(color));
        for (int y = 18; y < side; ++y) {
            for (int x = 18; x < side; ++x) {
                const int d = (x - 24) * (x - 24) + (y - 24) * (y - 24);
                if (d <= 42) static_cast<DWORD*>(pixels)[y * side + x] = d <= 20 ? dot : 0xffffffffu;
            }
        }
        return Icon(CreateIconIndirect(&icon));
    };
    return {make(runningColor), make(stoppedColor), make(pausedColor)};
}

std::optional<bool> sessionActive() {
    LPWSTR raw = nullptr;
    DWORD bytes = 0;
    if (!WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION,
                                     WTSSessionInfoEx, &raw, &bytes)) return {};
    Owned<WCHAR*, WTSFreeMemory> memory(raw);
    const auto* info = reinterpret_cast<const WTSINFOEXW*>(raw);
    if (bytes < sizeof(*info) || info->Level != 1) return {};
    const auto& data = info->Data.WTSInfoExLevel1;
    return data.SessionState == WTSActive && data.SessionFlags == WTS_SESSIONSTATE_UNLOCK;
}

// The child signals ready twice: after preparing its resources and after
// registering the tray. The parent grants each step separately. Neither side
// dispatches scheduled input while ownership is changing.
struct Handoff {
    Handle ready, go, cancel, process;
    bool transferring = false;
    bool stopped = false, checkKeyboard = false;
    ULONGLONG expires = 0;
#ifdef TAG_TEST
    RestartFault fault = RestartFault::none;
#endif

    bool events(std::wstring_view token, bool create) {
        std::wstring name(instanceName);
        name += L'-';
        name += token;
        auto get = [create](const std::wstring& key) -> Handle {
            if (!create) return Handle(OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, key.c_str()));
            Handle result(CreateEventW(nullptr, FALSE, FALSE, key.c_str()));
            if (GetLastError() == ERROR_ALREADY_EXISTS) result.reset();
            return result;
        };
        ready = get(name + L"-ready");
        go = get(name + L"-go");
        cancel = get(name + L"-cancel");
        return ready && go && cancel;
    }

    bool join(std::wstring_view command) {
        constexpr std::wstring_view prefix = L"--restart ";
        if (!command.starts_with(prefix)) return false;
        command.remove_prefix(prefix.size());
        const auto delimiter = command.find(L' ');
        if (delimiter == std::wstring_view::npos) return false;
        const auto token = command.substr(0, delimiter);
        auto state = command.substr(delimiter + 1);
#ifdef TAG_TEST
        if (state.size() < 3 || state[1] != L' ') return false;
        fault = static_cast<RestartFault>(state[0] - L'0');
        state.remove_prefix(2);
#endif
        checkKeyboard = state == L"check";
        stopped = checkKeyboard || state == L"stopped";
        return (stopped || state == L"running") && !token.empty() && token.size() <= 40 &&
               token.find_first_not_of(L"0123456789-") == std::wstring_view::npos && events(token, false);
    }

    bool confirm(HWND window) const {
        HANDLE signals[] = {cancel.get(), go.get()};
        if (!SetEvent(ready.get())) return false;
        const auto end = GetTickCount64() + 20000;
        // The original tray may be waiting for a popup to close. Keep this
        // window responsive, with input and timers gated until commit.
        while (IsWindow(window)) {
            const auto now = GetTickCount64();
            if (now >= end) return false;
            const auto result = MsgWaitForMultipleObjectsEx(2, signals, static_cast<DWORD>(end - now),
                                                           QS_ALLINPUT, MWMO_INPUTAVAILABLE);
            if (result == WAIT_OBJECT_0 + 1) return true;
            if (result != WAIT_OBJECT_0 + 2) return false;
            MSG msg{};
            if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_QUIT) return false;
                DispatchMessageW(&msg);
            }
        }
        return false;
    }

    bool launch(const Schedule& schedule) {
        std::wstring path(32768, L'\0');
        const auto length = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (!length || length == path.size()) return false;
        path.resize(length);
        wchar_t token[40]{}, ticks[21]{};
        _ultow_s(GetCurrentProcessId(), token, 10);
        _ui64tow_s(GetTickCount64(), ticks, ARRAYSIZE(ticks), 10);
        wcscat_s(token, L"-");
        wcscat_s(token, ticks);
        if (!events(token, true)) return false;
        std::wstring command;
        command.reserve(path.size() + 64);
        command += L'"';
        command += path;
        command += L"\" --restart ";
        command += token;
        command += L' ';
#ifdef TAG_TEST
        command += std::to_wstring(static_cast<int>(fault)) + L" ";
#endif
        command += schedule.checkKeyboard ? L"check" : schedule.running ? L"running" : L"stopped";
        STARTUPINFOW start{sizeof(start)};
        PROCESS_INFORMATION child{};
        if (!CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr,
                            &start, &child)) return false;
        CloseHandle(child.hThread);
        process.reset(child.hProcess);
        expires = GetTickCount64() + 15000;
#ifdef TAG_TEST
        if (fault == RestartFault::stalled || fault == RestartFault::lateStall)
            expires = GetTickCount64() + 800;
#endif
        return true;
    }
};

class App {
    HANDLE instance;
    bool ownsTray = false;
    HWND window = nullptr;
    Schedule schedule;
    TrayMenu menu;
    StatusIcons icons;
    Handoff child;
    UINT taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    bool registered = false, checkSession = false, polling = false;
    bool initialized = false, visible = false;
    unsigned shellRetries = 0;
    HICON displayedIcon = nullptr;
    bool timerFailed = false;
    HICON statusIcon() const {
        if (schedule.checkKeyboard) return icons.paused.get();
        return !schedule.running ? icons.stopped.get() :
            schedule.paused() ? icons.paused.get() : icons.running.get();
    }
#ifdef TAG_TEST
    unsigned batches = 0, menuTicks = 0, restored = 0, nextDraws = 0, shellFailures = 0;
    bool holdCommit = false, nativeMenuOnce = false;
    unsigned lastDraws = 0;
    UINT_PTR failedTimer = 0;
    Cadence cadence;
    RestartFault startupFault = RestartFault::none;
    SessionMode sessionMode = SessionMode::normal;
    InputFaultMode inputFault = InputFaultMode::none;
#endif

    void releaseTray() {
        if (ownsTray) ReleaseMutex(instance);
        ownsTray = visible = false;
    }

    bool notify(DWORD operation) {
        // Both processes keep the single-instance handle open across restart.
        // Only the current mutex owner can add an icon, even on a late timeout.
        if (!ownsTray) {
            if (operation == NIM_DELETE) return false;
            const auto result = WaitForSingleObject(instance, 0);
            if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED) return false;
            ownsTray = true;
        }
        NOTIFYICONDATAW data{sizeof(data)};
        data.hWnd = window;
        data.uID = 1;
        // Receive tray input only. Do not request a tooltip or balloon.
        data.uFlags = NIF_ICON | NIF_MESSAGE;
        data.uCallbackMessage = trayMessage;
        data.hIcon = statusIcon();
#ifdef TAG_TEST
        if (operation == NIM_ADD && startupFault == RestartFault::tray) return false;
        if (operation == NIM_ADD && shellFailures) {
            --shellFailures;
            return false;
        }
#endif
        if (!Shell_NotifyIconW(operation, &data)) return false;
        if (operation == NIM_ADD) {
            data.uVersion = NOTIFYICON_VERSION_4;
            if (!Shell_NotifyIconW(NIM_SETVERSION, &data)) {
                Shell_NotifyIconW(NIM_DELETE, &data);
                return false;
            }
        }
        if (operation == NIM_DELETE) releaseTray();
        else {
            visible = true;
            displayedIcon = data.hIcon;
        }
        return true;
    }

    void dismissPopup() {
        if (!menu.open()) return;
        dismissMenu = true;
        EndMenu();
    }

    void failTimer() {
        timerFailed = true;
        dismissPopup();
        // A replacement must fail before it tells the original to release its tray.
        if (!initialized) DestroyWindow(window);
        else PostMessageW(window, WM_CLOSE, 0, 0);
    }

    bool armTimer(UINT_PTR id, UINT milliseconds) {
#ifdef TAG_TEST
        if (failedTimer == id) return false;
#endif
        return SetTimer(window, id, milliseconds, nullptr) != 0;
    }

    void restoreTray() {
        if (child.transferring) return;
        visible = false;
        if (notify(NIM_ADD) || notify(NIM_MODIFY)) {
            if (shellRetries) KillTimer(window, shellTimer);
            shellRetries = 0;
            if (initialized) reschedule(true);
#ifdef TAG_TEST
            ++restored;
#endif
            return;
        }
        dismissPopup();
        if (!shellRetries && schedule.due) KillTimer(window, scheduleTimer);
        if (!initialized) schedule.due = 0;
        // Keep the app idle during a long Explorer outage, even after startup.
        if (shellRetries < 13) ++shellRetries;
        if (!armTimer(shellTimer, shellRetryMs(shellRetries))) failTimer();
    }

    void updateTray() {
        if (!visible || !notify(NIM_MODIFY)) restoreTray();
    }

    bool syncSessionTimer() {
        const bool needed = checkSession && schedule.running && !schedule.sleeping;
        if (needed == polling) return true;
        if (needed) {
            if (!armTimer(sessionTimer, 5000)) return false;
        } else KillTimer(window, sessionTimer);
        polling = needed;
        return true;
    }

    bool resetSchedule(bool preserveDeadline = false) {
        if (!syncSessionTimer()) return false;
        const auto now = GetTickCount64();
        if (schedule.due && !schedule.active()) KillTimer(window, scheduleTimer);
        // A suspended timer can still have a valid deadline. Never catch up
        // on a missed run when the tray returns.
        if (!preserveDeadline || !schedule.active() || schedule.due <= now) schedule.reset(now);
        // Preflight the timer before handoff. After startup only the confirmed
        // tray owner can arm it, including on session changes during recovery.
        if (schedule.due && (!initialized || visible)) {
#ifdef TAG_TEST
            if (startupFault == RestartFault::timer) return false;
#endif
            if (!armTimer(scheduleTimer, static_cast<UINT>(schedule.due - now))) return false;
        }
        menu.refresh(window, schedule, true);
        return true;
    }

    void reschedule(bool preserveDeadline = false) {
        if (resetSchedule(preserveDeadline)) {
            if (initialized && visible && displayedIcon != statusIcon()) updateTray();
            return;
        }
        failTimer();
    }

    void availabilityChanged() {
        // A pending deadline means the previous state was active. A repeated
        // notification must only reconcile the fallback polling timer.
        if (schedule.active() == (schedule.due != 0) && syncSessionTimer()) return;
#ifdef TAG_TEST
        if (initialized) cadence.interrupted = true;
#endif
        reschedule();
    }

    void cancelRestart(bool failed = true) {
        schedule.retryRestart = failed;
        if (child.cancel) SetEvent(child.cancel.get());
        if (child.process) KillTimer(window, restartTimer);
        const bool restore = child.transferring;
        child = {};
        menu.restartCancelled(schedule);
        if (restore) restoreTray();
    }

    void runOnce() {
        if (!initialized || schedule.checkKeyboard || child.transferring || shellRetries || !visible) return;
        if (checkSession) refreshSession();
        if (schedule.paused()) return;
#ifdef TAG_TEST
        unsigned calls = 0;
        const auto result = tap([](int) { return false; }, [&](UINT n, INPUT*) -> UINT {
            if (calls++ == 0) ++batches;
            switch (inputFault) {
            case InputFaultMode::partial: return 1;
            case InputFaultMode::blocked: return 0;
            case InputFaultMode::interrupted: return calls == 1 ? 1u : 0u;
            default: return n;
            }
        });
#else
        const auto result = tap([](int key) { return GetAsyncKeyState(key) < 0; },
                                [](UINT n, INPUT* events) { return SendInput(n, events, sizeof(INPUT)); });
#endif
        if (result == TapResult::complete || result == TapResult::recovered) {
            GetLocalTime(&schedule.last);
        } else if (result == TapResult::interrupted) {
            if (child.process) cancelRestart(false);
            schedule.running = false;
            schedule.checkKeyboard = true;
            // A focused Stop must never turn into an implicit acknowledgment.
            dismissPopup();
        }
    }

    void perform(UINT command) {
        if (!initialized || timerFailed || child.transferring) return;
        switch (command) {
        case Toggle:
            // A newer user action supersedes the restart snapshot.
            if (child.process) cancelRestart(false);
            schedule.running = !schedule.running;
            schedule.checkKeyboard = false;
            if (schedule.running && checkSession) refreshSession();
            reschedule();
            break;
        case RunOnce:
            if (!visible) break;
            runOnce();
            reschedule();
            break;
        case Restart:
            if (child.process) break;
            schedule.retryRestart = false;
            if (!child.launch(schedule) || !SetTimer(window, restartTimer, 50, nullptr)) cancelRestart();
            break;
        case Exit:
            PostMessageW(window, WM_CLOSE, 0, 0);
            break;
        }
    }

    void timer(UINT_PTR id) {
        if (id == graphicsTimer) {
            menu.releaseGraphics(window);
            return;
        }
        if (!initialized || timerFailed || (child.transferring && id != restartTimer)) return;
        switch (id) {
        case scheduleTimer: {
            if (!visible) break; // KillTimer cannot remove an already queued tick.
            const auto now = GetTickCount64();
            if (schedule.ready(now)) {
#ifdef TAG_TEST
                const auto before = batches;
#endif
                runOnce();
#ifdef TAG_TEST
                if (before != batches) cadence.record(now);
#endif
                reschedule();
            } else if (schedule.active() && schedule.due > now) {
                // An early or stale WM_TIMER must not skip a whole interval.
                if (!armTimer(scheduleTimer, static_cast<UINT>(schedule.due - now)))
                    reschedule();
            }
            break;
        }
        case countdownTimer:
            if (menu.ticking()) {
                menu.refresh(window, schedule);
#ifdef TAG_TEST
                ++menuTicks;
#endif
            }
            break;
        case restartTimer:
            if (!child.process) break;
#ifdef TAG_TEST
            if (child.transferring && holdCommit) break;
#endif
            if (WaitForSingleObject(child.process.get(), 0) != WAIT_TIMEOUT ||
                GetTickCount64() >= child.expires) {
                cancelRestart();
            } else if (!menu.open() && WaitForSingleObject(child.ready.get(), 0) == WAIT_OBJECT_0) {
                if (!child.transferring) {
                    // The replacement has prepared its timers but has no tray yet.
                    if (shellRetries || !notify(NIM_DELETE)) {
                        cancelRestart();
                        break;
                    }
                    child.transferring = true;
                    if (schedule.due) KillTimer(window, scheduleTimer);
                    if (!SetEvent(child.go.get())) cancelRestart();
                } else if (SetEvent(child.go.get())) {
                    // The replacement now has a working tray and schedule.
                    child = {};
                    DestroyWindow(window);
                } else cancelRestart();
            }
            break;
        case sessionTimer:
            if (polling) {
                refreshSession();
                availabilityChanged();
            }
            break;
        case shellTimer:
            if (shellRetries) restoreTray();
            break;
        }
    }

    void refreshSession() {
        std::optional<bool> active;
#ifdef TAG_TEST
        if (sessionMode != SessionMode::normal) {
            if (sessionMode != SessionMode::unknown) active = sessionMode == SessionMode::unlocked;
        } else
#endif
        {
            if (!registered)
                registered = WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) != FALSE;
            active = sessionActive();
        }
        // Only poll during a registration/query failure. Unknown is paused.
        // Never clear the independent sleep or disconnect flags here.
        checkSession = !registered || !active.has_value();
        schedule.locked = !active.value_or(false);
    }

    void sessionChanged(WPARAM event) {
        switch (event) {
        case WTS_SESSION_LOCK: schedule.locked = true; break;
        case WTS_SESSION_UNLOCK: schedule.locked = false; break;
        case WTS_CONSOLE_DISCONNECT:
        case WTS_REMOTE_DISCONNECT: schedule.disconnected = true; break;
        case WTS_CONSOLE_CONNECT:
        case WTS_REMOTE_CONNECT:
            schedule.disconnected = false;
            refreshSession();
            break;
        default: return;
        }
        availabilityChanged();
    }

    inline static thread_local App* tracking = nullptr;
    bool dismissMenu = false;
    UINT pressed = 0;
    UINT releaseButton = 0;
    DWORD pressTime = 0;
    POINT pressPoint{};
    MenuClickHistory clicks;

    // TrackPopupMenuEx normally dismisses the popup before delivering a command.
    // Filter only this thread's menu loop so a toggle can refresh the same popup.
    static LRESULT CALLBACK filterMenu(int code, WPARAM w, LPARAM l) {
        if (code == MSGF_MENU && tracking && !tracking->dismissMenu &&
            tracking->handleMenuInput(*reinterpret_cast<const MSG*>(l))) return TRUE;
        return CallNextHookEx(nullptr, code, w, l);
    }

    bool handleMenuInput(const MSG& msg) {
        switch (msg.message) {
        case WM_LBUTTONDOWN:
        case WM_LBUTTONDBLCLK:
        case WM_RBUTTONDOWN:
        case WM_RBUTTONDBLCLK:
            pressed = menu.inlineCommand(msg);
            pressTime = msg.time;
            pressPoint = msg.pt;
            if (!pressed) clicks = {};
            releaseButton = msg.message == WM_LBUTTONDOWN || msg.message == WM_LBUTTONDBLCLK
                          ? WM_LBUTTONUP : WM_RBUTTONUP;
            return pressed != 0;
        case WM_LBUTTONUP:
        case WM_RBUTTONUP:
            if (pressed && msg.message == releaseButton) {
                const auto command = pressed;
                pressed = 0;
                if (menu.inlineCommand(msg) == command) {
                    const UINT dpi = GetDpiForWindow(window);
                    if (clicks.accept(command, releaseButton, pressTime, pressPoint, GetDoubleClickTime(),
                                      GetSystemMetricsForDpi(SM_CXDOUBLECLK, dpi),
                                      GetSystemMetricsForDpi(SM_CYDOUBLECLK, dpi))) perform(command);
                } else clicks = {};
                return true;
            }
            break;
        case WM_KEYDOWN:
            clicks = {};
            if (msg.wParam == VK_RETURN || msg.wParam == VK_SPACE) {
                if (const auto command = menu.inlineCommand(msg)) {
                    if (!(msg.lParam & (1L << 30))) perform(command);
                    return true;
                }
            }
            break;
        }
        return false;
    }

    void show(POINT at) {
        if (!initialized || timerFailed || !visible || menu.open() || child.transferring || tracking) return;
        if (at.x == -1 && at.y == -1) GetCursorPos(&at);
        clicks = {};
        bool redisplay = false;
        do {
            dismissMenu = false;
            pressed = 0;
            tracking = this;
            HHOOK filter = nullptr;
#ifdef TAG_TEST
            if (nativeMenuOnce) nativeMenuOnce = false;
            else
#endif
                filter = SetWindowsHookExW(WH_MSGFILTER, filterMenu, nullptr, GetCurrentThreadId());
            const auto command = menu.show(window, at, schedule, child.process != nullptr, redisplay);
            if (filter) UnhookWindowsHookEx(filter);
            tracking = nullptr;
            if (dismissMenu || !command) return;

            // Some activation paths bypass the filter and end native tracking.
            // Apply the returned action once and restore the popup at its original anchor.
            perform(command);
            redisplay = command == Toggle || command == RunOnce;
        } while (redisplay && initialized && visible && !child.transferring && !schedule.checkKeyboard);
    }

#ifdef TAG_TEST
    LRESULT probe(WPARAM action, LPARAM argument) {
        switch (action) {
        case IsReady: return initialized;
        case IsRunning: return schedule.running;
        case IsPaused: return schedule.paused();
        case Batches: return batches;
        case Remaining: return schedule.seconds(GetTickCount64());
        case HasLast: return schedule.last.wYear != 0;
        case Accelerate:
            schedule.interval = 10;
            reschedule();
            return 1;
        case Action: perform(static_cast<UINT>(argument)); return 1;
        case OpenMenu: show({100,100}); return 1;
        case TestDpi: menu.testDpi = static_cast<unsigned>(argument); return 1;
        case OpenAtPoint: show({GET_X_LPARAM(argument), GET_Y_LPARAM(argument)}); return 1;
        case NativeMenuOnce: nativeMenuOnce = true; return 1;
        case MenuClick:
        case MenuRightClick: {
            MSG click{};
            click.hwnd = window;
            click.time = GetTickCount();
            click.pt = {GET_X_LPARAM(argument), GET_Y_LPARAM(argument)};
            click.message = action == MenuClick ? WM_LBUTTONDOWN : WM_RBUTTONDOWN;
            if (!CallMsgFilterW(&click, MSGF_MENU)) return 0;
            click.message = action == MenuClick ? WM_LBUTTONUP : WM_RBUTTONUP;
            return CallMsgFilterW(&click, MSGF_MENU);
        }
        case MenuOpen: return menu.open();
        case MenuTicks: return menuTicks;
        case NextDraws: return nextDraws;
        case LastDraws: return lastDraws + menu.frames;
        case AnimatedMenu: return menu.animated();
        case BarMilliseconds: return schedule.remainingMs(GetTickCount64());
        case ForceContrast: menu.forceContrast = argument != 0; return 1;
        case FailTimer: failedTimer = static_cast<UINT_PTR>(argument); return 1;
        case FailFrame: menu.failFrame = argument != 0; return 1;
        case CloseMenu: return EndMenu();
        case ShellRestored: return restored;
        case FailRestart: child.fault = static_cast<RestartFault>(argument); return 1;
        case InputFault: inputFault = static_cast<InputFaultMode>(argument); return 1;
        case KeyboardWarning: return schedule.checkKeyboard;
        case SessionFault:
            if (registered) WTSUnRegisterSessionNotification(window);
            registered = false;
            sessionMode = static_cast<SessionMode>(argument);
            refreshSession();
            reschedule();
            return 1;
        case SessionRetry:
            sessionMode = static_cast<SessionMode>(argument);
            timer(sessionTimer);
            return 1;
        case SessionSample:
            sessionMode = static_cast<SessionMode>(argument);
            return 1;
        case SessionFallback: return checkSession;
        case SessionPolling: return polling;
        case Deadline: return static_cast<LRESULT>(schedule.due);
        case FailCountdown: menu.failCountdown = argument != 0; return 1;
        case MenuFonts: return menu.hasFonts();
        case CountdownActive: return menu.ticking();
        case BeginTiming: cadence = Cadence{schedule.due, schedule.interval}; return schedule.active();
        case EndTiming: return cadence.finish(GetTickCount64(), batches);
        case TotalDrift: return static_cast<LRESULT>(cadence.drift);
        case MaxDelay: return static_cast<LRESULT>(cadence.maxDelay);
        case MissedRuns: return static_cast<LRESULT>(cadence.missed);
        case TimingInterrupted: return cadence.interrupted;
        case TrayVisible: return visible;
        case ShellFailures:
            shellFailures = static_cast<unsigned>(argument);
            if (initialized) {
                notify(NIM_DELETE);
                restoreTray();
            }
            return 1;
        case RetryShell: timer(shellTimer); return 1;
        case HoldCommit: holdCommit = argument != 0; return 1;
        case ExpireDeadline: schedule.due = GetTickCount64(); return 1;
        case RestartStage: return child.transferring;
        case RestartPending: return child.process != nullptr;
        }
        return 0;
    }
#endif

    LRESULT message(UINT msg, WPARAM w, LPARAM l) {
        if (taskbarCreated && msg == taskbarCreated) {
            visible = false;
            if (initialized) restoreTray();
            return 0;
        }
        switch (msg) {
#ifdef TAG_TEST
        case probeMessage: return probe(w, l);
#endif
        case trayMessage:
            if (LOWORD(l) == WM_CONTEXTMENU || LOWORD(l) == NIN_KEYSELECT)
                show({GET_X_LPARAM(w), GET_Y_LPARAM(w)});
            return 0;
        case WM_ENTERIDLE:
            if (w == MSGF_MENU) menu.onIdle(reinterpret_cast<HWND>(l));
            return 0;
        case WM_DRAWITEM:
            if (!w && menu.open()) {
#ifdef TAG_TEST
                if (reinterpret_cast<DRAWITEMSTRUCT*>(l)->itemID == Next) ++nextDraws;
                if (reinterpret_cast<DRAWITEMSTRUCT*>(l)->itemID == Last) ++lastDraws;
#endif
                menu.draw(*reinterpret_cast<DRAWITEMSTRUCT*>(l), schedule);
                return TRUE;
            }
            break;
        case WM_MEASUREITEM:
            if (!w && menu.open()) {
                menu.measure(*reinterpret_cast<MEASUREITEMSTRUCT*>(l));
                return TRUE;
            }
            break;
        case WM_POWERBROADCAST:
            if (w == PBT_APMSUSPEND || w == PBT_APMRESUMEAUTOMATIC || w == PBT_APMRESUMESUSPEND) {
                schedule.sleeping = w == PBT_APMSUSPEND;
                availabilityChanged();
            }
            return TRUE;
        case WM_WTSSESSION_CHANGE: sessionChanged(w); return 0;
        case WM_TIMER: timer(w); return 0;
        case WM_QUERYENDSESSION: return TRUE;
        case WM_ENDSESSION:
            if (!w) return 0;
            [[fallthrough]];
        case WM_CLOSE:
            if (menu.open()) EndMenu();
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            initialized = false;
            if (child.cancel) SetEvent(child.cancel.get());
            if (registered) WTSUnRegisterSessionNotification(window);
            if (ownsTray) notify(NIM_DELETE);
            releaseTray();
            PostQuitMessage(0);
            return 0;
        }
        return DefWindowProcW(window, msg, w, l);
    }

    static LRESULT CALLBACK dispatch(HWND hwnd, UINT msg, WPARAM w, LPARAM l) {
        auto* app = reinterpret_cast<App*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));
        if (msg == WM_NCCREATE) {
            app = static_cast<App*>(reinterpret_cast<CREATESTRUCTW*>(l)->lpCreateParams);
            app->window = hwnd;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
        }
        return app ? app->message(msg, w, l) : DefWindowProcW(hwnd, msg, w, l);
    }

public:
    explicit App(HANDLE singleInstance) : instance(singleInstance) {}

    ~App() { if (window && IsWindow(window)) DestroyWindow(window); }
    int run(HINSTANCE module, Handoff& parent) {
        schedule.running = !parent.stopped;
        schedule.checkKeyboard = parent.checkKeyboard;
#ifdef TAG_TEST
        startupFault = parent.fault;
        if (startupFault == RestartFault::early) return 1;
        if (startupFault == RestartFault::stalled) {
            WaitForSingleObject(parent.cancel.get(), 2000);
            return 1;
        }
        if (startupFault == RestartFault::delayed) Sleep(300);
#endif
        icons = makeStatusIcons();
#ifdef TAG_TEST
        if (startupFault == RestartFault::icon) icons.running.reset();
#endif
        if (!icons.running || !icons.stopped || !icons.paused) return 1;
        WNDCLASSW wc{};
        wc.hInstance = module;
        wc.lpfnWndProc = dispatch;
        wc.lpszClassName = windowClass;
        if (!RegisterClassW(&wc) || !CreateWindowExW(WS_EX_TOOLWINDOW, windowClass, L"", WS_POPUP,
            0, 0, 1, 1, nullptr, nullptr, module, this)) return 1;
        refreshSession();
        if (!resetSchedule()) {
            timerFailed = true;
            return 1;
        }
        if (parent.ready) {
            // The original keeps its icon until preparation succeeds.
            if (!parent.confirm(window) || !notify(NIM_ADD)) return 1;
#ifdef TAG_TEST
            if (startupFault == RestartFault::lateStall) {
                WaitForSingleObject(parent.cancel.get(), 2000);
                return 1;
            }
#endif
            if (!parent.confirm(window)) return 1;
            parent = {};
            // Preparation can wait for the old menu to close. Count the first
            // full interval from commit, keeping the already validated timer.
            schedule.reset(GetTickCount64());
            // Explorer may have discarded the icon during the second wait.
            updateTray();
        } else if (!notify(NIM_ADD)) {
            restoreTray();
        }
        if (timerFailed) return 1;
        initialized = true;
        MSG msg{};
        BOOL result;
        while ((result = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        return result == -1 || timerFailed ? 1 : 0;
    }
};
} // namespace

int WINAPI wWinMain(_In_ HINSTANCE module, _In_opt_ HINSTANCE, _In_ PWSTR args, _In_ int) {
    Handoff parent;
    if (*args && !parent.join(args)) return 1;
    Handle instance(CreateMutexW(nullptr, FALSE, instanceName));
    const bool existing = GetLastError() == ERROR_ALREADY_EXISTS;
    if (!instance) return 1;
    if (existing && !parent.ready) return 0;
    if (!existing && parent.ready) return 1;
    App app(instance.get());
    return app.run(module, parent);
}
