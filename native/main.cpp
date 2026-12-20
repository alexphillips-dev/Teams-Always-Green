#include "tray.h"
#include "resource.h"
#include <shellapi.h>
#include <windowsx.h>
#include <wtsapi32.h>
#include <optional>

namespace {
Icon statusIcon(COLORREF color) {
    // Render the embedded 32-bit icon to a top-down BGRA surface, then add
    // the same opaque white outline and status dot as the original tray.
    constexpr int side = 32;
    Icon base(static_cast<HICON>(LoadImageW(GetModuleHandleW(nullptr), MAKEINTRESOURCEW(IDI_TRAY),
                                           IMAGE_ICON, side, side, LR_DEFAULTCOLOR)));
    Owned<HDC, DeleteDC> dc(CreateCompatibleDC(nullptr));
    if (!base || !dc) return {};
    BITMAPINFO info{};
    info.bmiHeader = {sizeof(BITMAPINFOHEADER), side, -side, 1, 32, BI_RGB};
    void* pixels = nullptr;
    Owned<HBITMAP, DeleteObject> image(CreateDIBSection(dc.get(), &info, DIB_RGB_COLORS, &pixels, nullptr, 0));
    std::array<BYTE, side * side / 8> zeros{};
    Owned<HBITMAP, DeleteObject> mask(CreateBitmap(side, side, 1, 1, zeros.data()));
    if (!image || !mask) return {};
    const auto old = SelectObject(dc.get(), image.get());
    ZeroMemory(pixels, side * side * sizeof(DWORD));
    const BOOL drawn = DrawIconEx(dc.get(), 0, 0, base.get(), side, side, 0, nullptr, DI_NORMAL);
    SelectObject(dc.get(), old);
    if (!drawn) return {};
    GdiFlush();
    const DWORD dot = 0xff000000u | RGB(GetBValue(color), GetGValue(color), GetRValue(color));
    for (int y = 18; y < side; ++y) {
        for (int x = 18; x < side; ++x) {
            const int d = (x - 24) * (x - 24) + (y - 24) * (y - 24);
            if (d <= 42) static_cast<DWORD*>(pixels)[y * side + x] = d <= 20 ? dot : 0xffffffffu;
        }
    }
    ICONINFO icon{TRUE, 0, 0, mask.get(), image.get()};
    return Icon(CreateIconIndirect(&icon));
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

struct Handoff {
    Handle ready, go, process;
    ULONGLONG expires = 0;
#ifdef TAG_TEST
    bool simulateFailure = false;
#endif

    bool events(const std::wstring& token, bool create) {
        const auto name = std::wstring(instanceName) + L"-" + token;
        auto get = [create](const std::wstring& key) -> Handle {
            if (!create) return Handle(OpenEventW(SYNCHRONIZE | EVENT_MODIFY_STATE, FALSE, key.c_str()));
            Handle result(CreateEventW(nullptr, FALSE, FALSE, key.c_str()));
            if (GetLastError() == ERROR_ALREADY_EXISTS) result.reset();
            return result;
        };
        ready = get(name + L"-ready");
        go = get(name + L"-go");
        return ready && go;
    }

    bool launch() {
        wchar_t path[32768]{};
        const auto length = GetModuleFileNameW(nullptr, path, ARRAYSIZE(path));
        if (!length || length == ARRAYSIZE(path)) return false;
        const auto token = std::to_wstring(GetCurrentProcessId()) + L"-" + std::to_wstring(GetTickCount64());
        if (!events(token, true)) return false;
        auto command = L"\"" + std::wstring(path) + L"\" --restart " + token;
#ifdef TAG_TEST
        if (simulateFailure) command += L"-0"; // Nonexistent parent's events
#endif
        STARTUPINFOW start{sizeof(start)};
        PROCESS_INFORMATION child{};
        if (!CreateProcessW(path, command.data(), nullptr, nullptr, FALSE, 0, nullptr, nullptr,
                            &start, &child)) return false;
        CloseHandle(child.hThread);
        process.reset(child.hProcess);
        expires = GetTickCount64() + 15000;
        return true;
    }
};

class App {
    HWND window = nullptr;
    Schedule schedule;
    TrayMenu menu;
    Icon running, stopped;
    Handoff child;
    UINT taskbarCreated = RegisterWindowMessageW(L"TaskbarCreated");
    bool registered = false, checkSession = false, initialized = false;
    unsigned shellRetries = 0;
#ifdef TAG_TEST
    unsigned batches = 0, menuTicks = 0, restored = 0, nextDraws = 0;
#endif

    bool notify(DWORD operation) const {
        NOTIFYICONDATAW data{sizeof(data)};
        data.hWnd = window;
        data.uID = 1;
        data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP | NIF_SHOWTIP;
        data.uCallbackMessage = trayMessage;
        data.hIcon = schedule.running ? running.get() : stopped.get();
#ifdef TAG_TEST
        wcscpy_s(data.szTip, L"Tray performance test");
#else
        wcscpy_s(data.szTip, schedule.running ? L"Teams Always Green - Running" : L"Teams Always Green - Stopped");
#endif
        if (!Shell_NotifyIconW(operation, &data)) return false;
        if (operation == NIM_ADD) {
            data.uVersion = NOTIFYICON_VERSION_4;
            if (!Shell_NotifyIconW(NIM_SETVERSION, &data)) {
                Shell_NotifyIconW(NIM_DELETE, &data);
                return false;
            }
        }
        return true;
    }

    void restoreTray() {
        if (notify(NIM_ADD) || notify(NIM_MODIFY)) {
            KillTimer(window, shellTimer);
            shellRetries = 0;
#ifdef TAG_TEST
            ++restored;
#endif
        } else if (++shellRetries > 15 || !SetTimer(window, shellTimer, 1000, nullptr)) {
            // Never keep scheduling input without a way to control the app.
            PostMessageW(window, WM_CLOSE, 0, 0);
        }
    }

    void resetSchedule() {
        KillTimer(window, scheduleTimer);
        KillTimer(window, countdownTimer);
        schedule.reset(GetTickCount64());
        if (schedule.active()) {
            if (!SetTimer(window, scheduleTimer, schedule.interval, nullptr)) {
                PostMessageW(window, WM_CLOSE, 0, 0);
                return;
            }
            if (menu.open()) SetTimer(window, countdownTimer, 1000, nullptr);
        }
        menu.refresh(window, true);
    }

    void runOnce() {
        if (schedule.paused() || shellRetries || (checkSession && !sessionActive().value_or(false))) return;
#ifdef TAG_TEST
        const bool accepted = tap([](int) { return false; }, [this](UINT n, INPUT*) { ++batches; return n; });
#else
        const bool accepted = tap([](int key) { return GetAsyncKeyState(key) < 0; },
                                  [](UINT n, INPUT* events) { return SendInput(n, events, sizeof(INPUT)); });
#endif
        if (accepted) GetLocalTime(&schedule.last);
    }

    void perform(UINT command) {
        switch (command) {
        case Toggle:
            schedule.running = !schedule.running;
            resetSchedule();
            if (!notify(NIM_MODIFY)) restoreTray();
            break;
        case RunOnce:
            runOnce();
            resetSchedule();
            break;
        case Restart:
            if (child.process) break;
            if (!child.launch() || !SetTimer(window, restartTimer, 50, nullptr)) child = {};
            break;
        case Exit:
            PostMessageW(window, WM_CLOSE, 0, 0);
            break;
        }
    }

    void timer(UINT_PTR id) {
        switch (id) {
        case scheduleTimer: {
            const auto now = GetTickCount64();
            if (schedule.ready(now)) {
                runOnce();
                resetSchedule();
            } else if (schedule.active() && schedule.due > now) {
                // An early or stale WM_TIMER must not skip a whole interval.
                SetTimer(window, scheduleTimer, static_cast<UINT>(schedule.due - now), nullptr);
            }
            break;
        }
        case countdownTimer:
            if (menu.open()) {
                menu.refresh(window);
#ifdef TAG_TEST
                ++menuTicks;
#endif
            }
            break;
        case restartTimer:
            if (!child.process) break;
            if (WaitForSingleObject(child.process.get(), 0) != WAIT_TIMEOUT ||
                GetTickCount64() >= child.expires) {
                KillTimer(window, restartTimer);
                child = {};
            } else if (WaitForSingleObject(child.ready.get(), 0) == WAIT_OBJECT_0) {
                KillTimer(window, restartTimer);
                if (SetEvent(child.go.get())) {
                    KillTimer(window, scheduleTimer);
                    DestroyWindow(window);
                } else child = {};
            }
            break;
        case shellTimer:
            if (shellRetries) restoreTray();
            break;
        }
    }

    void refreshSession() {
        const auto active = sessionActive();
        checkSession = !registered || !active.has_value();
        schedule.locked = registered && active == false;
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
        resetSchedule();
    }

    void show(POINT at) {
        if (!initialized || menu.open()) return;
        if (at.x == -1 && at.y == -1) GetCursorPos(&at);
        perform(menu.show(window, at, schedule, child.process != nullptr));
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
            resetSchedule();
            return 1;
        case Action: perform(static_cast<UINT>(argument)); return 1;
        case OpenMenu: show({100,100}); return 1;
        case MenuOpen: return menu.open();
        case MenuTicks: return menuTicks;
        case NextDraws: return nextDraws;
        case CloseMenu: return EndMenu();
        case ShellRestored: return restored;
        case FailRestart: child.simulateFailure = argument != 0; return 1;
        case RestartPending: return child.process != nullptr;
        }
        return 0;
    }
#endif

    LRESULT message(UINT msg, WPARAM w, LPARAM l) {
        if (taskbarCreated && msg == taskbarCreated && initialized) {
            restoreTray();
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
                resetSchedule();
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
            if (registered) WTSUnRegisterSessionNotification(window);
            notify(NIM_DELETE);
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
    ~App() { if (window && IsWindow(window)) DestroyWindow(window); }
    int run(HINSTANCE module, Handoff& parent) {
        running = statusIcon(green);
        stopped = statusIcon(red);
        if (!running || !stopped) return 1;
        WNDCLASSW wc{};
        wc.hInstance = module;
        wc.lpfnWndProc = dispatch;
        wc.lpszClassName = windowClass;
        if (!RegisterClassW(&wc) || !CreateWindowExW(WS_EX_TOOLWINDOW, windowClass, L"", WS_POPUP,
            0, 0, 1, 1, nullptr, nullptr, module, this)) return 1;
        registered = WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) != FALSE;
        refreshSession();
        if (!notify(NIM_ADD)) {
            if (parent.ready) return 1;
            restoreTray();
        }
        if (parent.ready) {
            // The incumbent remains usable until this process owns a functioning tray.
            if (!SetEvent(parent.ready.get()) || WaitForSingleObject(parent.go.get(), 20000) != WAIT_OBJECT_0)
                return 1;
            parent = {};
        }
        initialized = true;
        resetSchedule();
        MSG msg{};
        BOOL result;
        while ((result = GetMessageW(&msg, nullptr, 0, 0)) > 0) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        return result == -1 ? 1 : 0;
    }
};
} // namespace

int WINAPI wWinMain(HINSTANCE module, HINSTANCE, PWSTR args, int) {
    const std::wstring command(args);
    Handoff parent;
    if (!command.empty()) {
        constexpr wchar_t prefix[] = L"--restart ";
        if (!command.starts_with(prefix)) return 1;
        const auto token = command.substr(ARRAYSIZE(prefix) - 1);
        if (token.empty() || token.size() > 40 || token.find_first_not_of(L"0123456789-") != std::wstring::npos ||
            !parent.events(token, false)) return 1;
    }
    Handle instance(CreateMutexW(nullptr, FALSE, instanceName));
    const bool existing = GetLastError() == ERROR_ALREADY_EXISTS;
    if (!instance) return 1;
    if (existing && !parent.ready) return 0;
    if (!existing && parent.ready) return 1;
    App app;
    return app.run(module, parent);
}
