#pragma once
#include <windows.h>
#include <oleacc.h>
#include <array>
#include <memory>
#include <string>
#include <type_traits>

template<auto Release>
struct Closer {
    template<class T> void operator()(T* object) const noexcept { Release(object); }
};
template<class T, auto Release>
using Owned = std::unique_ptr<std::remove_pointer_t<T>, Closer<Release>>;
using Handle = Owned<HANDLE, CloseHandle>;
using Icon = Owned<HICON, DestroyIcon>;

constexpr UINT trayMessage = WM_APP + 1;
constexpr UINT_PTR scheduleTimer = 1, countdownTimer = 2, restartTimer = 3, shellTimer = 4;
constexpr UINT_PTR sessionTimer = 5, graphicsTimer = 6;
enum Command : UINT { Status = 1, Next, Last, Toggle, RunOnce, Restart, Exit };
constexpr COLORREF runningColor = RGB(34, 197, 94), stoppedColor = RGB(239, 68, 68);
constexpr COLORREF pausedColor = RGB(250, 204, 21);

constexpr UINT shellRetryMs(unsigned failures) {
    return failures <= 3 ? 1000u : failures <= 5 ? 2000u : failures <= 8 ? 5000u :
           failures <= 12 ? 15000u : 30000u;
}

// Only completed mouse activations participate in a double click. Compare
// down times and screen positions, keeping left and right clicks independent.
struct MenuClickHistory {
    UINT command = 0, button = 0;
    DWORD time = 0;
    POINT point{};

    bool accept(UINT id, UINT up, DWORD now, POINT at, DWORD delay, int width, int height) {
        const RECT bounds{point.x - width / 2, point.y - height / 2,
                          point.x + (width + 1) / 2, point.y + (height + 1) / 2};
        if (id == command && button == up && now - time <= delay && PtInRect(&bounds, at)) {
            command = 0;
            return false;
        }
        *this = {id, up, now, at};
        return true;
    }
};

struct Schedule {
    bool running = true;
    bool checkKeyboard = false;
    bool retryRestart = false;
    bool sleeping = false;
    bool locked = false;
    bool disconnected = false;
    DWORD interval = 60'000;
    ULONGLONG due = 0;
    DWORD frozenMs = interval;
    SYSTEMTIME last{};

    bool showingPause() const { return running && paused(); }
    const wchar_t* statusText() const {
        return !running ? L"Stopped" : paused() ? L"Paused" : L"Running";
    }
    bool paused() const { return sleeping || locked || disconnected; }
    bool active() const { return running && !paused(); }
    DWORD remainingMs(ULONGLONG now) const {
        if (showingPause()) return frozenMs;
        return due > now ? static_cast<DWORD>(due - now) : 0;
    }
    void reset(ULONGLONG now) {
        // Capture only the first transition. A lock and sleep can overlap.
        if (showingPause() && due) frozenMs = due > now ? static_cast<DWORD>(due - now) : 0;
        else if (!showingPause()) frozenMs = interval;
        due = active() ? now + interval : 0;
    }
    bool ready(ULONGLONG now) const { return active() && due && now >= due; }
    unsigned seconds(ULONGLONG now) const {
        return due > now ? static_cast<unsigned>((due - now + 999) / 1000) : 0;
    }
};

enum class TapResult { skipped, complete, recovered, interrupted };

// Never replay an accepted prefix. Allow one zero-progress retry after a
// partial batch. If recovery stalls, prioritize releasing an outstanding key
// over sending more toggles. Never defer synthetic input to a later session.
template<class IsDown, class Send>
TapResult tap(IsDown down, Send send) {
    for (int key : {VK_SCROLL, VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN})
        if (down(key)) return TapResult::skipped;

    INPUT events[4]{};
    for (unsigned i = 0; i < 4; ++i) {
        events[i].type = INPUT_KEYBOARD;
        events[i].ki.wVk = VK_SCROLL;
        events[i].ki.dwFlags = (i % 2) ? KEYEVENTF_KEYUP : 0;
    }
    UINT sent = send(4, events);
    if (!sent) return TapResult::skipped;
    if (sent == 4) return TapResult::complete;
    bool retried = false;
    while (sent < 4) {
        const UINT more = send(4 - sent, events + sent);
        if (!more) {
            if (retried) break;
            retried = true;
        }
        sent += more;
    }
    if ((sent % 2) && send(1, events + sent) == 1) ++sent;
    return sent == 4 ? TapResult::recovered : TapResult::interrupted;
}

struct MenuPainter;

class TrayMenu {
    std::unique_ptr<MenuPainter> renderer;
    // MSAA reads these pointers while the popup is open, including on repaint.
    std::array<MSAAMENUINFO, Exit + 1> names{};
    wchar_t labels[Exit + 1][128]{};
    Owned<HMENU, DestroyMenu> menu;
    Owned<HFONT, DeleteObject> font, bold;
    HWND popup = nullptr;
    UINT dpi = 96;
    bool dark = false, highContrast = false, counting = false;
    void countdown(HWND owner, bool active);
    void close(HWND owner);
    int scale(int pixels) const { return MulDiv(pixels, static_cast<int>(dpi), 96); }
    unsigned displayedSeconds = 0;
    void updateLabel(UINT id, const Schedule& state);
public:
#ifdef TAG_TEST
    unsigned frames = 0, testDpi = 0;
    bool failCountdown = false, forceContrast = false, failFrame = false;
    bool hasFonts() const { return font || bold; }
    bool animated() const { return renderer != nullptr; }
#endif
    TrayMenu();
    ~TrayMenu();
    void releaseGraphics(HWND owner);
    bool open() const { return menu != nullptr; }
    bool ticking() const { return counting; }
    void restartCancelled(const Schedule& state);
    UINT inlineCommand(const MSG& msg) const;
    UINT show(HWND owner, POINT at, const Schedule& state, bool restarting, bool redisplay);
    void onIdle(HWND window);
    void refresh(HWND owner, const Schedule& state, bool all = false);
    void measure(MEASUREITEMSTRUCT& item) const;
    void draw(const DRAWITEMSTRUCT& item, const Schedule& state) const;
};

#ifdef TAG_TEST
constexpr wchar_t windowClass[] = L"TeamsAlwaysGreen.Test";
constexpr wchar_t instanceName[] = L"Local\\TeamsAlwaysGreen-Test";
constexpr UINT probeMessage = WM_APP + 50;
enum Probe : WPARAM {
    IsRunning, IsPaused, Batches, Remaining, HasLast, Accelerate, Action, OpenMenu,
    MenuOpen, MenuTicks, ShellRestored, FailRestart, RestartPending, IsReady, NextDraws, CloseMenu,
    InputFault, KeyboardWarning, SessionFault, SessionRetry, SessionFallback, TrayVisible,
    ShellFailures, RetryShell, RestartStage, SessionSample, FailCountdown, MenuFonts,
    Deadline, SessionPolling, CountdownActive, BeginTiming, EndTiming, TotalDrift,
    MaxDelay, MissedRuns, TimingInterrupted, HoldCommit, ExpireDeadline,
    BarMilliseconds, LastDraws, ForceContrast, FailTimer, FailFrame, AnimatedMenu,
    TestDpi, OpenAtPoint, MenuClick, MenuRightClick, NativeMenuOnce
};
enum class RestartFault { none, early, timer, tray, stalled, delayed, icon, lateStall };
enum class InputFaultMode { none, partial, blocked, interrupted };
enum class SessionMode { normal, locked, unlocked, unknown };
#else
constexpr wchar_t windowClass[] = L"TeamsAlwaysGreen.Tray";
constexpr wchar_t instanceName[] = L"Local\\TeamsAlwaysGreen-BareBones";
#endif
