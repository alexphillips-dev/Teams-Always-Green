#pragma once
#include <windows.h>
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
enum Command : UINT { Status = 1, Next, Last, Toggle, RunOnce, Restart, Exit };
constexpr COLORREF green = RGB(34, 197, 94), red = RGB(239, 68, 68);

struct Schedule {
    bool running = true;
    bool sleeping = false;
    bool locked = false;
    bool disconnected = false;
    DWORD interval = 60'000;
    ULONGLONG due = 0;
    SYSTEMTIME last{};

    bool paused() const { return sleeping || locked || disconnected; }
    bool active() const { return running && !paused(); }
    void reset(ULONGLONG now) { due = active() ? now + interval : 0; }
    bool ready(ULONGLONG now) const { return active() && due && now >= due; }
    unsigned seconds(ULONGLONG now) const {
        return due > now ? static_cast<unsigned>((due - now + 999) / 1000) : 0;
    }
};

// Keep the two toggles in one batch. If Windows accepts a prefix, only send
// the remaining events so a key-down is never repeated.
template<class IsDown, class Send>
bool tap(IsDown down, Send send) {
    for (int key : {VK_SCROLL, VK_CONTROL, VK_SHIFT, VK_MENU, VK_LWIN, VK_RWIN})
        if (down(key)) return false;

    INPUT events[4]{};
    for (unsigned i = 0; i < 4; ++i) {
        events[i].type = INPUT_KEYBOARD;
        events[i].ki.wVk = VK_SCROLL;
        events[i].ki.dwFlags = i % 2 ? KEYEVENTF_KEYUP : 0;
    }
    UINT sent = send(4, events);
    if (sent == 4) return true;
    while (sent && sent < 4) {
        const UINT more = send(4 - sent, events + sent);
        if (!more) break;
        sent += more;
    }
    return false;
}

class TrayMenu {
    Owned<HMENU, DestroyMenu> menu;
    Owned<HFONT, DeleteObject> font, bold;
    Owned<HBRUSH, DeleteObject> background;
    HWND popup = nullptr;
    UINT dpi = 96;
    bool dark = false, highContrast = false;
    int scale(int pixels) const { return MulDiv(pixels, dpi, 96); }
    std::wstring label(UINT id, const Schedule& state) const;
public:
    bool open() const { return menu != nullptr; }
    UINT show(HWND owner, POINT at, const Schedule& state, bool restarting);
    void onIdle(HWND window) { popup = window; }
    void refresh(HWND owner, bool all = false);
    void measure(MEASUREITEMSTRUCT& item) const;
    void draw(const DRAWITEMSTRUCT& item, const Schedule& state) const;
};

#ifdef TAG_TEST
constexpr wchar_t windowClass[] = L"TeamsAlwaysGreen.Test";
constexpr wchar_t instanceName[] = L"Local\\TeamsAlwaysGreen-Test";
constexpr UINT probeMessage = WM_APP + 50;
enum Probe : WPARAM {
    IsRunning, IsPaused, Batches, Remaining, HasLast, Accelerate, Action, OpenMenu,
    MenuOpen, MenuTicks, ShellRestored, FailRestart, RestartPending, IsReady, NextDraws, CloseMenu
};
#else
constexpr wchar_t windowClass[] = L"TeamsAlwaysGreen.Tray";
constexpr wchar_t instanceName[] = L"Local\\TeamsAlwaysGreen-BareBones";
#endif
