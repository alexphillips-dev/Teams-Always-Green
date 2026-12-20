#include "tray.h"

namespace {
constexpr wchar_t statusPrefix[] = L"Status: ";
}

void TrayMenu::updateLabel(UINT id, const Schedule& state) {
    // Keep the painted text and MSAA name in the same fixed buffer.
    auto& text = labels[id];
    switch (id) {
    case Status:
        wcscpy_s(text, statusPrefix);
        wcscat_s(text, state.statusText());
        break;
    case Next:
        if (state.checkKeyboard) wcscpy_s(text, L"Check Scroll Lock");
        else if (!state.running) wcscpy_s(text, L"Next run: stopped");
        else if (state.paused()) wcscpy_s(text, L"Next run: paused");
        else if (!counting) wcscpy_s(text, L"Next run: scheduled");
        else if (const auto n = state.seconds(GetTickCount64())) {
            wchar_t digits[11]{};
            _ultow_s(n, digits, 10);
            wcscpy_s(text, L"Next run: ");
            wcscat_s(text, digits);
            wcscat_s(text, L"s");
        } else wcscpy_s(text, L"Next run: now");
        break;
    case Last: {
        wchar_t time[64]{};
        if (state.last.wYear && GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &state.last,
                                               L"h:mm:ss tt", time, ARRAYSIZE(time))) {
            wcscpy_s(text, L"Last run: ");
            wcscat_s(text, time);
        } else wcscpy_s(text, state.last.wYear ? L"Last run: unavailable" : L"Last run: never");
        break;
    }
    case Toggle: wcscpy_s(text, state.running ? L"Stop" : L"Start"); break;
    case RunOnce: wcscpy_s(text, L"Run Once Now"); break;
    case Restart: wcscpy_s(text, L"Restart"); break;
    case Exit: wcscpy_s(text, L"Exit"); break;
    default: return;
    }
    names[id] = {MSAA_MENU_SIG, static_cast<DWORD>(wcslen(text)), text};
}

void TrayMenu::countdown(HWND owner, bool active) {
    if (counting == active) return;
    if (active) {
#ifdef TAG_TEST
        if (failCountdown) return;
#endif
        counting = SetTimer(owner, countdownTimer, 1000, nullptr) != 0;
    } else {
        KillTimer(owner, countdownTimer);
        counting = false;
    }
}

void TrayMenu::close(HWND owner) {
    countdown(owner, false);
    popup = nullptr;
    menu.reset();
    font.reset();
    bold.reset();
}

void TrayMenu::restartCancelled() {
    if (!menu) return;
    EnableMenuItem(menu.get(), Restart, MF_BYCOMMAND | MF_ENABLED);
    if (popup) InvalidateRect(popup, nullptr, FALSE);
}

UINT TrayMenu::show(HWND owner, POINT at, const Schedule& state, bool restarting) {
    if (open()) return 0;
    SetWindowPos(owner, nullptr, at.x, at.y, 1, 1, SWP_NOACTIVATE | SWP_NOZORDER);
    dpi = GetDpiForWindow(owner);
    HIGHCONTRASTW contrast{sizeof(contrast)};
    highContrast = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0)
        && (contrast.dwFlags & HCF_HIGHCONTRASTON);
    DWORD light = 1;
    DWORD size = sizeof(light);
    dark = !highContrast && RegGetValueW(HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize",
        L"AppsUseLightTheme", RRF_RT_REG_DWORD, nullptr, &light, &size) == ERROR_SUCCESS && !light;

    NONCLIENTMETRICSW metrics{sizeof(metrics)};
    if (!SystemParametersInfoForDpi(SPI_GETNONCLIENTMETRICS, sizeof(metrics), &metrics, 0, dpi))
        return 0;
    font.reset(CreateFontIndirectW(&metrics.lfMenuFont));
    metrics.lfMenuFont.lfWeight = FW_BOLD;
    bold.reset(CreateFontIndirectW(&metrics.lfMenuFont));
    Owned<HBRUSH, DeleteObject> background(CreateSolidBrush(dark ? RGB(32,32,32) : GetSysColor(COLOR_MENU)));
    menu.reset(CreatePopupMenu());
    if (!menu || !font || !bold || !background) {
        close(owner);
        return 0;
    }
    MENUINFO info{sizeof(info)};
    info.fMask = MIM_BACKGROUND;
    info.hbrBack = background.get();
    SetMenuInfo(menu.get(), &info);
    countdown(owner, state.active());
    for (auto id : {Status, Next, Last, Toggle, RunOnce, Restart, Exit}) {
        updateLabel(id, state);
        const bool disabled = id <= Last || (id == Restart && restarting) ||
                              (id == RunOnce && state.checkKeyboard);
        if (((id == Toggle || id == Restart) && !AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr)) ||
            !AppendMenuW(menu.get(), MF_OWNERDRAW | (disabled ? MF_GRAYED : 0), id,
                         reinterpret_cast<LPCWSTR>(&names[id]))) {
            close(owner);
            return 0;
        }
    }
    SetForegroundWindow(owner);
    const UINT cmd = TrackPopupMenuEx(menu.get(), TPM_RETURNCMD | TPM_RIGHTBUTTON |
        TPM_NONOTIFY | TPM_LEFTALIGN, at.x, at.y, owner, nullptr);
    close(owner);
    PostMessageW(owner, WM_NULL, 0, 0);
    return cmd;
}

void TrayMenu::refresh(HWND owner, const Schedule& state, bool all) {
    if (!menu) return;
    if (all) countdown(owner, state.active());
    updateLabel(Next, state);
    if (all) {
        for (auto id : {Status, Last, Toggle}) updateLabel(id, state);
        EnableMenuItem(menu.get(), RunOnce, MF_BYCOMMAND | (state.checkKeyboard ? MF_GRAYED : MF_ENABLED));
    }
    if (!popup || !IsWindow(popup)) return;
    RECT rect{};
    if (!all && GetMenuItemRect(owner, menu.get(), 1, &rect)) {
        MapWindowPoints(nullptr, popup, reinterpret_cast<POINT*>(&rect), 2);
        InvalidateRect(popup, &rect, FALSE);
    } else {
        InvalidateRect(popup, nullptr, FALSE);
    }
}

void TrayMenu::measure(MEASUREITEMSTRUCT& item) const {
    item.itemWidth = scale(190);
    item.itemHeight = scale(25);
}

void TrayMenu::draw(const DRAWITEMSTRUCT& item, const Schedule& state) const {
    const bool selected = (item.itemState & ODS_SELECTED) && !(item.itemState & ODS_DISABLED);
    HDC dc = item.hDC;
    const int saved = SaveDC(dc);
    RECT area = item.rcItem;
    const auto fill = selected ? (dark ? RGB(64,64,64) : GetSysColor(COLOR_HIGHLIGHT))
                               : (dark ? RGB(32,32,32) : GetSysColor(COLOR_MENU));
    SetDCBrushColor(dc, fill);
    FillRect(dc, &area, static_cast<HBRUSH>(GetStockObject(DC_BRUSH)));
    SetBkMode(dc, TRANSPARENT);
    const auto text = dark ? RGB(245,245,245) : GetSysColor(selected ? COLOR_HIGHLIGHTTEXT : COLOR_MENUTEXT);
    const auto muted = dark ? RGB(186,186,186) : GetSysColor(COLOR_GRAYTEXT);
    SetTextColor(dc, (item.itemState & ODS_DISABLED) && item.itemID != Status ? muted : text);
    SelectObject(dc, font.get());
    area.left += scale(12);
    constexpr UINT flags = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX;
    if (item.itemID == Status) {
        SIZE extent{};
        GetTextExtentPoint32W(dc, statusPrefix, ARRAYSIZE(statusPrefix) - 1, &extent);
        DrawTextW(dc, statusPrefix, -1, &area, flags);
        area.left += extent.cx;
        SelectObject(dc, bold.get());
        if (!highContrast) SetTextColor(dc, state.running ? green : red);
        DrawTextW(dc, state.statusText(), -1, &area, flags);
    } else {
        if (item.itemID <= Exit) DrawTextW(dc, labels[item.itemID], -1, &area, flags);
    }
    RestoreDC(dc, saved);
}
