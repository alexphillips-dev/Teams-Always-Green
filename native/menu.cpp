#include "tray.h"

std::wstring TrayMenu::label(UINT id, const Schedule& state) const {
    switch (id) {
    case Status: return state.running ? L"Status: Running" : L"Status: Stopped";
    case Next:
        if (state.checkKeyboard) return L"Check Scroll Lock";
        if (!state.running) return L"Next run: stopped";
        if (state.paused()) return L"Next run: paused";
        if (const auto n = state.seconds(GetTickCount64()))
            return L"Next run: " + std::to_wstring(n) + L"s";
        return L"Next run: now";
    case Last: {
        if (!state.last.wYear) return L"Last run: never";
        wchar_t time[64]{};
        GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &state.last, L"h:mm:ss tt", time, 64);
        return std::wstring(L"Last run: ") + time;
    }
    case Toggle: return state.running ? L"Stop" : L"Start";
    case RunOnce: return L"Run Once Now";
    case Restart: return L"Restart";
    case Exit: return L"Exit";
    default: return {};
    }
}

void TrayMenu::updateLabel(UINT id, const Schedule& state) {
    auto& text = labels[id];
    wcscpy_s(text.data(), text.size(), label(id, state).c_str());
    names[id] = {MSAA_MENU_SIG, static_cast<DWORD>(wcslen(text.data())), text.data()};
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
    background.reset(CreateSolidBrush(dark ? RGB(32,32,32) : GetSysColor(COLOR_MENU)));
    menu.reset(CreatePopupMenu());
    if (!menu || !font || !bold || !background) {
        menu.reset();
        return 0;
    }
    MENUINFO info{sizeof(info)};
    info.fMask = MIM_BACKGROUND;
    info.hbrBack = background.get();
    SetMenuInfo(menu.get(), &info);
    for (auto id : {Status, Next, Last, Toggle, RunOnce, Restart, Exit}) {
        updateLabel(id, state);
        const bool disabled = id <= Last || (id == Restart && restarting) ||
                              (id == RunOnce && state.checkKeyboard);
        if (((id == Toggle || id == Restart) && !AppendMenuW(menu.get(), MF_SEPARATOR, 0, nullptr)) ||
            !AppendMenuW(menu.get(), MF_OWNERDRAW | (disabled ? MF_GRAYED : 0), id,
                         reinterpret_cast<LPCWSTR>(&names[id]))) {
            menu.reset();
            return 0;
        }
    }
    SetForegroundWindow(owner);
    if (state.active()) SetTimer(owner, countdownTimer, 1000, nullptr);
    const UINT cmd = TrackPopupMenuEx(menu.get(), TPM_RETURNCMD | TPM_RIGHTBUTTON |
        TPM_NONOTIFY | TPM_LEFTALIGN, at.x, at.y, owner, nullptr);
    KillTimer(owner, countdownTimer);
    popup = nullptr;
    menu.reset();
    PostMessageW(owner, WM_NULL, 0, 0);
    return cmd;
}

void TrayMenu::refresh(HWND owner, const Schedule& state, bool all) {
    if (!menu) return;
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
        constexpr wchar_t prefix[] = L"Status: ";
        SIZE extent{};
        GetTextExtentPoint32W(dc, prefix, ARRAYSIZE(prefix) - 1, &extent);
        DrawTextW(dc, prefix, -1, &area, flags);
        area.left += extent.cx;
        SelectObject(dc, bold.get());
        if (!highContrast) SetTextColor(dc, state.running ? green : red);
        DrawTextW(dc, state.running ? L"Running" : L"Stopped", -1, &area, flags);
    } else {
        if (item.itemID <= Exit) DrawTextW(dc, labels[item.itemID].data(), -1, &area, flags);
    }
    RestoreDC(dc, saved);
}
