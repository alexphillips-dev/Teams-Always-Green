#include "tray.h"
#include <algorithm>
#include <cstdlib>
#include <d2d1.h>
#include <dwrite.h>
#include <dwmapi.h>
#include <wrl/client.h>

namespace {
constexpr wchar_t statusPrefix[] = L"Status: ";

void lastRunLabel(wchar_t (&text)[128], const SYSTEMTIME& last) {
    wchar_t time[64]{};
    if (last.wYear && GetTimeFormatEx(LOCALE_NAME_USER_DEFAULT, 0, &last,
                                     L"h:mm:ss tt", time, ARRAYSIZE(time))) {
        wcscpy_s(text, L"Last run: ");
        wcscat_s(text, time);
    } else wcscpy_s(text, last.wYear ? L"Last run: unavailable" : L"Last run: never");
}
}

using Microsoft::WRL::ComPtr;

struct MenuPainter {
    ComPtr<ID2D1DCRenderTarget> target;
    ComPtr<ID2D1SolidColorBrush> brush;
    ComPtr<IDWriteFactory> writer;
    ComPtr<IDWriteTextFormat> body, title, detail, icons;
    float scale = 1;
    bool dark = false, valid = false;
    // Avoid remeasuring the same timestamp on every animation frame.
    wchar_t cachedTime[128]{};
    float cachedWidth = 0;
    long lastEdge = -1;

    // Six antialiased positions per physical pixel keep motion smooth at low DPI.
    long edgeStep(const Schedule& state, LONG pixels) const {
        const float length = static_cast<float>(pixels) - 28.f * scale;
        const float remaining = static_cast<float>(state.remainingMs(GetTickCount64()));
        return static_cast<long>(length * 6.f * remaining / static_cast<float>(state.interval));
    }

    bool init(UINT dpi, bool night, LONG fontHeight) {
        dark = night;
        if (valid) {
            setScale(dpi, fontHeight);
            return true;
        }
        ComPtr<ID2D1Factory> factory;
        if (FAILED(D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, factory.GetAddressOf())) ||
            FAILED(DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, __uuidof(IDWriteFactory),
                reinterpret_cast<IUnknown**>(writer.GetAddressOf())))) return false;
        const auto props = D2D1::RenderTargetProperties(D2D1_RENDER_TARGET_TYPE_SOFTWARE,
            D2D1::PixelFormat(DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_IGNORE));
        if (FAILED(factory->CreateDCRenderTarget(&props, &target)) ||
            FAILED(target->CreateSolidColorBrush(D2D1::ColorF(0u), &brush))) return false;

        setScale(dpi, fontHeight);
        ComPtr<IDWriteFontCollection> fonts;
        if (FAILED(writer->GetSystemFontCollection(&fonts))) return false;
        auto available = [&](const wchar_t* name) {
            UINT32 index{};
            BOOL found{};
            return SUCCEEDED(fonts->FindFamilyName(name, &index, &found)) && found;
        };
        auto face = available(L"Segoe UI Variable Text") ? L"Segoe UI Variable Text" : L"Segoe UI";
        auto glyphs = available(L"Segoe Fluent Icons") ? L"Segoe Fluent Icons" : L"Segoe MDL2 Assets";
        auto format = [&](ComPtr<IDWriteTextFormat>& result, const wchar_t* family,
                          float size, DWRITE_FONT_WEIGHT weight) {
            return SUCCEEDED(writer->CreateTextFormat(family, nullptr, weight, DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_STRETCH_NORMAL, size, L"", &result)) &&
                SUCCEEDED(result->SetParagraphAlignment(DWRITE_PARAGRAPH_ALIGNMENT_CENTER)) &&
                SUCCEEDED(result->SetWordWrapping(DWRITE_WORD_WRAPPING_NO_WRAP));
        };
        valid = format(body, face, 14, DWRITE_FONT_WEIGHT_NORMAL) &&
               format(title, face, 16, DWRITE_FONT_WEIGHT_SEMI_BOLD) &&
               format(detail, face, 13, DWRITE_FONT_WEIGHT_NORMAL) &&
               format(icons, glyphs, 15, DWRITE_FONT_WEIGHT_NORMAL);
        return valid;
    }

    void setScale(UINT dpi, LONG fontHeight) {
        constexpr float compactScale = 0.875f;
        scale = compactScale * std::max(static_cast<float>(dpi) / 96.f,
                                        static_cast<float>(std::abs(fontHeight)) / 12.f);
        target->SetDpi(96 * scale, 96 * scale);
    }

    float textWidth(const wchar_t* value) const {
        ComPtr<IDWriteTextLayout> layout;
        DWRITE_TEXT_METRICS metrics{};
        if (FAILED(writer->CreateTextLayout(value, static_cast<UINT32>(wcslen(value)), detail.Get(), 800, 40, &layout)) ||
            FAILED(layout->GetMetrics(&metrics))) return 0;
        return metrics.width;
    }

    void measure(MEASUREITEMSTRUCT& item, const wchar_t* label) const {
        // Leave space for the system gutters and both columns even before the first tap.
        float width = 164;
        if (item.itemID == Last) {
            width = std::max(width, textWidth(label) + 20);
            SYSTEMTIME sample{2000, 1, 0, 1, 10, 59, 59, 0};
            wchar_t text[128]{};
            for (WORD hour : std::array<WORD, 2>{10, 22}) {
                sample.wHour = hour;
                lastRunLabel(text, sample);
                width = std::max(width, textWidth(text) + 20);
            }
        }
        constexpr float heights[] = {0, 40, 22, 44, 34, 34, 34, 48};
        item.itemWidth = static_cast<UINT>(width * scale + .5f);
        item.itemHeight = static_cast<UINT>(heights[item.itemID] * scale + .5f);
    }

    bool paint(const DRAWITEMSTRUCT& item, const Schedule& state, const wchar_t* label, bool counting,
               bool barOnly = false) {
        const auto& r = item.rcItem;
        if (!valid || FAILED(target->BindDC(item.hDC, &r))) {
            valid = false;
            return false;
        }
        const float w = static_cast<float>(r.right - r.left) / scale;
        const float h = static_cast<float>(r.bottom - r.top) / scale;
        const UINT id = item.itemID;
        const bool disabled = (item.itemState & ODS_DISABLED) != 0;
        const bool hover = !disabled && (item.itemState & ODS_SELECTED);
        const auto ink = dark ? 0xf6f6f6u : 0x191919u;
        const auto muted = dark ? 0xbcbcbcu : 0x606060u;
        const auto greenInk = dark ? 0x50db91u : 0x087842u;
        const auto redInk = dark ? 0xff8989u : 0xb21e28u;
        const auto amber = dark ? 0xffd64au : 0x926400u;
        const auto yellowFill = dark ? 0xffd64au : 0xe4ac00u;
        const auto rule = dark ? 0x414141u : 0xdededeu;
        auto color = [&](UINT rgb) {
            brush->SetColor(D2D1::ColorF(rgb));
            return brush.Get();
        };
        auto box = [&](float x, float y, float right, float bottom, float radius, UINT rgb) {
            target->FillRoundedRectangle(D2D1::RoundedRect(D2D1::RectF(x,y,right,bottom),
                radius, radius), color(rgb));
        };
        auto text = [&](const wchar_t* value, IDWriteTextFormat* format, float x, float y,
                        float right, UINT rgb) {
            target->DrawText(value, static_cast<UINT32>(wcslen(value)), format, D2D1::RectF(x,y-12,right,y+12),
                color(rgb), D2D1_DRAW_TEXT_OPTIONS_CLIP);
        };
        target->BeginDraw();
        target->Clear(D2D1::ColorF(dark ? 0x242424u : 0xfafafau));
        if (id == Status) {
            const auto accent = state.showingPause() || state.checkKeyboard ? yellowFill :
                                state.running ? greenInk : redInk;
            target->FillEllipse(D2D1::Ellipse(D2D1::Point2F(20,22),5,5), color(accent));
            text(state.statusText(), title.Get(), 34, 22, w-14, state.showingPause() ? amber : ink);
        } else if (id == Next || id == Last) {
            if (id == Next && state.checkKeyboard) {
                text(label, detail.Get(), 14, 11, w-14, amber);
            } else if (!barOnly) {
                const auto separator = wcschr(label, L':');
                const auto value = separator ? separator + 2 : label;
                if (id == Last && wcscmp(cachedTime, value) != 0) {
                    wcscpy_s(cachedTime, value);
                    cachedWidth = textWidth(value);
                }
                const float x = w - 14 - (id == Last ? cachedWidth : textWidth(value));
                text(id == Next ? L"Next run" : L"Last run", detail.Get(), 14, 11, x-4, muted);
                text(value, detail.Get(), x, 11, w-10, ink);
            }
            if (id == Last) {
                if (state.showingPause() || (state.active() && counting)) {
                    const auto left = state.remainingMs(GetTickCount64());
                    const float fraction = std::min(1.f, static_cast<float>(left) / static_cast<float>(state.interval));
                    const float top = barOnly ? 28.f - static_cast<float>(barOffset()) / scale : 28.f;
                    box(14, top, w-14, top+3, 1.5f, rule);
                    if (fraction > 0) box(14, top, 14+(w-28)*fraction, top+3, 1.5f,
                                          state.showingPause() ? yellowFill : greenInk);
                } else box(14, 29, w-14, 30, 0, rule);
            }
        } else {
            const float y = id == Exit ? 26.f : h/2;
            if (id == Exit) box(14, 4, w-14, 5, 0, rule);
            if (hover) box(3, y-16, w-3, y+16, 5, id == Exit ?
                (dark ? 0x482b2du : 0xffe8e8u) : (dark ? 0x393939u : 0xecececu));
            const auto fg = disabled ? muted : hover && id == Exit ? redInk : ink;
            const auto glyph = id == Exit ? L"\xE7E8" : id == Restart ? L"\xE72C" :
                id == RunOnce ? L"\xE945" : state.running ? L"\xE71A" : L"\xE768";
            text(glyph, icons.Get(), 14, y, 36, id == Toggle && !state.running ? greenInk : fg);
            text(label, body.Get(), 43, y, w-10, fg);
        }
        valid = SUCCEEDED(target->EndDraw());
        return valid;
    }

    LONG barOffset() const { return static_cast<LONG>(25 * scale); }
};

TrayMenu::TrayMenu() = default;
TrayMenu::~TrayMenu() = default;

void TrayMenu::releaseGraphics(HWND owner) {
    KillTimer(owner, graphicsTimer);
    if (!open()) renderer.reset();
}

void TrayMenu::onIdle(HWND window) {
    if (!window || popup == window) return;
    popup = window;
    if (!renderer) return;
    // Native menus can keep their square non-client frame even with DWM rounding.
    const BOOL night = dark;
    constexpr DWORD immersiveDarkMode = 20;
    DwmSetWindowAttribute(window, immersiveDarkMode, &night, sizeof(night));
    RECT bounds{};
    if (!GetWindowRect(window, &bounds)) return;
    const int diameter = scale(16);
    HRGN corners = CreateRoundRectRgn(1, 1, bounds.right - bounds.left, bounds.bottom - bounds.top,
                                      diameter, diameter);
    if (corners && !SetWindowRgn(window, corners, TRUE)) DeleteObject(corners);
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
        displayedSeconds = state.seconds(GetTickCount64());
        if (state.checkKeyboard) wcscpy_s(text, L"Check Scroll Lock");
        else if (!state.running) wcscpy_s(text, L"Next run: stopped");
        else if (state.paused()) wcscpy_s(text, L"Next run: paused");
        else if (!counting) wcscpy_s(text, L"Next run: scheduled");
        else if (const auto n = displayedSeconds) {
            wchar_t digits[11]{};
            _ultow_s(n, digits, 10);
            wcscpy_s(text, L"Next run: ");
            wcscat_s(text, digits);
            wcscat_s(text, L"s");
        } else wcscpy_s(text, L"Next run: now");
        break;
    case Last: lastRunLabel(text, state.last); break;
    case Toggle: wcscpy_s(text, state.running ? L"Stop" : L"Start"); break;
    case RunOnce: wcscpy_s(text, L"Run Once Now"); break;
    case Restart: wcscpy_s(text, state.retryRestart ? L"Retry Restart" : L"Restart"); break;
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
        // Only the open, animated menu needs subsecond updates.
        counting = SetTimer(owner, countdownTimer, renderer ? 33u : 1000u, nullptr) != 0;
    } else {
        KillTimer(owner, countdownTimer);
        counting = false;
    }
}

void TrayMenu::close(HWND owner) {
    countdown(owner, false);
    popup = nullptr;
    menu.reset();
    // Reuse DirectWrite resources across rapid reopens, then release them at idle.
    if (renderer && (!renderer->valid || !SetTimer(owner, graphicsTimer, 10000, nullptr)))
        releaseGraphics(owner);
    font.reset();
    bold.reset();
}

// Only these actions can run while the native popup remains active.
UINT TrayMenu::inlineCommand(const MSG& msg) const {
    if (!menu) return 0;
    for (auto id : {Toggle, RunOnce}) {
        const UINT flags = GetMenuState(menu.get(), id, MF_BYCOMMAND);
        if (flags & (MF_DISABLED | MF_GRAYED)) continue;
        if (msg.message == WM_KEYDOWN) {
            if (flags & MF_HILITE) return id;
        } else {
            RECT bounds{};
            if (GetMenuItemRect(nullptr, menu.get(), id - 1, &bounds) && PtInRect(&bounds, msg.pt))
                return id;
        }
    }
    return 0;
}

void TrayMenu::restartCancelled(const Schedule& state) {
    if (!menu) return;
    updateLabel(Restart, state);
    EnableMenuItem(menu.get(), Restart, MF_BYCOMMAND | MF_ENABLED);
    if (popup) InvalidateRect(popup, nullptr, FALSE);
}

UINT TrayMenu::show(HWND owner, POINT at, const Schedule& state, bool restarting, bool redisplay) {
    if (open()) return 0;
    SetWindowPos(owner, nullptr, at.x, at.y, 1, 1, SWP_NOACTIVATE | SWP_NOZORDER);
    dpi = GetDpiForWindow(owner);
#ifdef TAG_TEST
    if (testDpi) dpi = testDpi;
#endif
    HIGHCONTRASTW contrast{sizeof(contrast)};
    highContrast = SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0)
        && (contrast.dwFlags & HCF_HIGHCONTRASTON);
#ifdef TAG_TEST
    if (forceContrast) highContrast = true;
#endif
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
    Owned<HBRUSH, DeleteObject> background(CreateSolidBrush(dark ? RGB(36,36,36) : highContrast ? GetSysColor(COLOR_MENU) : RGB(250,250,250)));
    menu.reset(CreatePopupMenu());
    if (!menu || !font || !bold || !background) {
        close(owner);
        return 0;
    }
    MENUINFO info{sizeof(info)};
    info.fMask = MIM_BACKGROUND;
    info.hbrBack = background.get();
    SetMenuInfo(menu.get(), &info);
    KillTimer(owner, graphicsTimer);
    if (highContrast) renderer.reset();
    else {
        if (!renderer) renderer = std::make_unique<MenuPainter>();
        if (!renderer->init(dpi, dark, metrics.lfMenuFont.lfHeight)) renderer.reset();
    }
    countdown(owner, state.active());
    for (auto id : {Status, Next, Last, Toggle, RunOnce, Restart, Exit}) {
        updateLabel(id, state);
        const bool disabled = id <= Last || (id == Restart && restarting) ||
                              (id == RunOnce && state.checkKeyboard);
        if (!AppendMenuW(menu.get(), MF_OWNERDRAW | (disabled ? MF_GRAYED : 0), id,
                         reinterpret_cast<LPCWSTR>(&names[id]))) {
            close(owner);
            return 0;
        }
    }
    SetForegroundWindow(owner);
    const auto cmd = static_cast<UINT>(TrackPopupMenuEx(menu.get(), TPM_RETURNCMD | TPM_RIGHTBUTTON |
        TPM_NONOTIFY | TPM_LEFTALIGN | (redisplay ? TPM_NOANIMATION : 0), at.x, at.y, owner, nullptr));
    close(owner);
    PostMessageW(owner, WM_NULL, 0, 0);
    return cmd;
}

void TrayMenu::refresh(HWND owner, const Schedule& state, bool all) {
    if (!menu) return;
    if (all) countdown(owner, state.active());
    const bool secondChanged = displayedSeconds != state.seconds(GetTickCount64());
    if (all || secondChanged) updateLabel(Next, state);
    if (all) {
        for (auto id : {Status, Last, Toggle}) updateLabel(id, state);
        EnableMenuItem(menu.get(), RunOnce, MF_BYCOMMAND | (state.checkKeyboard ? MF_GRAYED : MF_ENABLED));
    }
    if (!popup || !IsWindow(popup)) return;
    if (all) {
        InvalidateRect(popup, nullptr, FALSE);
        return;
    }
    // A native popup can redraw every item even for a narrow invalidation.
    // Paint only the strip between whole seconds. Normal WM_DRAWITEM still
    // handles exposure, hover and state changes.
    auto drawFrame = [&](UINT id) {
        DRAWITEMSTRUCT frame{};
        frame.itemID = id;
        if (!GetMenuItemRect(nullptr, menu.get(), id - 1, &frame.rcItem)) return false;
        MapWindowPoints(nullptr, popup, reinterpret_cast<POINT*>(&frame.rcItem), 2);
        if (id == Last) {
            const auto step = renderer->edgeStep(state, frame.rcItem.right - frame.rcItem.left);
            if (renderer->valid && renderer->lastEdge == step) return true;
            renderer->lastEdge = step;
            frame.rcItem.top += renderer->barOffset();
            frame.rcItem.bottom -= renderer->barOffset() / 3;
        }
        frame.hDC = GetDC(popup);
        if (!frame.hDC) return false;
        const bool ok = renderer->paint(frame, state, labels[id], counting, id == Last);
        ReleaseDC(popup, frame.hDC);
#ifdef TAG_TEST
        if (ok && id == Last) ++frames;
#endif
        return ok;
    };
    if (renderer) {
#ifdef TAG_TEST
        if (failFrame) renderer->valid = false;
#endif
        if (drawFrame(Last) && (!secondChanged || drawFrame(Next))) return;
        // A failed frame cannot animate. Use the GDI refresh cadence until re-open.
        countdown(owner, false);
        renderer.reset();
        countdown(owner, state.active());
        updateLabel(Next, state);
    }
    InvalidateRect(popup, nullptr, FALSE);
}

void TrayMenu::measure(MEASUREITEMSTRUCT& item) const {
    if (item.itemID < Status || item.itemID > Exit) return;
    if (renderer) {
        renderer->measure(item, labels[item.itemID]);
        return;
    }
    item.itemHeight = static_cast<UINT>(scale(25));
    item.itemWidth = static_cast<UINT>(scale(120));

    HDC dc = GetDC(nullptr);
    if (!dc) return;
    const auto original = SelectObject(dc, font.get());
    const auto width = [dc](const wchar_t* text) {
        SIZE size{};
        GetTextExtentPoint32W(dc, text, lstrlenW(text), &size);
        return size.cx;
    };
    LONG pixels;
    if (item.itemID == Status) {
        const LONG prefix = width(statusPrefix);
        SelectObject(dc, bold.get());
        pixels = prefix + width(labels[Status] + (ARRAYSIZE(statusPrefix) - 1));
    } else pixels = width(labels[item.itemID]);
    if (item.itemID == Last) {
        // The first run can replace "never" without reopening the popup.
        SYSTEMTIME sample{2000, 1, 0, 1, 10, 59, 59, 0};
        wchar_t text[128]{};
        for (WORD hour : std::array<WORD, 2>{10, 22}) {
            sample.wHour = hour;
            lastRunLabel(text, sample);
            pixels = std::max(pixels, width(text));
        }
    }
    SelectObject(dc, original);
    ReleaseDC(nullptr, dc);
    // Windows adds the popup's checkmark and arrow gutters.
    if (pixels > 0) item.itemWidth = static_cast<UINT>(pixels);
}

void TrayMenu::draw(const DRAWITEMSTRUCT& item, const Schedule& state) const {
    if (item.itemID < Status || item.itemID > Exit) return;
    if (renderer && renderer->paint(item, state, labels[item.itemID], counting)) return;
    const bool selected = (item.itemState & ODS_SELECTED) && !(item.itemState & ODS_DISABLED);
    HDC dc = item.hDC;
    const int saved = SaveDC(dc);
    RECT area = item.rcItem;
    const auto fill = selected ? (dark ? RGB(64,64,64) : GetSysColor(COLOR_HIGHLIGHT))
                               : (dark ? RGB(36,36,36) : highContrast ? GetSysColor(COLOR_MENU) : RGB(250,250,250));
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
        if (!highContrast) {
            const auto amber = dark ? pausedColor : RGB(146, 100, 0);
            SetTextColor(dc, state.showingPause() ? amber : state.running ? runningColor : stoppedColor);
        }
        DrawTextW(dc, state.statusText(), -1, &area, flags);
    } else {
        DrawTextW(dc, labels[item.itemID], -1, &area, flags);
    }
    RestoreDC(dc, saved);
}
