#include "tray.h"
#include <shellapi.h>
#include <cstdio>

// Run only on an interactive desktop. Close our own process well before its
// first scheduled input, including when the shell never registers the icon.
int wmain(int argc, wchar_t** argv) {
    if (argc != 2 || FindWindowW(windowClass, nullptr)) return 2;
    STARTUPINFOW startup{sizeof(startup)};
    PROCESS_INFORMATION child{};
    if (!CreateProcessW(argv[1], nullptr, nullptr, nullptr, FALSE, 0,
                        nullptr, nullptr, &startup, &child)) return 3;
    Handle process(child.hProcess);
    CloseHandle(child.hThread);
    HWND owner = nullptr;
    bool registered = false;
    const auto start = GetTickCount64();
    while (GetTickCount64() - start < 5000 &&
           WaitForSingleObject(process.get(), 20) == WAIT_TIMEOUT) {
        HWND candidate = FindWindowW(windowClass, nullptr);
        DWORD pid = 0;
        if (!candidate || !GetWindowThreadProcessId(candidate, &pid) || pid != child.dwProcessId)
            continue;
        owner = candidate;
        NOTIFYICONIDENTIFIER icon{sizeof(icon)};
        icon.hWnd = owner;
        icon.uID = 1;
        RECT location{};
        if (SUCCEEDED(Shell_NotifyIconGetRect(&icon, &location))) {
            registered = true;
            break;
        }
    }
    DWORD_PTR response = 0;
    const bool responsive = owner && SendMessageTimeoutW(owner, WM_NULL, 0, 0,
        SMTO_ABORTIFHUNG | SMTO_BLOCK, 1000, &response);
    if (owner) PostMessageW(owner, WM_CLOSE, 0, 0);
    DWORD code = 1;
    if (WaitForSingleObject(process.get(), 3000) == WAIT_OBJECT_0)
        GetExitCodeProcess(process.get(), &code);
    else
        TerminateProcess(process.get(), 1);
    printf("Packaged app registered=%d responsive=%d exit=%lu elapsed=%llu ms\n",
           registered, responsive, code, GetTickCount64() - start);
    return registered && responsive && !code ? 0 : 1;
}
