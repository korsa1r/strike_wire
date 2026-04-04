#include "StartupChecker.h"

#include <Windows.h>
#include <shlobj.h>
#include <string>
#include <vector>

static std::wstring exeDir()
{
    wchar_t path[MAX_PATH];
    GetModuleFileNameW(nullptr, path, MAX_PATH);
    std::wstring dir(path);
    auto pos = dir.find_last_of(L"\\/");
    if (pos != std::wstring::npos)
        dir.erase(pos);
    return dir;
}

static bool fileExists(const std::wstring &path)
{
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

static bool canLoadDll(const wchar_t *name)
{
    HMODULE h = LoadLibraryExW(name, nullptr, LOAD_LIBRARY_AS_DATAFILE);
    if (!h)
        return false;
    FreeLibrary(h);
    return true;
}

bool StartupChecker::runPreflightChecks()
{
    std::vector<std::wstring> issues;
    const std::wstring dir = exeDir();

    if (!IsUserAnAdmin())
        issues.emplace_back(L"Administrator privileges are required. Right-click the application and select \x201CRun as administrator\x201D.");

    if (!fileExists(dir + L"\\WinDivert.dll"))
        issues.emplace_back(L"WinDivert.dll not found in the application directory.");

    if (!fileExists(dir + L"\\WinDivert64.sys"))
        issues.emplace_back(L"WinDivert64.sys not found in the application directory. The packet capture driver cannot load without it.");

    if (!canLoadDll(L"Qt6Core") && !canLoadDll(L"Qt6Cored"))
        issues.emplace_back(L"Qt6Core.dll not found. Ensure Qt runtime libraries are present.");

    if (!canLoadDll(L"Qt6Widgets") && !canLoadDll(L"Qt6Widgetsd"))
        issues.emplace_back(L"Qt6Widgets.dll not found. Ensure Qt runtime libraries are present.");

    if (!canLoadDll(L"Qt6Gui") && !canLoadDll(L"Qt6Guid"))
        issues.emplace_back(L"Qt6Gui.dll not found. Ensure Qt runtime libraries are present.");

    if (!canLoadDll(L"Qt6Network") && !canLoadDll(L"Qt6Networkd"))
        issues.emplace_back(L"Qt6Network.dll not found. Ensure Qt runtime libraries are present.");

    if (issues.empty())
        return true;

    std::wstring msg = L"StrikeWire cannot start. The following issues were detected:\r\n";
    for (const auto &issue : issues) {
        msg += L"\r\n\x2022 ";
        msg += issue;
    }

    MessageBoxW(nullptr, msg.c_str(), L"StrikeWire \x2014 Startup Error",
                MB_OK | MB_ICONERROR);
    return false;
}
