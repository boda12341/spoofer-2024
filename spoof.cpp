// spoofer_full.cpp
// User-mode спуфер: MachineGuid, HwProfileGuid, MAC, имя ПК,
// Volume ID тома (опционально), SystemSerialNumber в реестре.
//
// Компиляция MSVC: cl spoofer_full.cpp advapi32.lib
// Компиляция MinGW: g++ spoofer_full.cpp -o spoofer_full.exe -ladvapi32
// Запуск от имени администратора.
//
// ВАЖНО: это НЕ обход античитов. Код не скрывает факт спуфинга,
// не хукает ядро и не перехватывает IRP. Только смена идентификаторов.

#include <windows.h>
#include <iostream>
#include <fstream>
#include <string>
#include <vector>
#include <random>
#include <sstream>
#include <iomanip>
#include <cstdint>
#include <objbase.h>   // CoCreateGuid, StringFromGUID2
#include <cstdio>      // swprintf_s
#include <cwchar>      // wchar-функции
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
// ---------- утилиты ----------

static std::wstring readRegString(HKEY root, const std::wstring& sub, const std::wstring& name) {
    HKEY hKey;
    std::wstring result;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        wchar_t buf[512];
        DWORD size = sizeof(buf);
        DWORD type = 0;
        if (RegQueryValueExW(hKey, name.c_str(), nullptr, &type,
                             (LPBYTE)buf, &size) == ERROR_SUCCESS) {
            result = buf;
        }
        RegCloseKey(hKey);
    }
    return result;
}

static bool writeRegString(HKEY root, const std::wstring& sub, const std::wstring& name,
                           const std::wstring& value) {
    HKEY hKey;
    if (RegOpenKeyExW(root, sub.c_str(), 0, KEY_SET_VALUE, &hKey) != ERROR_SUCCESS)
        return false;
    LONG r = RegSetValueExW(hKey, name.c_str(), 0, REG_SZ,
                            (const BYTE*)value.c_str(),
                            (DWORD)((value.size() + 1) * sizeof(wchar_t)));
    RegCloseKey(hKey);
    return r == ERROR_SUCCESS;
}

static std::wstring newGuid() {
    GUID g;
    CoCreateGuid(&g);
    wchar_t buf[64];
    StringFromGUID2(g, buf, 64);
    std::wstring s = buf;
    if (!s.empty() && s.front() == L'{') s.erase(0, 1);
    if (!s.empty() && s.back() == L'}') s.pop_back();
    return s;
}

static std::wstring randomMac() {
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(0, 255);

    unsigned char b[6];
    for (int i = 0; i < 6; ++i) b[i] = (unsigned char)dist(gen);
    b[0] = (unsigned char)((b[0] & 0xFC) | 0x02); // локально администрируемый, unicast

    std::wostringstream oss;
    for (int i = 0; i < 6; ++i)
        oss << std::hex << std::setw(2) << std::setfill(L'0') << (int)b[i];
    return oss.str();
}

static void backup(const std::wstring& key, const std::wstring& value) {
    std::wofstream f(L"spoofer_backup.txt", std::ios::app);
    if (f.is_open()) f << key << L" = " << value << L"\n";
}

// ---------- спуфинг ----------

static void spoofMachineGuid() {
    const std::wstring sub = L"SOFTWARE\\Microsoft\\Cryptography";
    std::wstring old = readRegString(HKEY_LOCAL_MACHINE, sub, L"MachineGuid");
    std::wstring nw  = newGuid();

    if (writeRegString(HKEY_LOCAL_MACHINE, sub, L"MachineGuid", nw)) {
        backup(L"MachineGuid", old);
        std::wcout << L"[+] MachineGuid: " << old << L" -> " << nw << L"\n";
    } else {
        std::wcout << L"[!] MachineGuid failed: " << GetLastError() << L"\n";
    }
}

static void spoofHwProfileGuid() {
    const std::wstring sub = L"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
    std::wstring old = readRegString(HKEY_LOCAL_MACHINE, sub, L"HwProfileGuid");
    std::wstring nw  = L"{" + newGuid() + L"}";

    if (writeRegString(HKEY_LOCAL_MACHINE, sub, L"HwProfileGuid", nw)) {
        backup(L"HwProfileGuid", old);
        std::wcout << L"[+] HwProfileGuid: " << old << L" -> " << nw << L"\n";
    } else {
        std::wcout << L"[!] HwProfileGuid failed: " << GetLastError() << L"\n";
    }
}

static void spoofMac() {
    const std::wstring base =
        L"SYSTEM\\CurrentControlSet\\Control\\Class\\{4d36e972-e325-11ce-bfc1-08002be10318}";

    HKEY hBase;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, base.c_str(), 0, KEY_READ, &hBase) != ERROR_SUCCESS) {
        std::wcout << L"[!] cannot open network class key\n";
        return;
    }
    wchar_t subName[256];
    DWORD index = 0;
    DWORD subSize = 256;
    int changed = 0;

    while (RegEnumKeyExW(hBase, index++, subName, &subSize, nullptr,
                         nullptr, nullptr, nullptr) == ERROR_SUCCESS) {
        std::wstring num = subName;
        if (num.size() != 4) { subSize = 256; continue; }

        std::wstring full = base + L"\\" + num;
        std::wstring componentId = readRegString(HKEY_LOCAL_MACHINE, full, L"ComponentId");
        if (componentId.empty()) { subSize = 256; continue; }

        bool virtualAdapter = false;
        const wchar_t* virt[] = { L"vmware", L"virtualbox", L"hyper-v", L"tap-", L"vpn", L"loopback" };
        for (auto v : virt) {
            if (componentId.find(v) != std::wstring::npos) { virtualAdapter = true; break; }
        }
        if (virtualAdapter) { subSize = 256; continue; }

        std::wstring nw = randomMac();
        std::wstring old = readRegString(HKEY_LOCAL_MACHINE, full, L"NetworkAddress");

        if (writeRegString(HKEY_LOCAL_MACHINE, full, L"NetworkAddress", nw)) {
            backup(L"MAC[" + num + L"]", old.empty() ? L"(default)" : old);
            std::wcout << L"[+] MAC adapter " << num << L": "
                       << (old.empty() ? L"(default)" : old) << L" -> " << nw << L"\n";
            ++changed;
        }
        subSize = 256;
    }

    RegCloseKey(hBase);

    if (changed == 0)
        std::wcout << L"[!] no physical adapters found\n";
    else
        std::wcout << L"[+] MAC changed on " << changed << L" adapter(s)\n";
}

static void spoofComputerName() {
    wchar_t oldName[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD size = MAX_COMPUTERNAME_LENGTH + 1;
    GetComputerNameW(oldName, &size);

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<int> dist(1000, 9999);

    std::wstring nw = L"DESKTOP-" + std::to_wstring(dist(gen));

    if (SetComputerNameExW(ComputerNamePhysicalDnsHostname, nw.c_str())) {
        backup(L"ComputerName", oldName);
        std::wcout << L"[+] ComputerName: " << oldName << L" -> " << nw << L"\n";
    } else {
        std::wcout << L"[!] ComputerName failed: " << GetLastError() << L"\n";
    }
}

// SystemSerialNumber в реестре — косметика для WMI, реальные DMI-таблицы не трогает.
static void spoofSystemSerial() {
    const std::wstring sub = L"SYSTEM\\CurrentControlSet\\Control\\SystemInformation";
    std::wstring old = readRegString(HKEY_LOCAL_MACHINE, sub, L"SystemSerialNumber");

    wchar_t buf[32];
    swprintf_s(buf, L"SPF%08X", GetTickCount() ^ (DWORD)(uintptr_t)&buf);
    std::wstring nw = buf;

    if (writeRegString(HKEY_LOCAL_MACHINE, sub, L"SystemSerialNumber", nw)) {
        backup(L"SystemSerialNumber", old.empty() ? L"(none)" : old);
        std::wcout << L"[+] SystemSerialNumber: "
                   << (old.empty() ? L"(none)" : old) << L" -> " << nw << L"\n";
    } else {
        std::wcout << L"[!] SystemSerialNumber failed (key may not exist)\n";
    }
}

// Volume ID — меняет 4 байта в загрузочном секторе тома.
// ОПАСНО: ошибка = потеря доступа к тому. Только по явному подтверждению.
static void spoofVolumeId() {
    std::wcout << L"\n[?] Change Volume ID (boot sector)? This is risky. (y/n): ";
    wchar_t c;
    std::wcin >> c;
    if (c != L'y' && c != L'Y') {
        std::wcout << L"[*] skipped Volume ID\n";
        return;
    }

    std::wcout << L"[?] Drive letter (e.g. D): ";
    wchar_t driveChar;
    std::wcin >> driveChar;

    wchar_t drive[3] = { driveChar, L':', 0 };
    std::wstring volume = L"\\\\.\\";
    volume += drive;

    HANDLE h = CreateFileW(volume.c_str(), GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, 0, nullptr);
    if (h == INVALID_HANDLE_VALUE) {
        std::wcout << L"[!] open " << drive << L" failed: " << GetLastError() << L"\n";
        return;
    }
    BYTE sector[512];
    DWORD br = 0;
    if (!ReadFile(h, sector, 512, &br, nullptr) || br != 512) {
        std::wcout << L"[!] read failed: " << GetLastError() << L"\n";
        CloseHandle(h);
        return;
    }

    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<DWORD> dist(0x10000000u, 0xFFFFFFFFu);
    DWORD newId = dist(gen);

    memcpy(sector + 0x43, &newId, 4);

    SetFilePointer(h, 0, nullptr, FILE_BEGIN);
    DWORD bw = 0;
    if (!WriteFile(h, sector, 512, &bw, nullptr) || bw != 512) {
        std::wcout << L"[!] write failed: " << GetLastError() << L"\n";
        CloseHandle(h);
        return;
    }

    backup(L"VolumeID[" + std::wstring(drive) + L"]", L"(unknown, overwritten)");
    std::wcout << L"[+] Volume ID for " << drive << L" -> 0x"
               << std::hex << newId << L"\n";
    CloseHandle(h);
}

// ---------- main ----------

int wmain() {
    std::wcout << L"[*] User-mode spoofer started\n";
    std::wcout << L"[*] NOTE: this does not bypass anti-cheat. It only changes IDs.\n\n";

    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;
    SID_IDENTIFIER_AUTHORITY ntAuth = SECURITY_NT_AUTHORITY;
    if (AllocateAndInitializeSid(&ntAuth, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                 DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0,
                                 &adminGroup)) {
        CheckTokenMembership(nullptr, adminGroup, &isAdmin);
        FreeSid(adminGroup);
    }
    if (!isAdmin) {
        std::wcout << L"[!] run as administrator\n";
        return 1;
    }

    spoofMachineGuid();
    spoofHwProfileGuid();
    spoofMac();
    spoofComputerName();
    spoofSystemSerial();
    spoofVolumeId();

    std::wcout << L"\n[*] Done. Old values saved to spoofer_backup.txt\n";
    std::wcout << L"[*] Reboot required for MAC, name and serial to apply.\n";

    std::wcout << L"\nReboot now? (y/n): ";
    wchar_t c;
    std::wcin >> c;
    if (c == L'y' || c == L'Y') {
        system("shutdown /r /t 5 /c \"spoofer reboot\"");
    }

    return 0;
}