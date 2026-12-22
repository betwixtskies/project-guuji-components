#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cwchar>
#include <string>
#include <utility>
#include <vector>

static std::wstring gDir;
static HANDLE gOutRead = nullptr;

enum ReadStatus {
    READ_OK,
    READ_TOO_BIG,
    READ_FAIL
};

static std::wstring Sub(const wchar_t* n) { return gDir + L"\\" + n; }

static std::wstring Widen(const std::string& s) {
    if (s.empty()) return L"";
    int n = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), nullptr, 0);
    if (n <= 0) return L"";
    std::wstring w(n, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), (int)s.size(), &w[0], n);
    return w;
}

static ReadStatus ReadAll(const std::wstring& p, std::string& out) {
    HANDLE h = CreateFileW(p.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return READ_FAIL;
    LARGE_INTEGER sz;
    if (!GetFileSizeEx(h, &sz)) { CloseHandle(h); return READ_FAIL; }
    if (sz.QuadPart < 0 || sz.QuadPart > (1 << 20)) { CloseHandle(h); return READ_TOO_BIG; }
    out.assign((size_t)sz.QuadPart, '\0');
    size_t total = 0;
    bool ok = true;
    while (total < out.size()) {
        DWORD got = 0;
        if (!ReadFile(h, &out[total], (DWORD)(out.size() - total), &got, nullptr)) { ok = false; break; }
        if (got == 0) break;
        total += got;
    }
    CloseHandle(h);
    if (!ok) return READ_FAIL;
    out.resize(total);
    return READ_OK;
}

static bool WriteAtomic(const std::wstring& path, const char* d, size_t n) {
    std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    bool ok = true;
    size_t off = 0;
    while (off < n) {
        DWORD w = 0;
        if (!WriteFile(h, d + off, (DWORD)(n - off), &w, nullptr) || w == 0) { ok = false; break; }
        off += w;
    }
    CloseHandle(h);
    if (!ok) { DeleteFileW(tmp.c_str()); return false; }
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING) != 0;
}

static int Fail(const char* what) {
    char b[256];
    sprintf_s(b, "%s (error %lu)", what, GetLastError());
    WriteAtomic(Sub(L"error.txt"), b, strlen(b));
    return 1;
}

static void QuarantineFile(const std::wstring& p) {
    std::wstring bad = p + L".bad";
    if (!MoveFileExW(p.c_str(), bad.c_str(), MOVEFILE_REPLACE_EXISTING))
        DeleteFileW(p.c_str());
}

static size_t Utf8Tail(const std::string& s) {
    size_t n = s.size();
    for (size_t k = 1; k <= 3 && k <= n; ++k) {
        unsigned char c = (unsigned char)s[n - k];
        if ((c & 0xC0) == 0x80) continue;
        size_t need = c >= 0xF0 ? 4 : c >= 0xE0 ? 3 : c >= 0xC0 ? 2 : 1;
        return need > k ? k : 0;
    }
    return 0;
}

static DWORD WINAPI OutThread(LPVOID) {
    std::vector<char> buf(65536);
    std::string pend;
    unsigned long seq = 1;
    auto flush = [&](size_t cut) {
        if (cut == 0) return;
        wchar_t nm[32];
        swprintf_s(nm, L"%08lu.chunk", seq++);
        WriteAtomic(Sub(L"out") + L"\\" + nm, pend.data(), cut);
        pend.erase(0, cut);
    };
    for (;;) {
        DWORD n = 0;
        if (!ReadFile(gOutRead, buf.data(), (DWORD)buf.size(), &n, nullptr) || n == 0) break;
        pend.append(buf.data(), n);
        for (;;) {
            DWORD avail = 0;
            if (pend.size() > (1u << 18) || !PeekNamedPipe(gOutRead, nullptr, 0, nullptr, &avail, nullptr) || avail == 0) break;
            DWORD m = 0;
            if (!ReadFile(gOutRead, buf.data(), (std::min)((DWORD)buf.size(), avail), &m, nullptr) || m == 0) break;
            pend.append(buf.data(), m);
        }
        flush(pend.size() - Utf8Tail(pend));
    }
    flush(pend.size());
    return 0;
}

static bool ParseSeqName(const std::wstring& n, unsigned long& seq, bool& isIn) {
    if (n.size() != 11) return false;
    for (size_t i = 0; i < 8; ++i) {
        if (n[i] < L'0' || n[i] > L'9') return false;
    }
    std::wstring ext = n.substr(8);
    if (ext == L".in") isIn = true;
    else if (ext == L".rz") isIn = false;
    else return false;
    seq = wcstoul(n.substr(0, 8).c_str(), nullptr, 10);
    return seq > 0;
}

struct InEntry {
    unsigned long seq;
    bool isIn;
    std::wstring name;
};

static void PumpInput(HANDLE inWrite, HPCON pc) {
    static unsigned long nextSeq = 1;
    static ULONGLONG gapSince = 0;
    static std::wstring failPath;
    static int failCount = 0;

    std::vector<InEntry> items;
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileW(Sub(L"in\\*").c_str(), &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
        unsigned long seq = 0;
        bool isIn = false;
        std::wstring n = fd.cFileName;
        if (ParseSeqName(n, seq, isIn))
            items.push_back({ seq, isIn, n });
    } while (FindNextFileW(h, &fd));
    FindClose(h);

    std::sort(items.begin(), items.end(), [](const InEntry& a, const InEntry& b) {
        return a.seq < b.seq;
    });

    for (size_t i = 0; i < items.size(); ++i) {
        const InEntry& it = items[i];
        std::wstring p = Sub(L"in") + L"\\" + it.name;

        if (it.seq < nextSeq) {
            QuarantineFile(p);
            continue;
        }
        if (it.seq > nextSeq) {
            ULONGLONG now = GetTickCount64();
            if (gapSince == 0) {
                gapSince = now;
                return;
            }
            if (now - gapSince < 500) return;
            nextSeq = it.seq;
            gapSince = 0;
        } else {
            gapSince = 0;
        }

        std::string data;
        ReadStatus rs = ReadAll(p, data);
        if (rs == READ_TOO_BIG) {
            QuarantineFile(p);
            failPath.clear();
            failCount = 0;
            nextSeq++;
            continue;
        }
        if (rs == READ_FAIL) {
            if (p == failPath && ++failCount >= 5) {
                QuarantineFile(p);
                failPath.clear();
                failCount = 0;
                nextSeq++;
                continue;
            }
            if (p != failPath) {
                failPath = p;
                failCount = 1;
            }
            return;
        }

        failPath.clear();
        failCount = 0;
        DeleteFileW(p.c_str());
        nextSeq++;

        if (it.isIn) {
            size_t off = 0;
            while (off < data.size()) {
                DWORD w = 0;
                if (!WriteFile(inWrite, data.data() + off, (DWORD)(data.size() - off), &w, nullptr) || w == 0) break;
                off += w;
            }
        } else {
            int c = 0, r = 0;
            if (sscanf_s(data.c_str(), "%d %d", &c, &r) == 2 && c >= 40 && c <= 220 && r >= 8 && r <= 200) {
                COORD sz = { (SHORT)c, (SHORT)r };
                ResizePseudoConsole(pc, sz);
            }
        }
    }
}

static bool Alive(ULONGLONG startTick, bool& neverSeen) {
    WIN32_FILE_ATTRIBUTE_DATA a;
    if (!GetFileAttributesExW(Sub(L"alive.txt").c_str(), GetFileExInfoStandard, &a)) {
        neverSeen = true;
        return GetTickCount64() - startTick < 20000;
    }
    neverSeen = false;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    ULARGE_INTEGER n, w;
    n.LowPart = now.dwLowDateTime; n.HighPart = now.dwHighDateTime;
    w.LowPart = a.ftLastWriteTime.dwLowDateTime; w.HighPart = a.ftLastWriteTime.dwHighDateTime;
    return n.QuadPart < w.QuadPart || n.QuadPart - w.QuadPart < 20ULL * 10000000ULL;
}

static bool ParseIntExact(const std::wstring& s, int& out) {
    if (s.empty()) return false;
    wchar_t* end = nullptr;
    long v = wcstol(s.c_str(), &end, 10);
    if (end == s.c_str() || *end != L'\0') return false;
    out = (int)v;
    return true;
}

static std::vector<wchar_t> BuildEnvBlock(const std::vector<std::wstring>& overrides) {
    std::vector<std::pair<std::wstring, std::wstring>> vars;
    LPWCH base = GetEnvironmentStringsW();
    if (base) {
        for (const wchar_t* p = base; *p; p += wcslen(p) + 1) {
            std::wstring entry(p);
            size_t eq = entry.find(L'=', 1);
            if (eq == std::wstring::npos) eq = entry.find(L'=');
            if (eq == std::wstring::npos || eq == 0) {
                if (!entry.empty()) vars.push_back({ entry, L"" });
                continue;
            }
            vars.push_back({ entry.substr(0, eq), entry.substr(eq + 1) });
        }
        FreeEnvironmentStringsW(base);
    }

    for (size_t i = 0; i < overrides.size(); ++i) {
        size_t eq = overrides[i].find(L'=');
        if (eq == std::wstring::npos || eq == 0) continue;
        std::wstring key = overrides[i].substr(0, eq);
        std::wstring val = overrides[i].substr(eq + 1);
        bool replaced = false;
        for (size_t j = 0; j < vars.size(); ++j) {
            if (!vars[j].first.empty() && vars[j].first[0] != L'=' &&
                CompareStringOrdinal(vars[j].first.c_str(), -1, key.c_str(), -1, TRUE) == CSTR_EQUAL) {
                vars[j].second = val;
                replaced = true;
                break;
            }
        }
        if (!replaced) vars.push_back({ key, val });
    }

    std::sort(vars.begin(), vars.end(), [](const auto& a, const auto& b) {
        return CompareStringOrdinal(a.first.c_str(), -1, b.first.c_str(), -1, TRUE) == CSTR_LESS_THAN;
    });

    std::vector<wchar_t> block;
    for (size_t i = 0; i < vars.size(); ++i) {
        if (!vars[i].first.empty() && vars[i].first[0] == L'=') {
            block.insert(block.end(), vars[i].first.begin(), vars[i].first.end());
            block.push_back(L'\0');
            continue;
        }
        std::wstring line = vars[i].first + L"=" + vars[i].second;
        block.insert(block.end(), line.begin(), line.end());
        block.push_back(L'\0');
    }
    block.push_back(L'\0');
    return block;
}

int wmain(int argc, wchar_t** argv) {
    if (argc < 2) return 2;
    gDir = argv[1];
    while (!gDir.empty() && (gDir.back() == L'\\' || gDir.back() == L'/')) gDir.pop_back();
    ULONGLONG t0 = GetTickCount64();

    std::string raw;
    if (ReadAll(Sub(L"session.txt"), raw) != READ_OK) return Fail("cannot read session file");
    if (raw.find('\0') != std::string::npos) return Fail("bad session file");

    std::vector<std::wstring> ln;
    size_t s = 0;
    while (s <= raw.size()) {
        size_t e = raw.find('\n', s);
        if (e == std::string::npos) e = raw.size();
        std::string l = raw.substr(s, e - s);
        if (!l.empty() && l.back() == '\r') l.pop_back();
        if (l.find('\r') != std::string::npos) return Fail("bad session file");
        ln.push_back(Widen(l));
        s = e + 1;
    }
    while (ln.size() > 4 && ln.back().empty()) ln.pop_back();
    if (ln.size() < 4 || ln[3].empty()) return Fail("bad session file");

    int rawCols = 0, rawRows = 0;
    if (!ParseIntExact(ln[0], rawCols) || !ParseIntExact(ln[1], rawRows))
        return Fail("bad session dimensions");
    int cols = std::clamp(rawCols, 40, 220);
    int rows = std::clamp(rawRows, 8, 200);

    std::wstring cwd = ln[2];
    if (!cwd.empty()) {
        DWORD attr = GetFileAttributesW(cwd.c_str());
        if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY))
            return Fail("invalid working directory");
    }

    std::wstring cmd = ln[3];
    std::vector<std::wstring> envOverrides;
    for (size_t i = 4; i < ln.size(); ++i) {
        size_t eq = ln[i].find(L'=');
        if (eq == std::wstring::npos || eq == 0) return Fail("bad environment entry");
        envOverrides.push_back(ln[i]);
    }
    std::vector<wchar_t> envBlock = BuildEnvBlock(envOverrides);

    SECURITY_ATTRIBUTES pipeSa = {};
    pipeSa.nLength = sizeof(pipeSa);
    pipeSa.bInheritHandle = FALSE;

    HANDLE inRead = nullptr, inWrite = nullptr, outRead = nullptr, outWrite = nullptr;
    if (!CreatePipe(&inRead, &inWrite, &pipeSa, 0) || !CreatePipe(&outRead, &outWrite, &pipeSa, 0))
        return Fail("CreatePipe");
    SetHandleInformation(inWrite, HANDLE_FLAG_INHERIT, 0);
    SetHandleInformation(outRead, HANDLE_FLAG_INHERIT, 0);

    HPCON pc = nullptr;
    COORD sz = { (SHORT)cols, (SHORT)rows };
    if (FAILED(CreatePseudoConsole(sz, inRead, outWrite, 0, &pc))) {
        CloseHandle(inRead); CloseHandle(inWrite); CloseHandle(outRead); CloseHandle(outWrite);
        return Fail("CreatePseudoConsole (needs Windows 10 1809 or newer)");
    }
    CloseHandle(inRead);
    CloseHandle(outWrite);
    gOutRead = outRead;

    SIZE_T asz = 0;
    InitializeProcThreadAttributeList(nullptr, 1, 0, &asz);
    std::vector<char> abuf(asz);
    LPPROC_THREAD_ATTRIBUTE_LIST al = (LPPROC_THREAD_ATTRIBUTE_LIST)abuf.data();
    if (!InitializeProcThreadAttributeList(al, 1, 0, &asz)) return Fail("InitializeProcThreadAttributeList");
    if (!UpdateProcThreadAttribute(al, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, sizeof(HPCON), nullptr, nullptr)) {
        DeleteProcThreadAttributeList(al);
        return Fail("UpdateProcThreadAttribute");
    }

    HANDLE job = CreateJobObjectW(nullptr, nullptr);
    if (job) {
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION jl = {};
        jl.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        SetInformationJobObject(job, JobObjectExtendedLimitInformation, &jl, sizeof(jl));
    }

    STARTUPINFOEXW si = {};
    si.StartupInfo.cb = sizeof(si);
    si.lpAttributeList = al;
    std::vector<wchar_t> cl(cmd.begin(), cmd.end());
    cl.push_back(0);
    PROCESS_INFORMATION pi = {};
    if (!CreateProcessW(nullptr, cl.data(), nullptr, nullptr, FALSE,
                        EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT | CREATE_SUSPENDED,
                        envBlock.data(), cwd.empty() ? nullptr : cwd.c_str(), &si.StartupInfo, &pi)) {
        DeleteProcThreadAttributeList(al);
        if (job) CloseHandle(job);
        return Fail("CreateProcess");
    }
    DeleteProcThreadAttributeList(al);

    if (job) AssignProcessToJobObject(job, pi.hProcess);
    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread);

    WriteAtomic(Sub(L"ready.txt"), "ok", 2);
    HANDLE th = CreateThread(nullptr, 0, OutThread, nullptr, 0, nullptr);

    for (;;) {
        if (WaitForSingleObject(pi.hProcess, 0) == WAIT_OBJECT_0) break;
        if (GetFileAttributesW(Sub(L"stop.flag").c_str()) != INVALID_FILE_ATTRIBUTES) break;
        bool neverSeen = false;
        if (!Alive(t0, neverSeen)) {
            const char* msg = neverSeen
                ? "heartbeat timeout: alive.txt never created"
                : "heartbeat timeout: alive.txt went stale";
            WriteAtomic(Sub(L"error.txt"), msg, strlen(msg));
            break;
        }
        PumpInput(inWrite, pc);
        Sleep(10);
    }

    if (WaitForSingleObject(pi.hProcess, 0) == WAIT_TIMEOUT) TerminateProcess(pi.hProcess, 1);
    WaitForSingleObject(pi.hProcess, 2000);
    DWORD code = 0;
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(inWrite);
    ClosePseudoConsole(pc);
    if (th) {
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    CloseHandle(outRead);
    CloseHandle(pi.hProcess);
    if (job) CloseHandle(job);
    char b[32];
    sprintf_s(b, "%lu", (unsigned long)code);
    WriteAtomic(Sub(L"exit.txt"), b, strlen(b));
    return 0;
}
