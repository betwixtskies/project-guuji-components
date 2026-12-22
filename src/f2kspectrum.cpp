// f2kspectrum so it's (almost) real-time spectrum feeder for Project Guuji (idk if someone might use this idk)
//
// captures the default playback device (WASAPI loopback), runs an FFT, and yeah it
// writes N comma-separated values (0..1) to a text file ~60x per second.
// the skin's SpectrumPanel reads that file in $PREFIX/var/spectrum.txt, so
// there would be a minor delay ofc (disk usage)
//
// le build (MSVC):       cl /O2 /EHsc f2kspectrum.cpp ole32.lib
//
// run:  f2kspectrum.exe --out "C:\path\var\spectrum.txt" [options] smth
// stop: create "<out>.stop" (the file is deleted on start), or Ctrl+C.
// live config: --cfg file.txt with lines "key value"; re-read when it changes.
//
// le supported (same keys work in the cfg file):
//   --bands N     number of bars, 8..128        (default 48)
//   --fps N       updates per second, 10..144   (default 60)
//   --fft N       FFT size 512..16384, pow of 2 (default 2048)
//   --fmin HZ     lowest band edge              (default 30)
//   --fmax HZ     highest band edge             (default 16000)
//   --floor DB    level that maps to 0          (default -70)
//   --ceil DB     level that maps to 1          (default -8)
//   --gain DB     extra gain                    (default 0)
//   --tilt DB     dB per octave above 1 kHz     (default 3, evens out the treble)
//   --attack X    0..1 rise smoothing           (default 0.7)
//   --decay X     0..1 fall smoothing           (default 0.18)
//
// if masochist installation; skin side: copy the exe to $PREFIX/bin, then in the skin terminal:  spectrum pin/spectrum start/spectrum auto on
// but it's alr

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <initguid.h>
#include <functiondiscoverykeys_devpkey.h>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

#ifndef M_PI
#define M_PI 3.14159265358979323846
#endif

#ifndef CREATE_WAITABLE_TIMER_HIGH_RESOLUTION
#define CREATE_WAITABLE_TIMER_HIGH_RESOLUTION 0x00000002
#endif

struct Cfg {
    std::string device, out, cfgPath;
    int bands = 48, fps = 60, fft = 2048;
    double fmin = 30, fmax = 16000, floorDb = -70, ceilDb = -8, gain = 0, tilt = 3, attack = 0.7, decay = 0.18;
};

static volatile bool g_stop = false;
static BOOL WINAPI onCtrl(DWORD) { g_stop = true; return TRUE; }

static double clampd(double v, double lo, double hi) { return v < lo ? lo : (v > hi ? hi : v); }
static float clampf(float v, float lo, float hi) { return v < lo ? lo : (v > hi ? hi : v); }

static bool applyKey(Cfg &c, std::string k, const std::string &v) {
    while (!k.empty() && k[0] == '-') k.erase(0, 1);
    double n = atof(v.c_str());
    if (k == "out") c.out = v;
    else if (k == "cfg") c.cfgPath = v;
    else if (k == "device") c.device = v;
    else if (k == "bands") c.bands = (int)clampd(n, 8, 128);
    else if (k == "fps") c.fps = (int)clampd(n, 10, 144);
    else if (k == "fft") {
        int f = (int)clampd(n, 512, 16384), p = 512;
        while (p < f) p <<= 1;
        c.fft = p;
    }
    else if (k == "fmin") c.fmin = clampd(n, 10, 2000);
    else if (k == "fmax") c.fmax = clampd(n, 2000, 22000);
    else if (k == "floor") c.floorDb = clampd(n, -120, -20);
    else if (k == "ceil") c.ceilDb = clampd(n, -40, 6);
    else if (k == "gain") c.gain = clampd(n, -24, 24);
    else if (k == "tilt") c.tilt = clampd(n, -6, 9);
    else if (k == "attack") c.attack = clampd(n, 0.01, 1);
    else if (k == "decay") c.decay = clampd(n, 0.01, 1);
    else return false;
    if (c.ceilDb <= c.floorDb + 5) c.ceilDb = c.floorDb + 5;
    if (c.fmax <= c.fmin * 2) c.fmax = c.fmin * 2;
    return true;
}

static void loadCfgFile(Cfg &c, const Cfg &base) {
    c = base;
    if (c.cfgPath.empty()) return;
    FILE *f = fopen(c.cfgPath.c_str(), "r");
    if (!f) return;
    char line[512];
    while (fgets(line, sizeof line, f)) {
        char k[128], v[384];
        if (line[0] == '#' || line[0] == '\r' || line[0] == '\n') continue;
        if (sscanf(line, "%127s %383[^\r\n]", k, v) == 2) applyKey(c, k, v);
    }
    fclose(f);
}

static FILETIME fileTime(const std::string &p) {
    FILETIME ft = {0, 0};
    WIN32_FILE_ATTRIBUTE_DATA d;
    if (!p.empty() && GetFileAttributesExA(p.c_str(), GetFileExInfoStandard, &d)) ft = d.ftLastWriteTime;
    return ft;
}

struct Fft {
    int n = 0;
    std::vector<float> win, cosT, sinT, re, im, mag;
    std::vector<int> rev;
    void init(int N) {
        n = N;
        win.resize(N); cosT.resize(N / 2); sinT.resize(N / 2);
        re.resize(N); im.resize(N); mag.resize(N / 2 + 1); rev.resize(N);
        for (int i = 0; i < N; i++) win[i] = (float)(0.5 - 0.5 * cos(2.0 * M_PI * i / (N - 1)));
        for (int i = 0; i < N / 2; i++) {
            double a = 2.0 * M_PI * i / N;
            cosT[i] = (float)cos(a);
            sinT[i] = (float)(-sin(a));
        }
        int bits = 0; while ((1 << bits) < N) bits++;
        for (int i = 0; i < N; i++) {
            int r = 0;
            for (int b = 0; b < bits; b++) if (i & (1 << b)) r |= 1 << (bits - 1 - b);
            rev[i] = r;
        }
    }
    void run(const std::vector<float> &in) {
        for (int i = 0; i < n; i++) { re[rev[i]] = in[i]; im[i] = 0.0f; }
        for (int len = 2; len <= n; len <<= 1) {
            int half = len >> 1, step = n / len;
            for (int i = 0; i < n; i += len) {
                for (int j = 0; j < half; j++) {
                    float wr = cosT[j * step], wi = sinT[j * step];
                    int a = i + j, b = a + half;
                    float tr = re[b] * wr - im[b] * wi;
                    float ti = re[b] * wi + im[b] * wr;
                    re[b] = re[a] - tr; im[b] = im[a] - ti;
                    re[a] += tr;        im[a] += ti;
                }
            }
        }
        int halfN = n >> 1;
        for (int i = 0; i <= halfN; i++) mag[i] = sqrtf(re[i] * re[i] + im[i] * im[i]);
    }
};

struct BandMap {
    struct Band { int a, z; float frac, tiltDb; bool interp; };
    int B = 0, fftN = 0;
    double sr = 0, fmin = 0, fmax = 0, tilt = 0;
    std::vector<Band> bands;
    void ensure(const Cfg &c, int N, double sampleRate) {
        if (B == c.bands && fftN == N && sr == sampleRate && fmin == c.fmin && fmax == c.fmax && tilt == c.tilt) return;
        B = c.bands; fftN = N; sr = sampleRate; fmin = c.fmin; fmax = c.fmax; tilt = c.tilt;
        bands.resize(B);
        double ratio = fmax / fmin;
        int maxBin = N / 2 - 1;
        for (int b = 0; b < B; b++) {
            double f0 = fmin * pow(ratio, (double)b / B);
            double f1 = fmin * pow(ratio, (double)(b + 1) / B);
            double lo = f0 * N / sr, hi = f1 * N / sr;
            double fc = sqrt(f0 * f1);
            Band &bd = bands[b];
            bd.tiltDb = (float)(tilt * log2(std::max(fc, 1.0) / 1000.0));
            if (hi - lo < 1.0) {
                double pc = clampd((lo + hi) * 0.5, 1.0, (double)maxBin);
                bd.a = (int)pc;
                bd.z = bd.a + 1;
                bd.frac = (float)(pc - bd.a);
                bd.interp = true;
            } else {
                bd.a = (int)clampd(floor(lo), 1.0, (double)maxBin);
                bd.z = (int)clampd(ceil(hi) - 1.0, (double)bd.a, (double)maxBin);
                bd.frac = 0.0f;
                bd.interp = false;
            }
        }
    }
};

static const size_t RING = 1 << 16;
static float g_ring[RING];
static size_t g_w = 0;
static inline void pushSample(float s) { g_ring[g_w & (RING - 1)] = s; g_w++; }

static bool pushPacket(const BYTE *data, UINT32 frames, DWORD flags, const WAVEFORMATEX *wf, bool isFloat) {
    if ((flags & AUDCLNT_BUFFERFLAGS_SILENT) || !data) {
        UINT32 n = frames > RING ? (UINT32)RING : frames;
        for (UINT32 i = 0; i < n; i++) pushSample(0.0f);
        return false;
    }
    int ch = wf->nChannels, bytes = wf->wBitsPerSample / 8;
    float invCh = ch > 0 ? (1.0f / ch) : 1.0f;
    UINT32 start = frames > RING ? (frames - (UINT32)RING) : 0;
    float peak = 0.0f;
    for (UINT32 i = start; i < frames; i++) {
        float acc = 0.0f;
        for (int c = 0; c < ch; c++) {
            const BYTE *p = data + ((size_t)i * ch + c) * bytes;
            float v = 0.0f;
            if (isFloat && bytes == 4) { memcpy(&v, p, 4); }
            else if (bytes == 2) { short s; memcpy(&s, p, 2); v = s * (1.0f / 32768.0f); }
            else if (bytes == 3) { int s = (int)(((unsigned)p[0] << 8) | ((unsigned)p[1] << 16) | ((unsigned)p[2] << 24)); v = s * (1.0f / 2147483648.0f); }
            else if (bytes == 4) { int s; memcpy(&s, p, 4); v = s * (1.0f / 2147483648.0f); }
            acc += v;
        }
        float mono = acc * invCh;
        float av = mono < 0.0f ? -mono : mono;
        if (av > peak) peak = av;
        pushSample(mono);
    }
    return peak > 1e-7f;
}

static void writeOut(const Cfg &c, const std::vector<float> &vals, int B, std::string &s) {
    s.clear();
    for (int i = 0; i < B; i++) {
        if (i) s.push_back(',');
        int v = (int)(vals[i] * 1000.0f + 0.5f);
        if (v <= 0) s.append("0.000", 5);
        else if (v >= 1000) s.append("1.000", 5);
        else {
            char b[5] = { '0', '.', (char)('0' + (v / 100) % 10), (char)('0' + (v / 10) % 10), (char)('0' + v % 10) };
            s.append(b, 5);
        }
    }
    std::string tmp = c.out + ".tmp";
    HANDLE h = CreateFileA(tmp.c_str(), GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    DWORD w; WriteFile(h, s.data(), (DWORD)s.size(), &w, NULL);
    CloseHandle(h);
    if (!MoveFileExA(tmp.c_str(), c.out.c_str(), MOVEFILE_REPLACE_EXISTING)) DeleteFileA(tmp.c_str());
}

static std::string wide2utf8(const wchar_t *w) {
    if (!w) return "";
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, NULL, 0, NULL, NULL);
    std::string s(n > 1 ? n - 1 : 0, '\0');
    if (n > 1) WideCharToMultiByte(CP_UTF8, 0, w, -1, &s[0], n, NULL, NULL);
    return s;
}
static std::string lower(std::string s) { for (auto &c : s) c = (char)std::tolower((unsigned char)c); return s; }
static std::string devName(IMMDevice *d) {
    std::string r; IPropertyStore *ps = NULL;
    if (d && SUCCEEDED(d->OpenPropertyStore(STGM_READ, &ps))) {
        PROPVARIANT pv; PropVariantInit(&pv);
        if (SUCCEEDED(ps->GetValue(PKEY_Device_FriendlyName, &pv)) && pv.vt == VT_LPWSTR) r = wide2utf8(pv.pwszVal);
        PropVariantClear(&pv); ps->Release();
    }
    return r;
}
static std::string devId(IMMDevice *d) {
    std::string r; LPWSTR id = NULL;
    if (d && SUCCEEDED(d->GetId(&id))) { r = wide2utf8(id); CoTaskMemFree(id); }
    return r;
}
// le reminder: spec: "" / "default" = Windows default, "3" = number from --list, otherwise part of the name
static bool pickDevice(IMMDeviceEnumerator *en, const std::string &spec, IMMDevice **out) {
    std::string sp = lower(spec);
    if (sp.empty() || sp == "default") return SUCCEEDED(en->GetDefaultAudioEndpoint(eRender, eConsole, out));
    IMMDeviceCollection *col = NULL; UINT n = 0;
    if (SUCCEEDED(en->EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE, &col))) {
        col->GetCount(&n);
        bool num = sp.find_first_not_of("0123456789") == std::string::npos;
        for (UINT i = 0; i < n; i++) {
            IMMDevice *d = NULL;
            if (FAILED(col->Item(i, &d))) continue;
            bool hit = num ? ((UINT)atoi(sp.c_str()) == i + 1) : (lower(devName(d)).find(sp) != std::string::npos);
            if (hit) { *out = d; col->Release(); return true; }
            d->Release();
        }
        col->Release();
    }
    fprintf(stderr, "device '%s' not found, using the default\n", spec.c_str());
    return SUCCEEDED(en->GetDefaultAudioEndpoint(eRender, eConsole, out));
}
static int listDevices() {
    IMMDeviceEnumerator *en = NULL; IMMDeviceCollection *col = NULL; IMMDevice *def = NULL; UINT n = 0;
    if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), NULL, CLSCTX_ALL, __uuidof(IMMDeviceEnumerator), (void **)&en))) return 1;
    en->GetDefaultAudioEndpoint(eRender, eConsole, &def);
    std::string defId = devId(def);
    if (SUCCEEDED(en->EnumAudioEndpoints(eRender, DEVICE_STATE_ACTIVE, &col))) {
        col->GetCount(&n);
        for (UINT i = 0; i < n; i++) {
            IMMDevice *d = NULL;
            if (FAILED(col->Item(i, &d))) continue;
            printf("%u\t%s%s\n", i + 1, devName(d).c_str(), devId(d) == defId ? "\t(default)" : "");
            d->Release();
        }
        col->Release();
    }
    if (def) def->Release();
    en->Release();
    return 0;
}

struct SessionRes {
    IMMDeviceEnumerator *en = NULL;
    IMMDevice *dev = NULL;
    IAudioClient *ac = NULL;
    IAudioCaptureClient *cap = NULL;
    WAVEFORMATEX *wf = NULL;
    HANDLE timer = NULL;
    bool started = false;
    ~SessionRes() {
        if (started && ac) ac->Stop();
        if (timer) CloseHandle(timer);
        if (wf) CoTaskMemFree(wf);
        if (cap) cap->Release();
        if (ac) ac->Release();
        if (dev) dev->Release();
        if (en) en->Release();
    }
};

static int session(Cfg &cfg, const Cfg &cliBase) {
    SessionRes R;
    std::string stopPath = cfg.out + ".stop";
    std::string devSpec = cfg.device, curId;
    if (FAILED(CoCreateInstance(__uuidof(MMDeviceEnumerator), NULL, CLSCTX_ALL, __uuidof(IMMDeviceEnumerator), (void **)&R.en))) return 1000;
    if (!pickDevice(R.en, devSpec, &R.dev) || !R.dev) return 1000;
    curId = devId(R.dev);
    if (FAILED(R.dev->Activate(__uuidof(IAudioClient), CLSCTX_ALL, NULL, (void **)&R.ac))) return 1000;
    if (FAILED(R.ac->GetMixFormat(&R.wf))) return 1000;
    if (FAILED(R.ac->Initialize(AUDCLNT_SHAREMODE_SHARED, AUDCLNT_STREAMFLAGS_LOOPBACK, 1000000, 0, R.wf, NULL))) return 1000;
    if (FAILED(R.ac->GetService(__uuidof(IAudioCaptureClient), (void **)&R.cap))) return 1000;
    if (FAILED(R.ac->Start())) return 1000;
    R.started = true;

    { FILE *df = fopen((cfg.out + ".dev").c_str(), "w"); if (df) { fputs(devName(R.dev).c_str(), df); fclose(df); } }

    R.timer = CreateWaitableTimerExW(NULL, NULL, CREATE_WAITABLE_TIMER_HIGH_RESOLUTION, TIMER_ALL_ACCESS);
    bool isFloat = R.wf->wFormatTag == WAVE_FORMAT_IEEE_FLOAT;
    if (R.wf->wFormatTag == WAVE_FORMAT_EXTENSIBLE) {
        const WAVEFORMATEXTENSIBLE *x = (const WAVEFORMATEXTENSIBLE *)R.wf;
        isFloat = x->SubFormat.Data1 == WAVE_FORMAT_IEEE_FLOAT;
    }

    double sr = R.wf->nSamplesPerSec;
    Fft fft;
    BandMap bmap;
    int fftN = 0;
    std::vector<float> frame, smooth(128, 0.0f);
    std::string outStr;
    outStr.reserve(1024);

    LARGE_INTEGER qf, now, next, lastData, lastWrite;
    QueryPerformanceFrequency(&qf);
    QueryPerformanceCounter(&next);
    lastData = next;
    lastWrite.QuadPart = 0;
    FILETIME cfgT = fileTime(cfg.cfgPath);
    DWORD lastCfgCheck = GetTickCount(), lastDefCheck = lastCfgCheck;
    bool isDefMode = devSpec.empty() || lower(devSpec) == "default";
    bool allZero = false;

    for (;;) {
        if (g_stop || GetFileAttributesA(stopPath.c_str()) != INVALID_FILE_ATTRIBUTES) { g_stop = true; return 0; }
        if (cfg.device != devSpec) return 1; // restart immediately on device change

        DWORD tickNow = GetTickCount();
        if (tickNow - lastCfgCheck > 400) {
            lastCfgCheck = tickNow;
            FILETIME t = fileTime(cfg.cfgPath);
            if (t.dwLowDateTime != cfgT.dwLowDateTime || t.dwHighDateTime != cfgT.dwHighDateTime) {
                cfgT = t;
                loadCfgFile(cfg, cliBase);
                if (cfg.device != devSpec) return 1;
            }
        }
        if (isDefMode && tickNow - lastDefCheck > 1000) {
            lastDefCheck = tickNow;
            IMMDevice *d2 = NULL;
            if (SUCCEEDED(R.en->GetDefaultAudioEndpoint(eRender, eConsole, &d2))) {
                bool changed = devId(d2) != curId;
                d2->Release();
                if (changed) return 1;
            }
        }

        UINT32 n = 0;
        if (FAILED(R.cap->GetNextPacketSize(&n))) return 400;
        while (n > 0) {
            BYTE *data = NULL; UINT32 frames = 0; DWORD flags = 0;
            if (FAILED(R.cap->GetBuffer(&data, &frames, &flags, NULL, NULL))) return 400;
            bool sig = pushPacket(data, frames, flags, R.wf, isFloat);
            R.cap->ReleaseBuffer(frames);
            if (sig) { QueryPerformanceCounter(&lastData); allZero = false; }
            if (FAILED(R.cap->GetNextPacketSize(&n))) return 400;
        }

        QueryPerformanceCounter(&now);
        if (now.QuadPart >= next.QuadPart) {
            LONGLONG stepTicks = qf.QuadPart / cfg.fps;
            next.QuadPart += stepTicks;
            if (next.QuadPart < now.QuadPart) next.QuadPart = now.QuadPart + stepTicks;

            if (fftN != cfg.fft) { fft.init(cfg.fft); fftN = cfg.fft; frame.assign(fftN, 0.0f); }
            bmap.ensure(cfg, fftN, sr);

            double idle = (double)(now.QuadPart - lastData.QuadPart) / (double)qf.QuadPart;
            if (allZero && idle > 0.08) {
                double sinceHb = (double)(now.QuadPart - lastWrite.QuadPart) / (double)qf.QuadPart;
                if (sinceHb >= 1.0) {
                    writeOut(cfg, smooth, cfg.bands, outStr);
                    lastWrite = now;
                }
            } else {
                if (idle > 0.05) {
                    size_t z = (size_t)std::min(idle * sr, (double)fftN);
                    for (size_t i = 0; i < z; i++) pushSample(0.0f);
                }
                size_t start = g_w - fftN;
                for (int i = 0; i < fftN; i++) frame[i] = g_ring[(start + i) & (RING - 1)] * fft.win[i];
                fft.run(frame);

                int B = cfg.bands;
                float norm = fftN * 0.25f;
                float invSpan = 1.0f / (float)(cfg.ceilDb - cfg.floorDb);
                float baseOff = (float)(cfg.gain - cfg.floorDb);
                float att = (float)cfg.attack, dec = (float)cfg.decay;
                const auto &mag = fft.mag;
                bool any = false;

                for (int b = 0; b < B; b++) {
                    const BandMap::Band &bd = bmap.bands[b];
                    float m = 0.0f;
                    if (bd.interp) m = mag[bd.a] * (1.0f - bd.frac) + mag[bd.z] * bd.frac;
                    else for (int i = bd.a; i <= bd.z; i++) if (mag[i] > m) m = mag[i];
                    float db = 20.0f * log10f(m / norm + 1e-9f) + bd.tiltDb;
                    float v = clampf((db + baseOff) * invSpan, 0.0f, 1.0f);
                    float &s = smooth[b];
                    s += (v - s) * (v > s ? att : dec);
                    if (s >= 0.0005f) any = true; else s = 0.0f;
                }
                allZero = !any && idle > 0.05;
                writeOut(cfg, smooth, B, outStr);
                lastWrite = now;
            }
        }

        if (R.timer) {
            QueryPerformanceCounter(&now);
            double remMs = (double)(next.QuadPart - now.QuadPart) * 1000.0 / (double)qf.QuadPart;
            int waitMs = (int)clampd(remMs, 1.0, (allZero ? 30.0 : 12.0));
            LARGE_INTEGER due; due.QuadPart = -(LONGLONG)waitMs * 10000LL;
            SetWaitableTimer(R.timer, &due, 0, NULL, NULL, FALSE);
            WaitForSingleObject(R.timer, (DWORD)(waitMs + 2));
        } else {
            Sleep(1);
        }
    }
}

int main(int argc, char **argv) {
    Cfg cliBase, cfg;
    for (int i = 1; i < argc; i++) {
        std::string k = argv[i];
        if (k == "--list") { CoInitializeEx(NULL, COINIT_MULTITHREADED); int r = listDevices(); CoUninitialize(); return r; }
        if (k == "-h" || k == "--help") { printf("f2kspectrum --out FILE [--cfg FILE] [--device SPEC] [--bands N] [--fps N] [--fft N] [--fmin HZ] [--fmax HZ] [--floor DB] [--ceil DB] [--gain DB] [--tilt DB] [--attack X] [--decay X]\n"); return 0; }
        if (i + 1 < argc && k.size() > 2 && k[0] == '-') applyKey(cliBase, k, argv[++i]);
    }
    if (cliBase.out.empty()) { fprintf(stderr, "need --out FILE\n"); return 1; }
    loadCfgFile(cfg, cliBase);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    SetConsoleCtrlHandler(onCtrl, TRUE);
    DeleteFileA((cfg.out + ".stop").c_str());
    while (!g_stop) {
        int waitMs = session(cfg, cliBase);
        if (g_stop || waitMs == 0) break;
        if (waitMs > 1) Sleep((DWORD)waitMs);
    }
    DeleteFileA(cfg.out.c_str());
    DeleteFileA((cfg.out + ".dev").c_str());
    CoUninitialize();
    return 0;
}
