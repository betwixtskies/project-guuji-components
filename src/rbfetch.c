#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#pragma comment(lib, "winhttp.lib")

#define CACHE_SECONDS (24ULL * 60 * 60)

static const wchar_t *MIRRORS[] = {
    L"de1.api.radio-browser.info",
    L"nl1.api.radio-browser.info", // idk other mirrors so yeah bye
    L"at1.api.radio-browser.info",
};

typedef struct {
    char *data;
    size_t len, cap;
} Buf;

static BOOL buf_append(Buf *b, const void *src, size_t n)
{
    if (b->len + n + 1 > b->cap) {
        size_t nc = b->cap ? b->cap : 65536;
        char *p;
        while (nc < b->len + n + 1) nc *= 2;
        p = realloc(b->data, nc);
        if (!p) return FALSE;
        b->data = p;
        b->cap = nc;
    }
    memcpy(b->data + b->len, src, n);
    b->len += n;
    b->data[b->len] = '\0';
    return TRUE;
}

static void buf_free(Buf *b)
{
    free(b->data);
    b->data = NULL;
    b->len = b->cap = 0;
}

static BOOL download(const wchar_t *host, const wchar_t *path, Buf *out)
{
    BOOL ok = FALSE;
    HINTERNET session = NULL, conn = NULL, req = NULL;
    BYTE chunk[8192];
    DWORD status = 0, size = sizeof(status);

    session = WinHttpOpen(L"rbfetch/1.0", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                          WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!session) goto done;
    WinHttpSetTimeouts(session, 5000, 5000, 10000, 20000);

    conn = WinHttpConnect(session, host, INTERNET_DEFAULT_HTTPS_PORT, 0);
    if (!conn) goto done;

    req = WinHttpOpenRequest(conn, L"GET", path, NULL, WINHTTP_NO_REFERER,
                             WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE);
    if (!req) goto done;

    if (!WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0,
                            WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) goto done;
    if (!WinHttpReceiveResponse(req, NULL)) goto done;

    if (!WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size,
                             WINHTTP_NO_HEADER_INDEX) || status != 200) {
        fwprintf(stderr, L"  HTTP status %lu\n", status);
        goto done;
    }

    for (;;) {
        DWORD avail = 0, got = 0;
        if (!WinHttpQueryDataAvailable(req, &avail)) goto done;
        if (avail == 0) break;
        if (avail > sizeof(chunk)) avail = sizeof(chunk);
        if (!WinHttpReadData(req, chunk, avail, &got)) goto done;
        if (got && !buf_append(out, chunk, got)) goto done;
    }
    ok = TRUE;

done:
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    if (session) WinHttpCloseHandle(session);
    return ok;
}

static size_t filter_objects(const Buf *in, Buf *out, const char *forbidden)
{
    size_t i, start = 0, removed = 0;
    int depth = 0, first = 1;
    BOOL in_str = FALSE, esc = FALSE;

    buf_append(out, "[", 1);
    for (i = 0; i < in->len; i++) {
        char c = in->data[i];
        if (in_str) {
            if (esc) esc = FALSE;
            else if (c == '\\') esc = TRUE;
            else if (c == '"') in_str = FALSE;
            continue;
        }
        if (c == '"') {
            in_str = TRUE;
        } else if (c == '{') {
            if (depth == 0) start = i;
            depth++;
        } else if (c == '}') {
            depth--;
            if (depth == 0) {
                size_t n = i - start + 1;
                char *obj = malloc(n + 1);
                if (!obj) break;
                memcpy(obj, in->data + start, n);
                obj[n] = '\0';
                if (strstr(obj, forbidden)) {
                    removed++;
                } else {
                    if (!first) buf_append(out, ",", 1);
                    buf_append(out, obj, n);
                    first = 0;
                }
                free(obj);
            }
        }
    }
    buf_append(out, "]", 1);
    return removed;
}

static BOOL is_fresh(const wchar_t *file)
{
    WIN32_FILE_ATTRIBUTE_DATA a;
    FILETIME now_ft;
    ULARGE_INTEGER now, mod;

    if (!GetFileAttributesExW(file, GetFileExInfoStandard, &a)) return FALSE;
    GetSystemTimeAsFileTime(&now_ft);
    now.LowPart = now_ft.dwLowDateTime;
    now.HighPart = now_ft.dwHighDateTime;
    mod.LowPart = a.ftLastWriteTime.dwLowDateTime;
    mod.HighPart = a.ftLastWriteTime.dwHighDateTime;
    if (mod.QuadPart > now.QuadPart) return TRUE;
	// 100 ns units smth, works
    return (now.QuadPart - mod.QuadPart) < CACHE_SECONDS * 10000000ULL;
}

static void usage(void)
{
    fwprintf(stderr,
        L"usage:\n"
        L"  rbfetch countries <out.json> [-f]\n"
        L"  rbfetch stations <CC> <out.json> [-f]   (CC = 2-letter code, e.g. PG)\n"
        L"  -f  force download even if the file is less than 24 hours old\n");
}

int wmain(int argc, wchar_t **argv)
{
    wchar_t *args[8];
    int n = 0, i;
    BOOL force = FALSE, is_countries;
    wchar_t path[512], tmp[MAX_PATH];
    const wchar_t *out_name;
    const char *forbidden;
    Buf raw = {0}, filtered = {0};
    size_t removed = 0;
    int result = 1;

    for (i = 0; i < argc; i++) {
        if (wcscmp(argv[i], L"-f") == 0) force = TRUE;
        else if (n < 8) args[n++] = argv[i];
    }

    if (n == 3 && wcscmp(args[1], L"countries") == 0) {
        is_countries = TRUE;
        wcscpy_s(path, _countof(path), L"/json/countries/?order=stationcount&reverse=true");
        out_name = args[2];
        forbidden = "\"name\":\"\"";
    } else if (n == 4 && wcscmp(args[1], L"stations") == 0) {
        if (wcslen(args[2]) != 2 || !iswalpha(args[2][0]) || !iswalpha(args[2][1])) {
            usage();
            return 2;
        }
        is_countries = FALSE;
        swprintf_s(path, _countof(path),
                   L"/json/stations/bycountrycodeexact/%s?hidebroken=true", args[2]);
        out_name = args[3];
        forbidden = "\"url_resolved\":\"\"";
    } else {
        usage();
        return 2;
    }

    if (!force && is_fresh(out_name)) {
        wprintf(L"up to date (under 24 hours old): %s\n", out_name);
        return 0;
    }

    swprintf_s(tmp, _countof(tmp), L"%s.tmp", out_name);

    for (i = 0; i < (int)_countof(MIRRORS); i++) {
        raw.len = 0;
        if (download(MIRRORS[i], path, &raw)) {
            FILE *f;
            filtered.len = 0;
            removed = filter_objects(&raw, &filtered, forbidden);

            if (_wfopen_s(&f, tmp, L"wb") != 0 || !f) goto cleanup;
            if (fwrite(filtered.data, 1, filtered.len, f) != filtered.len) {
                fclose(f);
                goto cleanup;
            }
            fclose(f);

            if (!MoveFileExW(tmp, out_name, MOVEFILE_REPLACE_EXISTING)) goto cleanup;

            wprintf(L"saved %s (removed %lu incomplete entries)\n",
                    out_name, (unsigned long)removed);
            result = 0;
            goto cleanup;
        }
        fwprintf(stderr, L"mirror failed: %s\n", MIRRORS[i]);
    }

cleanup:
    DeleteFileW(tmp);
    buf_free(&raw);
    buf_free(&filtered);
    return result;
}
