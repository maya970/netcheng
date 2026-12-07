#include "nc.h"

#include <knownfolders.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static wchar_t g_home[NC_PATH];
static wchar_t g_deny[24][NC_PATH];
static int g_ndeny;

void nc_copy(wchar_t *dst, size_t cap, const wchar_t *src) {
    size_t i = 0;
    if (!dst || cap == 0) return;
    if (!src) src = L"";
    while (src[i] && i + 1 < cap) {
        dst[i] = src[i];
        i++;
    }
    dst[i] = 0;
}

void nc_fmt(wchar_t *dst, size_t cap, const wchar_t *fmt, ...) {
    va_list ap;
    if (!dst || cap == 0) return;
    va_start(ap, fmt);
    _vsnwprintf_s(dst, cap, _TRUNCATE, fmt, ap);
    va_end(ap);
    dst[cap - 1] = 0;
}

int nc_eq_i(const wchar_t *a, const wchar_t *b) {
    if (!a || !b) return 0;
    return _wcsicmp(a, b) == 0;
}

int nc_contains_i(const wchar_t *hay, const wchar_t *needle) {
    size_t n;
    const wchar_t *p;
    if (!needle || !needle[0]) return 1;
    if (!hay) return 0;
    n = wcslen(needle);
    for (p = hay; *p; p++) {
        if (_wcsnicmp(p, needle, n) == 0) return 1;
    }
    return 0;
}

int nc_ends_i(const wchar_t *s, const wchar_t *suf) {
    size_t ns, nf;
    if (!s || !suf) return 0;
    ns = wcslen(s);
    nf = wcslen(suf);
    if (nf > ns) return 0;
    return _wcsicmp(s + (ns - nf), suf) == 0;
}

int nc_has_i(const wchar_t *hay, const wchar_t *needle) {
    return nc_contains_i(hay, needle);
}

void nc_human_size(uint64_t n, wchar_t *dst, size_t cap) {
    static const wchar_t *units[] = {L"B", L"KB", L"MB", L"GB", L"TB"};
    double value = (double)n;
    int index = 0;
    while (value >= 1024.0 && index < 4) {
        value /= 1024.0;
        index++;
    }
    if (index == 0) nc_fmt(dst, cap, L"%u B", (unsigned)n);
    else if (value >= 100.0) nc_fmt(dst, cap, L"%.0f %s", value, units[index]);
    else if (value >= 10.0) nc_fmt(dst, cap, L"%.1f %s", value, units[index]);
    else nc_fmt(dst, cap, L"%.2f %s", value, units[index]);
}

int nc_is_admin(void) {
    return IsUserAnAdmin() ? 1 : 0;
}

void nc_basename(const wchar_t *path, wchar_t *dst, size_t cap) {
    const wchar_t *p;
    const wchar_t *slash = path;
    if (!path) path = L"";
    for (p = path; *p; p++) {
        if (*p == L'\\' || *p == L'/') slash = p + 1;
    }
    nc_copy(dst, cap, slash);
}

void nc_ext(const wchar_t *name, wchar_t *dst, size_t cap) {
    const wchar_t *dot = NULL;
    const wchar_t *p;
    if (!name) name = L"";
    for (p = name; *p; p++) {
        if (*p == L'.') dot = p;
    }
    if (!dot || dot == name) nc_copy(dst, cap, L"");
    else {
        nc_copy(dst, cap, dot);
        CharLowerBuffW(dst, (DWORD)wcslen(dst));
    }
}

void nc_norm(wchar_t *dst, size_t cap, const wchar_t *src) {
    wchar_t tmp[NC_PATH];
    const wchar_t *in = src ? src : L"";
    DWORD n;
    size_t len;
    if (wcsncmp(in, L"\\\\?\\UNC\\", 8) == 0) {
        nc_fmt(tmp, NC_PATH, L"\\\\%s", in + 8);
        in = tmp;
    } else if (wcsncmp(in, L"\\\\?\\", 4) == 0) {
        in = in + 4;
    }
    n = GetFullPathNameW(in, NC_PATH, tmp, NULL);
    if (n == 0 || n >= NC_PATH) nc_copy(tmp, NC_PATH, in);
    len = wcslen(tmp);
    while (len > 3 && (tmp[len - 1] == L'\\' || tmp[len - 1] == L'/')) {
        tmp[--len] = 0;
    }
    nc_copy(dst, cap, tmp);
    CharLowerBuffW(dst, (DWORD)wcslen(dst));
}

void nc_longpath(wchar_t *dst, size_t cap, const wchar_t *src) {
    wchar_t full[NC_PATH];
    DWORD n = GetFullPathNameW(src ? src : L"", NC_PATH, full, NULL);
    if (n == 0 || n >= NC_PATH) nc_copy(full, NC_PATH, src ? src : L"");
    if (wcsncmp(full, L"\\\\?\\", 4) == 0) {
        nc_copy(dst, cap, full);
        return;
    }
    if (wcsncmp(full, L"\\\\", 2) == 0) nc_fmt(dst, cap, L"\\\\?\\UNC\\%s", full + 2);
    else nc_fmt(dst, cap, L"\\\\?\\%s", full);
}

void nc_join(wchar_t *dst, size_t cap, const wchar_t *a, const wchar_t *b) {
    size_t n;
    nc_copy(dst, cap, a ? a : L"");
    n = wcslen(dst);
    if (n > 0 && dst[n - 1] != L'\\' && n + 1 < cap) {
        dst[n++] = L'\\';
        dst[n] = 0;
    }
    if (b && n < cap) {
        size_t i = 0;
        while (b[i] && n + 1 < cap) dst[n++] = b[i++];
        dst[n] = 0;
    }
}

int nc_is_reparse(const wchar_t *path) {
    DWORD attrs = GetFileAttributesW(path);
    wchar_t longer[NC_PATH + 8];
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        nc_longpath(longer, NC_PATH + 8, path);
        attrs = GetFileAttributesW(longer);
    }
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    return (attrs & FILE_ATTRIBUTE_REPARSE_POINT) ? 1 : 0;
}

static DWORD nc_attrs(const wchar_t *path) {
    DWORD attrs = GetFileAttributesW(path);
    wchar_t longer[NC_PATH + 8];
    if (attrs == INVALID_FILE_ATTRIBUTES) {
        nc_longpath(longer, NC_PATH + 8, path);
        attrs = GetFileAttributesW(longer);
    }
    return attrs;
}

int nc_is_dir(const wchar_t *path) {
    DWORD attrs = nc_attrs(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
    return (attrs & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
}

int nc_is_file(const wchar_t *path) {
    DWORD attrs = nc_attrs(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return 0;
    if (attrs & FILE_ATTRIBUTE_REPARSE_POINT) return 0;
    return (attrs & FILE_ATTRIBUTE_DIRECTORY) ? 0 : 1;
}

int nc_is_under(const wchar_t *path, const wchar_t *root) {
    wchar_t a[NC_PATH], b[NC_PATH];
    size_t lb;
    nc_norm(a, NC_PATH, path);
    nc_norm(b, NC_PATH, root);
    lb = wcslen(b);
    if (wcslen(a) <= lb) return 0;
    if (wcsncmp(a, b, lb) != 0) return 0;
    return a[lb] == L'\\';
}

const wchar_t *nc_home(void) {
    return g_home;
}

static void deny_add(const wchar_t *path) {
    wchar_t norm[NC_PATH];
    int i;
    if (!path || !path[0] || g_ndeny >= 24) return;
    nc_norm(norm, NC_PATH, path);
    if (wcslen(norm) < 3) return;
    for (i = 0; i < g_ndeny; i++) {
        if (wcscmp(g_deny[i], norm) == 0) return;
    }
    nc_copy(g_deny[g_ndeny], NC_PATH, norm);
    g_ndeny++;
}

static void deny_known(const KNOWNFOLDERID *id) {
    PWSTR p = NULL;
    if (SUCCEEDED(SHGetKnownFolderPath(id, 0, NULL, &p)) && p) {
        deny_add(p);
        CoTaskMemFree(p);
    }
}

void nc_init_paths(void) {
    wchar_t buf[NC_PATH];
    const wchar_t *names[] = {
        L"Desktop", L"Documents", L"Downloads", L"Pictures", L"Videos",
        L"Music", L"Favorites", L"Contacts", L"Saved Games", L"Links", L"Searches",
        NULL
    };
    int i;
    DWORD n = GetEnvironmentVariableW(L"USERPROFILE", buf, NC_PATH);
    if (n == 0 || n >= NC_PATH) nc_copy(buf, NC_PATH, L"C:\\Users\\Default");
    nc_norm(g_home, NC_PATH, buf);
    for (i = 0; names[i]; i++) {
        wchar_t joined[NC_PATH];
        nc_join(joined, NC_PATH, g_home, names[i]);
        deny_add(joined);
    }
    deny_known(&FOLDERID_Desktop);
    deny_known(&FOLDERID_Documents);
    deny_known(&FOLDERID_Downloads);
    deny_known(&FOLDERID_Pictures);
    deny_known(&FOLDERID_Videos);
    deny_known(&FOLDERID_Music);
    deny_known(&FOLDERID_Favorites);
    deny_known(&FOLDERID_Contacts);
    deny_known(&FOLDERID_SavedGames);
    deny_known(&FOLDERID_Links);
}

int nc_personal_blocked(const wchar_t *norm_path) {
    int i;
    size_t n;
    if (!norm_path) return 0;
    if (wcscmp(norm_path, g_home) == 0) return 1;
    for (i = 0; i < g_ndeny; i++) {
        n = wcslen(g_deny[i]);
        if (wcscmp(norm_path, g_deny[i]) == 0) return 1;
        if (wcsncmp(norm_path, g_deny[i], n) == 0 && norm_path[n] == L'\\') return 1;
    }
    return 0;
}

int nc_personal_root(const wchar_t *path) {
    wchar_t norm[NC_PATH];
    int i;
    nc_norm(norm, NC_PATH, path ? path : L"");
    if (wcscmp(norm, g_home) == 0) return 1;
    for (i = 0; i < g_ndeny; i++) {
        if (wcscmp(norm, g_deny[i]) == 0) return 1;
    }
    return 0;
}
