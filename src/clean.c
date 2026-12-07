#include "nc.h"

#include <shlobj.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>

#define SUF_ANY 0
#define SUF_LIST 1
#define SUF_TEMP 2
#define SUF_LEFT 3
#define SUF_LOG 4
#define MAX_RULES 160
#define MAX_HITS 200000

typedef struct Hit {
    uint32_t path_off;
    int root_index;
    uint64_t size;
} Hit;

typedef struct Rule {
    wchar_t id[40];
    wchar_t group[24];
    wchar_t name[80];
    wchar_t desc[240];
    wchar_t unit[12];
    wchar_t sample[180];
    int kind;
    int def_on;
    int caution;
    int checked;
    int min_age;
    int max_depth;
    int skip_personal;
    int suf;
    const wchar_t *suf_list;
    const wchar_t *prefix;
    wchar_t **roots;
    int nroots;
    int root_cap;
    wchar_t **exacts;
    int nexact;
    int exact_cap;
    const wchar_t *regs[8];
    int nregs;
    Hit *hits;
    int nhits;
    int hit_cap;
    uint64_t bytes;
    int files;
    int truncated;
    int scanned;
    int scan_root;
    uint64_t sample_bytes;
} Rule;

static Rule g_rules[MAX_RULES];
static int g_nrules;
static CRITICAL_SECTION g_cs;
static int g_cs_ready;
static HWND g_hwnd;
static CleanStatus g_st;
static volatile LONG g_cancel;
static volatile LONG g_ready;
static int g_built;
static int g_auth_fail;
static wchar_t g_auth_msg[600];
static wchar_t *g_arena;
static size_t g_used, g_acap;

static const wchar_t *k_reg_keys[] = {
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\TypedPaths",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RecentDocs",
    L"Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\WordWheelQuery",
    L"Software\\Microsoft\\Internet Explorer\\TypedURLs",
    NULL
};

static void say(const wchar_t *s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    if (h && h != INVALID_HANDLE_VALUE) {
        WriteConsoleW(h, s, (DWORD)wcslen(s), &n, NULL);
        WriteConsoleW(h, L"\r\n", 2, &n, NULL);
    }
}

static void status_msg(const wchar_t *s) {
    if (!g_cs_ready) return;
    EnterCriticalSection(&g_cs);
    nc_copy(g_st.message, 400, s ? s : L"");
    LeaveCriticalSection(&g_cs);
}

static void notify_ui(void) {
    if (g_hwnd && IsWindow(g_hwnd)) PostMessageW(g_hwnd, WM_NC_PROGRESS, 0, 0);
}

static int env_norm(const wchar_t *key, wchar_t *dst, size_t cap) {
    wchar_t buf[NC_PATH];
    DWORD n = GetEnvironmentVariableW(key, buf, NC_PATH);
    if (n == 0 || n >= NC_PATH) {
        if (dst && cap) dst[0] = 0;
        return 0;
    }
    nc_norm(dst, cap, buf);
    return 1;
}

static uint64_t ft_sec(const FILETIME *ft) {
    ULARGE_INTEGER u;
    u.LowPart = ft->dwLowDateTime;
    u.HighPart = ft->dwHighDateTime;
    return u.QuadPart / 10000000ULL;
}

static uint64_t now_sec(void) {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ft_sec(&ft);
}

static int segment_blocked(const wchar_t *path) {
    const wchar_t *p = path;
    while (*p) {
        wchar_t seg[80];
        size_t n = 0;
        if (*p == L'\\') p++;
        while (*p && *p != L'\\' && n + 1 < 80) seg[n++] = *p++;
        seg[n] = 0;
        if (nc_eq_i(seg, L"wechat files") || nc_eq_i(seg, L"tencent files")) return 1;
        if (_wcsnicmp(seg, L"onedrive", 8) == 0) return 1;
    }
    return 0;
}

static const wchar_t *structural(const wchar_t *path) {
    int parts = 0;
    const wchar_t *p = path;
    if (!path || wcslen(path) < 3) return L"路径过短";
    while (*p) {
        if (*p == L'\\') p++;
        else {
            parts++;
            while (*p && *p != L'\\') p++;
        }
    }
    if (parts < 3) return L"路径过浅，已拒绝";
    if (nc_has_i(path, L"\\program files") || nc_has_i(path, L"\\windows\\system32") ||
        nc_has_i(path, L"\\windows\\syswow64") || nc_has_i(path, L"\\windows\\winsxs")) {
        return L"系统目录已排除";
    }
    if (nc_personal_blocked(path)) return L"个人文件夹已排除";
    if (segment_blocked(path)) return L"聊天或网盘目录已排除";
    return NULL;
}

static int ext_is(const wchar_t *ext, const wchar_t *const *list) {
    int i;
    if (!ext || !ext[0]) return 0;
    for (i = 0; list[i]; i++) if (wcscmp(ext, list[i]) == 0) return 1;
    return 0;
}

static const wchar_t *const k_personal[] = {
    L".doc", L".docx", L".xls", L".xlsx", L".ppt", L".pptx", L".pdf",
    L".jpg", L".jpeg", L".png", L".gif", L".bmp", L".webp", L".heic", L".raw", L".cr2",
    L".mp3", L".flac", L".wav", L".aac", L".m4a",
    L".mp4", L".mkv", L".avi", L".mov", L".wmv", L".webm",
    L".zip", L".rar", L".7z", L".tar", L".gz", L".iso",
    L".psd", L".ai", L".sketch", L".dwg", L".pst", L".ost", L".msg",
    L".txt", L".md", L".rtf", L".csv", NULL
};
static const wchar_t *const k_install[] = {
    L".exe", L".msi", L".msix", L".msp", L".bat", L".cmd", L".ps1", L".dll", NULL
};
static const wchar_t *const k_data[] = {
    L".db", L".sqlite", L".sqlite3", L".mdb", L".accdb", L".ldb", L".mdf", L".ndf", NULL
};
static const wchar_t *const k_config[] = {
    L".json", L".yaml", L".yml", L".ini", L".cfg", L".conf", L".config", NULL
};
static const wchar_t *const k_log[] = {
    L".log", L".xlog", L".old", L".bak", L".dmp", L".etl", L".txt", L".1", L".2", L".3", NULL
};

static int ext_temp_blocked(const wchar_t *ext) {
    return ext_is(ext, k_personal) || ext_is(ext, k_install) || ext_is(ext, k_data) || ext_is(ext, k_config);
}
static int ext_leftover(const wchar_t *ext) {
    return ext_is(ext, k_personal) || ext_is(ext, k_install);
}
static int ext_log(const wchar_t *ext) { return ext_is(ext, k_log); }

static int token_has(const wchar_t *list, const wchar_t *ext) {
    wchar_t buf[180];
    wchar_t *ctx = NULL;
    wchar_t *tok;
    if (!list || !ext) return 0;
    nc_copy(buf, 180, list);
    tok = wcstok_s(buf, L"|", &ctx);
    while (tok) {
        if (wcscmp(tok, ext) == 0) return 1;
        tok = wcstok_s(NULL, L"|", &ctx);
    }
    return 0;
}

static int list_eq(const wchar_t *list, const wchar_t *exact) {
    return list && exact && _wcsicmp(list, exact) == 0;
}

static int list_subset(const wchar_t *list, const wchar_t *allowed) {
    wchar_t buf[180];
    wchar_t *ctx = NULL;
    wchar_t *tok;
    if (!list || !list[0]) return 0;
    nc_copy(buf, 180, list);
    tok = wcstok_s(buf, L"|", &ctx);
    while (tok) {
        if (!token_has(allowed, tok)) return 0;
        tok = wcstok_s(NULL, L"|", &ctx);
    }
    return 1;
}

static const wchar_t *enforce_temp(const Rule *rule) {
    if (rule->suf != SUF_TEMP) return L"临时目录必须保留文档、安装包和数据库";
    if (rule->min_age < 600) return L"临时文件需要保留最近 10 分钟";
    if (rule->max_depth > 16) return L"递归过深";
    return NULL;
}

static const wchar_t *enforce_left(const Rule *rule) {
    if (rule->def_on || !rule->caution) return L"安装包和文档必须手动勾选";
    if (rule->min_age < 86400) return L"安装包和文档至少保留 1 天";
    if (rule->suf != SUF_LEFT) return L"可选清理的扩展名超出范围";
    if (rule->max_depth > 16) return L"递归过深";
    return NULL;
}

static int ends_any(const wchar_t *path, const wchar_t *const *items) {
    int i;
    for (i = 0; items[i]; i++) if (nc_ends_i(path, items[i])) return 1;
    return 0;
}

static int has_browser(const wchar_t *path) {
    static const wchar_t *m[] = {
        L"\\google\\chrome\\user data\\", L"\\google\\chrome beta\\user data\\",
        L"\\microsoft\\edge\\user data\\", L"\\microsoft\\edge beta\\user data\\",
        L"\\microsoft\\edgewebview\\user data\\", L"\\bravesoftware\\brave-browser\\user data\\",
        L"\\tencent\\qqbrowser\\user data\\", L"\\vivaldi\\user data\\",
        L"\\chromium\\user data\\", L"\\360chrome\\chrome\\user data\\",
        L"\\360chromex\\chrome\\user data\\", L"\\360se6\\user data\\",
        L"\\opera software\\opera stable\\", L"\\mozilla\\firefox\\profiles\\", NULL
    };
    return ends_any(path, m) || nc_has_i(path, L"\\google\\chrome\\user data\\") ||
           nc_has_i(path, L"\\microsoft\\edge\\user data\\") ||
           nc_has_i(path, L"\\microsoft\\edge beta\\user data\\") ||
           nc_has_i(path, L"\\microsoft\\edgewebview\\user data\\") ||
           nc_has_i(path, L"\\bravesoftware\\brave-browser\\user data\\") ||
           nc_has_i(path, L"\\tencent\\qqbrowser\\user data\\") ||
           nc_has_i(path, L"\\vivaldi\\user data\\") ||
           nc_has_i(path, L"\\chromium\\user data\\") ||
           nc_has_i(path, L"\\360chrome\\chrome\\user data\\") ||
           nc_has_i(path, L"\\360chromex\\chrome\\user data\\") ||
           nc_has_i(path, L"\\360se6\\user data\\") ||
           nc_has_i(path, L"\\opera software\\opera stable\\") ||
           nc_has_i(path, L"\\mozilla\\firefox\\profiles\\");
}

static int has_cache_marker(const wchar_t *path) {
    static const wchar_t *e[] = {
        L"\\cache", L"\\code cache", L"\\gpucache", L"\\dawncache", L"\\shadercache",
        L"\\grshadercache", L"\\graphitedawncache", L"\\media cache", L"\\cachestorage",
        L"\\scriptcache", L"\\cache2", L"\\startupcache", L"\\jumplistcache", L"\\htmlcache",
        NULL
    };
    return ends_any(path, e);
}

static int has_log_marker(const wchar_t *path) {
    static const wchar_t *e[] = {
        L"\\tencent\\wechat\\log", L"\\tencent\\xwechat\\log", L"\\tencent\\wecom\\log",
        L"\\tencent\\qq\\log", L"\\tencent\\qq\\logs", L"\\dingtalk\\log",
        L"\\larkshell\\log", L"\\feishu\\log", L"\\baidunetdisk\\log", L"\\baidunetdisk\\logs",
        NULL
    };
    return ends_any(path, e);
}

static int is_temp_root(const wchar_t *path, const wchar_t **err) {
    wchar_t env[NC_PATH];
    wchar_t base[32];
    const wchar_t *keys[] = {L"TEMP", L"TMP", NULL};
    int i;
    *err = NULL;
    if (nc_ends_i(path, L"\\windows\\temp") || nc_ends_i(path, L"\\appdata\\local\\temp")) return 1;
    for (i = 0; keys[i]; i++) {
        if (!env_norm(keys[i], env, NC_PATH)) continue;
        if (wcscmp(path, env) != 0) continue;
        nc_basename(path, base, 32);
        if (!nc_eq_i(base, L"temp") && !nc_eq_i(base, L"tmp")) {
            *err = L"TEMP 指向了非常规目录，已拒绝";
            return -1;
        }
        return 1;
    }
    return 0;
}

static const wchar_t *authorize_tree(const wchar_t *root, const Rule *rule) {
    const wchar_t *err;
    const wchar_t *temp_err = NULL;
    int temp;
    wchar_t path[NC_PATH];
    nc_norm(path, NC_PATH, root);
    err = structural(path);
    if (err) return err;
    if (nc_ends_i(path, L"\\windows\\prefetch")) {
        if (rule->def_on || rule->max_depth != 0 || !list_eq(rule->suf_list, L".pf"))
            return L"预读取文件只能按手动选项清理";
        return NULL;
    }
    if (nc_ends_i(path, L"\\windows\\logs\\cbs")) {
        if (rule->suf != SUF_LIST || !list_subset(rule->suf_list, L".log|.cab|.etl"))
            return L"更新日志类型不被允许";
        if (rule->min_age < 3 * 86400 || rule->max_depth > 2) return L"更新日志清理条件过宽";
        return NULL;
    }
    if (nc_ends_i(path, L"\\windows\\softwaredistribution\\download")) {
        if (rule->max_depth > 8 || rule->suf != SUF_ANY) return L"更新下载缓存条件不被允许";
        return NULL;
    }
    if (nc_ends_i(path, L"\\windows\\minidump")) {
        if (!list_eq(rule->suf_list, L".dmp") || rule->max_depth > 1) return L"小型转储清理条件不被允许";
        return NULL;
    }
    if (nc_ends_i(path, L"\\microsoft\\windows\\explorer")) {
        if (rule->max_depth != 0 || !rule->prefix || wcscmp(rule->prefix, L"thumbcache_") != 0)
            return L"缩略图缓存条件不被允许";
        if (!list_eq(rule->suf_list, L".db")) return L"缩略图缓存条件不被允许";
        return NULL;
    }
    if (nc_ends_i(path, L"\\microsoft\\windows\\inetcache") || nc_ends_i(path, L"\\microsoft\\windows\\inetcache\\low")) {
        if (rule->max_depth > 8) return L"浏览器旧缓存递归过深";
        return NULL;
    }
    if (nc_ends_i(path, L"\\microsoft\\windows\\caches") || nc_ends_i(path, L"\\d3dscache")) {
        if (rule->max_depth > 6) return L"系统缓存递归过深";
        return NULL;
    }
    if (nc_ends_i(path, L"\\deliveryoptimization\\cache")) {
        if (rule->max_depth > 6) return L"传递优化缓存递归过深";
        return NULL;
    }
    if (nc_has_i(path, L"\\microsoft\\windows\\wer\\") &&
        (nc_ends_i(path, L"\\reportqueue") || nc_ends_i(path, L"\\reportarchive") || nc_ends_i(path, L"\\temp"))) {
        if (rule->max_depth > 6) return L"错误报告递归过深";
        return NULL;
    }
    if (nc_ends_i(path, L"\\appdata\\local\\crashdumps")) {
        if (rule->suf != SUF_LIST || !list_subset(rule->suf_list, L".dmp|.mdmp"))
            return L"崩溃转储类型不被允许";
        if (rule->max_depth > 2) return L"崩溃转储递归过深";
        return NULL;
    }
    if (nc_has_i(path, L"\\appdata\\local\\packages\\") &&
        (nc_ends_i(path, L"\\tempstate") || nc_ends_i(path, L"\\ac\\temp"))) {
        return enforce_temp(rule);
    }
    if (nc_has_i(path, L"\\appdata\\local\\packages\\") && nc_ends_i(path, L"\\ac\\inetcache")) {
        if (rule->min_age == 0 && rule->suf == SUF_ANY && rule->max_depth <= 8) return NULL;
        return L"应用缓存条件不被允许";
    }
    if (nc_has_i(path, L"\\mozilla\\firefox\\profiles\\") &&
        (nc_ends_i(path, L"\\cache2") || nc_ends_i(path, L"\\startupcache") || nc_ends_i(path, L"\\jumplistcache"))) {
        if (rule->max_depth <= 10) return NULL;
        return L"Firefox 缓存递归过深";
    }
    if (has_browser(path) && has_cache_marker(path)) {
        if (nc_has_i(path, L"\\mozilla\\firefox\\profiles\\")) return L"Firefox 路径不匹配";
        if (rule->max_depth > 12) return L"浏览器缓存递归过深";
        return NULL;
    }
    if (nc_has_i(path, L"\\appdata\\roaming\\cursor\\") || nc_has_i(path, L"\\appdata\\roaming\\code\\")) {
        if (has_cache_marker(path) && !rule->def_on && rule->caution && rule->max_depth <= 8) return NULL;
        return L"编辑器目录里只有缓存可以清理，并且需要手动勾选";
    }
    if (has_log_marker(path)) {
        if (rule->suf != SUF_LOG || rule->max_depth > 4) return L"日志清理条件不被允许";
        return NULL;
    }
    if (nc_ends_i(path, L"\\appdata\\local\\steam\\htmlcache")) {
        if (rule->max_depth <= 8) return NULL;
        return L"Steam 缓存递归过深";
    }
    if (nc_ends_i(path, L"\\cloudmusic\\cache") && nc_has_i(path, L"\\netease\\")) {
        if (rule->max_depth <= 8) return NULL;
        return L"音乐缓存递归过深";
    }
    if (nc_ends_i(path, L"\\pip\\cache") || nc_ends_i(path, L"\\npm-cache") ||
        nc_ends_i(path, L"\\yarn\\cache") || nc_ends_i(path, L"\\nuget\\v3-cache") ||
        nc_ends_i(path, L"\\nuget\\http-cache")) {
        if (rule->def_on || !rule->caution) return L"开发缓存必须手动勾选";
        if (rule->max_depth > 10) return L"开发缓存递归过深";
        return NULL;
    }
    if (nc_ends_i(path, L"\\microsoft\\windows\\recent")) {
        if (rule->def_on || rule->max_depth != 0 || !list_eq(rule->suf_list, L".lnk"))
            return L"最近使用记录必须手动勾选，且只能删除快捷方式";
        return NULL;
    }
    if (nc_ends_i(path, L"\\automaticdestinations") || nc_ends_i(path, L"\\customdestinations")) {
        const wchar_t *allow = nc_ends_i(path, L"\\automaticdestinations")
            ? L".automaticdestinations-ms" : L".customdestinations-ms";
        if (!nc_has_i(path, L"\\microsoft\\windows\\recent\\") || rule->def_on || rule->max_depth != 0)
            return L"跳转列表必须手动勾选";
        if (!list_eq(rule->suf_list, allow)) return L"跳转列表文件类型不被允许";
        return NULL;
    }
    temp = is_temp_root(path, &temp_err);
    if (temp < 0) return temp_err;
    if (temp) {
        if (rule->skip_personal) return enforce_temp(rule);
        return enforce_left(rule);
    }
    return L"这个位置不在清理白名单内";
}

static int trace_name(const wchar_t *base) {
    static const wchar_t *names[] = {
        L"history", L"history-journal", L"cookies", L"cookies-journal",
        L"visited links", L"top sites", L"top sites-journal",
        L"cookies.sqlite", L"cookies.sqlite-wal", L"cookies.sqlite-shm", NULL
    };
    int i;
    for (i = 0; names[i]; i++) if (nc_eq_i(base, names[i])) return 1;
    return 0;
}

static const wchar_t *authorize_exact(const wchar_t *path_in) {
    wchar_t path[NC_PATH];
    wchar_t base[128];
    const wchar_t *err;
    nc_norm(path, NC_PATH, path_in);
    nc_basename(path, base, 128);
    err = structural(path);
    if (err) return err;
    if (nc_ends_i(path, L"\\windows\\memory.dmp") && nc_eq_i(base, L"memory.dmp")) return NULL;
    if (!trace_name(base)) return L"这个文件不是允许清理的痕迹";
    if (nc_has_i(path, L"places.sqlite") || nc_has_i(path, L"login data") ||
        nc_has_i(path, L"\\bookmarks") || nc_has_i(path, L"\\web data") ||
        nc_has_i(path, L"\\history provider")) {
        return L"书签、密码和历史库不能删除";
    }
    if (!has_browser(path)) return L"痕迹文件不在已知浏览器目录";
    return NULL;
}

static const wchar_t *authorize_reg(const wchar_t *key) {
    int i, ok = 0;
    for (i = 0; k_reg_keys[i]; i++) if (wcscmp(key, k_reg_keys[i]) == 0) ok = 1;
    if (!ok) return L"这个注册表位置不能清理";
    if (wcsncmp(key, L"Software\\Microsoft\\", 19) != 0) return L"注册表位置不被允许";
    return NULL;
}

static int match_file(const wchar_t *name, const Rule *rule) {
    wchar_t low[260];
    wchar_t ext[32];
    nc_copy(low, 260, name ? name : L"");
    CharLowerBuffW(low, (DWORD)wcslen(low));
    if (nc_eq_i(low, L"desktop.ini") || nc_eq_i(low, L"ntuser.dat") ||
        nc_eq_i(low, L"ntuser.ini") || nc_eq_i(low, L"ntuser.dat.log")) return 0;
    if (rule->prefix && _wcsnicmp(low, rule->prefix, wcslen(rule->prefix)) != 0) return 0;
    nc_ext(low, ext, 32);
    if (rule->suf == SUF_LIST && !token_has(rule->suf_list, ext)) return 0;
    if (rule->suf == SUF_TEMP && ext_temp_blocked(ext)) return 0;
    if (rule->suf == SUF_LEFT && !ext_leftover(ext)) return 0;
    if (rule->suf == SUF_LOG && !ext_log(ext)) return 0;
    return 1;
}

static uint32_t arena_put(const wchar_t *s) {
    size_t n = wcslen(s) + 1;
    uint32_t off;
    if (g_used + n > g_acap) {
        size_t cap = g_acap ? g_acap * 2 : 65536;
        wchar_t *block;
        while (cap < g_used + n) cap *= 2;
        block = (wchar_t *)realloc(g_arena, cap * sizeof(wchar_t));
        if (!block) return UINT32_MAX;
        g_arena = block;
        g_acap = cap;
    }
    off = (uint32_t)g_used;
    memcpy(g_arena + g_used, s, n * sizeof(wchar_t));
    g_used += n;
    return off;
}

static const wchar_t *arena_get(uint32_t off) {
    if (!g_arena || off >= g_used) return L"";
    return g_arena + off;
}

static void remember_sample(Rule *rule, const wchar_t *path, const wchar_t *root, uint64_t size) {
    wchar_t rel[180];
    size_t nroot;
    if (rule->sample[0] && size < rule->sample_bytes) return;
    nroot = root ? wcslen(root) : 0;
    if (root && _wcsnicmp(path, root, nroot) == 0 && path[nroot] == L'\\') nc_copy(rel, 180, path + nroot + 1);
    else nc_basename(path, rel, 180);
    nc_copy(rule->sample, 180, rel);
    rule->sample_bytes = size;
}

static HANDLE open_find(const wchar_t *folder, WIN32_FIND_DATAW *fd) {
    wchar_t pattern[NC_PATH + 8];
    HANDLE h;
    nc_join(pattern, NC_PATH, folder, L"*");
    h = FindFirstFileExW(pattern, FindExInfoBasic, fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    if (h == INVALID_HANDLE_VALUE) {
        wchar_t longer[NC_PATH + 16];
        wchar_t pat2[NC_PATH + 24];
        nc_longpath(longer, NC_PATH + 16, folder);
        nc_join(pat2, NC_PATH + 24, longer, L"*");
        h = FindFirstFileExW(pat2, FindExInfoBasic, fd, FindExSearchNameMatch, NULL, FIND_FIRST_EX_LARGE_FETCH);
    }
    return h;
}

typedef int (*HitFn)(const wchar_t *path, uint64_t size, void *ctx);

static void walk_root(const wchar_t *root, const Rule *rule, HitFn fn, void *ctx) {
    typedef struct Node { wchar_t *path; int depth; } Node;
    Node *stack = NULL;
    int n = 0, cap = 0;
    wchar_t *root_copy = _wcsdup(root);
    if (!root_copy) return;
    stack = (Node *)malloc(sizeof(Node) * 64);
    if (!stack) { free(root_copy); return; }
    cap = 64;
    stack[n].path = root_copy;
    stack[n].depth = 0;
    n++;
    while (n > 0 && !g_cancel) {
        Node cur = stack[--n];
        WIN32_FIND_DATAW fd;
        HANDLE h = open_find(cur.path, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                wchar_t child[NC_PATH];
                int is_dir;
                uint64_t size;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                nc_join(child, NC_PATH, cur.path, fd.cFileName);
                is_dir = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                if (is_dir) {
                    if (cur.depth + 1 <= rule->max_depth) {
                        if (n >= cap) {
                            int ncap = cap * 2;
                            Node *ns = (Node *)realloc(stack, (size_t)ncap * sizeof(Node));
                            if (!ns) break;
                            stack = ns;
                            cap = ncap;
                        }
                        stack[n].path = _wcsdup(child);
                        stack[n].depth = cur.depth + 1;
                        if (stack[n].path) n++;
                    }
                    continue;
                }
                if (!match_file(fd.cFileName, rule)) continue;
                if (rule->min_age) {
                    uint64_t mtime = ft_sec(&fd.ftLastWriteTime);
                    if (now_sec() - mtime < (uint64_t)rule->min_age) continue;
                }
                size = ((uint64_t)fd.nFileSizeHigh << 32) | fd.nFileSizeLow;
                if (!fn(child, size, ctx)) {
                    FindClose(h);
                    free(cur.path);
                    goto done;
                }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        free(cur.path);
    }
done:
    while (n > 0) free(stack[--n].path);
    free(stack);
}

static void publish_rule(Rule *rule) {
    if (!g_cs_ready) return;
    EnterCriticalSection(&g_cs);
    rule->files = rule->nhits;
    LeaveCriticalSection(&g_cs);
}

static int add_hit_cb(const wchar_t *path, uint64_t size, void *ctx) {
    Rule *rule = (Rule *)ctx;
    Hit *hit;
    int ri = rule->scan_root;
    const wchar_t *root = (ri >= 0 && ri < rule->nroots) ? rule->roots[ri] : L"";
    uint32_t off;
    if (rule->nhits >= MAX_HITS) {
        rule->truncated = 1;
        return 0;
    }
    if (rule->nhits >= rule->hit_cap) {
        int cap = rule->hit_cap ? rule->hit_cap * 2 : 256;
        Hit *next = (Hit *)realloc(rule->hits, (size_t)cap * sizeof(Hit));
        if (!next) return 0;
        rule->hits = next;
        rule->hit_cap = cap;
    }
    off = arena_put(path);
    if (off == UINT32_MAX) return 0;
    hit = &rule->hits[rule->nhits++];
    hit->path_off = off;
    hit->root_index = ri;
    hit->size = size;
    rule->bytes += size;
    remember_sample(rule, path, root, size);
    if (rule->nhits % 400 == 0) {
        publish_rule(rule);
        if (g_cs_ready) {
            EnterCriticalSection(&g_cs);
            g_st.found_bytes += 0;
            nc_copy(g_st.current, 120, rule->name);
            LeaveCriticalSection(&g_cs);
        }
        notify_ui();
    }
    return 1;
}

static int file_age_ok(const wchar_t *path, int min_age) {
    WIN32_FILE_ATTRIBUTE_DATA data;
    wchar_t longer[NC_PATH + 8];
    if (min_age <= 0) return 1;
    if (!GetFileAttributesExW(path, GetFileExInfoStandard, &data)) {
        nc_longpath(longer, NC_PATH + 8, path);
        if (!GetFileAttributesExW(longer, GetFileExInfoStandard, &data)) return 0;
    }
    return now_sec() - ft_sec(&data.ftLastWriteTime) >= (uint64_t)min_age;
}

static int unlink_file(const wchar_t *path) {
    wchar_t longer[NC_PATH + 8];
    const wchar_t *target = path;
    if (wcslen(path) >= 240) {
        nc_longpath(longer, NC_PATH + 8, path);
        target = longer;
    }
    if (DeleteFileW(target)) return 1;
    SetFileAttributesW(target, FILE_ATTRIBUTE_NORMAL);
    return DeleteFileW(target);
}

static int delete_one(const wchar_t *path, const wchar_t *root, const Rule *rule) {
    wchar_t normp[NC_PATH];
    wchar_t base[260];
    nc_norm(normp, NC_PATH, path);
    if (rule->kind == CLEAN_KIND_EXACT) {
        int i, ok = 0;
        for (i = 0; i < rule->nexact; i++) if (wcscmp(rule->exacts[i], normp) == 0) ok = 1;
        if (!ok) return 1;
        if (authorize_exact(normp)) return 1;
    } else {
        if (!root || authorize_tree(root, rule)) return 1;
        if (!nc_is_under(normp, root)) return 1;
        nc_basename(normp, base, 260);
        if (!match_file(base, rule)) return 1;
    }
    if (rule->min_age && !file_age_ok(path, rule->min_age)) {
        DWORD attrs = GetFileAttributesW(path);
        if (attrs == INVALID_FILE_ATTRIBUTES) return 2;
        return 1;
    }
    if (!nc_is_file(path)) return 1;
    return unlink_file(path) ? 0 : 2;
}

static int should_prune(const wchar_t *root) {
    static const wchar_t *names[] = {
        L"temp", L"tmp", L"tempstate", L"cache", L"cache2", L"gpucache", L"code cache",
        L"dawncache", L"shadercache", L"grshadercache", L"graphitedawncache",
        L"media cache", L"cachestorage", L"scriptcache", L"startupcache",
        L"htmlcache", L"inetcache", L"download", L"reportqueue", L"reportarchive",
        L"d3dscache", L"caches", L"npm-cache", NULL
    };
    wchar_t base[64];
    int i;
    nc_basename(root, base, 64);
    for (i = 0; names[i]; i++) if (nc_eq_i(base, names[i])) return 1;
    return 0;
}

static void prune_empty(const wchar_t *root) {
    typedef struct Node { wchar_t *path; } Node;
    Node *stack;
    wchar_t **dirs;
    int nstack = 0, cap = 64, nd = 0, dcap = 64, i;
    wchar_t *copy;
    if (!should_prune(root)) return;
    stack = (Node *)malloc(sizeof(Node) * (size_t)cap);
    dirs = (wchar_t **)malloc(sizeof(wchar_t *) * (size_t)dcap);
    copy = _wcsdup(root);
    if (!stack || !dirs || !copy) {
        free(stack); free(dirs); free(copy);
        return;
    }
    stack[nstack++].path = copy;
    while (nstack) {
        Node cur = stack[--nstack];
        WIN32_FIND_DATAW fd;
        HANDLE h = open_find(cur.path, &fd);
        if (nd >= dcap) {
            int ncap = dcap * 2;
            wchar_t **ndirs = (wchar_t **)realloc(dirs, sizeof(wchar_t *) * (size_t)ncap);
            if (!ndirs) { free(cur.path); break; }
            dirs = ndirs;
            dcap = ncap;
        }
        dirs[nd++] = cur.path;
        if (h != INVALID_HANDLE_VALUE) {
            do {
                wchar_t child[NC_PATH];
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
                nc_join(child, NC_PATH, cur.path, fd.cFileName);
                if (nstack >= cap) {
                    int ncap = cap * 2;
                    Node *ns = (Node *)realloc(stack, sizeof(Node) * (size_t)ncap);
                    if (!ns) break;
                    stack = ns;
                    cap = ncap;
                }
                stack[nstack].path = _wcsdup(child);
                if (stack[nstack].path) nstack++;
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
    }
    for (i = nd - 1; i >= 0; i--) {
        wchar_t normd[NC_PATH], normr[NC_PATH];
        nc_norm(normd, NC_PATH, dirs[i]);
        nc_norm(normr, NC_PATH, root);
        if (wcscmp(normd, normr) != 0 && nc_is_under(normd, normr)) {
            wchar_t longer[NC_PATH + 8];
            if (!RemoveDirectoryW(dirs[i]) && wcslen(dirs[i]) >= 240) {
                nc_longpath(longer, NC_PATH + 8, dirs[i]);
                RemoveDirectoryW(longer);
            }
        }
        free(dirs[i]);
    }
    free(dirs);
    free(stack);
}

static void query_recycle(uint64_t *bytes, int *count) {
    SHQUERYRBINFO info;
    HRESULT code;
    memset(&info, 0, sizeof info);
    info.cbSize = sizeof info;
    code = SHQueryRecycleBinW(NULL, &info);
    if (FAILED(code)) {
        *bytes = 0;
        *count = 0;
        return;
    }
    *bytes = info.i64Size > 0 ? (uint64_t)info.i64Size : 0;
    *count = info.i64NumItems > 0 ? (int)info.i64NumItems : 0;
}

static int empty_recycle(void) {
    HRESULT code = SHEmptyRecycleBinW(NULL, NULL, 0x1 | 0x2 | 0x4);
    return SUCCEEDED(code) ? 1 : 0;
}

static int safe_child(const wchar_t *name) {
    size_t n, i;
    if (!name) return 0;
    n = wcslen(name);
    if (n == 0 || n > 20) return 0;
    for (i = 0; i < n; i++) {
        wchar_t c = name[i];
        if (iswalnum(c) || c == L'.' || c == L'_' || c == L'-' || c == L'+') continue;
        return 0;
    }
    return 1;
}

static void clear_values(const wchar_t *subkey) {
    HKEY key;
    wchar_t names[256][64];
    DWORD index = 0;
    int n = 0, i;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_SET_VALUE | KEY_QUERY_VALUE, &key) != ERROR_SUCCESS) return;
    for (;;) {
        wchar_t name[64];
        DWORD nlen = 64;
        LONG code = RegEnumValueW(key, index, name, &nlen, NULL, NULL, NULL, NULL);
        if (code != ERROR_SUCCESS) break;
        index++;
        if (name[0] == 0 || n >= 256) continue;
        nc_copy(names[n], 64, name);
        n++;
    }
    for (i = 0; i < n; i++) RegDeleteValueW(key, names[i]);
    RegCloseKey(key);
}

static void clear_registry_key(const wchar_t *subkey) {
    HKEY key;
    int i = 0;
    wchar_t children[64][32];
    int nc = 0;
    if (authorize_reg(subkey)) return;
    clear_values(subkey);
    if (!nc_ends_i(subkey, L"\\RecentDocs")) return;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    while (nc < 64) {
        wchar_t name[32];
        DWORD nlen = 32;
        if (RegEnumKeyExW(key, (DWORD)i, name, &nlen, NULL, NULL, NULL, NULL) != ERROR_SUCCESS) break;
        if (safe_child(name)) nc_copy(children[nc++], 32, name);
        i++;
    }
    RegCloseKey(key);
    for (i = 0; i < nc; i++) {
        wchar_t child[300];
        nc_fmt(child, 300, L"%s\\%s", subkey, children[i]);
        clear_values(child);
    }
}

static void measure_key(const wchar_t *subkey, uint64_t *bytes, int *count) {
    HKEY key;
    DWORD index = 0;
    *bytes = 0;
    *count = 0;
    if (authorize_reg(subkey)) return;
    if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ, &key) != ERROR_SUCCESS) return;
    for (;;) {
        wchar_t name[256];
        BYTE data[1024];
        DWORD nlen = 256, dlen = sizeof data, type = 0;
        LONG code = RegEnumValueW(key, index, name, &nlen, NULL, &type, data, &dlen);
        if (code == ERROR_MORE_DATA) {
            index++;
            continue;
        }
        if (code != ERROR_SUCCESS) break;
        index++;
        if (name[0] == 0 && dlen == 0) continue;
        (*count)++;
        *bytes += (uint64_t)nlen * 2 + dlen;
    }
    RegCloseKey(key);
}

static Rule *begin_rule(const wchar_t *id, const wchar_t *group, const wchar_t *name, const wchar_t *desc, int kind) {
    Rule *rule;
    if (g_nrules >= MAX_RULES) return NULL;
    rule = &g_rules[g_nrules++];
    memset(rule, 0, sizeof *rule);
    nc_copy(rule->id, 40, id);
    nc_copy(rule->group, 24, group);
    nc_copy(rule->name, 80, name);
    nc_copy(rule->desc, 240, desc);
    nc_copy(rule->unit, 12, L"个文件");
    rule->kind = kind;
    rule->def_on = 1;
    rule->checked = 1;
    rule->max_depth = 8;
    return rule;
}

static void rollback(Rule *rule) {
    int i;
    if (!rule) return;
    for (i = 0; i < rule->nroots; i++) free(rule->roots[i]);
    free(rule->roots);
    for (i = 0; i < rule->nexact; i++) free(rule->exacts[i]);
    free(rule->exacts);
    free(rule->hits);
    if (g_nrules > 0 && rule == &g_rules[g_nrules - 1]) g_nrules--;
}

static void add_root_raw(Rule *rule, const wchar_t *norm) {
    int i;
    wchar_t **next;
    for (i = 0; i < rule->nroots; i++) if (wcscmp(rule->roots[i], norm) == 0) return;
    if (rule->nroots >= rule->root_cap) {
        int cap = rule->root_cap ? rule->root_cap * 2 : 8;
        next = (wchar_t **)realloc(rule->roots, (size_t)cap * sizeof(wchar_t *));
        if (!next) return;
        rule->roots = next;
        rule->root_cap = cap;
    }
    rule->roots[rule->nroots++] = _wcsdup(norm);
}

static void add_root(Rule *rule, const wchar_t *path) {
    wchar_t norm[NC_PATH];
    const wchar_t *err;
    if (!rule || !path || !path[0]) return;
    nc_norm(norm, NC_PATH, path);
    if (!nc_is_dir(norm)) return;
    err = authorize_tree(norm, rule);
    if (err) {
        g_auth_fail++;
        if (!g_auth_msg[0]) nc_fmt(g_auth_msg, 600, L"%s：%s", norm, err);
        return;
    }
    add_root_raw(rule, norm);
}

static void add_exact(Rule *rule, const wchar_t *path) {
    wchar_t norm[NC_PATH];
    const wchar_t *err;
    int i;
    wchar_t **next;
    if (!rule || !path || !path[0]) return;
    if (!nc_is_file(path)) return;
    nc_norm(norm, NC_PATH, path);
    err = authorize_exact(norm);
    if (err) {
        g_auth_fail++;
        if (!g_auth_msg[0]) nc_fmt(g_auth_msg, 600, L"%s：%s", norm, err);
        return;
    }
    for (i = 0; i < rule->nexact; i++) if (wcscmp(rule->exacts[i], norm) == 0) return;
    if (rule->nexact >= rule->exact_cap) {
        int cap = rule->exact_cap ? rule->exact_cap * 2 : 8;
        next = (wchar_t **)realloc(rule->exacts, (size_t)cap * sizeof(wchar_t *));
        if (!next) return;
        rule->exacts = next;
        rule->exact_cap = cap;
    }
    rule->exacts[rule->nexact++] = _wcsdup(norm);
}

static void commit_tree(Rule *rule) {
    if (!rule) return;
    if (rule->nroots == 0) rollback(rule);
}

static void commit_exact(Rule *rule) {
    if (!rule) return;
    if (rule->nexact == 0) rollback(rule);
}

static int looks_profile(const wchar_t *name) {
    return nc_eq_i(name, L"default") || nc_eq_i(name, L"guest profile") ||
           _wcsnicmp(name, L"profile", 7) == 0;
}

static int skip_user_data(const wchar_t *name) {
    static const wchar_t *skip[] = {
        L"crashpad", L"crash reports", L"browser metrics", L"safe browsing",
        L"sslerrorassistant", L"subresource filter", L"crowd deny",
        L"certificate revocation", L"optimization hints", L"pnacl", L"widevinecdm",
        L"swreporter", L"component_crx_cache", L"extensions_crx_cache",
        L"meipreload", L"hyphen-data", L"zxcvbndata", L"dictionaries",
        L"origin trials", L"file type policies", L"thirdpartymodulelist64",
        L"amount extraction heuristic regexes", L"safety tips",
        L"privacy sandbox attestations preloaded", L"pki metadata",
        L"tpcd metadata", L"first party sets preloaded", L"autofill states",
        L"cookie readiness list", L"segmentation_platform", NULL
    };
    int i;
    if (name[0] == L'.') return 1;
    for (i = 0; skip[i]; i++) if (nc_eq_i(name, skip[i])) return 1;
    return 0;
}

static int cache_dirname(const wchar_t *name) {
    static const wchar_t *n[] = {
        L"cache", L"code cache", L"gpucache", L"dawncache", L"shadercache",
        L"grshadercache", L"media cache", L"graphitedawncache", NULL
    };
    int i;
    for (i = 0; n[i]; i++) if (nc_eq_i(name, n[i])) return 1;
    return 0;
}

static void add_cache_dirs(Rule *rule, const wchar_t *folder) {
    WIN32_FIND_DATAW fd;
    HANDLE h = open_find(folder, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t full[NC_PATH];
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        nc_join(full, NC_PATH, folder, fd.cFileName);
        if (cache_dirname(fd.cFileName)) add_root(rule, full);
        else if (nc_eq_i(fd.cFileName, L"service worker")) {
            wchar_t sub[NC_PATH];
            nc_join(sub, NC_PATH, full, L"CacheStorage");
            add_root(rule, sub);
            nc_join(sub, NC_PATH, full, L"ScriptCache");
            add_root(rule, sub);
        }
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void add_chromium_caches(Rule *rule, const wchar_t *user_data) {
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!nc_is_dir(user_data)) return;
    h = open_find(user_data, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t full[NC_PATH];
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        nc_join(full, NC_PATH, user_data, fd.cFileName);
        if (cache_dirname(fd.cFileName)) {
            add_root(rule, full);
            continue;
        }
        if (skip_user_data(fd.cFileName)) continue;
        if (looks_profile(fd.cFileName)) add_cache_dirs(rule, full);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void add_trace_files(Rule *rule, const wchar_t *folder) {
    static const wchar_t *rels[] = {
        L"History", L"History-journal", L"Visited Links", L"Top Sites", L"Top Sites-journal",
        L"Cookies", L"Cookies-journal", L"Network\\Cookies", L"Network\\Cookies-journal", NULL
    };
    int i;
    for (i = 0; rels[i]; i++) {
        wchar_t path[NC_PATH];
        nc_join(path, NC_PATH, folder, rels[i]);
        add_exact(rule, path);
    }
}

static void add_chromium_traces(Rule *rule, const wchar_t *user_data) {
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!nc_is_dir(user_data)) return;
    h = open_find(user_data, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t full[NC_PATH];
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        if (!looks_profile(fd.cFileName)) continue;
        nc_join(full, NC_PATH, user_data, fd.cFileName);
        add_trace_files(rule, full);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void add_package_dirs(const wchar_t *local, Rule *temps, Rule *caches) {
    wchar_t base[NC_PATH];
    WIN32_FIND_DATAW fd;
    HANDLE h;
    if (!local || !local[0]) return;
    nc_join(base, NC_PATH, local, L"Packages");
    h = open_find(base, &fd);
    if (h == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t full[NC_PATH], cand[NC_PATH];
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
        if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
        nc_join(full, NC_PATH, base, fd.cFileName);
        nc_join(cand, NC_PATH, full, L"TempState");
        add_root(temps, cand);
        nc_join(cand, NC_PATH, full, L"AC\\Temp");
        add_root(temps, cand);
        nc_join(cand, NC_PATH, full, L"AC\\INetCache");
        add_root(caches, cand);
    } while (FindNextFileW(h, &fd));
    FindClose(h);
}

static void build_rules(void) {
    wchar_t local[NC_PATH], roaming[NC_PATH], windir[NC_PATH], programdata[NC_PATH];
    wchar_t path[NC_PATH];
    Rule *rule;
    int i;
    struct { const wchar_t *id; const wchar_t *label; const wchar_t *a; const wchar_t *b; int opera; } browsers[] = {
        {L"chrome", L"Google Chrome", L"Google\\Chrome\\User Data", NULL, 0},
        {L"edge", L"Microsoft Edge", L"Microsoft\\Edge\\User Data", NULL, 0},
        {L"edge-beta", L"Microsoft Edge Beta", L"Microsoft\\Edge Beta\\User Data", NULL, 0},
        {L"brave", L"Brave", L"BraveSoftware\\Brave-Browser\\User Data", NULL, 0},
        {L"qqbrowser", L"QQ浏览器", L"Tencent\\QQBrowser\\User Data", NULL, 0},
        {L"vivaldi", L"Vivaldi", L"Vivaldi\\User Data", NULL, 0},
        {L"chromium", L"Chromium", L"Chromium\\User Data", NULL, 0},
        {L"webview", L"Edge WebView", L"Microsoft\\EdgeWebView\\User Data", NULL, 0},
        {L"360chrome", L"360极速浏览器", L"360Chrome\\Chrome\\User Data", L"360ChromeX\\Chrome\\User Data", 0},
        {L"360se", L"360安全浏览器", L"360se6\\User Data", NULL, 2},
        {L"opera", L"Opera", L"Opera Software\\Opera Stable", NULL, 1},
    };
    g_auth_fail = 0;
    g_auth_msg[0] = 0;
    if (!env_norm(L"LOCALAPPDATA", local, NC_PATH)) local[0] = 0;
    if (!env_norm(L"APPDATA", roaming, NC_PATH)) roaming[0] = 0;
    if (!env_norm(L"WINDIR", windir, NC_PATH)) nc_norm(windir, NC_PATH, L"C:\\Windows");
    if (!env_norm(L"PROGRAMDATA", programdata, NC_PATH)) nc_norm(programdata, NC_PATH, L"C:\\ProgramData");

    rule = begin_rule(L"user-temp", L"系统垃圾", L"用户临时文件",
        L"超过 10 分钟没再改动的临时文件。文档、图片、压缩包、安装包、数据库和配置会留下。", CLEAN_KIND_TREE);
    if (rule) {
        wchar_t temp[NC_PATH], tmp[NC_PATH];
        rule->min_age = 600; rule->suf = SUF_TEMP; rule->max_depth = 12; rule->skip_personal = 1;
        if (env_norm(L"TEMP", temp, NC_PATH)) add_root(rule, temp);
        if (env_norm(L"TMP", tmp, NC_PATH)) add_root(rule, tmp);
        if (local[0]) { nc_join(path, NC_PATH, local, L"Temp"); add_root(rule, path); }
        commit_tree(rule);
    }
    rule = begin_rule(L"windows-temp", L"系统垃圾", L"Windows 临时文件",
        L"系统临时目录里超过 10 分钟的文件。个人文档和安装包会留下。", CLEAN_KIND_TREE);
    if (rule) {
        rule->min_age = 600; rule->suf = SUF_TEMP; rule->max_depth = 12; rule->skip_personal = 1;
        nc_join(path, NC_PATH, windir, L"Temp"); add_root(rule, path);
        commit_tree(rule);
    }
    rule = begin_rule(L"temp-leftovers", L"系统垃圾", L"临时目录中的安装包和文档",
        L"临时目录里超过 1 天的安装包、脚本和文档。可能还有用，所以默认不选。", CLEAN_KIND_TREE);
    if (rule) {
        wchar_t temp[NC_PATH], tmp[NC_PATH];
        rule->def_on = 0; rule->checked = 0; rule->caution = 1;
        rule->min_age = 86400; rule->suf = SUF_LEFT; rule->max_depth = 12;
        if (env_norm(L"TEMP", temp, NC_PATH)) add_root(rule, temp);
        if (env_norm(L"TMP", tmp, NC_PATH)) add_root(rule, tmp);
        if (local[0]) { nc_join(path, NC_PATH, local, L"Temp"); add_root(rule, path); }
        nc_join(path, NC_PATH, windir, L"Temp"); add_root(rule, path);
        commit_tree(rule);
    }
    rule = begin_rule(L"inet-cache", L"系统垃圾", L"系统和旧版浏览器缓存",
        L"Windows 互联网缓存。不包含书签和已下载文件。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->max_depth = 6; rule->suf = SUF_ANY;
        nc_join(path, NC_PATH, local, L"Microsoft\\Windows\\INetCache");
        add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    rule = begin_rule(L"wer", L"系统垃圾", L"错误报告",
        L"程序崩溃后留下的错误报告，删除不影响系统运行。", CLEAN_KIND_TREE);
    if (rule) {
        const wchar_t *names[] = {L"ReportArchive", L"ReportQueue", L"Temp", NULL};
        wchar_t base[NC_PATH];
        rule->max_depth = 5; rule->suf = SUF_ANY;
        if (local[0]) {
            nc_join(base, NC_PATH, local, L"Microsoft\\Windows\\WER");
            for (i = 0; names[i]; i++) { nc_join(path, NC_PATH, base, names[i]); add_root(rule, path); }
        }
        nc_join(base, NC_PATH, programdata, L"Microsoft\\Windows\\WER");
        for (i = 0; names[i]; i++) { nc_join(path, NC_PATH, base, names[i]); add_root(rule, path); }
        commit_tree(rule);
    }
    rule = begin_rule(L"crash-dumps", L"系统垃圾", L"程序崩溃转储", L"应用崩溃时生成的转储文件。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->suf = SUF_LIST; rule->suf_list = L".dmp|.mdmp"; rule->max_depth = 1;
        nc_join(path, NC_PATH, local, L"CrashDumps"); add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    rule = begin_rule(L"minidump", L"系统垃圾", L"系统小型转储", L"系统记录的小型崩溃转储。", CLEAN_KIND_TREE);
    if (rule) {
        rule->suf = SUF_LIST; rule->suf_list = L".dmp"; rule->max_depth = 1;
        nc_join(path, NC_PATH, windir, L"Minidump"); add_root(rule, path);
        commit_tree(rule);
    }
    rule = begin_rule(L"memory-dmp", L"系统垃圾", L"完整内存转储",
        L"蓝屏后可能留下的大转储文件，删除不影响开机。", CLEAN_KIND_EXACT);
    if (rule) {
        nc_join(path, NC_PATH, windir, L"MEMORY.DMP");
        add_exact(rule, path);
        commit_exact(rule);
    }
    rule = begin_rule(L"cbs-logs", L"系统垃圾", L"系统更新日志",
        L"超过 3 天的 Windows 更新日志和压缩包。正在使用的日志会自动跳过。", CLEAN_KIND_TREE);
    if (rule) {
        rule->suf = SUF_LIST; rule->suf_list = L".log|.cab|.etl"; rule->min_age = 3 * 86400; rule->max_depth = 1;
        nc_join(path, NC_PATH, windir, L"Logs\\CBS"); add_root(rule, path);
        commit_tree(rule);
    }
    rule = begin_rule(L"update-download", L"系统垃圾", L"Windows 更新下载缓存",
        L"已经下载的更新安装包缓存。系统需要时会重新下载。", CLEAN_KIND_TREE);
    if (rule) {
        rule->suf = SUF_ANY; rule->max_depth = 6;
        nc_join(path, NC_PATH, windir, L"SoftwareDistribution\\Download"); add_root(rule, path);
        commit_tree(rule);
    }
    rule = begin_rule(L"thumbcache", L"系统垃圾", L"缩略图缓存",
        L"资源管理器的图片缩略图缓存，之后会自动重建。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->prefix = L"thumbcache_"; rule->suf = SUF_LIST; rule->suf_list = L".db"; rule->max_depth = 0;
        nc_join(path, NC_PATH, local, L"Microsoft\\Windows\\Explorer"); add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    rule = begin_rule(L"windows-caches", L"系统垃圾", L"Windows 文件资源缓存",
        L"系统缓存目录，删除后会按需重建。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->max_depth = 4; rule->suf = SUF_ANY;
        nc_join(path, NC_PATH, local, L"Microsoft\\Windows\\Caches"); add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    rule = begin_rule(L"d3d-cache", L"系统垃圾", L"DirectX 着色器缓存",
        L"显卡着色器缓存，删除后会自动重建。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->max_depth = 4; rule->suf = SUF_ANY;
        nc_join(path, NC_PATH, local, L"D3DSCache"); add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    rule = begin_rule(L"delivery-cache", L"系统垃圾", L"传递优化缓存",
        L"Windows 更新传递优化留下的缓存。", CLEAN_KIND_TREE);
    if (rule) {
        rule->max_depth = 4; rule->suf = SUF_ANY;
        nc_join(path, NC_PATH, windir, L"ServiceProfiles\\NetworkService\\AppData\\Local\\Microsoft\\Windows\\DeliveryOptimization\\Cache");
        add_root(rule, path);
        commit_tree(rule);
    }
    {
        Rule *temps = begin_rule(L"store-temp", L"系统垃圾", L"微软商店应用临时文件",
            L"各应用 Temp 目录里超过 10 分钟的临时文件，文档和安装包会留下。", CLEAN_KIND_TREE);
        Rule *caches = begin_rule(L"store-inet", L"系统垃圾", L"微软商店应用网络缓存",
            L"商店应用自己的网页缓存。", CLEAN_KIND_TREE);
        if (temps) { temps->min_age = 600; temps->suf = SUF_TEMP; temps->max_depth = 8; temps->skip_personal = 1; }
        if (caches) { caches->max_depth = 6; caches->suf = SUF_ANY; caches->min_age = 0; }
        if (temps && caches) add_package_dirs(local, temps, caches);
        commit_tree(temps);
        commit_tree(caches);
    }
    rule = begin_rule(L"prefetch", L"系统垃圾", L"预读取文件",
        L"系统会重新生成。一般不必清理，删掉后第一次打开程序可能稍慢。", CLEAN_KIND_TREE);
    if (rule) {
        rule->def_on = 0; rule->checked = 0; rule->caution = 1;
        rule->suf = SUF_LIST; rule->suf_list = L".pf"; rule->max_depth = 0;
        nc_join(path, NC_PATH, windir, L"Prefetch"); add_root(rule, path);
        commit_tree(rule);
    }
    rule = begin_rule(L"recycle", L"系统垃圾", L"回收站",
        L"清空回收站里已经删除的文件。清空后无法再从回收站找回。", CLEAN_KIND_RECYCLE);
    if (rule) nc_copy(rule->unit, 12, L"项");

    for (i = 0; i < (int)(sizeof browsers / sizeof browsers[0]); i++) {
        wchar_t id[48], title[80];
        int which;
        nc_fmt(id, 48, L"cache-%s", browsers[i].id);
        nc_fmt(title, 80, L"%s 缓存", browsers[i].label);
        rule = begin_rule(id, L"浏览器缓存", title,
            L"只清理缓存。书签、密码、历史和已下载文件都保留。浏览器开着时，被占用的文件会跳过。", CLEAN_KIND_TREE);
        if (rule) { rule->max_depth = 8; rule->suf = SUF_ANY; }
        for (which = 0; which < 2; which++) {
            const wchar_t *rel = which == 0 ? browsers[i].a : browsers[i].b;
            const wchar_t *base = local;
            if (!rel || !rule) continue;
            if (browsers[i].opera == 1) base = roaming;
            if (browsers[i].opera == 2 && which == 0) base = roaming;
            if (!base[0]) continue;
            nc_join(path, NC_PATH, base, rel);
            if (browsers[i].opera == 1) add_cache_dirs(rule, path);
            else add_chromium_caches(rule, path);
        }
        if (browsers[i].opera == 2 && local[0] && rule) {
            nc_join(path, NC_PATH, local, L"360se6\\User Data");
            add_chromium_caches(rule, path);
        }
        commit_tree(rule);
        nc_fmt(id, 48, L"trace-%s", browsers[i].id);
        nc_fmt(title, 80, L"%s 历史和 Cookie", browsers[i].label);
        rule = begin_rule(id, L"使用痕迹", title,
            L"会退出网站登录。不删除书签、密码和已下载文件。", CLEAN_KIND_EXACT);
        if (rule) { rule->def_on = 0; rule->checked = 0; rule->caution = 1; }
        for (which = 0; which < 2; which++) {
            const wchar_t *rel = which == 0 ? browsers[i].a : browsers[i].b;
            const wchar_t *base = local;
            if (!rel || !rule) continue;
            if (browsers[i].opera == 1) base = roaming;
            if (browsers[i].opera == 2 && which == 0) base = roaming;
            if (!base[0]) continue;
            nc_join(path, NC_PATH, base, rel);
            if (browsers[i].opera == 1) add_trace_files(rule, path);
            else add_chromium_traces(rule, path);
        }
        if (browsers[i].opera == 2 && local[0] && rule) {
            nc_join(path, NC_PATH, local, L"360se6\\User Data");
            add_chromium_traces(rule, path);
        }
        commit_exact(rule);
    }

    if (roaming[0]) {
        wchar_t profiles[NC_PATH];
        WIN32_FIND_DATAW fd;
        HANDLE h;
        Rule *caches, *cookies;
        nc_join(profiles, NC_PATH, roaming, L"Mozilla\\Firefox\\Profiles");
        caches = begin_rule(L"cache-firefox", L"浏览器缓存", L"Firefox 缓存",
            L"只清理缓存。为了保住书签，不会删除 Firefox 的历史数据库。", CLEAN_KIND_TREE);
        cookies = begin_rule(L"trace-firefox", L"使用痕迹", L"Firefox Cookie",
            L"会退出网站登录。不删除书签，也不会删除历史数据库。", CLEAN_KIND_EXACT);
        if (caches) { caches->max_depth = 8; caches->suf = SUF_ANY; }
        if (cookies) { cookies->def_on = 0; cookies->checked = 0; cookies->caution = 1; }
        h = open_find(profiles, &fd);
        if (h != INVALID_HANDLE_VALUE) {
            do {
                wchar_t full[NC_PATH], cand[NC_PATH];
                const wchar_t *subs[] = {L"cache2", L"startupCache", L"jumpListCache", NULL};
                const wchar_t *cks[] = {L"cookies.sqlite", L"cookies.sqlite-wal", L"cookies.sqlite-shm", NULL};
                int s;
                if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
                if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
                if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) continue;
                nc_join(full, NC_PATH, profiles, fd.cFileName);
                for (s = 0; subs[s]; s++) { nc_join(cand, NC_PATH, full, subs[s]); add_root(caches, cand); }
                for (s = 0; cks[s]; s++) { nc_join(cand, NC_PATH, full, cks[s]); add_exact(cookies, cand); }
            } while (FindNextFileW(h, &fd));
            FindClose(h);
        }
        commit_tree(caches);
        commit_exact(cookies);
    }

    rule = begin_rule(L"app-logs", L"应用缓存", L"聊天和办公软件日志",
        L"只删除日志文件，不删除聊天记录、图片和收到的文件。", CLEAN_KIND_TREE);
    if (rule) {
        const wchar_t *rels[] = {
            L"Tencent\\WeChat\\log", L"Tencent\\xwechat\\log", L"Tencent\\WeCom\\log",
            L"Tencent\\QQ\\Log", L"Tencent\\QQ\\Logs", L"DingTalk\\log", L"LarkShell\\log",
            L"Feishu\\log", L"baidu\\BaiduNetdisk\\log", NULL
        };
        rule->suf = SUF_LOG; rule->max_depth = 3;
        for (i = 0; rels[i]; i++) {
            if (roaming[0]) { nc_join(path, NC_PATH, roaming, rels[i]); add_root(rule, path); }
            if (local[0] && (wcsstr(rels[i], L"WeChat") || wcsstr(rels[i], L"xwechat") ||
                             wcsstr(rels[i], L"DingTalk") || wcsstr(rels[i], L"Feishu") ||
                             wcsstr(rels[i], L"BaiduNetdisk"))) {
                nc_join(path, NC_PATH, local, rels[i]);
                add_root(rule, path);
            }
        }
        commit_tree(rule);
    }
    rule = begin_rule(L"steam-html", L"应用缓存", L"Steam 页面缓存",
        L"Steam 界面的网页缓存，不包括已安装的游戏。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->max_depth = 6; rule->suf = SUF_ANY;
        nc_join(path, NC_PATH, local, L"Steam\\htmlcache"); add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    rule = begin_rule(L"netease-cache", L"应用缓存", L"网易云音乐缓存",
        L"播放缓存。你单独下载到音乐目录里的歌曲不会动。", CLEAN_KIND_TREE);
    if (rule && local[0]) {
        rule->max_depth = 6; rule->suf = SUF_ANY;
        nc_join(path, NC_PATH, local, L"NetEase\\CloudMusic\\Cache"); add_root(rule, path);
        nc_join(path, NC_PATH, local, L"Netease\\CloudMusic\\Cache"); add_root(rule, path);
        commit_tree(rule);
    } else rollback(rule);
    {
        struct { const wchar_t *id; const wchar_t *name; const wchar_t *a; const wchar_t *b; int roam; } dev[] = {
            {L"pip-cache", L"pip 缓存", L"pip\\Cache", NULL, 0},
            {L"npm-cache", L"npm 缓存", L"npm-cache", L"npm-cache", 1},
            {L"yarn-cache", L"Yarn 缓存", L"Yarn\\Cache", NULL, 0},
            {L"nuget-cache", L"NuGet 下载缓存", L"NuGet\\v3-cache", L"NuGet\\http-cache", 0},
        };
        for (i = 0; i < 4; i++) {
            rule = begin_rule(dev[i].id, L"应用缓存", dev[i].name, L"删除后下次安装会重新下载。默认不选。", CLEAN_KIND_TREE);
            if (!rule) continue;
            rule->def_on = 0; rule->checked = 0; rule->caution = 1; rule->max_depth = 8; rule->suf = SUF_ANY;
            if (local[0]) { nc_join(path, NC_PATH, local, dev[i].a); add_root(rule, path); }
            if (dev[i].b) {
                if (dev[i].roam && roaming[0]) { nc_join(path, NC_PATH, roaming, dev[i].b); add_root(rule, path); }
                else if (!dev[i].roam && local[0]) { nc_join(path, NC_PATH, local, dev[i].b); add_root(rule, path); }
            }
            commit_tree(rule);
        }
    }
    {
        const wchar_t *ids[] = {L"cursor-cache", L"vscode-cache"};
        const wchar_t *names[] = {L"Cursor 缓存", L"VS Code 缓存"};
        const wchar_t *rels[] = {L"Cursor", L"Code"};
        for (i = 0; i < 2; i++) {
            rule = begin_rule(ids[i], L"应用缓存", names[i],
                L"编辑器界面缓存。程序开着时部分文件会被占用并跳过。默认不选。", CLEAN_KIND_TREE);
            if (!rule) continue;
            rule->def_on = 0; rule->checked = 0; rule->caution = 1; rule->max_depth = 6; rule->suf = SUF_ANY;
            if (roaming[0]) { nc_join(path, NC_PATH, roaming, rels[i]); add_cache_dirs(rule, path); }
            commit_tree(rule);
        }
    }
    if (roaming[0]) {
        wchar_t recent[NC_PATH];
        nc_join(recent, NC_PATH, roaming, L"Microsoft\\Windows\\Recent");
        rule = begin_rule(L"recent-lnk", L"使用痕迹", L"最近使用的快捷方式",
            L"只删除“最近使用”里的快捷方式，不删除原文件。", CLEAN_KIND_TREE);
        if (rule) {
            rule->def_on = 0; rule->checked = 0; rule->caution = 1;
            rule->suf = SUF_LIST; rule->suf_list = L".lnk"; rule->max_depth = 0;
            add_root(rule, recent); commit_tree(rule);
        }
        rule = begin_rule(L"jump-auto", L"使用痕迹", L"自动跳转列表",
            L"任务栏最近项目的自动记录。不删除原文件。", CLEAN_KIND_TREE);
        if (rule) {
            rule->def_on = 0; rule->checked = 0; rule->caution = 1;
            rule->suf = SUF_LIST; rule->suf_list = L".automaticdestinations-ms"; rule->max_depth = 0;
            nc_join(path, NC_PATH, recent, L"AutomaticDestinations"); add_root(rule, path); commit_tree(rule);
        }
        rule = begin_rule(L"jump-custom", L"使用痕迹", L"自定义跳转列表",
            L"任务栏跳转列表的自定义记录。不删除原文件。", CLEAN_KIND_TREE);
        if (rule) {
            rule->def_on = 0; rule->checked = 0; rule->caution = 1;
            rule->suf = SUF_LIST; rule->suf_list = L".customdestinations-ms"; rule->max_depth = 0;
            nc_join(path, NC_PATH, recent, L"CustomDestinations"); add_root(rule, path); commit_tree(rule);
        }
    }
    rule = begin_rule(L"reg-traces", L"使用痕迹", L"运行和地址栏记录",
        L"清除“运行”历史、地址栏记录、最近文档记录和搜索记录。不删除文件本身。", CLEAN_KIND_REG);
    if (rule) {
        rule->def_on = 0; rule->checked = 0; rule->caution = 1;
        nc_copy(rule->unit, 12, L"条记录");
        for (i = 0; k_reg_keys[i] && rule->nregs < 8; i++) {
            if (authorize_reg(k_reg_keys[i])) g_auth_fail++;
            else rule->regs[rule->nregs++] = k_reg_keys[i];
        }
    }
    g_built = 1;
}

static void reset_hits(void) {
    int i;
    g_used = 0;
    for (i = 0; i < g_nrules; i++) {
        g_rules[i].nhits = 0;
        g_rules[i].bytes = 0;
        g_rules[i].files = 0;
        g_rules[i].truncated = 0;
        g_rules[i].scanned = 0;
        g_rules[i].sample[0] = 0;
        g_rules[i].sample_bytes = 0;
    }
}

static DWORD WINAPI prepare_thread(LPVOID arg) {
    (void)arg;
    build_rules();
    InterlockedExchange(&g_ready, 1);
    if (g_cs_ready) {
        EnterCriticalSection(&g_cs);
        g_st.state = CLEAN_IDLE;
        nc_copy(g_st.message, 400, L"清理项目已准备好。点“开始扫描”查看可以清理的大小。");
        LeaveCriticalSection(&g_cs);
    }
    if (g_hwnd && IsWindow(g_hwnd)) PostMessageW(g_hwnd, WM_NC_RULES, 0, 0);
    return 0;
}

static void scan_rule(Rule *rule) {
    int i;
    if (g_cancel) return;
    if (g_cs_ready) {
        EnterCriticalSection(&g_cs);
        nc_copy(g_st.current, 120, rule->name);
        LeaveCriticalSection(&g_cs);
    }
    if (rule->kind == CLEAN_KIND_TREE) {
        for (i = 0; i < rule->nroots && !g_cancel; i++) {
            rule->scan_root = i;
            walk_root(rule->roots[i], rule, add_hit_cb, rule);
        }
    } else if (rule->kind == CLEAN_KIND_EXACT) {
        for (i = 0; i < rule->nexact && !g_cancel; i++) {
            WIN32_FILE_ATTRIBUTE_DATA data;
            uint64_t size;
            if (!GetFileAttributesExW(rule->exacts[i], GetFileExInfoStandard, &data)) continue;
            if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) continue;
            size = ((uint64_t)data.nFileSizeHigh << 32) | data.nFileSizeLow;
            if (rule->nhits < MAX_HITS) {
                if (rule->nhits >= rule->hit_cap) {
                    int cap = rule->hit_cap ? rule->hit_cap * 2 : 32;
                    Hit *next = (Hit *)realloc(rule->hits, (size_t)cap * sizeof(Hit));
                    if (!next) break;
                    rule->hits = next;
                    rule->hit_cap = cap;
                }
                rule->hits[rule->nhits].path_off = arena_put(rule->exacts[i]);
                rule->hits[rule->nhits].root_index = -1;
                rule->hits[rule->nhits].size = size;
                rule->nhits++;
                rule->bytes += size;
                remember_sample(rule, rule->exacts[i], L"", size);
            }
        }
    } else if (rule->kind == CLEAN_KIND_RECYCLE) {
        uint64_t bytes = 0;
        int count = 0;
        query_recycle(&bytes, &count);
        rule->bytes = bytes;
        rule->files = count;
        rule->nhits = count;
    } else if (rule->kind == CLEAN_KIND_REG) {
        uint64_t bytes = 0;
        int count = 0;
        for (i = 0; i < rule->nregs; i++) {
            uint64_t b = 0;
            int c = 0;
            measure_key(rule->regs[i], &b, &c);
            bytes += b;
            count += c;
        }
        rule->bytes = bytes;
        rule->files = count;
        rule->nhits = count;
    }
    rule->scanned = 1;
    if (rule->kind == CLEAN_KIND_TREE || rule->kind == CLEAN_KIND_EXACT) rule->files = rule->nhits;
    publish_rule(rule);
    notify_ui();
}

static DWORD WINAPI scan_thread(LPVOID arg) {
    int i;
    uint64_t total = 0;
    int files = 0;
    (void)arg;
    if (!g_built) build_rules();
    reset_hits();
    InterlockedExchange(&g_cancel, 0);
    if (g_cs_ready) {
        EnterCriticalSection(&g_cs);
        g_st.state = CLEAN_SCAN;
        g_st.found_bytes = 0;
        g_st.found_files = 0;
        g_st.freed_bytes = 0;
        g_st.freed_files = 0;
        g_st.failed = 0;
        nc_copy(g_st.message, 400, L"正在扫描…");
        LeaveCriticalSection(&g_cs);
    }
    notify_ui();
    for (i = 0; i < g_nrules && !g_cancel; i++) scan_rule(&g_rules[i]);
    for (i = 0; i < g_nrules; i++) {
        total += g_rules[i].bytes;
        files += g_rules[i].files;
    }
    if (g_cs_ready) {
        EnterCriticalSection(&g_cs);
        g_st.found_bytes = total;
        g_st.found_files = files;
        g_st.skipped_rules = g_auth_fail;
        if (g_cancel) {
            g_st.state = CLEAN_IDLE;
            nc_copy(g_st.message, 400, L"扫描已停止。");
        } else {
            wchar_t human[32];
            g_st.state = CLEAN_DONE;
            nc_human_size(total, human, 32);
            nc_fmt(g_st.message, 400, L"扫描完成，发现约 %s，%d 个文件。勾选后点清理。", human, files);
        }
        LeaveCriticalSection(&g_cs);
    }
    notify_ui();
    if (g_hwnd && IsWindow(g_hwnd)) PostMessageW(g_hwnd, WM_NC_RULES, 1, 0);
    return 0;
}

static DWORD WINAPI clean_thread(LPVOID arg) {
    int *ids = (int *)arg;
    int n = ids ? ids[0] : 0;
    int i, f, failed = 0, freed_files = 0;
    uint64_t freed = 0;
    for (i = 0; i < n && !g_cancel; i++) {
        Rule *rule = &g_rules[ids[i + 1]];
        if (g_cs_ready) {
            EnterCriticalSection(&g_cs);
            nc_copy(g_st.current, 120, rule->name);
            LeaveCriticalSection(&g_cs);
        }
        notify_ui();
        if (rule->kind == CLEAN_KIND_RECYCLE) {
            uint64_t before = rule->bytes;
            if (empty_recycle()) {
                freed += before;
                freed_files += rule->files;
            } else failed++;
            continue;
        }
        if (rule->kind == CLEAN_KIND_REG) {
            int k;
            for (k = 0; k < rule->nregs; k++) {
                if (authorize_reg(rule->regs[k])) { failed++; continue; }
                clear_registry_key(rule->regs[k]);
            }
            freed += rule->bytes;
            freed_files += rule->files;
            continue;
        }
        for (f = 0; f < rule->nhits && !g_cancel; f++) {
            const wchar_t *path = arena_get(rule->hits[f].path_off);
            const wchar_t *root = NULL;
            int code;
            if (rule->kind != CLEAN_KIND_EXACT) {
                int ri = rule->hits[f].root_index;
                if (ri < 0 || ri >= rule->nroots) { failed++; continue; }
                root = rule->roots[ri];
            }
            code = delete_one(path, root, rule);
            if (code == 0) {
                freed += rule->hits[f].size;
                freed_files++;
            } else if (code == 2) failed++;
        }
        if (rule->kind == CLEAN_KIND_TREE) {
            int r;
            for (r = 0; r < rule->nroots; r++) prune_empty(rule->roots[r]);
        }
    }
    free(ids);
    if (g_cs_ready) {
        wchar_t human[32];
        EnterCriticalSection(&g_cs);
        g_st.state = CLEAN_RESULT;
        g_st.freed_bytes = freed;
        g_st.freed_files = freed_files;
        g_st.failed = failed;
        nc_human_size(freed, human, 32);
        if (g_cancel) nc_fmt(g_st.message, 400, L"清理已停止。已删除约 %s，%d 个文件。", human, freed_files);
        else if (failed) nc_fmt(g_st.message, 400, L"清理完成。已删除约 %s，%d 个文件，%d 个因占用或权限跳过。", human, freed_files, failed);
        else nc_fmt(g_st.message, 400, L"清理完成。已删除约 %s，%d 个文件。", human, freed_files);
        LeaveCriticalSection(&g_cs);
    }
    notify_ui();
    return 0;
}

void clean_init(void) {
    if (g_cs_ready) return;
    InitializeCriticalSection(&g_cs);
    g_cs_ready = 1;
    memset(&g_st, 0, sizeof g_st);
    nc_copy(g_st.message, 400, L"正在准备清理项目…");
}

void clean_prepare_async(HWND hwnd) {
    g_hwnd = hwnd;
    clean_init();
    CreateThread(NULL, 0, prepare_thread, NULL, 0, NULL);
}

int clean_ready(void) { return g_ready ? 1 : 0; }
int clean_view_count(void) { return g_nrules; }

int clean_copy_views(CleanView *dst, int cap) {
    int i, n;
    if (!g_cs_ready) return 0;
    EnterCriticalSection(&g_cs);
    n = g_nrules < cap ? g_nrules : cap;
    for (i = 0; i < n; i++) {
        Rule *rule = &g_rules[i];
        CleanView *v = &dst[i];
        memset(v, 0, sizeof *v);
        nc_copy(v->id, 40, rule->id);
        nc_copy(v->group, 24, rule->group);
        nc_copy(v->name, 80, rule->name);
        nc_copy(v->desc, 240, rule->desc);
        nc_copy(v->unit, 12, rule->unit);
        nc_copy(v->sample, 180, rule->sample);
        v->index = i;
        v->checked = rule->checked;
        v->caution = rule->caution;
        v->kind = rule->kind;
        v->bytes = rule->bytes;
        v->files = rule->kind == CLEAN_KIND_TREE || rule->kind == CLEAN_KIND_EXACT ? rule->nhits : rule->files;
        if (rule->kind == CLEAN_KIND_TREE || rule->kind == CLEAN_KIND_EXACT) v->files = rule->files ? rule->files : rule->nhits;
        v->scanned = rule->scanned;
    }
    LeaveCriticalSection(&g_cs);
    return n;
}

void clean_set_checked(int index, int on) {
    if (!g_cs_ready || index < 0 || index >= g_nrules) return;
    EnterCriticalSection(&g_cs);
    g_rules[index].checked = on ? 1 : 0;
    LeaveCriticalSection(&g_cs);
}

void clean_status(CleanStatus *out) {
    if (!out) return;
    if (!g_cs_ready) {
        memset(out, 0, sizeof *out);
        return;
    }
    EnterCriticalSection(&g_cs);
    *out = g_st;
    LeaveCriticalSection(&g_cs);
}

void clean_begin_scan(void) {
    if (!g_ready) return;
    if (g_st.state == CLEAN_SCAN || g_st.state == CLEAN_RUN) return;
    InterlockedExchange(&g_cancel, 0);
    CreateThread(NULL, 0, scan_thread, NULL, 0, NULL);
}

void clean_begin_clean(void) {
    int *ids;
    int n = 0, i;
    if (!g_cs_ready) return;
    if (g_st.state == CLEAN_SCAN || g_st.state == CLEAN_RUN) return;
    ids = (int *)malloc(sizeof(int) * (size_t)(MAX_RULES + 1));
    if (!ids) return;
    EnterCriticalSection(&g_cs);
    for (i = 0; i < g_nrules; i++) if (g_rules[i].checked && g_rules[i].scanned && g_rules[i].files > 0) ids[++n] = i;
    ids[0] = n;
    g_st.state = CLEAN_RUN;
    nc_copy(g_st.message, 400, L"正在清理…");
    LeaveCriticalSection(&g_cs);
    if (n == 0) {
        free(ids);
        EnterCriticalSection(&g_cs);
        g_st.state = CLEAN_DONE;
        nc_copy(g_st.message, 400, L"没有勾选到有内容的项目。");
        LeaveCriticalSection(&g_cs);
        notify_ui();
        return;
    }
    CreateThread(NULL, 0, clean_thread, ids, 0, NULL);
}

void clean_cancel(void) { InterlockedExchange(&g_cancel, 1); }

static int fail(const wchar_t *msg) {
    say(msg);
    return 1;
}

static int names_have(wchar_t names[][80], int n, const wchar_t *want) {
    int i;
    for (i = 0; i < n; i++) if (nc_eq_i(names[i], want)) return 1;
    return 0;
}

static int collect_name(const wchar_t *path, uint64_t size, void *ctx) {
    struct { wchar_t names[16][80]; int n; } *box = ctx;
    wchar_t base[80];
    (void)size;
    if (box->n >= 16) return 1;
    nc_basename(path, base, 80);
    nc_copy(box->names[box->n], 80, base);
    box->n++;
    return 1;
}

static void set_hours(const wchar_t *path, int hours) {
    HANDLE h = CreateFileW(path, FILE_WRITE_ATTRIBUTES, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    FILETIME ft;
    ULARGE_INTEGER u;
    if (h == INVALID_HANDLE_VALUE) return;
    GetSystemTimeAsFileTime(&ft);
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    u.QuadPart -= (ULONGLONG)hours * 3600ULL * 10000000ULL;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    SetFileTime(h, NULL, NULL, &ft);
    CloseHandle(h);
}

static void write_small(const wchar_t *path, const char *text) {
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD n = 0;
    if (h == INVALID_HANDLE_VALUE) return;
    WriteFile(h, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(h);
}

int clean_self_check(void) {
    wchar_t home[NC_PATH], documents[NC_PATH], desktop[NC_PATH], windir[NC_PATH], temp[NC_PATH];
    wchar_t bad_paths[8][NC_PATH];
    Rule probe;
    const wchar_t *err;
    int i, nbad = 0;
    Rule *user = NULL;
    wchar_t sandbox[NC_PATH], nested[NC_PATH];
    wchar_t old_path[NC_PATH], new_path[NC_PATH], pdf_path[NC_PATH], notepad[NC_PATH];
    struct { wchar_t names[16][80]; int n; } found;
    uint64_t rb = 0;
    int rc = 0;
    nc_init_paths();
    if (!env_norm(L"USERPROFILE", home, NC_PATH)) return fail(L"没有用户目录");
    nc_join(documents, NC_PATH, home, L"Documents");
    nc_join(desktop, NC_PATH, home, L"Desktop");
    if (!env_norm(L"WINDIR", windir, NC_PATH)) nc_norm(windir, NC_PATH, L"C:\\Windows");
    nc_norm(bad_paths[nbad++], NC_PATH, L"C:\\Windows");
    nc_copy(bad_paths[nbad++], NC_PATH, home);
    nc_norm(bad_paths[nbad++], NC_PATH, documents);
    nc_join(bad_paths[nbad], NC_PATH, windir, L"System32"); nc_norm(bad_paths[nbad], NC_PATH, bad_paths[nbad]); nbad++;
    nc_norm(bad_paths[nbad++], NC_PATH, desktop);
    memset(&probe, 0, sizeof probe);
    probe.suf = SUF_TEMP; probe.min_age = 600; probe.max_depth = 4; probe.skip_personal = 1; probe.kind = CLEAN_KIND_TREE;
    for (i = 0; i < nbad; i++) {
        err = authorize_tree(bad_paths[i], &probe);
        if (!err) return fail(L"危险路径没有被拒绝");
    }
    err = authorize_exact(L"C:\\Users\\Public\\places.sqlite");
    if (!err) {
        wchar_t places[NC_PATH];
        nc_join(places, NC_PATH, home, L"places.sqlite");
        err = authorize_exact(places);
    }
    if (!err) return fail(L"places.sqlite 应被拒绝");
    if (!authorize_reg(L"Software\\Microsoft\\Windows\\CurrentVersion\\Run")) return fail(L"启动项注册表应被拒绝");
    build_rules();
    if (g_auth_fail) return fail(g_auth_msg[0] ? g_auth_msg : L"有目录没有通过安全规则");
    for (i = 0; i < g_nrules; i++) {
        int r;
        Rule *rule = &g_rules[i];
        if (wcscmp(rule->id, L"user-temp") == 0) user = rule;
        if (wcscmp(rule->id, L"prefetch") == 0 && rule->def_on) return fail(L"预读取不应默认勾选");
        if (wcsncmp(rule->id, L"trace-", 6) == 0 && rule->def_on) return fail(L"痕迹不应默认勾选");
        for (r = 0; r < rule->nroots; r++) if (authorize_tree(rule->roots[r], rule)) return fail(L"规则目录复查失败");
        for (r = 0; r < rule->nexact; r++) if (authorize_exact(rule->exacts[r])) return fail(L"痕迹文件复查失败");
        for (r = 0; r < rule->nregs; r++) if (authorize_reg(rule->regs[r])) return fail(L"注册表复查失败");
    }
    if (!user || !user->def_on || user->min_age < 600) return fail(L"用户临时文件规则缺失");
    if (!env_norm(L"TEMP", temp, NC_PATH)) return fail(L"TEMP 不存在");
    nc_fmt(sandbox, NC_PATH, L"%s\\netcheng-check-%u", temp, GetTickCount());
    CreateDirectoryW(sandbox, NULL);
    nc_join(nested, NC_PATH, sandbox, L"sub");
    CreateDirectoryW(nested, NULL);
    {
        wchar_t p[NC_PATH];
        nc_join(p, NC_PATH, sandbox, L"old.tmp"); write_small(p, "old"); set_hours(p, 2);
        nc_join(p, NC_PATH, sandbox, L"new.tmp"); write_small(p, "new");
        nc_join(p, NC_PATH, sandbox, L"note.pdf"); write_small(p, "pdf"); set_hours(p, 2);
        nc_join(p, NC_PATH, sandbox, L"desktop.ini"); write_small(p, "ini");
        nc_join(p, NC_PATH, nested, L"x.log"); write_small(p, "log"); set_hours(p, 2);
    }
    memset(&found, 0, sizeof found);
    memset(&probe, 0, sizeof probe);
    probe.suf = SUF_TEMP; probe.min_age = 600; probe.max_depth = 4; probe.skip_personal = 1;
    walk_root(sandbox, &probe, collect_name, &found);
    if (!names_have(found.names, found.n, L"old.tmp") || !names_have(found.names, found.n, L"x.log"))
        return fail(L"临时文件扫描漏了旧文件");
    if (names_have(found.names, found.n, L"new.tmp") || names_have(found.names, found.n, L"note.pdf") ||
        names_have(found.names, found.n, L"desktop.ini")) return fail(L"临时文件扫描删错了类型");
    nc_join(old_path, NC_PATH, temp, L"netcheng-selftest-old.tmp");
    nc_join(new_path, NC_PATH, temp, L"netcheng-selftest-new.tmp");
    nc_join(pdf_path, NC_PATH, temp, L"netcheng-selftest-note.pdf");
    write_small(old_path, "junk"); set_hours(old_path, 2);
    write_small(new_path, "fresh");
    write_small(pdf_path, "keep");
    if (delete_one(old_path, user->roots[0], user) != 0 || nc_is_file(old_path)) return fail(L"旧临时文件没有删除");
    if (delete_one(new_path, user->roots[0], user) != 1 || !nc_is_file(new_path)) return fail(L"新临时文件不应删除");
    if (delete_one(pdf_path, user->roots[0], user) != 1 || !nc_is_file(pdf_path)) return fail(L"文档不应删除");
    nc_join(notepad, NC_PATH, windir, L"System32\\notepad.exe");
    if (delete_one(notepad, user->roots[0], user) != 1 || !nc_is_file(notepad)) return fail(L"系统程序不应删除");
    query_recycle(&rb, &rc);
    if (rc < 0) return fail(L"回收站查询失败");
    DeleteFileW(new_path);
    DeleteFileW(pdf_path);
    {
        wchar_t p[NC_PATH];
        nc_join(p, NC_PATH, sandbox, L"old.tmp"); DeleteFileW(p);
        nc_join(p, NC_PATH, sandbox, L"new.tmp"); DeleteFileW(p);
        nc_join(p, NC_PATH, sandbox, L"note.pdf"); DeleteFileW(p);
        nc_join(p, NC_PATH, sandbox, L"desktop.ini"); DeleteFileW(p);
        nc_join(p, NC_PATH, nested, L"x.log"); DeleteFileW(p);
        RemoveDirectoryW(nested);
        RemoveDirectoryW(sandbox);
    }
    say(L"cleaner checks passed");
    return 0;
}
