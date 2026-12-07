#include "nc.h"

#include <objbase.h>
#include <stdlib.h>
#include <string.h>

static CRITICAL_SECTION g_cs;
static int g_cs_ready;
static AvThreat g_threats[64];
static int g_nthreat;
static int g_state = AV_IDLE;
static int g_type;
static int g_defender;
static DWORD g_start;
static HWND g_hwnd;
static volatile LONG g_cancel;
static HANDLE g_child;
static wchar_t g_message[400];
static wchar_t g_current[220];
static wchar_t g_mp[NC_PATH];
static int g_mp_known;

static void lock_av(void) {
    if (!g_cs_ready) {
        InitializeCriticalSection(&g_cs);
        g_cs_ready = 1;
    }
    EnterCriticalSection(&g_cs);
}

static void unlock_av(void) {
    LeaveCriticalSection(&g_cs);
}

static void post_av(int done) {
    if (g_hwnd) PostMessageW(g_hwnd, WM_NC_AV, done ? 1 : 0, 0);
}

static void trim_copy(wchar_t *dst, size_t cap, const wchar_t *src) {
    const wchar_t *begin;
    size_t n;
    if (!src) src = L"";
    while (*src == L' ' || *src == L'\t' || *src == L'\r') src++;
    begin = src;
    n = wcslen(begin);
    while (n > 0 && (begin[n - 1] == L' ' || begin[n - 1] == L'\t' || begin[n - 1] == L'\r' ||
                     begin[n - 1] == L'.' || begin[n - 1] == L'"')) n--;
    if (n >= cap) n = cap - 1;
    memcpy(dst, begin, n * sizeof(wchar_t));
    dst[n] = 0;
}

static const wchar_t *drive_path(const wchar_t *text) {
    const wchar_t *p;
    for (p = text; p[0] && p[1] && p[2]; p++) {
        int letter = (p[0] >= L'A' && p[0] <= L'Z') || (p[0] >= L'a' && p[0] <= L'z');
        if (letter && p[1] == L':' && (p[2] == L'\\' || p[2] == L'/')) return p;
    }
    return NULL;
}

static int threat_line(const wchar_t *line) {
    if (nc_contains_i(line, L"no threat")) return 0;
    if (nc_contains_i(line, L"threat information")) return 0;
    if (nc_contains_i(line, L"threats found: 0")) return 0;
    if (nc_contains_i(line, L"没有发现")) return 0;
    if (nc_contains_i(line, L"trojan") || nc_contains_i(line, L"virus") ||
        nc_contains_i(line, L"worm") || nc_contains_i(line, L"backdoor") ||
        nc_contains_i(line, L"spyware") || nc_contains_i(line, L"木马") ||
        nc_contains_i(line, L"病毒")) return 1;
    if (nc_contains_i(line, L"threat") && (wcschr(line, L':') || nc_contains_i(line, L"detect"))) return 1;
    if (nc_contains_i(line, L"威胁") && wcschr(line, L':')) return 1;
    return 0;
}

static void add_threat(const wchar_t *name, const wchar_t *path) {
    AvThreat *item;
    wchar_t clean[160];
    wchar_t file[NC_PATH];
    int i;
    trim_copy(clean, 160, name ? name : L"");
    trim_copy(file, NC_PATH, path ? path : L"");
    if (!clean[0] && !file[0]) return;
    if (!clean[0]) nc_copy(clean, 160, L"已检测到的文件");
    for (i = 0; i < g_nthreat; i++) {
        if (file[0] && g_threats[i].path[0] && nc_eq_i(g_threats[i].path, file)) return;
        if (!file[0] && nc_eq_i(g_threats[i].name, clean) && !g_threats[i].path[0]) return;
    }
    if (g_nthreat >= 64) return;
    item = &g_threats[g_nthreat++];
    memset(item, 0, sizeof *item);
    nc_copy(item->name, 160, clean);
    if (file[0]) nc_copy(item->path, NC_PATH, file);
    if (nc_contains_i(clean, L"trojan") || nc_contains_i(clean, L"木马")) nc_copy(item->kind, 16, L"木马");
    else nc_copy(item->kind, 16, L"病毒");
    item->checked = 1;
}

static void attach_path(const wchar_t *path) {
    wchar_t file[NC_PATH];
    trim_copy(file, NC_PATH, path);
    if (!file[0]) return;
    if (g_nthreat > 0 && !g_threats[g_nthreat - 1].path[0]) {
        nc_copy(g_threats[g_nthreat - 1].path, NC_PATH, file);
        return;
    }
    add_threat(L"已检测到的文件", file);
}

static void note_line(const wchar_t *line) {
    const wchar_t *path;
    const wchar_t *name;
    const wchar_t *colon;
    wchar_t trimmed[500];
    trim_copy(trimmed, 500, line);
    if (!trimmed[0]) return;
    lock_av();
    path = drive_path(trimmed);
    if (path && (nc_contains_i(trimmed, L"scanning") || nc_contains_i(trimmed, L"正在扫描")) && !threat_line(trimmed)) {
        nc_copy(g_current, 220, path);
        unlock_av();
        return;
    }
    if (nc_contains_i(trimmed, L"file:_") || nc_contains_i(trimmed, L"containerfile:_") ||
        (nc_contains_i(trimmed, L"resources") && path)) {
        if (path) attach_path(path);
        unlock_av();
        return;
    }
    if (!threat_line(trimmed)) {
        unlock_av();
        return;
    }
    colon = wcschr(trimmed, L':');
    name = colon ? colon + 1 : trimmed;
    if (path && wcsstr(name, path) == name) name = L"已检测到的文件";
    add_threat(name, path);
    unlock_av();
}

static int file_newer(const WIN32_FIND_DATAW *cand, const WIN32_FIND_DATAW *best) {
    return CompareFileTime(&cand->ftLastWriteTime, &best->ftLastWriteTime) > 0;
}

static void consider_mp(wchar_t *best, WIN32_FIND_DATAW *stamp, const wchar_t *path) {
    WIN32_FIND_DATAW fd;
    HANDLE found;
    wchar_t pattern[NC_PATH];
    if (!path || !path[0] || !nc_is_file(path)) return;
    nc_fmt(pattern, NC_PATH, L"%s", path);
    found = FindFirstFileW(pattern, &fd);
    if (found == INVALID_HANDLE_VALUE) return;
    FindClose(found);
    if (!best[0] || file_newer(&fd, stamp)) {
        nc_copy(best, NC_PATH, path);
        *stamp = fd;
    }
}

static void scan_platform(wchar_t *best, WIN32_FIND_DATAW *stamp) {
    wchar_t root[NC_PATH];
    wchar_t pattern[NC_PATH];
    wchar_t data[NC_PATH];
    HANDLE found;
    WIN32_FIND_DATAW fd;
    if (!GetEnvironmentVariableW(L"ProgramData", data, NC_PATH)) nc_copy(data, NC_PATH, L"C:\\ProgramData");
    nc_join(root, NC_PATH, data, L"Microsoft\\Windows Defender\\Platform");
    nc_join(pattern, NC_PATH, root, L"*");
    found = FindFirstFileW(pattern, &fd);
    if (found == INVALID_HANDLE_VALUE) return;
    do {
        wchar_t exe[NC_PATH];
        wchar_t dir[NC_PATH];
        if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) continue;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        nc_join(dir, NC_PATH, root, fd.cFileName);
        nc_join(exe, NC_PATH, dir, L"MpCmdRun.exe");
        consider_mp(best, stamp, exe);
    } while (FindNextFileW(found, &fd));
    FindClose(found);
}

static int find_mp(wchar_t *dst, size_t cap) {
    wchar_t best[NC_PATH];
    wchar_t pf[NC_PATH];
    wchar_t joined[NC_PATH];
    WIN32_FIND_DATAW stamp;
    if (g_mp_known) {
        if (!g_mp[0]) return 0;
        nc_copy(dst, cap, g_mp);
        return 1;
    }
    best[0] = 0;
    memset(&stamp, 0, sizeof stamp);
    if (GetEnvironmentVariableW(L"ProgramFiles", pf, NC_PATH)) {
        nc_join(joined, NC_PATH, pf, L"Windows Defender\\MpCmdRun.exe");
        consider_mp(best, &stamp, joined);
    }
    scan_platform(best, &stamp);
    g_mp_known = 1;
    nc_copy(g_mp, NC_PATH, best);
    if (!best[0]) return 0;
    nc_copy(dst, cap, best);
    return 1;
}

int av_defender_ready(void) {
    wchar_t path[NC_PATH];
    return find_mp(path, NC_PATH);
}

static int pct_of(int type) {
    DWORD elapsed;
    int expect, pct;
    if (g_state == AV_IDLE) return 0;
    if (g_state == AV_DONE || g_state == AV_ERR) return 100;
    elapsed = (GetTickCount() - g_start) / 1000;
    if (type == 2) expect = 900;
    else if (type == 3) expect = 120;
    else expect = 90;
    if (expect < 1) expect = 1;
    pct = (int)(elapsed * 100 / (DWORD)expect);
    if (pct < 1) pct = 1;
    if (pct > 95) pct = 95;
    return pct;
}

void av_status(AvStatus *out) {
    memset(out, 0, sizeof *out);
    lock_av();
    out->state = g_state;
    out->scan_type = g_type;
    out->defender = g_defender;
    out->nthreat = g_nthreat;
    out->pct = pct_of(g_type);
    if (g_message[0]) nc_copy(out->message, 400, g_message);
    else nc_copy(out->message, 400, L"用本机 Windows Defender 查常规木马和病毒。发现威胁后要点处理才会清除。可疑进程和端口只做标记，不会自动结束。");
    nc_copy(out->current, 220, g_current);
    unlock_av();
}

int av_copy_threats(AvThreat *dst, int cap) {
    int n;
    lock_av();
    n = g_nthreat < cap ? g_nthreat : cap;
    if (dst && n > 0) memcpy(dst, g_threats, (size_t)n * sizeof(AvThreat));
    unlock_av();
    return n;
}

void av_set_checked(int index, int on) {
    lock_av();
    if (index >= 0 && index < g_nthreat) g_threats[index].checked = on ? 1 : 0;
    unlock_av();
}

static void set_message(const wchar_t *text) {
    lock_av();
    nc_copy(g_message, 400, text ? text : L"");
    unlock_av();
}

static void decode_chunk(const char *bytes, int count, wchar_t *dst, int cap) {
    int chars;
    dst[0] = 0;
    if (cap < 2 || count <= 0) return;
    if (count >= 2 && (unsigned char)bytes[0] == 0xFF && (unsigned char)bytes[1] == 0xFE) {
        chars = (count - 2) / 2;
        if (chars >= cap) chars = cap - 1;
        memcpy(dst, bytes + 2, (size_t)chars * sizeof(wchar_t));
        dst[chars] = 0;
        return;
    }
    chars = MultiByteToWideChar(CP_ACP, 0, bytes, count, dst, cap - 1);
    if (chars < 0) chars = 0;
    dst[chars] = 0;
}

static void consume_text(wchar_t *carry, size_t carry_cap, const wchar_t *chunk, int parse) {
    wchar_t joined[1200];
    wchar_t *start;
    wchar_t *nl;
    nc_copy(joined, 1200, carry);
    if (wcslen(joined) + wcslen(chunk) < 1100) {
        wcscat_s(joined, 1200, chunk);
    }
    start = joined;
    while ((nl = wcschr(start, L'\n')) != NULL) {
        *nl = 0;
        if (parse) note_line(start);
        else if (drive_path(start)) {
            lock_av();
            nc_copy(g_current, 220, drive_path(start));
            unlock_av();
        }
        start = nl + 1;
    }
    nc_copy(carry, carry_cap, start);
}

static int run_mp(const wchar_t *cmdline, int parse) {
    SECURITY_ATTRIBUTES sa;
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE rd = NULL, wr = NULL;
    wchar_t cmd[NC_PATH + 240];
    wchar_t carry[800];
    char buf[1024];
    DWORD code = 1;
    int alive = 1;
    memset(&sa, 0, sizeof sa);
    sa.nLength = sizeof sa;
    sa.bInheritHandle = TRUE;
    if (!CreatePipe(&rd, &wr, &sa, 0)) return -1;
    SetHandleInformation(rd, HANDLE_FLAG_INHERIT, 0);
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES | STARTF_USESHOWWINDOW;
    si.wShowWindow = SW_HIDE;
    si.hStdOutput = wr;
    si.hStdError = wr;
    nc_copy(cmd, NC_PATH + 240, cmdline);
    memset(&pi, 0, sizeof pi);
    if (!CreateProcessW(NULL, cmd, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) {
        CloseHandle(rd);
        CloseHandle(wr);
        return -1;
    }
    CloseHandle(wr);
    wr = NULL;
    g_child = pi.hProcess;
    carry[0] = 0;
    while (alive) {
        DWORD wait = WaitForSingleObject(pi.hProcess, 200);
        DWORD avail = 0;
        if (g_cancel) {
            TerminateProcess(pi.hProcess, 1);
            alive = 0;
        }
        if (PeekNamedPipe(rd, NULL, 0, NULL, &avail, NULL) && avail > 0) {
            DWORD got = 0;
            if (ReadFile(rd, buf, sizeof buf - 1, &got, NULL) && got > 0) {
                wchar_t wide[1024];
                buf[got] = 0;
                wide[0] = 0;
                decode_chunk(buf, (int)got, wide, 1024);
                consume_text(carry, 800, wide, parse);
            }
        }
        if (wait == WAIT_OBJECT_0) alive = 0;
        if ((GetTickCount() / 1000) % 1 == 0) post_av(0);
    }
    if (carry[0] && parse) note_line(carry);
    GetExitCodeProcess(pi.hProcess, &code);
    g_child = NULL;
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(rd);
    return (int)code;
}

static int quote_ok(const wchar_t *text) {
    if (!text) return 1;
    return wcschr(text, L'"') == NULL && wcschr(text, L'\n') == NULL && wcschr(text, L'\r') == NULL;
}

typedef struct AvJob {
    HWND hwnd;
    int type;
    int clean;
    wchar_t folder[NC_PATH];
} AvJob;

static DWORD WINAPI av_thread(LPVOID arg) {
    AvJob *job = (AvJob *)arg;
    wchar_t mp[NC_PATH];
    wchar_t cmd[NC_PATH + 240];
    int code;
    g_hwnd = job->hwnd;
    g_cancel = 0;
    lock_av();
    g_type = job->type;
    g_start = GetTickCount();
    g_current[0] = 0;
    if (!job->clean) {
        g_nthreat = 0;
        memset(g_threats, 0, sizeof g_threats);
    }
    g_state = job->clean ? AV_CLEAN : AV_SCAN;
    unlock_av();
    post_av(0);
    if (!find_mp(mp, NC_PATH)) {
        set_message(L"未做特征查杀。没有找到 Windows Defender。可疑进程和端口仍会自动标出，不会自动结束。");
        lock_av();
        g_defender = 0;
        g_state = AV_DONE;
        unlock_av();
        post_av(1);
        free(job);
        return 0;
    }
    lock_av();
    g_defender = 1;
    unlock_av();
    if (!job->clean) {
        if (job->type == 3) {
            if (!quote_ok(job->folder) || !nc_is_dir(job->folder)) {
                set_message(L"没有扫描。请选择一个本机文件夹。");
                lock_av();
                g_state = AV_ERR;
                unlock_av();
                post_av(1);
                free(job);
                return 0;
            }
            nc_fmt(cmd, NC_PATH + 240, L"\"%s\" -Scan -ScanType 3 -File \"%s\" -DisableRemediation", mp, job->folder);
        } else if (job->type == 2) {
            nc_fmt(cmd, NC_PATH + 240, L"\"%s\" -Scan -ScanType 2 -DisableRemediation", mp);
        } else {
            nc_fmt(cmd, NC_PATH + 240, L"\"%s\" -Scan -ScanType 1 -DisableRemediation", mp);
        }
        set_message(job->type == 2 ? L"正在全盘扫描。发现威胁后不会自动清除。" :
                    job->type == 3 ? L"正在扫描选定的文件夹。发现威胁后不会自动清除。" :
                                     L"正在快速扫描。发现威胁后不会自动清除。");
        code = run_mp(cmd, 1);
        if (g_cancel) {
            set_message(L"扫描已停止。已经标出的可疑进程和端口还在。");
            lock_av();
            g_state = AV_DONE;
            unlock_av();
            post_av(1);
            free(job);
            return 0;
        }
        lock_av();
        if (code == 2 && g_nthreat == 0) add_threat(L"Windows Defender 报告了威胁", L"");
        if (g_nthreat > 0) {
            nc_fmt(g_message, 400, L"发现 %d 个威胁。勾选后点处理才会清除，不会自动结束进程。", g_nthreat);
            g_state = AV_DONE;
        } else if (code == 0 || code == 2) {
            nc_copy(g_message, 400, L"特征扫描完成，没有发现病毒或木马。可疑进程和端口仍单独列出。");
            g_state = AV_DONE;
        } else {
            nc_copy(g_message, 400, L"未做特征查杀。Windows Defender 没有完成扫描。可疑进程和端口仍会自动标出。");
            g_state = AV_ERR;
        }
        unlock_av();
        post_av(1);
        free(job);
        return 0;
    }
    {
        AvThreat todo[64];
        int n, i, failed = 0, sent = 0, pathless = 0;
        lock_av();
        n = g_nthreat;
        memcpy(todo, g_threats, sizeof todo);
        unlock_av();
        for (i = 0; i < n; i++) {
            if (g_cancel) break;
            if (!todo[i].checked) continue;
            if (!todo[i].path[0]) {
                pathless = 1;
                continue;
            }
            if (!quote_ok(todo[i].path)) {
                failed++;
                continue;
            }
            nc_fmt(cmd, NC_PATH + 240, L"\"%s\" -Scan -ScanType 3 -File \"%s\"", mp, todo[i].path);
            set_message(L"正在让 Windows Defender 处理选中的威胁。");
            code = run_mp(cmd, 0);
            if (code < 0) failed++;
            else sent++;
        }
        if (pathless && !g_cancel) {
            nc_fmt(cmd, NC_PATH + 240, L"\"%s\" -Scan -ScanType 1", mp);
            set_message(L"有威胁没有文件路径，正在让 Defender 做一次快速清除。");
            code = run_mp(cmd, 0);
            if (code < 0) failed++;
            else sent++;
        }
        lock_av();
        if (g_cancel) nc_copy(g_message, 400, L"处理已停止。");
        else if (failed && !sent) nc_copy(g_message, 400, L"没有处理成功。可以改用管理员身份启动后再试。");
        else nc_copy(g_message, 400, L"已交给 Windows Defender 处理选中的威胁。");
        g_state = failed && !sent ? AV_ERR : AV_DONE;
        if (!failed) g_nthreat = 0;
        unlock_av();
        post_av(1);
    }
    free(job);
    return 0;
}

static void start_job(HWND hwnd, int type, int clean, const wchar_t *folder) {
    AvJob *job;
    lock_av();
    if (g_state == AV_SCAN || g_state == AV_CLEAN) {
        unlock_av();
        return;
    }
    unlock_av();
    job = (AvJob *)calloc(1, sizeof *job);
    if (!job) return;
    job->hwnd = hwnd;
    job->type = type;
    job->clean = clean;
    if (folder) nc_copy(job->folder, NC_PATH, folder);
    if (!CreateThread(NULL, 0, av_thread, job, 0, NULL)) free(job);
}

void av_begin(HWND hwnd, int scan_type, const wchar_t *folder) {
    start_job(hwnd, scan_type, 0, folder);
}

void av_begin_clean(HWND hwnd) {
    start_job(hwnd, 1, 1, NULL);
}

void av_cancel(void) {
    g_cancel = 1;
}

static void check_say(const wchar_t *text) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    if (out && out != INVALID_HANDLE_VALUE) {
        WriteConsoleW(out, text, (DWORD)wcslen(text), &n, NULL);
        WriteConsoleW(out, L"\r\n", 2, &n, NULL);
    }
}

int av_self_check(void) {
    lock_av();
    g_nthreat = 0;
    memset(g_threats, 0, sizeof g_threats);
    g_current[0] = 0;
    unlock_av();
    note_line(L"Scan starting...");
    note_line(L"Threat                  : Trojan:Win32/Test.A");
    note_line(L"Resources               : file:_C:\\Users\\Public\\evil.exe");
    note_line(L"Threat                  : Virus:DOS/EICAR_Test_File");
    lock_av();
    if (g_nthreat != 2) {
        unlock_av();
        check_say(L"av check failed: count");
        return 1;
    }
    if (!nc_eq_i(g_threats[0].kind, L"木马")) {
        unlock_av();
        check_say(L"av check failed: kind");
        return 1;
    }
    if (!nc_ends_i(g_threats[0].path, L"evil.exe")) {
        unlock_av();
        check_say(L"av check failed: path");
        return 1;
    }
    if (!nc_eq_i(g_threats[1].kind, L"病毒")) {
        unlock_av();
        check_say(L"av check failed: virus");
        return 1;
    }
    g_nthreat = 0;
    unlock_av();
    if (find_mp(g_mp, NC_PATH)) check_say(L"av checks passed, defender found");
    else check_say(L"av checks passed, defender missing");
    return 0;
}
