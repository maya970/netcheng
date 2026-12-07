#include "nc.h"

#include <psapi.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const wchar_t *k_protected[] = {
    L"system", L"system idle process", L"idle", L"registry", L"memory compression",
    L"secure system", L"smss.exe", L"csrss.exe", L"wininit.exe", L"winlogon.exe",
    L"services.exe", L"lsass.exe", L"lsaiso.exe", L"svchost.exe", L"dwm.exe",
    L"fontdrvhost.exe", L"explorer.exe", L"sihost.exe", L"taskhostw.exe",
    L"runtimebroker.exe", L"searchhost.exe", L"startmenuexperiencehost.exe",
    L"textinputhost.exe", L"ctfmon.exe", L"shellexperiencehost.exe",
    L"applicationframehost.exe", L"systemsettings.exe", L"securityhealthservice.exe",
    L"securityhealthsystray.exe", L"msmpeng.exe", L"nissrv.exe", L"sgrmbroker.exe",
    L"spoolsv.exe", L"audiodg.exe", L"wmiprvse.exe", L"dllhost.exe",
    L"searchindexer.exe", L"msiexec.exe", L"trustedinstaller.exe", L"tiworker.exe",
    L"usocoreworker.exe", L"logonui.exe", L"userinit.exe", L"dashost.exe",
    L"comppkgsrv.exe", L"backgroundtaskhost.exe", L"lockapp.exe",
    NULL
};

static const struct { const wchar_t *exe; const wchar_t *title; } k_friendly[] = {
    {L"chrome.exe", L"Google Chrome"}, {L"msedge.exe", L"Microsoft Edge"},
    {L"firefox.exe", L"Firefox"}, {L"brave.exe", L"Brave"},
    {L"opera.exe", L"Opera"}, {L"qqbrowser.exe", L"QQ浏览器"},
    {L"360chrome.exe", L"360极速浏览器"}, {L"360se.exe", L"360安全浏览器"},
    {L"wechat.exe", L"微信"}, {L"weixin.exe", L"微信"}, {L"qq.exe", L"QQ"},
    {L"tim.exe", L"TIM"}, {L"dingtalk.exe", L"钉钉"}, {L"feishu.exe", L"飞书"},
    {L"telegram.exe", L"Telegram"}, {L"discord.exe", L"Discord"},
    {L"steam.exe", L"Steam"}, {L"code.exe", L"Visual Studio Code"},
    {L"cursor.exe", L"Cursor"}, {L"windowsterminal.exe", L"Windows Terminal"},
    {L"powershell.exe", L"PowerShell"}, {L"pwsh.exe", L"PowerShell"},
    {L"cmd.exe", L"命令提示符"}, {L"python.exe", L"Python"}, {L"pythonw.exe", L"Python"},
    {L"node.exe", L"Node.js"}, {L"javaw.exe", L"Java"}, {L"java.exe", L"Java"},
    {L"notepad.exe", L"记事本"}, {L"explorer.exe", L"资源管理器"},
    {L"taskmgr.exe", L"任务管理器"}, {L"svchost.exe", L"服务主机"},
    {L"dwm.exe", L"桌面窗口管理器"}, {L"lsass.exe", L"本地安全机构"},
    {L"services.exe", L"服务控制管理器"}, {L"onedrive.exe", L"OneDrive"},
    {L"msedgewebview2.exe", L"Edge WebView"}, {L"searchhost.exe", L"Windows 搜索"},
    {L"runtimebroker.exe", L"运行时代理"}, {L"dllhost.exe", L"COM 代理"},
    {NULL, NULL}
};

static int is_service_user(const wchar_t *username) {
    const wchar_t *base;
    const wchar_t *p;
    if (!username || !username[0]) return 0;
    base = username;
    for (p = username; *p; p++) if (*p == L'\\') base = p + 1;
    if (nc_eq_i(base, L"system") || nc_eq_i(base, L"local service") ||
        nc_eq_i(base, L"network service") || nc_eq_i(base, L"local system")) return 1;
    if (_wcsnicmp(base, L"umfd-", 5) == 0 || _wcsnicmp(base, L"dwm-", 4) == 0) return 1;
    if (_wcsnicmp(base, L"font driver host", 16) == 0) return 1;
    return 0;
}

static int name_protected(const wchar_t *name) {
    wchar_t low[64];
    int i;
    nc_copy(low, 64, name ? name : L"");
    CharLowerBuffW(low, (DWORD)wcslen(low));
    for (i = 0; k_protected[i]; i++) {
        if (wcscmp(low, k_protected[i]) == 0) return 1;
    }
    return 0;
}

int decide_kill(DWORD pid, const wchar_t *name, const wchar_t *user, wchar_t *reason, size_t cap) {
    if (pid == GetCurrentProcessId()) {
        nc_copy(reason, cap, L"这是净程自己");
        return 0;
    }
    if (pid == 0 || pid == 4 || name_protected(name)) {
        nc_copy(reason, cap, L"系统关键进程，已锁定");
        return 0;
    }
    if (is_service_user(user)) {
        nc_copy(reason, cap, L"系统服务已锁定");
        return 0;
    }
    if (!user || !user[0]) {
        nc_copy(reason, cap, L"没有足够权限，请用管理员身份启动后再结束");
        return 0;
    }
    if (reason && cap) reason[0] = 0;
    return 1;
}

void friendly_name(const wchar_t *exe, wchar_t *dst, size_t cap) {
    int i;
    wchar_t base[64];
    nc_basename(exe ? exe : L"", base, 64);
    for (i = 0; k_friendly[i].exe; i++) {
        if (nc_eq_i(base, k_friendly[i].exe)) {
            nc_copy(dst, cap, k_friendly[i].title);
            return;
        }
    }
    if (nc_ends_i(base, L".exe") && wcslen(base) > 4) {
        nc_copy(dst, cap, base);
        dst[wcslen(base) - 4] = 0;
    } else {
        nc_copy(dst, cap, base[0] ? base : L"未知进程");
    }
}

static int query_user(HANDLE proc, wchar_t *dst, size_t cap) {
    HANDLE token = NULL;
    DWORD need = 0;
    BYTE stack[256];
    BYTE *buf = stack;
    TOKEN_USER *tu;
    wchar_t name[128], domain[128];
    DWORD nlen = 128, dlen = 128;
    SID_NAME_USE use;
    int ok = 0;
    dst[0] = 0;
    if (!OpenProcessToken(proc, TOKEN_QUERY, &token)) return 0;
    GetTokenInformation(token, TokenUser, NULL, 0, &need);
    if (need > sizeof stack) {
        buf = (BYTE *)malloc(need);
        if (!buf) {
            CloseHandle(token);
            return 0;
        }
    }
    if (GetTokenInformation(token, TokenUser, buf, need ? need : (DWORD)sizeof stack, &need)) {
        tu = (TOKEN_USER *)buf;
        if (LookupAccountSidW(NULL, tu->User.Sid, name, &nlen, domain, &dlen, &use)) {
            if (domain[0]) nc_fmt(dst, cap, L"%s\\%s", domain, name);
            else nc_copy(dst, cap, name);
            ok = 1;
        }
    }
    if (buf != stack) free(buf);
    CloseHandle(token);
    return ok;
}

static void query_process(DWORD pid, ProcRow *row) {
    HANDLE proc;
    wchar_t full[NC_PATH];
    DWORD sz;
    PROCESS_MEMORY_COUNTERS_EX pmc;
    memset(row, 0, sizeof *row);
    row->pid = pid;
    proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!proc) proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) {
        nc_copy(row->name, 48, L"");
        decide_kill(pid, L"", NULL, row->reason, 80);
        row->can_kill = 0;
        return;
    }
    sz = NC_PATH;
    if (QueryFullProcessImageNameW(proc, 0, full, &sz)) nc_copy(row->exe, 300, full);
    nc_basename(row->exe, row->name, 48);
    friendly_name(row->name[0] ? row->name : row->exe, row->friendly, 72);
    query_user(proc, row->user, 48);
    memset(&pmc, 0, sizeof pmc);
    pmc.cb = sizeof pmc;
    if (GetProcessMemoryInfo(proc, (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc)) {
        row->memory = pmc.WorkingSetSize;
    }
    row->can_kill = decide_kill(pid, row->name, row->user[0] ? row->user : NULL, row->reason, 80);
    CloseHandle(proc);
}

typedef struct CpuMark {
    DWORD pid;
    ULONGLONG time;
} CpuMark;

static CRITICAL_SECTION g_live_cs;
static LiveInfo g_info;
static ProcRow *g_procs;
static PortRow *g_ports;
static SvcRow *g_svcs;
static int g_nproc, g_nport, g_nsvc;
static CpuMark *g_marks;
static int g_nmarks, g_mark_cap;
static ULONGLONG g_prev_wall;
static ULONGLONG g_prev_idle, g_prev_total;
static int g_cores = 1;
static volatile LONG g_stop;

static ULONGLONG ft_quad(const FILETIME *ft) {
    ULARGE_INTEGER u;
    u.LowPart = ft->dwLowDateTime;
    u.HighPart = ft->dwHighDateTime;
    return u.QuadPart;
}

static ULONGLONG find_mark(DWORD pid) {
    int i;
    for (i = 0; i < g_nmarks; i++) if (g_marks[i].pid == pid) return g_marks[i].time;
    return 0;
}

static void remember_mark(CpuMark *next, int *n, int cap, DWORD pid, ULONGLONG time) {
    if (*n >= cap) return;
    next[*n].pid = pid;
    next[*n].time = time;
    (*n)++;
}

typedef struct TitleMap {
    DWORD pid;
    wchar_t title[180];
} TitleMap;

static TitleMap g_titles[512];
static int g_ntitles;

static BOOL CALLBACK enum_titles(HWND hwnd, LPARAM lp) {
    (void)lp;
    wchar_t text[220];
    DWORD pid = 0;
    int len, i, found = -1;
    if (!IsWindowVisible(hwnd)) return TRUE;
    len = GetWindowTextW(hwnd, text, 220);
    if (len <= 0) return TRUE;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == 0) return TRUE;
    for (i = 0; i < g_ntitles; i++) {
        if (g_titles[i].pid == pid) { found = i; break; }
    }
    if (found < 0) {
        if (g_ntitles >= 512) return TRUE;
        found = g_ntitles++;
        g_titles[found].pid = pid;
        g_titles[found].title[0] = 0;
    }
    if (wcslen(text) > wcslen(g_titles[found].title)) nc_copy(g_titles[found].title, 180, text);
    return TRUE;
}

static void collect_titles(void) {
    g_ntitles = 0;
    EnumWindows(enum_titles, 0);
}

static const wchar_t *title_of(DWORD pid) {
    int i;
    for (i = 0; i < g_ntitles; i++) if (g_titles[i].pid == pid) return g_titles[i].title;
    return L"";
}

static void shorten_user(const wchar_t *user, wchar_t *dst, size_t cap) {
    const wchar_t *base = user;
    const wchar_t *p;
    if (!user || !user[0]) {
        nc_copy(dst, cap, L"权限不足");
        return;
    }
    for (p = user; *p; p++) if (*p == L'\\') base = p + 1;
    nc_copy(dst, cap, base);
}

static void sample_cpu_system(LiveInfo *info) {
    FILETIME idle, kernel, user;
    ULONGLONG i, k, u, total, busy, dtotal, dbusy;
    MEMORYSTATUSEX mem;
    if (GetSystemTimes(&idle, &kernel, &user)) {
        i = ft_quad(&idle);
        k = ft_quad(&kernel);
        u = ft_quad(&user);
        total = k + u;
        busy = total - i;
        if (g_prev_total && total > g_prev_total && busy >= g_prev_idle) {
            dtotal = total - g_prev_total;
            dbusy = busy - g_prev_idle;
            if (dtotal) info->cpu = (double)dbusy * 100.0 / (double)dtotal;
        }
        g_prev_idle = busy;
        g_prev_total = total;
    }
    mem.dwLength = sizeof mem;
    if (GlobalMemoryStatusEx(&mem)) {
        info->mem_total = mem.ullTotalPhys;
        info->mem_used = mem.ullTotalPhys - mem.ullAvailPhys;
        info->mem_pct = (double)mem.dwMemoryLoad;
    }
}

static int proc_cpu(HANDLE proc, DWORD pid, CpuMark *marks, int *nmarks, int cap, double *cpu) {
    FILETIME c, e, k, u, now;
    ULONGLONG t, prev, wall;
    *cpu = 0;
    if (!GetProcessTimes(proc, &c, &e, &k, &u)) return 0;
    t = ft_quad(&k) + ft_quad(&u);
    GetSystemTimeAsFileTime(&now);
    wall = ft_quad(&now);
    prev = find_mark(pid);
    if (prev && wall > g_prev_wall && t >= prev) {
        ULONGLONG dp = t - prev;
        ULONGLONG dw = wall - g_prev_wall;
        if (dw) *cpu = (double)dp * 100.0 / (double)dw / (double)g_cores;
        if (*cpu < 0) *cpu = 0;
        if (*cpu > 100) *cpu = 100;
    }
    remember_mark(marks, nmarks, cap, pid, t);
    return 1;
}

static void append_listen(wchar_t *dst, size_t cap, const PortRow *port) {
    wchar_t piece[96];
    wchar_t joined[200];
    wchar_t portnum[16];
    nc_fmt(portnum, 16, L":%u", (unsigned)port->port);
    if (dst[0] && nc_contains_i(dst, port->local) && nc_contains_i(dst, portnum)) return;
    nc_fmt(piece, 96, L"%s %s:%u", port->tcp ? L"TCP" : L"UDP", port->local, (unsigned)port->port);
    if (!dst[0]) {
        nc_copy(dst, cap, piece);
        return;
    }
    if (wcslen(dst) > 90) return;
    nc_fmt(joined, 200, L"%s；%s", dst, piece);
    nc_copy(dst, cap, joined);
}

static void sample_once(int publish) {
    HANDLE snap;
    PROCESSENTRY32W pe;
    ProcRow *rows;
    PortRow *ports;
    SvcRow *svcs;
    CpuMark *marks;
    int nrows = 0, nports = 0, nsvcs = 0, nmarks = 0, svc_ok = 1;
    int i, j;
    FILETIME wallft;
    LiveInfo info;
    memset(&info, 0, sizeof info);
    info.admin = nc_is_admin();
    info.self_pid = GetCurrentProcessId();
    sample_cpu_system(&info);
    rows = (ProcRow *)calloc(NC_MAX_PROC, sizeof(ProcRow));
    ports = (PortRow *)calloc(NC_MAX_PORT, sizeof(PortRow));
    svcs = (SvcRow *)calloc(NC_MAX_SVC, sizeof(SvcRow));
    marks = (CpuMark *)calloc(NC_MAX_PROC, sizeof(CpuMark));
    if (!rows || !ports || !svcs || !marks) {
        free(rows); free(ports); free(svcs); free(marks);
        return;
    }
    nports = port_enum(ports, NC_MAX_PORT);
    if (publish) collect_titles();
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        pe.dwSize = sizeof pe;
        if (Process32FirstW(snap, &pe)) {
            do {
                HANDLE proc;
                ProcRow *row;
                double cpu = 0;
                const wchar_t *fulluser = NULL;
                wchar_t userbuf[128];
                if (nrows >= NC_MAX_PROC) break;
                row = &rows[nrows];
                memset(row, 0, sizeof *row);
                row->pid = pe.th32ProcessID;
                nc_copy(row->name, 48, pe.szExeFile);
                friendly_name(row->name, row->friendly, 72);
                proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, row->pid);
                if (!proc) proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, row->pid);
                if (proc) {
                    wchar_t full[NC_PATH];
                    DWORD sz = NC_PATH;
                    PROCESS_MEMORY_COUNTERS_EX pmc;
                    if (QueryFullProcessImageNameW(proc, 0, full, &sz)) nc_copy(row->exe, 300, full);
                    if (query_user(proc, userbuf, 128)) fulluser = userbuf;
                    shorten_user(fulluser, row->user, 48);
                    memset(&pmc, 0, sizeof pmc);
                    pmc.cb = sizeof pmc;
                    if (GetProcessMemoryInfo(proc, (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc)) {
                        row->memory = pmc.WorkingSetSize;
                    }
                    proc_cpu(proc, row->pid, marks, &nmarks, NC_MAX_PROC, &cpu);
                    CloseHandle(proc);
                } else {
                    nc_copy(row->user, 48, L"权限不足");
                }
                row->cpu = cpu;
                if (publish) nc_copy(row->window, 180, title_of(row->pid));
                row->can_kill = decide_kill(row->pid, row->name, fulluser, row->reason, 80);
                if (is_service_user(fulluser)) row->category = 2;
                else if (row->window[0]) row->category = 1;
                else row->category = 0;
                for (j = 0; j < nports; j++) {
                    if (ports[j].pid == row->pid) append_listen(row->listen, 180, &ports[j]);
                }
                nrows++;
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }
    for (i = 0; i < nports; i++) {
        int found = 0;
        for (j = 0; j < nrows; j++) {
            if (rows[j].pid == ports[i].pid) {
                nc_copy(ports[i].name, 48, rows[j].name);
                nc_copy(ports[i].friendly, 72, rows[j].friendly);
                ports[i].can_kill = rows[j].can_kill;
                nc_copy(ports[i].reason, 80, rows[j].reason);
                found = 1;
                break;
            }
        }
        if (!found) {
            ProcRow tmp;
            query_process(ports[i].pid, &tmp);
            nc_copy(ports[i].name, 48, tmp.name[0] ? tmp.name : L"未知进程");
            friendly_name(ports[i].name, ports[i].friendly, 72);
            ports[i].can_kill = tmp.can_kill;
            nc_copy(ports[i].reason, 80, tmp.reason);
        }
    }
    risk_apply(rows, nrows, ports, nports);
    if (publish && (g_info.nsvc == 0 || (GetTickCount() / 1000) % 3 == 0)) {
        nsvcs = service_enum(svcs, NC_MAX_SVC, &svc_ok);
    }
    GetSystemTimeAsFileTime(&wallft);
    if (publish) {
        EnterCriticalSection(&g_live_cs);
        memcpy(g_procs, rows, (size_t)nrows * sizeof(ProcRow));
        g_nproc = nrows;
        memcpy(g_ports, ports, (size_t)nports * sizeof(PortRow));
        g_nport = nports;
        if (nsvcs > 0 || !svc_ok) {
            memcpy(g_svcs, svcs, (size_t)nsvcs * sizeof(SvcRow));
            g_nsvc = nsvcs;
            g_info.svc_ok = svc_ok;
        }
        info.ready = 1;
        info.nproc = nrows;
        info.nport = nports;
        info.nsvc = g_nsvc;
        info.svc_ok = g_info.svc_ok;
        info.self_pid = GetCurrentProcessId();
        g_info = info;
        LeaveCriticalSection(&g_live_cs);
    }
    free(g_marks);
    g_marks = marks;
    g_nmarks = nmarks;
    g_mark_cap = NC_MAX_PROC;
    g_prev_wall = ft_quad(&wallft);
    free(rows);
    free(ports);
    free(svcs);
}

static DWORD WINAPI monitor_thread(LPVOID arg) {
    (void)arg;
    sample_once(0);
    Sleep(450);
    while (!g_stop) {
        sample_once(1);
        Sleep(1000);
    }
    return 0;
}

void monitor_start(void) {
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    g_cores = (int)si.dwNumberOfProcessors;
    if (g_cores < 1) g_cores = 1;
    InitializeCriticalSection(&g_live_cs);
    g_procs = (ProcRow *)calloc(NC_MAX_PROC, sizeof(ProcRow));
    g_ports = (PortRow *)calloc(NC_MAX_PORT, sizeof(PortRow));
    g_svcs = (SvcRow *)calloc(NC_MAX_SVC, sizeof(SvcRow));
    {
        WSADATA wsa;
        WSAStartup(MAKEWORD(2, 2), &wsa);
    }
    CreateThread(NULL, 0, monitor_thread, NULL, 0, NULL);
}

int live_copy(LiveInfo *info, ProcRow *procs, int pcap, PortRow *ports, int ocap, SvcRow *svcs, int scap) {
    int np, no, ns;
    EnterCriticalSection(&g_live_cs);
    if (info) *info = g_info;
    np = g_nproc < pcap ? g_nproc : pcap;
    no = g_nport < ocap ? g_nport : ocap;
    ns = g_nsvc < scap ? g_nsvc : scap;
    if (procs && np > 0) memcpy(procs, g_procs, (size_t)np * sizeof(ProcRow));
    if (ports && no > 0) memcpy(ports, g_ports, (size_t)no * sizeof(PortRow));
    if (svcs && ns > 0) memcpy(svcs, g_svcs, (size_t)ns * sizeof(SvcRow));
    if (info) {
        info->nproc = np;
        info->nport = no;
        info->nsvc = ns;
    }
    LeaveCriticalSection(&g_live_cs);
    return g_info.ready;
}

static int alive(DWORD pid) {
    HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    DWORD code = 0;
    if (!h) return GetLastError() == ERROR_ACCESS_DENIED;
    if (!GetExitCodeProcess(h, &code)) {
        CloseHandle(h);
        return 1;
    }
    CloseHandle(h);
    return code == STILL_ACTIVE;
}

typedef struct CloseCtx { DWORD pid; } CloseCtx;

static BOOL CALLBACK close_cb(HWND hwnd, LPARAM lp) {
    DWORD pid = 0;
    CloseCtx *ctx = (CloseCtx *)lp;
    GetWindowThreadProcessId(hwnd, &pid);
    if (pid == ctx->pid && IsWindowVisible(hwnd)) PostMessageW(hwnd, WM_CLOSE, 0, 0);
    return TRUE;
}

static void add_unique(DWORD *ids, int *n, int cap, DWORD pid) {
    int i;
    if (pid == 0 || *n >= cap) return;
    for (i = 0; i < *n; i++) if (ids[i] == pid) return;
    ids[(*n)++] = pid;
}

static void collect_children(DWORD root, DWORD *out, int *n, int cap) {
    HANDLE snap;
    PROCESSENTRY32W pe;
    int guard = 0;
    add_unique(out, n, cap, root);
    snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE) return;
    while (guard++ < 8) {
        int before = *n;
        int i;
        pe.dwSize = sizeof pe;
        if (Process32FirstW(snap, &pe)) {
            do {
                for (i = 0; i < before; i++) {
                    if (pe.th32ParentProcessID == out[i]) {
                        wchar_t reason[80];
                        HANDLE proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                        wchar_t user[128];
                        const wchar_t *u = NULL;
                        user[0] = 0;
                        if (proc) {
                            if (query_user(proc, user, 128)) u = user;
                            CloseHandle(proc);
                        }
                        if (decide_kill(pe.th32ProcessID, pe.szExeFile, u, reason, 80)) {
                            add_unique(out, n, cap, pe.th32ProcessID);
                        }
                    }
                }
            } while (Process32NextW(snap, &pe));
        }
        if (*n == before) break;
    }
    CloseHandle(snap);
}

int proc_kill_many(const DWORD *pids, int count, int gentle, int *ended, wchar_t *err, size_t errcap) {
    DWORD victims[160];
    int nv = 0, i, gone = 0;
    HANDLE handles[64];
    int nh = 0;
    if (count <= 0) {
        nc_copy(err, errcap, L"没有选中进程");
        return 0;
    }
    if (count > 80) count = 80;
    for (i = 0; i < count && nv < 160; i++) collect_children(pids[i], victims, &nv, 160);
    if (gentle) {
        for (i = 0; i < nv; i++) {
            CloseCtx ctx;
            ctx.pid = victims[i];
            EnumWindows(close_cb, (LPARAM)&ctx);
        }
        Sleep(350);
    }
    for (i = 0; i < nv; i++) {
        HANDLE h;
        if (!alive(victims[i])) continue;
        h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, FALSE, victims[i]);
        if (!h) continue;
        TerminateProcess(h, 1);
        if (nh < 64) handles[nh++] = h;
        else CloseHandle(h);
    }
    if (nh) {
        WaitForMultipleObjects((DWORD)nh, handles, TRUE, 400);
        for (i = 0; i < nh; i++) CloseHandle(handles[i]);
    }
    for (i = 0; i < count; i++) if (!alive(pids[i])) gone++;
    if (ended) *ended = gone;
    if (gone == 0) {
        nc_copy(err, errcap, L"权限不足或进程拒绝退出。可以改用管理员身份启动后再试。");
        return 0;
    }
    if (err && errcap) err[0] = 0;
    return 1;
}

static void check_say(const wchar_t *s) {
    HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    if (h && h != INVALID_HANDLE_VALUE) {
        WriteConsoleW(h, s, (DWORD)wcslen(s), &n, NULL);
        WriteConsoleW(h, L"\r\n", 2, &n, NULL);
    }
}

int proc_self_check(void) {
    wchar_t reason[80];
    wchar_t user[128];
    DWORD n = GetEnvironmentVariableW(L"USERNAME", user, 128);
    int ok;
    if (n == 0) nc_copy(user, 128, L"user");
    ok = decide_kill(4, L"System", L"NT AUTHORITY\\SYSTEM", reason, 80);
    if (ok || !nc_contains_i(reason, L"锁定")) return 1;
    ok = decide_kill(GetCurrentProcessId(), L"netcheng.exe", user, reason, 80);
    if (ok || !nc_contains_i(reason, L"净程")) return 1;
    ok = decide_kill(123456, L"chrome.exe", user, reason, 80);
    if (!ok) return 1;
    ok = decide_kill(200, L"svchost.exe", user, reason, 80);
    if (ok) return 1;
    check_say(L"processes checks passed");
    return 0;
}
