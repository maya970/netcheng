#include "nc.h"

#include <wintrust.h>
#include <softpub.h>
#include <shlobj.h>
#include <objbase.h>

static const GUID k_verify = {0x00AAC56B, 0xCD44, 0x11d0, {0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE}};

static const wchar_t *k_core[] = {
    L"svchost.exe", L"csrss.exe", L"lsass.exe", L"lsaiso.exe", L"explorer.exe",
    L"winlogon.exe", L"services.exe", L"smss.exe", L"wininit.exe", L"dwm.exe",
    L"spoolsv.exe", L"taskhostw.exe", L"sihost.exe", L"system", L"registry",
    L"idle", L"system idle process", L"secure system", L"memory compression",
    NULL
};

static const DWORD k_backdoor[] = {4444, 5555, 6666, 6667, 1337, 31337, 12345, 27374, 0};

static wchar_t g_temp[NC_PATH];
static wchar_t g_wintemp[NC_PATH];
static wchar_t g_public[NC_PATH];
static wchar_t g_startup[NC_PATH];
static wchar_t g_common_startup[NC_PATH];
static wchar_t g_downloads[NC_PATH];
static wchar_t g_windir[NC_PATH];
static wchar_t g_sys32[NC_PATH];
static wchar_t g_syswow[NC_PATH];
static wchar_t g_pf[NC_PATH];
static wchar_t g_pf86[NC_PATH];
static int g_roots_ready;

static wchar_t g_sig_path[96][NC_PATH];
static int g_sig_bad[96];
static int g_nsig;

static int core_name(const wchar_t *name) {
    wchar_t low[64];
    int i;
    nc_copy(low, 64, name ? name : L"");
    CharLowerBuffW(low, (DWORD)wcslen(low));
    for (i = 0; k_core[i]; i++) if (wcscmp(low, k_core[i]) == 0) return 1;
    return 0;
}

static int under_root(const wchar_t *norm, const wchar_t *root) {
    if (!root || !root[0] || !norm || !norm[0]) return 0;
    if (wcscmp(norm, root) == 0) return 1;
    return nc_is_under(norm, root);
}

static void risk_roots(void) {
    wchar_t buf[NC_PATH];
    PWSTR known = NULL;
    if (g_roots_ready) return;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (GetTempPathW(NC_PATH, buf)) nc_norm(g_temp, NC_PATH, buf);
    if (GetWindowsDirectoryW(buf, NC_PATH)) nc_norm(g_windir, NC_PATH, buf);
    if (g_windir[0]) {
        wchar_t joined[NC_PATH];
        nc_join(joined, NC_PATH, g_windir, L"Temp");
        nc_norm(g_wintemp, NC_PATH, joined);
        nc_join(joined, NC_PATH, g_windir, L"System32");
        nc_norm(g_sys32, NC_PATH, joined);
        nc_join(joined, NC_PATH, g_windir, L"SysWOW64");
        nc_norm(g_syswow, NC_PATH, joined);
    }
    if (GetEnvironmentVariableW(L"PUBLIC", buf, NC_PATH)) nc_norm(g_public, NC_PATH, buf);
    if (GetEnvironmentVariableW(L"APPDATA", buf, NC_PATH)) {
        wchar_t joined[NC_PATH];
        nc_join(joined, NC_PATH, buf, L"Microsoft\\Windows\\Start Menu\\Programs\\Startup");
        nc_norm(g_startup, NC_PATH, joined);
    }
    if (GetEnvironmentVariableW(L"ProgramData", buf, NC_PATH)) {
        wchar_t joined[NC_PATH];
        nc_join(joined, NC_PATH, buf, L"Microsoft\\Windows\\Start Menu\\Programs\\StartUp");
        nc_norm(g_common_startup, NC_PATH, joined);
    }
    if (SUCCEEDED(SHGetKnownFolderPath(&FOLDERID_Downloads, 0, NULL, &known)) && known) {
        nc_norm(g_downloads, NC_PATH, known);
        CoTaskMemFree(known);
    } else if (GetEnvironmentVariableW(L"USERPROFILE", buf, NC_PATH)) {
        wchar_t joined[NC_PATH];
        nc_join(joined, NC_PATH, buf, L"Downloads");
        nc_norm(g_downloads, NC_PATH, joined);
    }
    if (GetEnvironmentVariableW(L"ProgramFiles", buf, NC_PATH)) nc_norm(g_pf, NC_PATH, buf);
    if (GetEnvironmentVariableW(L"ProgramFiles(x86)", buf, NC_PATH)) nc_norm(g_pf86, NC_PATH, buf);
    if (!g_pf[0] && GetEnvironmentVariableW(L"ProgramW6432", buf, NC_PATH)) nc_norm(g_pf, NC_PATH, buf);
    g_roots_ready = 1;
}

static int legit_system_path(const wchar_t *name, const wchar_t *exe) {
    wchar_t norm[NC_PATH];
    wchar_t *slash;
    risk_roots();
    nc_norm(norm, NC_PATH, exe ? exe : L"");
    if (!norm[0]) return 0;
    if (nc_eq_i(name, L"explorer.exe")) {
        slash = wcsrchr(norm, L'\\');
        if (!slash) return 0;
        *slash = 0;
        return g_windir[0] && wcscmp(norm, g_windir) == 0;
    }
    return under_root(norm, g_sys32) || under_root(norm, g_syswow);
}

static int protected_place(const wchar_t *norm) {
    if (under_root(norm, g_windir)) return 1;
    if (under_root(norm, g_pf)) return 1;
    if (under_root(norm, g_pf86)) return 1;
    return 0;
}

static int place_rank(const wchar_t *norm) {
    if (under_root(norm, g_temp) || under_root(norm, g_wintemp) ||
        under_root(norm, g_public) || under_root(norm, g_startup) ||
        under_root(norm, g_common_startup)) return 2;
    if (under_root(norm, g_downloads)) return 1;
    return 0;
}

static int verify_trusted(const wchar_t *path) {
    WINTRUST_FILE_INFO file;
    WINTRUST_DATA data;
    LONG status;
    GUID action = k_verify;
    memset(&file, 0, sizeof file);
    memset(&data, 0, sizeof data);
    file.cbStruct = sizeof file;
    file.pcwszFilePath = path;
    data.cbStruct = sizeof data;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwUnionChoice = WTD_CHOICE_FILE;
    data.pFile = &file;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    status = WinVerifyTrust(NULL, &action, &data);
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(NULL, &action, &data);
    return status == ERROR_SUCCESS;
}

static int file_untrusted(const wchar_t *exe) {
    wchar_t norm[NC_PATH];
    int i, bad;
    nc_norm(norm, NC_PATH, exe ? exe : L"");
    if (!norm[0] || !nc_is_file(exe)) return 1;
    for (i = 0; i < g_nsig; i++) if (wcscmp(g_sig_path[i], norm) == 0) return g_sig_bad[i];
    bad = !verify_trusted(exe);
    if (g_nsig < 96) {
        nc_copy(g_sig_path[g_nsig], NC_PATH, norm);
        g_sig_bad[g_nsig] = bad;
        g_nsig++;
    }
    return bad;
}

static int system_proc(const ProcRow *row) {
    if (!row) return 0;
    if (row->pid == 0 || row->pid == 4) return 1;
    if (row->category == 2) return 1;
    if (core_name(row->name)) return 1;
    return 0;
}

static void set_risk(int *risk, wchar_t *why, size_t cap, int level, const wchar_t *text) {
    *risk = level;
    if (level == NC_RISK_OK) {
        if (why && cap) why[0] = 0;
        return;
    }
    nc_copy(why, cap, text ? text : L"");
}

static void score_proc(ProcRow *row) {
    wchar_t norm[NC_PATH];
    int place;
    risk_roots();
    nc_norm(norm, NC_PATH, row->exe);
    if (row->exe[0] && core_name(row->name) && !legit_system_path(row->name, row->exe)) {
        set_risk(&row->risk, row->risk_why, 96, NC_RISK_SUS, L"系统进程名，路径不在系统目录");
        return;
    }
    place = norm[0] ? place_rank(norm) : 0;
    if (place && file_untrusted(row->exe)) {
        if (place == 1) set_risk(&row->risk, row->risk_why, 96, NC_RISK_NOTE, L"从下载目录运行，且没有可信签名");
        else set_risk(&row->risk, row->risk_why, 96, NC_RISK_SUS, L"从临时目录、公用目录或启动目录运行，且没有可信签名");
        return;
    }
    if (norm[0] && protected_place(norm)) {
        set_risk(&row->risk, row->risk_why, 96, NC_RISK_OK, NULL);
        return;
    }
    if (!row->exe[0]) {
        if (system_proc(row) || core_name(row->name)) set_risk(&row->risk, row->risk_why, 96, NC_RISK_OK, NULL);
        else set_risk(&row->risk, row->risk_why, 96, NC_RISK_NOTE, L"读不到程序路径");
        return;
    }
    set_risk(&row->risk, row->risk_why, 96, NC_RISK_OK, NULL);
}

static int backdoor_port(DWORD port) {
    int i;
    for (i = 0; k_backdoor[i]; i++) if (k_backdoor[i] == port) return 1;
    return 0;
}

static int quiet_system_port(const PortRow *port, const ProcRow *owner) {
    if (port->port != 135 && port->port != 139 && port->port != 445 && port->port != 3389) return 0;
    if (port->pid == 0 || port->pid == 4) return 1;
    if (owner && system_proc(owner)) return 1;
    if (core_name(port->name)) return 1;
    return 0;
}

static const ProcRow *find_owner(const ProcRow *procs, int nproc, DWORD pid) {
    int i;
    for (i = 0; i < nproc; i++) if (procs[i].pid == pid) return &procs[i];
    return NULL;
}

static void score_port(PortRow *port, const ProcRow *owner) {
    int sus = 0;
    const wchar_t *why = NULL;
    int sys;
    if (quiet_system_port(port, owner)) {
        set_risk(&port->risk, port->risk_why, 96, NC_RISK_OK, NULL);
        return;
    }
    sys = owner ? system_proc(owner) : (port->pid == 0 || port->pid == 4 || core_name(port->name));
    if (owner && owner->risk >= NC_RISK_SUS) {
        sus = 1;
        why = L"所属进程可疑";
    }
    if (port->tcp && port->any_addr && !port->loopback && !sys && (!owner || !owner->window[0])) {
        sus = 1;
        why = L"对所有地址监听，且没有窗口";
    }
    if (!owner && !sus && port->tcp && port->any_addr && !port->loopback && !sys) {
        set_risk(&port->risk, port->risk_why, 96, NC_RISK_NOTE, L"无法确认所属程序，且对所有地址监听");
        return;
    }
    if (sus && backdoor_port(port->port)) why = L"常见远控端口";
    if (sus) set_risk(&port->risk, port->risk_why, 96, NC_RISK_SUS, why);
    else set_risk(&port->risk, port->risk_why, 96, NC_RISK_OK, NULL);
}

void risk_apply(ProcRow *procs, int nproc, PortRow *ports, int nport) {
    int i, j;
    if (!procs || nproc < 0) nproc = 0;
    if (!ports || nport < 0) nport = 0;
    for (i = 0; i < nproc; i++) score_proc(&procs[i]);
    for (i = 0; i < nproc; i++) {
        if (procs[i].risk >= NC_RISK_SUS) continue;
        if (system_proc(&procs[i])) continue;
        if (procs[i].window[0]) continue;
        for (j = 0; j < nport; j++) {
            if (ports[j].pid != procs[i].pid) continue;
            if (!ports[j].tcp || !ports[j].any_addr || ports[j].loopback) continue;
            set_risk(&procs[i].risk, procs[i].risk_why, 96, NC_RISK_SUS, L"对所有地址监听，且没有窗口");
            break;
        }
    }
    for (i = 0; i < nport; i++) score_port(&ports[i], find_owner(procs, nproc, ports[i].pid));
}

const wchar_t *risk_label(int risk) {
    if (risk >= NC_RISK_SUS) return L"可疑";
    if (risk == NC_RISK_NOTE) return L"注意";
    return L"正常";
}

static void check_say(const wchar_t *text) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    if (out && out != INVALID_HANDLE_VALUE) {
        WriteConsoleW(out, text, (DWORD)wcslen(text), &n, NULL);
        WriteConsoleW(out, L"\r\n", 2, &n, NULL);
    }
}

int risk_self_check(void) {
    ProcRow procs[2];
    PortRow ports[2];
    wchar_t windir[NC_PATH];
    wchar_t real_svchost[NC_PATH];
    memset(procs, 0, sizeof procs);
    memset(ports, 0, sizeof ports);
    GetWindowsDirectoryW(windir, NC_PATH);
    nc_join(real_svchost, NC_PATH, windir, L"System32\\svchost.exe");
    procs[0].pid = 4;
    procs[0].category = 2;
    nc_copy(procs[0].name, 48, L"System");
    nc_copy(procs[0].exe, 300, real_svchost);
    ports[0].tcp = 1;
    ports[0].port = 445;
    ports[0].pid = 4;
    ports[0].any_addr = 1;
    nc_copy(ports[0].name, 48, L"System");
    procs[1].pid = 4321;
    procs[1].category = 0;
    nc_copy(procs[1].name, 48, L"svchost.exe");
    nc_copy(procs[1].exe, 300, L"C:\\Users\\Public\\svchost.exe");
    ports[1].tcp = 1;
    ports[1].port = 4444;
    ports[1].pid = 4321;
    ports[1].any_addr = 1;
    nc_copy(ports[1].name, 48, L"svchost.exe");
    risk_apply(procs, 2, ports, 2);
    if (procs[0].risk != NC_RISK_OK || ports[0].risk != NC_RISK_OK) {
        check_say(L"risk check failed: system port");
        return 1;
    }
    if (procs[1].risk < NC_RISK_SUS || ports[1].risk < NC_RISK_SUS) {
        check_say(L"risk check failed: fake svchost");
        return 1;
    }
    check_say(L"risk checks passed");
    return 0;
}
