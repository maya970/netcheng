#include "nc.h"

#include <iphlpapi.h>
#include <stdlib.h>
#include <string.h>

static const wchar_t *k_locked[] = {
    L"RpcSs", L"RpcEptMapper", L"DcomLaunch", L"SamSs", L"LSM", L"EventLog",
    L"PlugPlay", L"Power", L"Schedule", L"Winmgmt", L"CryptSvc", L"BFE",
    L"mpssvc", L"WinDefend", L"SecurityHealthService", L"wscsvc", L"Dhcp",
    L"Dnscache", L"nsi", L"NlaSvc", L"netprofm", L"Wcmsvc", L"gpsvc",
    L"ProfSvc", L"UserManager", L"BrokerInfrastructure", L"CoreMessagingRegistrar",
    L"SystemEventsBroker", L"TextInputManagementService", L"Audiosrv",
    L"AudioEndpointBuilder", L"EventSystem", L"LanmanWorkstation", L"KeyIso",
    L"VaultSvc", L"Netlogon", L"PolicyAgent", L"Appinfo", L"WinHttpAutoProxySvc",
    L"FontCache", L"Themes", L"Spooler", L"LanmanServer", L"lmhosts", L"DPS",
    L"WdiServiceHost", L"WdiSystemHost", L"PcaSvc", L"SysMain", L"WSearch",
    L"SENS", L"ShellHWDetection", L"SSDPSRV", L"upnphost", L"FDResPub",
    L"fdPHost", L"TrkWks", L"W32Time", L"WlanSvc", L"WwanSvc", L"NcbService",
    L"Netman", L"TermService", L"SessionEnv", L"UmRdpService", L"wuauserv",
    L"UsoSvc", L"BITS", L"TrustedInstaller", L"msiserver", L"WinDefend",
    L"WdNisSvc", L"Sense", L"DiagTrack", L"DusmSvc", L"CoreMessagingRegistrar",
    L"camsvc", L"CDPSvc", L"CDPUserSvc", L"StateRepository", L"StorSvc",
    L"SystemEventsBroker", L"TimeBrokerSvc", L"UserManager", L"ProfSvc",
    L"Power", L"PcaSvc", L"PlugPlay", L"nsi", L"Dhcp", L"Dnscache",
    L"BFE", L"mpssvc", L"EventLog", L"Schedule", L"SamSs", L"LSM",
    NULL
};

int svc_name_locked(const wchar_t *name) {
    int i;
    if (!name || !name[0]) return 1;
    for (i = 0; k_locked[i]; i++) {
        if (nc_eq_i(name, k_locked[i])) return 1;
        if (wcschr(k_locked[i], L'_') == NULL) {
            size_t n = wcslen(k_locked[i]);
            if (_wcsnicmp(name, k_locked[i], n) == 0 && name[n] == L'_') return 1;
        }
    }
    return 0;
}

static void ipv4_text(DWORD addr, wchar_t *dst, size_t cap, int *loop, int *any) {
    unsigned char *b = (unsigned char *)&addr;
    nc_fmt(dst, cap, L"%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
    *loop = (b[0] == 127) ? 1 : 0;
    *any = (addr == 0) ? 1 : 0;
}

static void ipv6_text(const UCHAR *addr, wchar_t *dst, size_t cap, int *loop, int *any) {
    wchar_t tmp[64];
    int i, zeros = 1, mapped = 1;
    *loop = 0;
    *any = 1;
    for (i = 0; i < 16; i++) if (addr[i]) { *any = 0; zeros = 0; }
    if (addr[15] == 1 && zeros == 0) {
        int only = 1;
        for (i = 0; i < 15; i++) if (addr[i]) only = 0;
        if (only) *loop = 1;
    }
    for (i = 0; i < 10; i++) if (addr[i]) mapped = 0;
    if (mapped && addr[10] == 0xff && addr[11] == 0xff) {
        nc_fmt(dst, cap, L"%u.%u.%u.%u", addr[12], addr[13], addr[14], addr[15]);
        *loop = addr[12] == 127;
        return;
    }
    if (InetNtopW(AF_INET6, (void *)addr, tmp, 64)) nc_copy(dst, cap, tmp);
    else nc_copy(dst, cap, L"::");
}

static int push_port(PortRow *dst, int *n, int cap, int tcp, const wchar_t *local, DWORD port, DWORD pid, int loop, int any) {
    PortRow *row;
    if (*n >= cap) return 0;
    row = &dst[*n];
    memset(row, 0, sizeof *row);
    row->tcp = tcp;
    nc_copy(row->local, 64, local);
    row->port = port;
    row->pid = pid;
    row->loopback = loop;
    row->any_addr = any;
    (*n)++;
    return 1;
}

static int take_tcp(PortRow *dst, int *n, int cap, ULONG family) {
    DWORD size = 0;
    DWORD code;
    int tries = 0;
    BYTE *buf = NULL;
    code = GetExtendedTcpTable(NULL, &size, FALSE, family, TCP_TABLE_OWNER_PID_LISTENER, 0);
    while (tries++ < 4) {
        free(buf);
        if (size < 64) size = 64;
        buf = (BYTE *)malloc(size);
        if (!buf) return 0;
        code = GetExtendedTcpTable(buf, &size, FALSE, family, TCP_TABLE_OWNER_PID_LISTENER, 0);
        if (code == NO_ERROR) break;
        if (code != ERROR_INSUFFICIENT_BUFFER) {
            free(buf);
            return 0;
        }
    }
    if (code != NO_ERROR) {
        free(buf);
        return 0;
    }
    if (family == AF_INET) {
        MIB_TCPTABLE_OWNER_PID *tab = (MIB_TCPTABLE_OWNER_PID *)buf;
        DWORD i;
        for (i = 0; i < tab->dwNumEntries; i++) {
            wchar_t addr[64];
            int loop = 0, any = 0;
            MIB_TCPROW_OWNER_PID *row = &tab->table[i];
            ipv4_text(row->dwLocalAddr, addr, 64, &loop, &any);
            push_port(dst, n, cap, 1, addr, ntohs((u_short)row->dwLocalPort), row->dwOwningPid, loop, any);
        }
    } else {
        MIB_TCP6TABLE_OWNER_PID *tab = (MIB_TCP6TABLE_OWNER_PID *)buf;
        DWORD i;
        for (i = 0; i < tab->dwNumEntries; i++) {
            wchar_t addr[64];
            int loop = 0, any = 0;
            MIB_TCP6ROW_OWNER_PID *row = &tab->table[i];
            ipv6_text(row->ucLocalAddr, addr, 64, &loop, &any);
            push_port(dst, n, cap, 1, addr, ntohs((u_short)row->dwLocalPort), row->dwOwningPid, loop, any);
        }
    }
    free(buf);
    return 1;
}

static int take_udp(PortRow *dst, int *n, int cap, ULONG family) {
    DWORD size = 0, code;
    int tries = 0;
    BYTE *buf = NULL;
    code = GetExtendedUdpTable(NULL, &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
    while (tries++ < 4) {
        free(buf);
        if (size < 64) size = 64;
        buf = (BYTE *)malloc(size);
        if (!buf) return 0;
        code = GetExtendedUdpTable(buf, &size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
        if (code == NO_ERROR) break;
        if (code != ERROR_INSUFFICIENT_BUFFER) {
            free(buf);
            return 0;
        }
    }
    if (code != NO_ERROR) {
        free(buf);
        return 0;
    }
    if (family == AF_INET) {
        MIB_UDPTABLE_OWNER_PID *tab = (MIB_UDPTABLE_OWNER_PID *)buf;
        DWORD i;
        for (i = 0; i < tab->dwNumEntries; i++) {
            wchar_t addr[64];
            int loop = 0, any = 0;
            MIB_UDPROW_OWNER_PID *row = &tab->table[i];
            DWORD port = ntohs((u_short)row->dwLocalPort);
            if (port == 0) continue;
            ipv4_text(row->dwLocalAddr, addr, 64, &loop, &any);
            push_port(dst, n, cap, 0, addr, port, row->dwOwningPid, loop, any);
        }
    } else {
        MIB_UDP6TABLE_OWNER_PID *tab = (MIB_UDP6TABLE_OWNER_PID *)buf;
        DWORD i;
        for (i = 0; i < tab->dwNumEntries; i++) {
            wchar_t addr[64];
            int loop = 0, any = 0;
            MIB_UDP6ROW_OWNER_PID *row = &tab->table[i];
            DWORD port = ntohs((u_short)row->dwLocalPort);
            if (port == 0) continue;
            ipv6_text(row->ucLocalAddr, addr, 64, &loop, &any);
            push_port(dst, n, cap, 0, addr, port, row->dwOwningPid, loop, any);
        }
    }
    free(buf);
    return 1;
}

int port_enum(PortRow *dst, int cap) {
    int n = 0;
    take_tcp(dst, &n, cap, AF_INET);
    take_tcp(dst, &n, cap, AF_INET6);
    take_udp(dst, &n, cap, AF_INET);
    take_udp(dst, &n, cap, AF_INET6);
    return n;
}

static void state_text(DWORD state, wchar_t *dst, size_t cap) {
    switch (state) {
    case SERVICE_RUNNING: nc_copy(dst, cap, L"正在运行"); break;
    case SERVICE_STOPPED: nc_copy(dst, cap, L"已停止"); break;
    case SERVICE_START_PENDING: nc_copy(dst, cap, L"正在启动"); break;
    case SERVICE_STOP_PENDING: nc_copy(dst, cap, L"正在停止"); break;
    case SERVICE_PAUSED: nc_copy(dst, cap, L"已暂停"); break;
    case SERVICE_PAUSE_PENDING: nc_copy(dst, cap, L"正在暂停"); break;
    case SERVICE_CONTINUE_PENDING: nc_copy(dst, cap, L"正在继续"); break;
    default: nc_copy(dst, cap, L"未知"); break;
    }
}

static void start_text(DWORD type, wchar_t *dst, size_t cap) {
    switch (type) {
    case SERVICE_AUTO_START: nc_copy(dst, cap, L"自动"); break;
    case SERVICE_DEMAND_START: nc_copy(dst, cap, L"手动"); break;
    case SERVICE_DISABLED: nc_copy(dst, cap, L"禁用"); break;
    case SERVICE_BOOT_START: nc_copy(dst, cap, L"引导"); break;
    case SERVICE_SYSTEM_START: nc_copy(dst, cap, L"系统"); break;
    default: nc_copy(dst, cap, L"未知"); break;
    }
}

static void fill_stop_policy(SvcRow *row, DWORD controls) {
    if (svc_name_locked(row->name)) {
        row->can_stop = 0;
        nc_copy(row->reason, 80, L"系统关键服务，已锁定");
        return;
    }
    if (row->state != SERVICE_RUNNING && row->state != SERVICE_PAUSED) {
        row->can_stop = 0;
        nc_copy(row->reason, 80, L"服务没有在运行");
        return;
    }
    if ((controls & SERVICE_ACCEPT_STOP) == 0) {
        row->can_stop = 0;
        nc_copy(row->reason, 80, L"这个服务不接受停止");
        return;
    }
    row->can_stop = 1;
    row->reason[0] = 0;
}

int service_enum(SvcRow *dst, int cap, int *ok) {
    SC_HANDLE scm;
    DWORD need = 0, count = 0, code, i;
    BYTE *buf = NULL;
    int n = 0;
    ENUM_SERVICE_STATUS_PROCESSW *arr;
    if (ok) *ok = 0;
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ENUMERATE_SERVICE);
    if (!scm) return 0;
    code = EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                                  NULL, 0, &need, &count, NULL, NULL);
    if (code == 0 && GetLastError() != ERROR_MORE_DATA) {
        CloseServiceHandle(scm);
        return 0;
    }
    buf = (BYTE *)malloc(need ? need : 1);
    if (!buf) {
        CloseServiceHandle(scm);
        return 0;
    }
    if (!EnumServicesStatusExW(scm, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL,
                               buf, need, &need, &count, NULL, NULL)) {
        free(buf);
        CloseServiceHandle(scm);
        return 0;
    }
    arr = (ENUM_SERVICE_STATUS_PROCESSW *)buf;
    for (i = 0; i < count && n < cap; i++) {
        SvcRow *row = &dst[n];
        SC_HANDLE svc;
        DWORD cfg_need = 0;
        BYTE *cfgbuf;
        memset(row, 0, sizeof *row);
        nc_copy(row->name, 64, arr[i].lpServiceName);
        nc_copy(row->display, 128, arr[i].lpDisplayName);
        row->state = arr[i].ServiceStatusProcess.dwCurrentState;
        row->pid = arr[i].ServiceStatusProcess.dwProcessId;
        state_text(row->state, row->state_text, 16);
        nc_copy(row->start_type, 16, L"未知");
        svc = OpenServiceW(scm, row->name, SERVICE_QUERY_CONFIG);
        if (svc) {
            QueryServiceConfigW(svc, NULL, 0, &cfg_need);
            cfgbuf = cfg_need ? (BYTE *)malloc(cfg_need) : NULL;
            if (cfgbuf && QueryServiceConfigW(svc, (QUERY_SERVICE_CONFIGW *)cfgbuf, cfg_need, &cfg_need)) {
                start_text(((QUERY_SERVICE_CONFIGW *)cfgbuf)->dwStartType, row->start_type, 16);
            }
            free(cfgbuf);
            CloseServiceHandle(svc);
        }
        fill_stop_policy(row, arr[i].ServiceStatusProcess.dwControlsAccepted);
        n++;
    }
    free(buf);
    CloseServiceHandle(scm);
    if (ok) *ok = 1;
    return n;
}

int svc_stop(const wchar_t *name, wchar_t *err, size_t cap) {
    SC_HANDLE scm, svc;
    SERVICE_STATUS st;
    if (svc_name_locked(name)) {
        nc_copy(err, cap, L"系统关键服务，已锁定");
        return 0;
    }
    scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!scm) {
        nc_copy(err, cap, L"无法打开服务管理器，请用管理员身份启动");
        return 0;
    }
    svc = OpenServiceW(scm, name, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        DWORD e = GetLastError();
        CloseServiceHandle(scm);
        if (e == ERROR_ACCESS_DENIED) nc_copy(err, cap, L"没有足够权限，请用管理员身份启动后再停止");
        else nc_copy(err, cap, L"打不开这个服务");
        return 0;
    }
    if (!QueryServiceStatus(svc, &st)) {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        nc_copy(err, cap, L"读不到服务状态");
        return 0;
    }
    if (st.dwCurrentState != SERVICE_RUNNING && st.dwCurrentState != SERVICE_PAUSED) {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        nc_copy(err, cap, L"服务没有在运行");
        return 0;
    }
    if ((st.dwControlsAccepted & SERVICE_ACCEPT_STOP) == 0) {
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        nc_copy(err, cap, L"这个服务不接受停止");
        return 0;
    }
    if (!ControlService(svc, SERVICE_CONTROL_STOP, &st)) {
        DWORD e = GetLastError();
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        if (e == ERROR_ACCESS_DENIED) nc_copy(err, cap, L"没有足够权限，请用管理员身份启动后再停止");
        else nc_copy(err, cap, L"停止服务失败");
        return 0;
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    if (err && cap) err[0] = 0;
    return 1;
}

int svc_self_check(void) {
    HANDLE h;
    DWORD n = 0;
    if (!svc_name_locked(L"RpcSs") || !svc_name_locked(L"CDPUserSvc_12345") || svc_name_locked(L"NetChengDemo")) {
        h = GetStdHandle(STD_OUTPUT_HANDLE);
        if (h && h != INVALID_HANDLE_VALUE) WriteConsoleW(h, L"services check failed\r\n", 22, &n, NULL);
        return 1;
    }
    h = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h && h != INVALID_HANDLE_VALUE) WriteConsoleW(h, L"services checks passed\r\n", 24, &n, NULL);
    return 0;
}
