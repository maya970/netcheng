#include "nc.h"

#include <commctrl.h>
#include <shlobj.h>
#include <stdlib.h>
#include <string.h>
#include <uxtheme.h>

#define COL_BG RGB(15, 23, 20)
#define COL_PANEL RGB(22, 36, 30)
#define COL_CARD RGB(30, 48, 40)
#define COL_TEXT RGB(231, 242, 236)
#define COL_MUTED RGB(154, 176, 166)
#define COL_ACCENT RGB(61, 220, 132)
#define COL_WARN RGB(230, 179, 90)
#define COL_DANGER RGB(255, 138, 120)
#define COL_SEL RGB(36, 84, 62)
#define COL_SIDE RGB(8, 42, 32)
#define COL_WHITE RGB(246, 250, 247)

enum {
    ID_TAB_AV = 200, ID_TAB_PROC, ID_TAB_PORT, ID_TAB_CLEAN, ID_TAB_FORCE, ID_SEARCH,
    ID_F_ALL, ID_F_BG, ID_F_WIN, ID_F_SYS, ID_F_RISK, ID_M_PORT, ID_M_SVC,
    ID_PAUSE, ID_KILL, ID_ADMIN, ID_PORT_ACT, ID_SCAN, ID_CLEAN_GO,
    ID_AV_QUICK, ID_AV_FULL, ID_AV_CUSTOM, ID_AV_ACT,
    ID_FORCE_PICK, ID_FORCE_GO,
    ID_LIST_PROC, ID_LIST_PORT, ID_LIST_SVC, ID_LIST_CLEAN, ID_LIST_THREAT, ID_LIST_LOCK
};

enum { PAGE_AV = 0, PAGE_PROC = 1, PAGE_PORT = 2, PAGE_CLEAN = 3, PAGE_FORCE = 4 };

typedef struct Group {
    wchar_t key[48];
    wchar_t friendly[72];
    wchar_t user[48];
    wchar_t exe[300];
    wchar_t window[180];
    wchar_t listen[180];
    DWORD pids[80];
    int npid;
    int extra;
    int total;
    double cpu;
    uint64_t memory;
    int category;
    int killable;
    int risk;
    wchar_t risk_why[96];
    wchar_t reason[80];
} Group;

static HINSTANCE g_inst;
static HWND g_win;
static HWND g_search, g_hint, g_meta, g_detail, g_clean_status;
static HWND g_list_proc, g_list_port, g_list_svc, g_list_clean, g_list_threat, g_list_lock;
static HWND g_btn_pause, g_btn_kill, g_btn_admin, g_btn_act, g_btn_scan, g_btn_clean;
static HWND g_btn_quick, g_btn_full, g_btn_custom, g_btn_av_act, g_btn_pick, g_btn_force;
static HWND g_av_status, g_force_status, g_force_path;
static HFONT g_font, g_title_font;
static HBRUSH g_bg, g_panel, g_card, g_accent, g_side, g_white;
static int g_dpi = 96;
static int g_page = PAGE_AV;
static int g_filter = 4;
static int g_port_mode = 0;
static int g_risk_only = 1;
static int g_force_busy = 0;
static int g_preview_ok = 0;
static ForcePreview g_preview;
static AvThreat g_ui_threats[64];
static int g_nthreats;
static int g_paused = 0;
static int g_sort_col = 4;
static int g_sort_dir = -1;
static wchar_t g_query[80];
static wchar_t g_stat[260];
static ProcRow *g_procs;
static PortRow *g_ports;
static SvcRow *g_svcs;
static int g_nproc, g_nport, g_nsvc;
static Group *g_groups;
static int g_ngroups;
static wchar_t g_checks[256][48];
static int g_nchecks;
static CleanView g_views[160];
static int g_nviews;
static int g_clean_filled;

static int S(int v) { return MulDiv(v, g_dpi, 96); }

static void set_font(HWND hwnd) {
    if (hwnd) SendMessageW(hwnd, WM_SETFONT, (WPARAM)g_font, TRUE);
}

static HWND make_btn(HWND parent, int id, const wchar_t *text) {
    HWND hwnd = CreateWindowExW(0, L"BUTTON", text, WS_CHILD | WS_VISIBLE | BS_OWNERDRAW,
                                0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, NULL);
    set_font(hwnd);
    return hwnd;
}

static HWND make_list(HWND parent, int id, int owner) {
    DWORD style = WS_CHILD | LVS_REPORT | LVS_SHOWSELALWAYS | LVS_SINGLESEL;
    HWND hwnd;
    if (owner) style |= LVS_OWNERDATA;
    hwnd = CreateWindowExW(WS_EX_CLIENTEDGE, WC_LISTVIEWW, L"", style,
                           0, 0, 10, 10, parent, (HMENU)(INT_PTR)id, g_inst, NULL);
    ListView_SetExtendedListViewStyle(hwnd, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_LABELTIP);
    ListView_SetBkColor(hwnd, COL_PANEL);
    ListView_SetTextBkColor(hwnd, COL_PANEL);
    ListView_SetTextColor(hwnd, COL_TEXT);
    SetWindowTheme(hwnd, L"DarkMode_Explorer", NULL);
    set_font(hwnd);
    return hwnd;
}

static void add_col(HWND list, int index, const wchar_t *text, int width) {
    LVCOLUMNW col;
    memset(&col, 0, sizeof col);
    col.mask = LVCF_TEXT | LVCF_WIDTH | LVCF_FMT;
    col.pszText = (LPWSTR)text;
    col.cx = width;
    col.fmt = LVCFMT_LEFT;
    ListView_InsertColumn(list, index, &col);
}

static int checked_key(const wchar_t *key) {
    int i;
    for (i = 0; i < g_nchecks; i++) if (nc_eq_i(g_checks[i], key)) return 1;
    return 0;
}

static void set_key(const wchar_t *key, int on) {
    int i;
    for (i = 0; i < g_nchecks; i++) {
        if (!nc_eq_i(g_checks[i], key)) continue;
        if (!on) {
            memmove(g_checks[i], g_checks[i + 1], (size_t)(g_nchecks - i - 1) * sizeof g_checks[0]);
            g_nchecks--;
        }
        return;
    }
    if (on && g_nchecks < 256) {
        nc_copy(g_checks[g_nchecks], 48, key);
        g_nchecks++;
    }
}

static int group_match(const ProcRow *row) {
    if (g_filter == 1 && row->category != 0) return 0;
    if (g_filter == 2 && row->category != 1) return 0;
    if (g_filter == 3 && row->category != 2) return 0;
    if (g_filter == 4 && row->risk < NC_RISK_SUS) return 0;
    if (!g_query[0]) return 1;
    return nc_contains_i(row->friendly, g_query) || nc_contains_i(row->name, g_query) ||
           nc_contains_i(row->window, g_query) || nc_contains_i(row->listen, g_query) ||
           nc_contains_i(row->user, g_query);
}

static void merge_text(wchar_t *dst, size_t cap, const wchar_t *add) {
    wchar_t buf[200];
    if (!add || !add[0]) return;
    if (!dst[0]) {
        nc_copy(dst, cap, add);
        return;
    }
    if (nc_contains_i(dst, add) || wcslen(dst) > cap / 2) return;
    nc_fmt(buf, 200, L"%s；%s", dst, add);
    nc_copy(dst, cap, buf);
}

static int cmp_group(const void *a, const void *b) {
    const Group *x = (const Group *)a;
    const Group *y = (const Group *)b;
    int c = 0;
    if (g_sort_col == 1) c = x->risk - y->risk;
    else if (g_sort_col == 2) c = x->total - y->total;
    else if (g_sort_col == 3) c = (x->cpu > y->cpu) - (x->cpu < y->cpu);
    else if (g_sort_col == 4) c = (x->memory > y->memory) - (x->memory < y->memory);
    else if (g_sort_col == 5) c = x->category - y->category;
    else c = _wcsicmp(x->friendly, y->friendly);
    if (c == 0) c = _wcsicmp(x->friendly, y->friendly);
    return c * g_sort_dir;
}

static void build_groups(void) {
    int i, j;
    g_ngroups = 0;
    for (i = 0; i < g_nproc; i++) {
        Group *g = NULL;
        ProcRow *row = &g_procs[i];
        if (!group_match(row)) continue;
        for (j = 0; j < g_ngroups; j++) {
            if (nc_eq_i(g_groups[j].key, row->name)) { g = &g_groups[j]; break; }
        }
        if (!g) {
            if (g_ngroups >= NC_MAX_PROC) continue;
            g = &g_groups[g_ngroups++];
            memset(g, 0, sizeof *g);
            nc_copy(g->key, 48, row->name[0] ? row->name : L"?");
            nc_copy(g->friendly, 72, row->friendly);
            nc_copy(g->user, 48, row->user);
            nc_copy(g->exe, 300, row->exe);
            nc_copy(g->reason, 80, row->reason);
            nc_copy(g->risk_why, 96, row->risk_why);
            g->category = row->category;
            g->risk = row->risk;
        }
        g->cpu += row->cpu;
        g->memory += row->memory;
        if (row->window[0]) merge_text(g->window, 180, row->window);
        if (row->listen[0]) merge_text(g->listen, 180, row->listen);
        if (!g->exe[0] && row->exe[0]) nc_copy(g->exe, 300, row->exe);
        if (row->category == 1) g->category = 1;
        else if (g->category != 1 && row->category == 2) g->category = 2;
        g->total++;
        if (row->risk > g->risk) {
            g->risk = row->risk;
            nc_copy(g->risk_why, 96, row->risk_why);
        }
        if (row->can_kill) {
            g->killable++;
            if (g->npid < 80) g->pids[g->npid++] = row->pid;
            else g->extra++;
        } else if (!g->reason[0]) nc_copy(g->reason, 80, row->reason);
        if (!nc_eq_i(g->user, row->user)) nc_copy(g->user, 48, L"多个用户");
    }
    if (g_ngroups > 1) qsort(g_groups, (size_t)g_ngroups, sizeof(Group), cmp_group);
}

static int cmp_port(const void *a, const void *b) {
    const PortRow *x = (const PortRow *)a;
    const PortRow *y = (const PortRow *)b;
    if (x->loopback != y->loopback) return y->loopback - x->loopback;
    if (x->any_addr != y->any_addr) return y->any_addr - x->any_addr;
    if (x->port != y->port) return x->port > y->port ? 1 : -1;
    return _wcsicmp(x->local, y->local);
}

static int port_visible(const PortRow *row) {
    wchar_t port[16];
    if (g_risk_only && row->risk < NC_RISK_SUS) return 0;
    if (!g_query[0]) return 1;
    nc_fmt(port, 16, L"%u", (unsigned)row->port);
    return nc_contains_i(row->local, g_query) || nc_contains_i(port, g_query) ||
           nc_contains_i(row->friendly, g_query) || nc_contains_i(row->name, g_query);
}

static int cmp_svc(const void *a, const void *b) {
    const SvcRow *x = (const SvcRow *)a;
    const SvcRow *y = (const SvcRow *)b;
    int xr = x->state == SERVICE_RUNNING;
    int yr = y->state == SERVICE_RUNNING;
    if (xr != yr) return yr - xr;
    return _wcsicmp(x->display, y->display);
}

static int svc_visible(const SvcRow *row) {
    if (!g_query[0]) return 1;
    return nc_contains_i(row->display, g_query) || nc_contains_i(row->name, g_query) ||
           nc_contains_i(row->state_text, g_query);
}

static void show_detail_group(int index) {
    wchar_t text[700];
    wchar_t pids[240];
    wchar_t mem[32];
    Group *g;
    int i, n = 0;
    if (index < 0 || index >= g_ngroups) {
        SetWindowTextW(g_detail, L"选中一行可以查看路径和进程号。系统关键进程和服务不能结束。");
        return;
    }
    g = &g_groups[index];
    pids[0] = 0;
    for (i = 0; i < g->npid && i < 8; i++) {
        wchar_t one[16];
        nc_fmt(one, 16, i ? L", %u" : L"%u", (unsigned)g->pids[i]);
        n += (int)wcslen(one);
        if (n < 220) wcscat_s(pids, 240, one);
    }
    if (g->npid > 8 || g->extra) wcscat_s(pids, 240, L"…");
    nc_human_size(g->memory, mem, 32);
    if (g->killable) {
        nc_fmt(text, 700, L"%s    %s    内存 %s    可结束 %d 个进程    PID %s    %s",
               g->exe[0] ? g->exe : g->friendly, g->risk_why[0] ? g->risk_why : risk_label(g->risk),
               mem, g->killable, pids[0] ? pids : L"-", g->listen[0] ? g->listen : g->window);
    } else {
        nc_fmt(text, 700, L"%s    %s    PID %s",
               g->exe[0] ? g->exe : g->friendly, g->reason[0] ? g->reason : L"已锁定", pids[0] ? pids : L"-");
    }
    SetWindowTextW(g_detail, text);
}

static const wchar_t *cat_text(int category) {
    if (category == 1) return L"正在使用";
    if (category == 2) return L"系统服务";
    return L"后台";
}

static void refresh_lists(void) {
    LiveInfo info;
    int shown_ports = 0, shown_svcs = 0, i;
    wchar_t cpu[160], mem[32], used[32];
    if (!live_copy(&info, g_procs, NC_MAX_PROC, g_ports, NC_MAX_PORT, g_svcs, NC_MAX_SVC)) {
        nc_copy(g_stat, 260, L"正在读取…");
        return;
    }
    g_nproc = info.nproc;
    g_nport = info.nport;
    g_nsvc = info.nsvc;
    nc_human_size(info.mem_used, used, 32);
    nc_human_size(info.mem_total, mem, 32);
    nc_fmt(g_stat, 260, L"CPU %.0f%%    内存 %s / %s    %s",
           info.cpu, used, mem, info.admin ? L"管理员" : L"标准用户");
    build_groups();
    ListView_SetItemCountEx(g_list_proc, g_ngroups, LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
    InvalidateRect(g_list_proc, NULL, FALSE);
    if (g_nport > 1) qsort(g_ports, (size_t)g_nport, sizeof(PortRow), cmp_port);
    if (g_nsvc > 1) qsort(g_svcs, (size_t)g_nsvc, sizeof(SvcRow), cmp_svc);
    for (i = 0; i < g_nport; i++) if (port_visible(&g_ports[i])) shown_ports++;
    for (i = 0; i < g_nsvc; i++) if (svc_visible(&g_svcs[i])) shown_svcs++;
    ListView_SetItemCountEx(g_list_port, shown_ports, LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
    ListView_SetItemCountEx(g_list_svc, shown_svcs, LVSICF_NOSCROLL | LVSICF_NOINVALIDATEALL);
    InvalidateRect(g_list_port, NULL, FALSE);
    InvalidateRect(g_list_svc, NULL, FALSE);
    if (g_page == PAGE_PORT) {
        if (g_port_mode) nc_fmt(cpu, 160, L"Windows 服务 %d 项。任务管理器里的 svchost 被拆成单独的服务。", shown_svcs);
        else if (g_risk_only) nc_fmt(cpu, 160, L"可疑端口 %d 个。本机回环上的正常服务不会因此被标出。", shown_ports);
        else nc_fmt(cpu, 160, L"正在监听 %d 个端口。", shown_ports);
        SetWindowTextW(g_meta, cpu);
    } else if (g_page == PAGE_PROC) {
        nc_fmt(cpu, 160, L"显示 %d 个程序。可疑项只做标记，不会自动结束。", g_ngroups);
        SetWindowTextW(g_meta, cpu);
    }
    {
        RECT head;
        GetClientRect(g_win, &head);
        head.left = S(176);
        head.bottom = S(52);
        InvalidateRect(g_win, &head, FALSE);
    }
}

static int visible_port_index(int visible) {
    int i, seen = 0;
    for (i = 0; i < g_nport; i++) {
        if (!port_visible(&g_ports[i])) continue;
        if (seen == visible) return i;
        seen++;
    }
    return -1;
}

static int visible_svc_index(int visible) {
    int i, seen = 0;
    for (i = 0; i < g_nsvc; i++) {
        if (!svc_visible(&g_svcs[i])) continue;
        if (seen == visible) return i;
        seen++;
    }
    return -1;
}

static void fill_proc_text(NMLVDISPINFOW *di) {
    Group *g;
    wchar_t num[64];
    int item = di->item.iItem;
    int sub = di->item.iSubItem;
    if (item < 0 || item >= g_ngroups) return;
    g = &g_groups[item];
    if (di->item.mask & LVIF_STATE) {
        di->item.stateMask = LVIS_STATEIMAGEMASK;
        di->item.state = INDEXTOSTATEIMAGEMASK(checked_key(g->key) ? 2 : 1);
    }
    if (!(di->item.mask & LVIF_TEXT) || !di->item.pszText) return;
    switch (sub) {
    case 0: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, g->friendly); break;
    case 1: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, risk_label(g->risk)); break;
    case 2:
        nc_fmt(num, 64, L"%d", g->total);
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    case 3:
        nc_fmt(num, 64, L"%.1f%%", g->cpu);
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    case 4:
        nc_human_size(g->memory, num, 64);
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    case 5: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, cat_text(g->category)); break;
    case 6: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, g->user); break;
    case 7:
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, g->listen[0] ? g->listen : g->window);
        break;
    default:
        if (g->killable) nc_fmt(num, 64, L"可结束 %d", g->killable);
        else nc_copy(num, 64, g->reason[0] ? L"已锁定" : L"不可结束");
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    }
}

static void fill_port_text(NMLVDISPINFOW *di) {
    int real = visible_port_index(di->item.iItem);
    PortRow *row;
    wchar_t num[64];
    if (real < 0) return;
    row = &g_ports[real];
    if (!(di->item.mask & LVIF_TEXT) || !di->item.pszText) return;
    switch (di->item.iSubItem) {
    case 0: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->tcp ? L"TCP" : L"UDP"); break;
    case 1: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->local); break;
    case 2:
        nc_fmt(num, 64, L"%u", (unsigned)row->port);
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    case 3: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->friendly); break;
    case 4:
        nc_fmt(num, 64, L"%u", (unsigned)row->pid);
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    case 5: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, risk_label(row->risk)); break;
    default:
        if (row->risk >= NC_RISK_NOTE && row->risk_why[0]) nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->risk_why);
        else nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->can_kill ? L"可结束" : row->reason);
        break;
    }
}

static void fill_svc_text(NMLVDISPINFOW *di) {
    int real = visible_svc_index(di->item.iItem);
    SvcRow *row;
    wchar_t num[64];
    if (real < 0) return;
    row = &g_svcs[real];
    if (!(di->item.mask & LVIF_TEXT) || !di->item.pszText) return;
    switch (di->item.iSubItem) {
    case 0: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->display); break;
    case 1: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->name); break;
    case 2: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->state_text); break;
    case 3: nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->start_type); break;
    case 4:
        if (row->pid) nc_fmt(num, 64, L"%u", (unsigned)row->pid);
        else nc_copy(num, 64, L"-");
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, num);
        break;
    default:
        nc_copy(di->item.pszText, (size_t)di->item.cchTextMax, row->can_stop ? L"可停止" : row->reason);
        break;
    }
}

static void update_clean_status(void) {
    CleanStatus st;
    CleanView views[160];
    int n, i, sel_n = 0, sel_files = 0;
    uint64_t sel_bytes = 0;
    wchar_t human[32], line[420];
    clean_status(&st);
    n = clean_copy_views(views, 160);
    for (i = 0; i < n; i++) {
        if (!views[i].checked || !views[i].scanned || views[i].files <= 0) continue;
        sel_n++;
        sel_bytes += views[i].bytes;
        sel_files += views[i].files;
    }
    if (st.state == CLEAN_DONE || st.state == CLEAN_RESULT) {
        nc_human_size(sel_bytes, human, 32);
        nc_fmt(line, 420, L"%s    已勾选 %d 项，约 %s，%d 个文件。", st.message, sel_n, human, sel_files);
    } else if (st.state == CLEAN_SCAN) {
        nc_fmt(line, 420, L"正在扫描 %s", st.current[0] ? st.current : L"…");
    } else {
        nc_copy(line, 420, st.message[0] ? st.message : L"准备中");
    }
    SetWindowTextW(g_clean_status, line);
    if (st.state == CLEAN_SCAN || st.state == CLEAN_RUN) {
        SetWindowTextW(g_btn_scan, L"停止");
        EnableWindow(g_btn_clean, FALSE);
    } else {
        SetWindowTextW(g_btn_scan, L"开始扫描");
        EnableWindow(g_btn_scan, clean_ready());
        EnableWindow(g_btn_clean, st.state == CLEAN_DONE && sel_n > 0);
    }
    InvalidateRect(g_btn_scan, NULL, TRUE);
}

static void refill_clean(int only_found) {
    int n, i, row = 0;
    n = clean_copy_views(g_views, 160);
    g_nviews = n;
    SendMessageW(g_list_clean, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_list_clean);
    for (i = 0; i < n; i++) {
        LVITEMW item;
        wchar_t size[32], count[32];
        if (only_found && g_views[i].scanned && g_views[i].files <= 0) continue;
        memset(&item, 0, sizeof item);
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = row;
        item.pszText = g_views[i].group;
        item.lParam = g_views[i].index;
        ListView_InsertItem(g_list_clean, &item);
        ListView_SetItemText(g_list_clean, row, 1, g_views[i].name);
        if (!g_views[i].scanned) nc_copy(size, 32, L"未扫描");
        else nc_human_size(g_views[i].bytes, size, 32);
        nc_fmt(count, 32, g_views[i].scanned ? L"%d %s" : L"—", g_views[i].files, g_views[i].unit);
        ListView_SetItemText(g_list_clean, row, 2, size);
        ListView_SetItemText(g_list_clean, row, 3, count);
        ListView_SetItemText(g_list_clean, row, 4, g_views[i].desc);
        ListView_SetCheckState(g_list_clean, row, g_views[i].checked);
        row++;
    }
    SendMessageW(g_list_clean, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_list_clean, NULL, TRUE);
    g_clean_filled = 1;
    update_clean_status();
}

static void refresh_clean_numbers(void) {
    int rows, i;
    if (!g_clean_filled) return;
    clean_copy_views(g_views, 160);
    rows = ListView_GetItemCount(g_list_clean);
    for (i = 0; i < rows; i++) {
        LVITEMW item;
        int index, k;
        wchar_t size[32], count[32];
        memset(&item, 0, sizeof item);
        item.mask = LVIF_PARAM;
        item.iItem = i;
        if (!ListView_GetItem(g_list_clean, &item)) continue;
        index = (int)item.lParam;
        for (k = 0; k < g_nviews; k++) if (g_views[k].index == index) break;
        if (k >= g_nviews) continue;
        if (!g_views[k].scanned) continue;
        nc_human_size(g_views[k].bytes, size, 32);
        nc_fmt(count, 32, L"%d %s", g_views[k].files, g_views[k].unit);
        ListView_SetItemText(g_list_clean, i, 2, size);
        ListView_SetItemText(g_list_clean, i, 3, count);
    }
    update_clean_status();
}

static void confirm_kill_groups(void) {
    DWORD pids[80];
    int np = 0, i, j, programs = 0, ended = 0;
    wchar_t names[500];
    wchar_t ask[700];
    wchar_t err[160];
    names[0] = 0;
    for (i = 0; i < g_ngroups && np < 80; i++) {
        if (!checked_key(g_groups[i].key) || g_groups[i].killable <= 0) continue;
        programs++;
        if (programs <= 8) {
            wchar_t piece[80];
            nc_fmt(piece, 80, names[0] ? L"、%s" : L"%s", g_groups[i].friendly);
            wcscat_s(names, 500, piece);
        }
        for (j = 0; j < g_groups[i].npid && np < 80; j++) pids[np++] = g_groups[i].pids[j];
    }
    if (programs == 0) {
        int sel = ListView_GetNextItem(g_list_proc, -1, LVNI_SELECTED);
        if (sel >= 0 && sel < g_ngroups && g_groups[sel].killable > 0) {
            programs = 1;
            nc_copy(names, 500, g_groups[sel].friendly);
            for (j = 0; j < g_groups[sel].npid && np < 80; j++) pids[np++] = g_groups[sel].pids[j];
        }
    }
    if (np == 0) {
        MessageBoxW(g_win, L"没有可以结束的程序。系统关键进程和服务已锁定。", L"净程", MB_ICONINFORMATION);
        return;
    }
    nc_fmt(ask, 700, L"将结束 %d 个程序，共 %d 个进程：\n%s%s\n\n系统关键进程已自动跳过。",
           programs, np, names, programs > 8 ? L" 等" : L"");
    if (MessageBoxW(g_win, ask, L"确认结束", MB_ICONWARNING | MB_OKCANCEL) != IDOK) return;
    proc_kill_many(pids, np, 1, &ended, err, 160);
    if (ended <= 0) MessageBoxW(g_win, err[0] ? err : L"没有结束成功。", L"净程", MB_ICONWARNING);
    refresh_lists();
}

static void confirm_port(void) {
    int sel = ListView_GetNextItem(g_list_port, -1, LVNI_SELECTED);
    int real, ended = 0;
    wchar_t ask[400], err[160];
    PortRow row;
    if (g_port_mode) {
        SvcRow svc;
        sel = ListView_GetNextItem(g_list_svc, -1, LVNI_SELECTED);
        real = visible_svc_index(sel);
        if (real < 0) {
            MessageBoxW(g_win, L"请先选中一个 Windows 服务。", L"净程", MB_ICONINFORMATION);
            return;
        }
        svc = g_svcs[real];
        if (!svc.can_stop) {
            MessageBoxW(g_win, svc.reason[0] ? svc.reason : L"这个服务不能停止。", L"净程", MB_ICONINFORMATION);
            return;
        }
        nc_fmt(ask, 400, L"将停止 Windows 服务「%s」（%s）。\n只停止这一项，不会结束整个 svchost。",
               svc.display, svc.name);
        if (MessageBoxW(g_win, ask, L"确认停止服务", MB_ICONWARNING | MB_OKCANCEL) != IDOK) return;
        if (!svc_stop(svc.name, err, 160)) MessageBoxW(g_win, err, L"净程", MB_ICONWARNING);
        refresh_lists();
        return;
    }
    real = visible_port_index(sel);
    if (real < 0) {
        MessageBoxW(g_win, L"请先选中一个监听端口。", L"净程", MB_ICONINFORMATION);
        return;
    }
    row = g_ports[real];
    if (!row.can_kill) {
        MessageBoxW(g_win, row.reason[0] ? row.reason : L"这个进程不能结束。", L"净程", MB_ICONINFORMATION);
        return;
    }
    nc_fmt(ask, 400, L"将结束监听 %s:%u 的 %s（PID %u）。\n这个地址上的服务会一起关掉。",
           row.local, (unsigned)row.port, row.friendly, (unsigned)row.pid);
    if (MessageBoxW(g_win, ask, L"确认结束监听", MB_ICONWARNING | MB_OKCANCEL) != IDOK) return;
    proc_kill_many(&row.pid, 1, 0, &ended, err, 160);
    if (ended <= 0) MessageBoxW(g_win, err[0] ? err : L"没有结束成功。", L"净程", MB_ICONWARNING);
    refresh_lists();
}

static void confirm_clean(void) {
    CleanView views[160];
    int n, i, sel_n = 0, sel_files = 0, recycle = 0;
    uint64_t sel_bytes = 0;
    wchar_t human[32], ask[500];
    n = clean_copy_views(views, 160);
    for (i = 0; i < n; i++) {
        if (!views[i].checked || !views[i].scanned || views[i].files <= 0) continue;
        sel_n++;
        sel_bytes += views[i].bytes;
        sel_files += views[i].files;
        if (views[i].kind == CLEAN_KIND_RECYCLE) recycle = 1;
    }
    if (sel_n == 0) {
        MessageBoxW(g_win, L"请先勾选有内容的项目。", L"净程", MB_ICONINFORMATION);
        return;
    }
    nc_human_size(sel_bytes, human, 32);
    nc_fmt(ask, 500, L"将清理 %d 项，大约 %s，共 %d 个文件。\n清理会直接删除，不进入回收站。%s",
           sel_n, human, sel_files, recycle ? L"\n其中包括清空回收站，清空后无法找回。" : L"");
    if (MessageBoxW(g_win, ask, L"确认清理", MB_ICONWARNING | MB_OKCANCEL) != IDOK) return;
    clean_begin_clean();
    update_clean_status();
}

static int tab_on(int id) {
    return (id == ID_TAB_AV && g_page == PAGE_AV) || (id == ID_TAB_PROC && g_page == PAGE_PROC) ||
           (id == ID_TAB_PORT && g_page == PAGE_PORT) || (id == ID_TAB_CLEAN && g_page == PAGE_CLEAN) ||
           (id == ID_TAB_FORCE && g_page == PAGE_FORCE);
}

static int filter_on(int id) {
    if (id == ID_F_ALL) return g_page == PAGE_PORT ? g_risk_only == 0 : g_filter == 0;
    if (id == ID_F_BG) return g_filter == 1;
    if (id == ID_F_WIN) return g_filter == 2;
    if (id == ID_F_SYS) return g_filter == 3;
    if (id == ID_F_RISK) return g_page == PAGE_PORT ? g_risk_only == 1 : g_filter == 4;
    if (id == ID_M_PORT) return g_port_mode == 0;
    if (id == ID_M_SVC) return g_port_mode == 1;
    return 0;
}

static int action_btn(int id) {
    return id == ID_KILL || id == ID_PORT_ACT || id == ID_SCAN || id == ID_CLEAN_GO || id == ID_ADMIN ||
           id == ID_FORCE_GO || id == ID_AV_ACT;
}

static const wchar_t *page_title(void) {
    if (g_page == PAGE_PROC) return L"可疑进程";
    if (g_page == PAGE_PORT) return L"可疑端口";
    if (g_page == PAGE_CLEAN) return L"垃圾清理";
    if (g_page == PAGE_FORCE) return L"强力删除";
    return L"病毒查杀";
}

static void show_cmd(HWND hwnd, int on) {
    if (hwnd) ShowWindow(hwnd, on ? SW_SHOW : SW_HIDE);
}

static void count_sus(int *programs, int *ports) {
    int i, j, n = 0;
    wchar_t names[128][48];
    *programs = 0;
    *ports = 0;
    for (i = 0; i < g_nproc; i++) {
        if (g_procs[i].risk < NC_RISK_SUS) continue;
        for (j = 0; j < n; j++) if (nc_eq_i(names[j], g_procs[i].name)) break;
        if (j < n) continue;
        if (n < 128) nc_copy(names[n], 48, g_procs[i].name);
        n++;
    }
    *programs = n;
    for (i = 0; i < g_nport; i++) if (g_ports[i].risk >= NC_RISK_SUS) (*ports)++;
}

static void update_av_face(void) {
    AvStatus st;
    wchar_t line[520];
    wchar_t want[24];
    wchar_t now[24];
    int programs = 0, ports = 0;
    int scanning;
    av_status(&st);
    count_sus(&programs, &ports);
    nc_fmt(line, 520, L"%s  当前可疑进程 %d 个，可疑端口 %d 个。%s",
           st.message, programs, ports, st.current[0] ? st.current : L"");
    SetWindowTextW(g_av_status, line);
    scanning = st.state == AV_SCAN || st.state == AV_CLEAN;
    if (scanning) nc_fmt(want, 24, L"%d%%", st.pct);
    else nc_copy(want, 24, L"快速扫描");
    GetWindowTextW(g_btn_quick, now, 24);
    if (wcscmp(now, want) != 0) SetWindowTextW(g_btn_quick, want);
    EnableWindow(g_btn_full, !scanning);
    EnableWindow(g_btn_custom, !scanning);
    EnableWindow(g_btn_av_act, !scanning && st.state == AV_DONE && st.nthreat > 0);
    InvalidateRect(g_btn_quick, NULL, TRUE);
}

static void refill_threats(void) {
    int n, i;
    n = av_copy_threats(g_ui_threats, 64);
    g_nthreats = n;
    SendMessageW(g_list_threat, WM_SETREDRAW, FALSE, 0);
    ListView_DeleteAllItems(g_list_threat);
    for (i = 0; i < n; i++) {
        LVITEMW item;
        memset(&item, 0, sizeof item);
        item.mask = LVIF_TEXT | LVIF_PARAM;
        item.iItem = i;
        item.pszText = g_ui_threats[i].kind;
        item.lParam = i;
        ListView_InsertItem(g_list_threat, &item);
        ListView_SetItemText(g_list_threat, i, 1, g_ui_threats[i].name);
        ListView_SetItemText(g_list_threat, i, 2, g_ui_threats[i].path[0] ? g_ui_threats[i].path : L"没有具体文件路径");
        ListView_SetCheckState(g_list_threat, i, g_ui_threats[i].checked);
    }
    SendMessageW(g_list_threat, WM_SETREDRAW, TRUE, 0);
    InvalidateRect(g_list_threat, NULL, TRUE);
}

static void show_locks(void) {
    int i;
    ListView_DeleteAllItems(g_list_lock);
    SetWindowTextW(g_force_path, g_preview.path);
    SetWindowTextW(g_force_status, g_preview.why);
    for (i = 0; i < g_preview.nlock; i++) {
        LVITEMW item;
        wchar_t pid[16];
        memset(&item, 0, sizeof item);
        item.mask = LVIF_TEXT;
        item.iItem = i;
        item.pszText = g_preview.locks[i].name;
        ListView_InsertItem(g_list_lock, &item);
        nc_fmt(pid, 16, L"%u", (unsigned)g_preview.locks[i].pid);
        ListView_SetItemText(g_list_lock, i, 1, pid);
        ListView_SetItemText(g_list_lock, i, 2, g_preview.locks[i].can_kill ? L"可结束" : L"不可结束");
        ListView_SetItemText(g_list_lock, i, 3, g_preview.locks[i].reason);
    }
    EnableWindow(g_btn_force, g_preview.allowed && !g_preview.blocked && !g_force_busy);
}

static DWORD WINAPI preview_thread(LPVOID arg) {
    wchar_t *path = (wchar_t *)arg;
    force_preview(path, &g_preview);
    free(path);
    if (g_win) PostMessageW(g_win, WM_NC_FORCE, 1, 0);
    return 0;
}

static DWORD WINAPI delete_thread(LPVOID arg) {
    wchar_t *path = (wchar_t *)arg;
    wchar_t err[220];
    int ok = force_execute(path, err, 220);
    free(path);
    if (!ok) nc_copy(g_preview.why, 220, err[0] ? err : L"没有删除成功。");
    else nc_copy(g_preview.why, 220, L"已经删除这个文件夹。");
    g_preview.allowed = 0;
    g_preview.nlock = 0;
    if (g_win) PostMessageW(g_win, WM_NC_FORCE, 2, ok ? 1 : 0);
    return 0;
}

static int pick_folder(const wchar_t *title, wchar_t *dst, size_t cap) {
    BROWSEINFOW bi;
    PIDLIST_ABSOLUTE pidl;
    wchar_t path[NC_PATH];
    memset(&bi, 0, sizeof bi);
    bi.hwndOwner = g_win;
    bi.lpszTitle = title;
    bi.ulFlags = BIF_RETURNONLYFSDIRS | BIF_NEWDIALOGSTYLE;
    pidl = SHBrowseForFolderW(&bi);
    if (!pidl) return 0;
    path[0] = 0;
    if (!SHGetPathFromIDListW(pidl, path)) {
        CoTaskMemFree(pidl);
        return 0;
    }
    CoTaskMemFree(pidl);
    nc_copy(dst, cap, path);
    return dst[0] ? 1 : 0;
}

static void paint_header(HDC dc, RECT *client) {
    RECT side = *client;
    RECT content;
    RECT title;
    const wchar_t *name = page_title();
    side.right = S(176);
    FillRect(dc, &side, g_side);
    content = *client;
    content.left = S(176);
    if (g_page == PAGE_AV) FillRect(dc, &content, g_white);
    SetBkMode(dc, TRANSPARENT);
    SelectObject(dc, g_title_font);
    SetTextColor(dc, COL_ACCENT);
    TextOutW(dc, S(22), S(18), L"净程", (int)wcslen(L"净程"));
    SelectObject(dc, g_font);
    SetTextColor(dc, RGB(170, 210, 190));
    TextOutW(dc, S(22), S(44), L"本地查杀", (int)wcslen(L"本地查杀"));
    title = *client;
    title.left = S(196);
    title.top = S(8);
    title.bottom = S(46);
    title.right = client->right / 2;
    SelectObject(dc, g_title_font);
    SetTextColor(dc, g_page == PAGE_AV ? RGB(18, 92, 58) : COL_TEXT);
    DrawTextW(dc, name, -1, &title, DT_LEFT | DT_VCENTER | DT_SINGLELINE);
    title.left = client->right / 2;
    title.right = client->right - S(18);
    SelectObject(dc, g_font);
    SetTextColor(dc, g_page == PAGE_AV ? RGB(70, 110, 90) : COL_MUTED);
    DrawTextW(dc, g_stat, -1, &title, DT_RIGHT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

static void layout(void) {
    RECT rc;
    int w, h, y, left, cw, list_h, i;
    int nav[] = {ID_TAB_AV, ID_TAB_PROC, ID_TAB_PORT, ID_TAB_CLEAN, ID_TAB_FORCE};
    int filters[] = {ID_M_PORT, ID_M_SVC, ID_F_ALL, ID_F_RISK, ID_F_BG, ID_F_WIN, ID_F_SYS};
    int port = g_page == PAGE_PORT;
    int proc = g_page == PAGE_PROC;
    int clean = g_page == PAGE_CLEAN;
    int av = g_page == PAGE_AV;
    int force = g_page == PAGE_FORCE;
    HWND hide_list[] = {g_list_proc, g_list_port, g_list_svc, g_list_clean, g_list_threat, g_list_lock};
    GetClientRect(g_win, &rc);
    w = rc.right;
    h = rc.bottom;
    for (i = 0; i < 5; i++) MoveWindow(GetDlgItem(g_win, nav[i]), S(12), S(78) + i * S(46), S(152), S(36), TRUE);
    for (i = 0; i < 7; i++) ShowWindow(GetDlgItem(g_win, filters[i]), SW_HIDE);
    for (i = 0; i < 6; i++) ShowWindow(hide_list[i], SW_HIDE);
    show_cmd(g_search, 0);
    show_cmd(g_hint, 0);
    show_cmd(g_meta, 0);
    show_cmd(g_detail, 0);
    show_cmd(g_clean_status, 0);
    show_cmd(g_btn_pause, 0);
    show_cmd(g_btn_kill, 0);
    show_cmd(g_btn_admin, 0);
    show_cmd(g_btn_act, 0);
    show_cmd(g_btn_scan, 0);
    show_cmd(g_btn_clean, 0);
    show_cmd(g_btn_quick, 0);
    show_cmd(g_btn_full, 0);
    show_cmd(g_btn_custom, 0);
    show_cmd(g_btn_av_act, 0);
    show_cmd(g_av_status, 0);
    show_cmd(g_btn_pick, 0);
    show_cmd(g_btn_force, 0);
    show_cmd(g_force_path, 0);
    show_cmd(g_force_status, 0);
    left = S(192);
    cw = w - left - S(16);
    if (cw < S(240)) cw = S(240);
    if (av) {
        int cx = left + (cw - S(210)) / 2;
        if (cx < left) cx = left;
        show_cmd(g_btn_quick, 1);
        show_cmd(g_btn_full, 1);
        show_cmd(g_btn_custom, 1);
        show_cmd(g_btn_av_act, 1);
        show_cmd(g_av_status, 1);
        show_cmd(g_list_threat, 1);
        MoveWindow(g_btn_quick, cx, S(78), S(210), S(210), TRUE);
        MoveWindow(g_av_status, left, S(300), cw, S(48), TRUE);
        MoveWindow(g_btn_full, left + cw / 2 - S(230), S(356), S(140), S(34), TRUE);
        MoveWindow(g_btn_custom, left + cw / 2 - S(80), S(356), S(150), S(34), TRUE);
        MoveWindow(g_btn_av_act, left + cw / 2 + S(82), S(356), S(140), S(34), TRUE);
        list_h = h - S(414);
        if (list_h < S(80)) list_h = S(80);
        MoveWindow(g_list_threat, left, S(400), cw, list_h, TRUE);
        return;
    }
    if (force) {
        show_cmd(g_btn_pick, 1);
        show_cmd(g_btn_force, 1);
        show_cmd(g_force_path, 1);
        show_cmd(g_force_status, 1);
        show_cmd(g_list_lock, 1);
        MoveWindow(g_btn_pick, left, S(64), S(140), S(34), TRUE);
        MoveWindow(g_force_path, left + S(152), S(68), cw - S(152), S(28), TRUE);
        MoveWindow(g_force_status, left, S(108), cw, S(44), TRUE);
        list_h = h - S(220);
        if (list_h < S(80)) list_h = S(80);
        MoveWindow(g_list_lock, left, S(158), cw, list_h, TRUE);
        MoveWindow(g_btn_force, left, h - S(48), S(160), S(34), TRUE);
        return;
    }
    show_cmd(g_hint, 1);
    MoveWindow(g_hint, left, S(52), cw - S(250), S(40), TRUE);
    show_cmd(g_search, proc || port);
    MoveWindow(g_search, w - S(250), S(56), S(220), S(28), TRUE);
    y = S(98);
    if (port) {
        MoveWindow(GetDlgItem(g_win, ID_M_PORT), left, y, S(110), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_M_SVC), left + S(118), y, S(140), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_F_RISK), left + S(266), y, S(110), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_F_ALL), left + S(384), y, S(90), S(30), TRUE);
        ShowWindow(GetDlgItem(g_win, ID_M_PORT), SW_SHOW);
        ShowWindow(GetDlgItem(g_win, ID_M_SVC), SW_SHOW);
        if (!g_port_mode) {
            ShowWindow(GetDlgItem(g_win, ID_F_RISK), SW_SHOW);
            ShowWindow(GetDlgItem(g_win, ID_F_ALL), SW_SHOW);
        }
    }
    if (proc) {
        MoveWindow(GetDlgItem(g_win, ID_F_ALL), left, y, S(72), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_F_RISK), left + S(80), y, S(110), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_F_BG), left + S(198), y, S(100), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_F_WIN), left + S(306), y, S(110), S(30), TRUE);
        MoveWindow(GetDlgItem(g_win, ID_F_SYS), left + S(424), y, S(110), S(30), TRUE);
        ShowWindow(GetDlgItem(g_win, ID_F_ALL), SW_SHOW);
        ShowWindow(GetDlgItem(g_win, ID_F_RISK), SW_SHOW);
        ShowWindow(GetDlgItem(g_win, ID_F_BG), SW_SHOW);
        ShowWindow(GetDlgItem(g_win, ID_F_WIN), SW_SHOW);
        ShowWindow(GetDlgItem(g_win, ID_F_SYS), SW_SHOW);
    }
    y = clean ? S(100) : S(136);
    if (!clean) {
        show_cmd(g_meta, 1);
        MoveWindow(g_meta, left, y, cw, S(22), TRUE);
        y += S(26);
    }
    list_h = h - y - S(clean ? 92 : 110);
    if (list_h < S(100)) list_h = S(100);
    MoveWindow(g_list_port, left, y, cw, list_h, TRUE);
    MoveWindow(g_list_svc, left, y, cw, list_h, TRUE);
    MoveWindow(g_list_proc, left, y, cw, list_h, TRUE);
    MoveWindow(g_list_clean, left, y, cw, list_h, TRUE);
    ShowWindow(g_list_port, port && g_port_mode == 0 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_list_svc, port && g_port_mode == 1 ? SW_SHOW : SW_HIDE);
    ShowWindow(g_list_proc, proc ? SW_SHOW : SW_HIDE);
    ShowWindow(g_list_clean, clean ? SW_SHOW : SW_HIDE);
    y = h - S(clean ? 78 : 96);
    MoveWindow(g_detail, left, y, cw, S(36), TRUE);
    show_cmd(g_detail, proc);
    MoveWindow(g_clean_status, left, y, cw, S(36), TRUE);
    show_cmd(g_clean_status, clean);
    y = h - S(48);
    MoveWindow(g_btn_act, left, y, S(180), S(34), TRUE);
    MoveWindow(g_btn_admin, left + (proc ? S(284) : S(192)), y, S(180), S(34), TRUE);
    MoveWindow(g_btn_pause, left, y, S(120), S(34), TRUE);
    MoveWindow(g_btn_kill, left + S(132), y, S(140), S(34), TRUE);
    MoveWindow(g_btn_scan, left, y, S(140), S(34), TRUE);
    MoveWindow(g_btn_clean, left + S(152), y, S(140), S(34), TRUE);
    show_cmd(g_btn_act, port);
    show_cmd(g_btn_admin, port || proc);
    show_cmd(g_btn_pause, proc);
    show_cmd(g_btn_kill, proc);
    show_cmd(g_btn_scan, clean);
    show_cmd(g_btn_clean, clean);
    SetWindowTextW(g_btn_act, g_port_mode ? L"停止选中的服务" : L"结束选中的监听");
}

static void redraw_nav(void) {
    int ids[] = {
        ID_TAB_AV, ID_TAB_PROC, ID_TAB_PORT, ID_TAB_CLEAN, ID_TAB_FORCE,
        ID_F_ALL, ID_F_RISK, ID_F_BG, ID_F_WIN, ID_F_SYS, ID_M_PORT, ID_M_SVC
    };
    int i;
    for (i = 0; i < 12; i++) {
        HWND button = GetDlgItem(g_win, ids[i]);
        if (button) InvalidateRect(button, NULL, TRUE);
    }
}

static void switch_page(int page) {
    const wchar_t *hint = L"";
    g_page = page;
    if (page == PAGE_PORT) {
        hint = L"可疑端口来自可疑程序，或非系统程序在所有地址上监听且没有窗口。127.0.0.1 上的正常服务不会因此被标出。System 占用的 135、139、445 不算可疑。";
    } else if (page == PAGE_PROC) {
        hint = L"同名进程会合并。伪装成系统进程、或从临时目录和启动目录运行且没有可信签名的程序会标为可疑。只标记，不自动结束。";
    } else if (page == PAGE_CLEAN) {
        hint = L"只清理缓存、临时文件和你勾选的痕迹。桌面、文档、下载、图片、聊天记录、浏览器密码和书签不会进入列表。清理会直接删除，不进回收站。";
    }
    if (hint[0]) SetWindowTextW(g_hint, hint);
    if (page == PAGE_FORCE && !g_preview_ok) {
        SetWindowTextW(g_force_status, L"选择一个文件夹。系统关键进程占用时不会删除。不能删除 Windows、Program Files、用户主目录，以及桌面、文档、下载、图片这些库本身。");
        SetWindowTextW(g_force_path, L"还没有选择文件夹");
    }
    layout();
    InvalidateRect(g_win, NULL, TRUE);
    if (page == PAGE_CLEAN) update_clean_status();
    if (page == PAGE_AV) update_av_face();
    if (page == PAGE_PROC || page == PAGE_PORT) refresh_lists();
    redraw_nav();
}

static void draw_circle(const DRAWITEMSTRUCT *d) {
    RECT rc = d->rcItem;
    wchar_t text[80];
    HBRUSH fill = CreateSolidBrush(COL_ACCENT);
    HPEN pen = CreatePen(PS_SOLID, S(8), RGB(18, 120, 72));
    HGDIOBJ old_brush, old_pen;
    int inset = S(8);
    GetWindowTextW(d->hwndItem, text, 80);
    FillRect(d->hDC, &rc, g_white);
    old_brush = SelectObject(d->hDC, fill);
    old_pen = SelectObject(d->hDC, pen);
    Ellipse(d->hDC, rc.left + inset, rc.top + inset, rc.right - inset, rc.bottom - inset);
    SelectObject(d->hDC, old_brush);
    SelectObject(d->hDC, old_pen);
    DeleteObject(fill);
    DeleteObject(pen);
    SetBkMode(d->hDC, TRANSPARENT);
    SetTextColor(d->hDC, RGB(8, 48, 28));
    SelectObject(d->hDC, g_title_font);
    DrawTextW(d->hDC, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

static void draw_light_button(const DRAWITEMSTRUCT *d) {
    RECT rc = d->rcItem;
    wchar_t text[80];
    int disabled = (d->itemState & ODS_DISABLED) != 0;
    int solid = d->CtlID == ID_AV_ACT && !disabled;
    HBRUSH frame = CreateSolidBrush(disabled ? RGB(180, 190, 186) : COL_ACCENT);
    GetWindowTextW(d->hwndItem, text, 80);
    FillRect(d->hDC, &rc, solid ? g_accent : g_white);
    if (!solid) FrameRect(d->hDC, &rc, frame);
    DeleteObject(frame);
    SetBkMode(d->hDC, TRANSPARENT);
    SetTextColor(d->hDC, disabled ? RGB(150, 160, 156) : solid ? RGB(12, 32, 22) : RGB(16, 110, 68));
    SelectObject(d->hDC, g_font);
    DrawTextW(d->hDC, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
}

static void draw_button(const DRAWITEMSTRUCT *d) {
    RECT rc = d->rcItem;
    wchar_t text[80];
    int on = tab_on(d->CtlID) || filter_on(d->CtlID);
    int accent = action_btn(d->CtlID);
    HBRUSH brush;
    COLORREF fg = COL_TEXT;
    if (d->CtlID == ID_AV_QUICK) {
        draw_circle(d);
        return;
    }
    if (d->CtlID == ID_AV_FULL || d->CtlID == ID_AV_CUSTOM || d->CtlID == ID_AV_ACT) {
        draw_light_button(d);
        return;
    }
    GetWindowTextW(d->hwndItem, text, 80);
    if (d->itemState & ODS_DISABLED) {
        brush = g_card;
        fg = COL_MUTED;
    } else if (on) {
        brush = g_accent;
        fg = RGB(12, 32, 22);
    } else if (accent) {
        brush = g_card;
        fg = COL_ACCENT;
    } else {
        brush = g_card;
    }
    FillRect(d->hDC, &rc, brush);
    SetBkMode(d->hDC, TRANSPARENT);
    SetTextColor(d->hDC, fg);
    SelectObject(d->hDC, g_font);
    DrawTextW(d->hDC, text, -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
    if (d->itemState & ODS_FOCUS) DrawFocusRect(d->hDC, &rc);
}

static void toggle_proc_check(int item) {
    if (item < 0 || item >= g_ngroups) return;
    set_key(g_groups[item].key, !checked_key(g_groups[item].key));
    ListView_RedrawItems(g_list_proc, item, item);
}

static int caution_item(int index) {
    int i;
    for (i = 0; i < g_nviews; i++) if (g_views[i].index == index && g_views[i].caution) return 1;
    return 0;
}

static int is_our_header(HWND hwnd) {
    if (!hwnd) return 0;
    return hwnd == ListView_GetHeader(g_list_proc) || hwnd == ListView_GetHeader(g_list_port) ||
           hwnd == ListView_GetHeader(g_list_svc) || hwnd == ListView_GetHeader(g_list_clean) ||
           hwnd == ListView_GetHeader(g_list_lock);
}

static LRESULT CALLBACK header_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    WNDPROC old = (WNDPROC)GetPropW(hwnd, L"NcOldProc");
    if (msg == WM_ERASEBKGND) {
        RECT rc;
        GetClientRect(hwnd, &rc);
        FillRect((HDC)wp, &rc, g_card);
        return 1;
    }
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hwnd, &ps);
        RECT rc;
        int count, i;
        GetClientRect(hwnd, &rc);
        FillRect(dc, &rc, g_card);
        SetBkMode(dc, TRANSPARENT);
        SetTextColor(dc, COL_MUTED);
        SelectObject(dc, g_font);
        count = Header_GetItemCount(hwnd);
        for (i = 0; i < count; i++) {
            wchar_t text[64];
            HDITEMW item;
            RECT ir;
            memset(&item, 0, sizeof item);
            item.mask = HDI_TEXT;
            item.pszText = text;
            item.cchTextMax = 64;
            text[0] = 0;
            Header_GetItem(hwnd, i, &item);
            if (!Header_GetItemRect(hwnd, i, &ir)) continue;
            ir.left += S(8);
            DrawTextW(dc, text, -1, &ir, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
        }
        EndPaint(hwnd, &ps);
        return 0;
    }
    return CallWindowProcW(old, hwnd, msg, wp, lp);
}

static void restyle_header(HWND list) {
    HWND header = ListView_GetHeader(list);
    LONG_PTR old;
    if (!header) return;
    SetWindowTheme(header, L"", L"");
    old = SetWindowLongPtrW(header, GWLP_WNDPROC, (LONG_PTR)header_proc);
    SetPropW(header, L"NcOldProc", (HANDLE)old);
}

static LRESULT on_notify(LPNMHDR nm) {
    if (nm->code == NM_CUSTOMDRAW && is_our_header(nm->hwndFrom)) {
        NMCUSTOMDRAW *cd = (NMCUSTOMDRAW *)nm;
        if (cd->dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->dwDrawStage == CDDS_ITEMPREPAINT) {
            wchar_t text[64];
            HDITEMW item;
            RECT rc = cd->rc;
            memset(&item, 0, sizeof item);
            item.mask = HDI_TEXT;
            item.pszText = text;
            item.cchTextMax = 64;
            text[0] = 0;
            Header_GetItem(nm->hwndFrom, (int)cd->dwItemSpec, &item);
            FillRect(cd->hdc, &rc, g_card);
            SetBkMode(cd->hdc, TRANSPARENT);
            SetTextColor(cd->hdc, COL_MUTED);
            SelectObject(cd->hdc, g_font);
            rc.left += S(8);
            DrawTextW(cd->hdc, text, -1, &rc, DT_LEFT | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS);
            return CDRF_SKIPDEFAULT;
        }
    }
    if (nm->code == LVN_GETDISPINFOW || nm->code == LVN_GETDISPINFO) {
        NMLVDISPINFOW *di = (NMLVDISPINFOW *)nm;
        if (nm->hwndFrom == g_list_proc) fill_proc_text(di);
        else if (nm->hwndFrom == g_list_port) fill_port_text(di);
        else if (nm->hwndFrom == g_list_svc) fill_svc_text(di);
        return 0;
    }
    if (nm->code == NM_CUSTOMDRAW && (nm->hwndFrom == g_list_proc || nm->hwndFrom == g_list_port ||
                                      nm->hwndFrom == g_list_svc || nm->hwndFrom == g_list_clean)) {
        NMLVCUSTOMDRAW *cd = (NMLVCUSTOMDRAW *)nm;
        if (cd->nmcd.dwDrawStage == CDDS_PREPAINT) return CDRF_NOTIFYITEMDRAW;
        if (cd->nmcd.dwDrawStage == CDDS_ITEMPREPAINT) {
            COLORREF text = COL_TEXT;
            COLORREF bg = (cd->nmcd.dwItemSpec % 2) ? RGB(26, 42, 35) : COL_PANEL;
            if (cd->nmcd.uItemState & CDIS_SELECTED) bg = COL_SEL;
            if (nm->hwndFrom == g_list_clean) {
                LVITEMW item;
                memset(&item, 0, sizeof item);
                item.mask = LVIF_PARAM;
                item.iItem = (int)cd->nmcd.dwItemSpec;
                if (ListView_GetItem(g_list_clean, &item) && caution_item((int)item.lParam)) text = COL_WARN;
            }
            if (nm->hwndFrom == g_list_proc && (int)cd->nmcd.dwItemSpec < g_ngroups) {
                int risk = g_groups[cd->nmcd.dwItemSpec].risk;
                if (risk >= NC_RISK_SUS) text = COL_DANGER;
                else if (risk == NC_RISK_NOTE) text = COL_WARN;
                else if (g_groups[cd->nmcd.dwItemSpec].killable == 0) text = COL_MUTED;
            }
            if (nm->hwndFrom == g_list_port) {
                int real = visible_port_index((int)cd->nmcd.dwItemSpec);
                if (real >= 0 && g_ports[real].risk >= NC_RISK_SUS) text = COL_DANGER;
                else if (real >= 0 && g_ports[real].risk == NC_RISK_NOTE) text = COL_WARN;
            }
            cd->clrText = text;
            cd->clrTextBk = bg;
            return CDRF_DODEFAULT;
        }
    }
    if (nm->code == NM_CLICK && nm->hwndFrom == g_list_proc) {
        LVHITTESTINFO hit;
        hit.pt = ((LPNMITEMACTIVATE)nm)->ptAction;
        if (ListView_HitTest(g_list_proc, &hit) >= 0 && (hit.flags & LVHT_ONITEMSTATEICON)) {
            toggle_proc_check(hit.iItem);
            return 1;
        }
    }
    if (nm->code == LVN_KEYDOWN && nm->hwndFrom == g_list_proc) {
        if (((LPNMLVKEYDOWN)nm)->wVKey == VK_SPACE) {
            int sel = ListView_GetNextItem(g_list_proc, -1, LVNI_SELECTED);
            toggle_proc_check(sel);
        }
    }
    if (nm->code == LVN_COLUMNCLICK && nm->hwndFrom == g_list_proc) {
        int col = ((LPNMLISTVIEW)nm)->iSubItem;
        if (col == g_sort_col) g_sort_dir = -g_sort_dir;
        else { g_sort_col = col; g_sort_dir = (col == 1 || col == 3 || col == 4) ? -1 : 1; }
        build_groups();
        InvalidateRect(g_list_proc, NULL, FALSE);
    }
    if (nm->code == LVN_ITEMCHANGED && nm->hwndFrom == g_list_proc) {
        LPNMLISTVIEW lv = (LPNMLISTVIEW)nm;
        if ((lv->uNewState & LVIS_SELECTED) && !(lv->uOldState & LVIS_SELECTED)) show_detail_group(lv->iItem);
    }
    if (nm->code == LVN_ITEMCHANGED && nm->hwndFrom == g_list_clean) {
        LPNMLISTVIEW lv = (LPNMLISTVIEW)nm;
        int old_on, new_on;
        if (!(lv->uChanged & LVIF_STATE)) return 0;
        old_on = ((lv->uOldState & LVIS_STATEIMAGEMASK) >> 12) == 2;
        new_on = ((lv->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2;
        if (old_on != new_on && ((lv->uNewState & LVIS_STATEIMAGEMASK) != 0)) {
            clean_set_checked((int)lv->lParam, new_on);
            update_clean_status();
        }
    }
    if (nm->code == LVN_ITEMCHANGED && nm->hwndFrom == g_list_threat) {
        LPNMLISTVIEW lv = (LPNMLISTVIEW)nm;
        int old_on, new_on;
        if (!(lv->uChanged & LVIF_STATE)) return 0;
        old_on = ((lv->uOldState & LVIS_STATEIMAGEMASK) >> 12) == 2;
        new_on = ((lv->uNewState & LVIS_STATEIMAGEMASK) >> 12) == 2;
        if (old_on != new_on && ((lv->uNewState & LVIS_STATEIMAGEMASK) != 0)) av_set_checked((int)lv->lParam, new_on);
    }
    return 0;
}

static void relaunch_admin(void) {
    wchar_t exe[NC_PATH];
    SHELLEXECUTEINFOW info;
    if (!GetModuleFileNameW(NULL, exe, NC_PATH)) return;
    memset(&info, 0, sizeof info);
    info.cbSize = sizeof info;
    info.lpVerb = L"runas";
    info.lpFile = exe;
    info.nShow = SW_SHOWNORMAL;
    info.fMask = SEE_MASK_NOCLOSEPROCESS;
    if (ShellExecuteExW(&info)) DestroyWindow(g_win);
}

static LRESULT CALLBACK wnd_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_CREATE: {
        int i;
        g_win = hwnd;
        g_search = CreateWindowExW(0, L"EDIT", L"", WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                                   0, 0, 10, 10, hwnd, (HMENU)ID_SEARCH, g_inst, NULL);
        SendMessageW(g_search, EM_SETCUEBANNER, TRUE, (LPARAM)L"筛选名称、端口、PID");
        set_font(g_search);
        g_hint = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        g_meta = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        g_detail = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS, 0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        g_clean_status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS, 0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        set_font(g_hint); set_font(g_meta); set_font(g_detail); set_font(g_clean_status);
        make_btn(hwnd, ID_TAB_AV, L"病毒查杀");
        make_btn(hwnd, ID_TAB_PROC, L"可疑进程");
        make_btn(hwnd, ID_TAB_PORT, L"可疑端口");
        make_btn(hwnd, ID_TAB_CLEAN, L"垃圾清理");
        make_btn(hwnd, ID_TAB_FORCE, L"强力删除");
        make_btn(hwnd, ID_M_PORT, L"监听端口");
        make_btn(hwnd, ID_M_SVC, L"Windows 服务");
        make_btn(hwnd, ID_F_ALL, L"全部");
        make_btn(hwnd, ID_F_RISK, L"只看可疑");
        make_btn(hwnd, ID_F_BG, L"后台程序");
        make_btn(hwnd, ID_F_WIN, L"正在使用");
        make_btn(hwnd, ID_F_SYS, L"系统服务");
        g_btn_pause = make_btn(hwnd, ID_PAUSE, L"暂停刷新");
        g_btn_kill = make_btn(hwnd, ID_KILL, L"结束选中");
        g_btn_admin = make_btn(hwnd, ID_ADMIN, L"以管理员重启");
        g_btn_act = make_btn(hwnd, ID_PORT_ACT, L"结束选中的监听");
        g_btn_scan = make_btn(hwnd, ID_SCAN, L"开始扫描");
        g_btn_clean = make_btn(hwnd, ID_CLEAN_GO, L"清理选中");
        g_btn_quick = make_btn(hwnd, ID_AV_QUICK, L"快速扫描");
        g_btn_full = make_btn(hwnd, ID_AV_FULL, L"全盘扫描");
        g_btn_custom = make_btn(hwnd, ID_AV_CUSTOM, L"自定义扫描");
        g_btn_av_act = make_btn(hwnd, ID_AV_ACT, L"处理选中");
        g_btn_pick = make_btn(hwnd, ID_FORCE_PICK, L"选择文件夹");
        g_btn_force = make_btn(hwnd, ID_FORCE_GO, L"强力删除");
        g_av_status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        g_force_status = CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        g_force_path = CreateWindowExW(0, L"STATIC", L"还没有选择文件夹", WS_CHILD | WS_VISIBLE | SS_ENDELLIPSIS,
                                       0, 0, 10, 10, hwnd, NULL, g_inst, NULL);
        set_font(g_av_status);
        set_font(g_force_status);
        set_font(g_force_path);
        EnableWindow(g_btn_scan, FALSE);
        EnableWindow(g_btn_clean, FALSE);
        EnableWindow(g_btn_av_act, FALSE);
        EnableWindow(g_btn_force, FALSE);
        g_list_proc = make_list(hwnd, ID_LIST_PROC, 1);
        g_list_port = make_list(hwnd, ID_LIST_PORT, 1);
        g_list_svc = make_list(hwnd, ID_LIST_SVC, 1);
        g_list_clean = make_list(hwnd, ID_LIST_CLEAN, 0);
        g_list_threat = make_list(hwnd, ID_LIST_THREAT, 0);
        g_list_lock = make_list(hwnd, ID_LIST_LOCK, 0);
        ListView_SetBkColor(g_list_threat, COL_WHITE);
        ListView_SetTextBkColor(g_list_threat, COL_WHITE);
        ListView_SetTextColor(g_list_threat, RGB(32, 48, 40));
        SetWindowTheme(g_list_threat, L"Explorer", NULL);
        ListView_SetExtendedListViewStyle(g_list_proc, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_CHECKBOXES | LVS_EX_LABELTIP);
        ListView_SetExtendedListViewStyle(g_list_clean, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_CHECKBOXES | LVS_EX_LABELTIP);
        ListView_SetExtendedListViewStyle(g_list_threat, LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER | LVS_EX_CHECKBOXES | LVS_EX_LABELTIP);
        ListView_SetCallbackMask(g_list_proc, LVIS_STATEIMAGEMASK);
        restyle_header(g_list_proc);
        restyle_header(g_list_port);
        restyle_header(g_list_svc);
        restyle_header(g_list_clean);
        restyle_header(g_list_lock);
        {
            const wchar_t *proc_cols[] = {L"程序", L"风险", L"进程数", L"CPU", L"内存", L"类型", L"用户", L"窗口或监听", L"状态"};
            int proc_w[] = {150, 64, 70, 70, 90, 90, 100, 240, 120};
            const wchar_t *port_cols[] = {L"协议", L"本地地址", L"端口", L"进程", L"PID", L"风险", L"说明"};
            int port_w[] = {64, 150, 70, 150, 70, 64, 280};
            const wchar_t *svc_cols[] = {L"显示名称", L"服务名", L"状态", L"启动类型", L"PID", L"可否停止"};
            int svc_w[] = {220, 160, 90, 80, 80, 220};
            const wchar_t *clean_cols[] = {L"类别", L"项目", L"大小", L"数量", L"说明"};
            int clean_w[] = {100, 180, 90, 110, 460};
            const wchar_t *threat_cols[] = {L"类型", L"名称", L"位置"};
            int threat_w[] = {80, 240, 460};
            const wchar_t *lock_cols[] = {L"进程", L"PID", L"结果", L"说明"};
            int lock_w[] = {180, 80, 90, 360};
            for (i = 0; i < 9; i++) add_col(g_list_proc, i, proc_cols[i], S(proc_w[i]));
            for (i = 0; i < 7; i++) add_col(g_list_port, i, port_cols[i], S(port_w[i]));
            for (i = 0; i < 6; i++) add_col(g_list_svc, i, svc_cols[i], S(svc_w[i]));
            for (i = 0; i < 5; i++) add_col(g_list_clean, i, clean_cols[i], S(clean_w[i]));
            for (i = 0; i < 3; i++) add_col(g_list_threat, i, threat_cols[i], S(threat_w[i]));
            for (i = 0; i < 4; i++) add_col(g_list_lock, i, lock_cols[i], S(lock_w[i]));
        }
        switch_page(PAGE_AV);
        clean_prepare_async(hwnd);
        SetTimer(hwnd, 1, 1000, NULL);
        refresh_lists();
        return 0;
    }
    case WM_SIZE:
        layout();
        return 0;
    case WM_ERASEBKGND: {
        RECT rc, side, content;
        GetClientRect(hwnd, &rc);
        side = rc;
        side.right = S(176);
        content = rc;
        content.left = S(176);
        FillRect((HDC)wp, &side, g_side);
        FillRect((HDC)wp, &content, g_page == PAGE_AV ? g_white : g_bg);
        return 1;
    }
    case WM_PAINT: {
        PAINTSTRUCT ps;
        RECT rc;
        HDC dc = BeginPaint(hwnd, &ps);
        GetClientRect(hwnd, &rc);
        paint_header(dc, &rc);
        EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_DRAWITEM:
        draw_button((DRAWITEMSTRUCT *)lp);
        return TRUE;
    case WM_CTLCOLORSTATIC: {
        HDC dc = (HDC)wp;
        HWND ctrl = (HWND)lp;
        int light = g_page == PAGE_AV || ctrl == g_av_status;
        SetTextColor(dc, light ? RGB(36, 72, 56) : ((ctrl == g_hint || ctrl == g_meta) ? COL_MUTED : COL_TEXT));
        SetBkMode(dc, TRANSPARENT);
        return (LRESULT)(light ? g_white : g_bg);
    }
    case WM_CTLCOLOREDIT: {
        HDC dc = (HDC)wp;
        SetTextColor(dc, COL_TEXT);
        SetBkColor(dc, COL_PANEL);
        return (LRESULT)g_panel;
    }
    case WM_TIMER:
        if (!(g_paused && g_page == PAGE_PROC)) refresh_lists();
        if (g_page == PAGE_AV) update_av_face();
        if (g_page == PAGE_CLEAN) refresh_clean_numbers();
        return 0;
    case WM_NC_AV:
        if (wp == 1) refill_threats();
        update_av_face();
        return 0;
    case WM_NC_FORCE:
        g_force_busy = 0;
        g_preview_ok = 1;
        if (wp == 2 && lp == 1) {
            g_preview.nlock = 0;
            ListView_DeleteAllItems(g_list_lock);
        }
        show_locks();
        EnableWindow(g_btn_pick, TRUE);
        return 0;
    case WM_NC_RULES:
        refill_clean(wp == 1);
        return 0;
    case WM_NC_PROGRESS:
        if (g_page == PAGE_CLEAN) refresh_clean_numbers();
        else update_clean_status();
        return 0;
    case WM_COMMAND: {
        int id = LOWORD(wp);
        if (HIWORD(wp) == EN_CHANGE && id == ID_SEARCH) {
            GetWindowTextW(g_search, g_query, 80);
            refresh_lists();
            return 0;
        }
        if (id == ID_TAB_AV) switch_page(PAGE_AV);
        else if (id == ID_TAB_PROC) { g_filter = 4; switch_page(PAGE_PROC); }
        else if (id == ID_TAB_PORT) { g_risk_only = 1; g_port_mode = 0; switch_page(PAGE_PORT); }
        else if (id == ID_TAB_CLEAN) switch_page(PAGE_CLEAN);
        else if (id == ID_TAB_FORCE) switch_page(PAGE_FORCE);
        else if (id == ID_F_ALL) {
            if (g_page == PAGE_PORT) g_risk_only = 0;
            else g_filter = 0;
            refresh_lists();
        }
        else if (id == ID_F_RISK) {
            if (g_page == PAGE_PORT) g_risk_only = 1;
            else g_filter = 4;
            refresh_lists();
        }
        else if (id == ID_F_BG) { g_filter = 1; refresh_lists(); }
        else if (id == ID_F_WIN) { g_filter = 2; refresh_lists(); }
        else if (id == ID_F_SYS) { g_filter = 3; refresh_lists(); }
        else if (id == ID_M_PORT) { g_port_mode = 0; layout(); }
        else if (id == ID_M_SVC) { g_port_mode = 1; layout(); }
        else if (id == ID_PAUSE) {
            g_paused = !g_paused;
            SetWindowTextW(g_btn_pause, g_paused ? L"继续刷新" : L"暂停刷新");
            InvalidateRect(g_btn_pause, NULL, TRUE);
        }
        else if (id == ID_KILL) confirm_kill_groups();
        else if (id == ID_PORT_ACT) confirm_port();
        else if (id == ID_ADMIN) relaunch_admin();
        else if (id == ID_SCAN) {
            CleanStatus st;
            clean_status(&st);
            if (st.state == CLEAN_SCAN || st.state == CLEAN_RUN) clean_cancel();
            else clean_begin_scan();
            update_clean_status();
        } else if (id == ID_CLEAN_GO) confirm_clean();
        else if (id == ID_AV_QUICK) {
            AvStatus st;
            av_status(&st);
            if (st.state == AV_SCAN || st.state == AV_CLEAN) av_cancel();
            else av_begin(hwnd, 1, NULL);
            update_av_face();
        } else if (id == ID_AV_FULL) {
            if (MessageBoxW(hwnd, L"全盘扫描可能要很久。发现威胁后不会自动删除，要等你点处理。", L"全盘扫描", MB_ICONWARNING | MB_OKCANCEL) == IDOK)
                av_begin(hwnd, 2, NULL);
            update_av_face();
        } else if (id == ID_AV_CUSTOM) {
            wchar_t folder[NC_PATH];
            if (pick_folder(L"选择要扫描的文件夹", folder, NC_PATH)) av_begin(hwnd, 3, folder);
            update_av_face();
        } else if (id == ID_AV_ACT) {
            AvThreat items[64];
            int n = av_copy_threats(items, 64), i, sel = 0, pathless = 0;
            wchar_t ask[400];
            for (i = 0; i < n; i++) {
                if (!items[i].checked) continue;
                sel++;
                if (!items[i].path[0]) pathless = 1;
            }
            if (sel == 0) MessageBoxW(hwnd, L"请先勾选要处理的威胁。", L"净程", MB_ICONINFORMATION);
            else {
                nc_fmt(ask, 400, L"将让 Windows Defender 处理 %d 个威胁。净程不会自己结束系统进程。%s",
                       sel, pathless ? L"\n其中有项目没有文件路径，会再做一次快速清除。" : L"");
                if (MessageBoxW(hwnd, ask, L"确认处理", MB_ICONWARNING | MB_OKCANCEL) == IDOK) av_begin_clean(hwnd);
            }
            update_av_face();
        } else if (id == ID_FORCE_PICK) {
            wchar_t folder[NC_PATH];
            wchar_t *job;
            if (!g_force_busy && pick_folder(L"选择要强力删除的文件夹", folder, NC_PATH)) {
                wchar_t why[220];
                if (force_refused(folder, why, 220)) {
                    SetWindowTextW(g_force_path, folder);
                    SetWindowTextW(g_force_status, why);
                    EnableWindow(g_btn_force, FALSE);
                    g_preview_ok = 1;
                } else {
                    job = (wchar_t *)calloc(NC_PATH, sizeof(wchar_t));
                    if (job) {
                        nc_copy(job, NC_PATH, folder);
                        nc_copy(g_preview.path, NC_PATH, folder);
                        SetWindowTextW(g_force_path, folder);
                        SetWindowTextW(g_force_status, L"正在查看哪些程序占用这个文件夹…");
                        g_force_busy = 1;
                        EnableWindow(g_btn_force, FALSE);
                        EnableWindow(g_btn_pick, FALSE);
                        if (!CreateThread(NULL, 0, preview_thread, job, 0, NULL)) {
                            free(job);
                            g_force_busy = 0;
                            EnableWindow(g_btn_pick, TRUE);
                        }
                    }
                }
            }
        } else if (id == ID_FORCE_GO) {
            wchar_t ask[700];
            wchar_t names[360];
            wchar_t *job;
            int i, shown = 0;
            if (g_force_busy || !g_preview.allowed || g_preview.blocked) {
                MessageBoxW(hwnd, g_preview.why[0] ? g_preview.why : L"这个文件夹不能删除。", L"净程", MB_ICONINFORMATION);
            } else {
                names[0] = 0;
                for (i = 0; i < g_preview.nlock && shown < 8; i++) {
                    wchar_t piece[80];
                    nc_fmt(piece, 80, names[0] ? L"、%s" : L"%s", g_preview.locks[i].name);
                    wcscat_s(names, 360, piece);
                    shown++;
                }
                nc_fmt(ask, 700, L"将永久删除：\n%s\n%s%s\n删除不进回收站。系统关键进程不会被结束。",
                       g_preview.path,
                       g_preview.nlock ? L"并结束占用它的程序：" : L"没有程序占用它。",
                       g_preview.nlock ? names : L"");
                if (MessageBoxW(hwnd, ask, L"确认强力删除", MB_ICONWARNING | MB_OKCANCEL) == IDOK) {
                    job = (wchar_t *)calloc(NC_PATH, sizeof(wchar_t));
                    if (job) {
                        nc_copy(job, NC_PATH, g_preview.path);
                        g_force_busy = 1;
                        EnableWindow(g_btn_force, FALSE);
                        EnableWindow(g_btn_pick, FALSE);
                        SetWindowTextW(g_force_status, L"正在删除…");
                        if (!CreateThread(NULL, 0, delete_thread, job, 0, NULL)) {
                            free(job);
                            g_force_busy = 0;
                            EnableWindow(g_btn_pick, TRUE);
                        }
                    }
                }
            }
        }
        if (id == ID_F_ALL || id == ID_F_BG || id == ID_F_WIN || id == ID_F_SYS || id == ID_F_RISK ||
            id == ID_M_PORT || id == ID_M_SVC || id == ID_TAB_PORT || id == ID_TAB_PROC ||
            id == ID_TAB_CLEAN || id == ID_TAB_AV || id == ID_TAB_FORCE) {
            InvalidateRect(hwnd, NULL, TRUE);
            redraw_nav();
        }
        return 0;
    }
    case WM_NOTIFY:
        return on_notify((LPNMHDR)lp);
    case WM_GETMINMAXINFO: {
        MINMAXINFO *mm = (MINMAXINFO *)lp;
        mm->ptMinTrackSize.x = S(960);
        mm->ptMinTrackSize.y = S(640);
        return 0;
    }
    case WM_DESTROY:
        KillTimer(hwnd, 1);
        PostQuitMessage(0);
        return 0;
    default:
        break;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

int ui_run(HINSTANCE inst, int show) {
    WNDCLASSW wc;
    INITCOMMONCONTROLSEX icc;
    HWND hwnd;
    MSG msg;
    g_inst = inst;
    {
        HDC screen = GetDC(NULL);
        g_dpi = screen ? GetDeviceCaps(screen, LOGPIXELSX) : 96;
        if (screen) ReleaseDC(NULL, screen);
        if (g_dpi < 96) g_dpi = 96;
    }
    icc.dwSize = sizeof icc;
    icc.dwICC = ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    g_bg = CreateSolidBrush(COL_BG);
    g_panel = CreateSolidBrush(COL_PANEL);
    g_card = CreateSolidBrush(COL_CARD);
    g_accent = CreateSolidBrush(COL_ACCENT);
    g_side = CreateSolidBrush(COL_SIDE);
    g_white = CreateSolidBrush(COL_WHITE);
    g_font = CreateFontW(-S(15), 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                         OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    g_title_font = CreateFontW(-S(22), 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                               OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY, DEFAULT_PITCH, L"Microsoft YaHei UI");
    g_procs = (ProcRow *)calloc(NC_MAX_PROC, sizeof(ProcRow));
    g_ports = (PortRow *)calloc(NC_MAX_PORT, sizeof(PortRow));
    g_svcs = (SvcRow *)calloc(NC_MAX_SVC, sizeof(SvcRow));
    g_groups = (Group *)calloc(NC_MAX_PROC, sizeof(Group));
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"NetChengWindow";
    wc.hCursor = LoadCursor(NULL, IDC_ARROW);
    wc.hbrBackground = g_bg;
    RegisterClassW(&wc);
    hwnd = CreateWindowExW(0, L"NetChengWindow", L"净程", WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
                           CW_USEDEFAULT, CW_USEDEFAULT, S(1180), S(760), NULL, NULL, inst, NULL);
    if (!hwnd) return 1;
    ShowWindow(hwnd, show);
    UpdateWindow(hwnd);
    while (GetMessageW(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    return (int)msg.wParam;
}
