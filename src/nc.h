#ifndef NETCHENG_NC_H
#define NETCHENG_NC_H

#define _WIN32_WINNT 0x0601
#define WINVER 0x0601
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <shellapi.h>
#include <stdint.h>
#include <stddef.h>

#define NC_PATH 520
#define NC_MAX_PROC 2048
#define NC_MAX_PORT 1024
#define NC_MAX_SVC 1024

typedef struct ProcRow {
    DWORD pid;
    wchar_t name[48];
    wchar_t friendly[72];
    wchar_t user[48];
    wchar_t exe[300];
    wchar_t window[180];
    wchar_t listen[180];
    double cpu;
    uint64_t memory;
    int category; /* 0 后台, 1 有窗口, 2 系统服务账号 */
    int can_kill;
    wchar_t reason[80];
    int risk;
    wchar_t risk_why[96];
} ProcRow;

typedef struct PortRow {
    int tcp; /* 1 TCP, 0 UDP */
    wchar_t local[64];
    DWORD port;
    DWORD pid;
    wchar_t name[48];
    wchar_t friendly[72];
    int can_kill;
    wchar_t reason[80];
    int loopback;
    int any_addr;
    int risk;
    wchar_t risk_why[96];
} PortRow;

typedef struct SvcRow {
    wchar_t name[64];
    wchar_t display[128];
    DWORD state;
    DWORD pid;
    int can_stop;
    wchar_t reason[80];
    wchar_t start_type[16];
    wchar_t state_text[16];
} SvcRow;

typedef struct LiveInfo {
    double cpu;
    double mem_pct;
    uint64_t mem_used;
    uint64_t mem_total;
    int admin;
    DWORD self_pid;
    int ready;
    int nproc;
    int nport;
    int nsvc;
    int svc_ok;
} LiveInfo;

void nc_copy(wchar_t *dst, size_t cap, const wchar_t *src);
void nc_fmt(wchar_t *dst, size_t cap, const wchar_t *fmt, ...);
int nc_eq_i(const wchar_t *a, const wchar_t *b);
int nc_contains_i(const wchar_t *hay, const wchar_t *needle);
int nc_ends_i(const wchar_t *s, const wchar_t *suf);
int nc_has_i(const wchar_t *hay, const wchar_t *needle);
void nc_human_size(uint64_t n, wchar_t *dst, size_t cap);
int nc_is_admin(void);
void nc_basename(const wchar_t *path, wchar_t *dst, size_t cap);
void nc_ext(const wchar_t *name, wchar_t *dst, size_t cap);
void nc_norm(wchar_t *dst, size_t cap, const wchar_t *src);
void nc_longpath(wchar_t *dst, size_t cap, const wchar_t *src);
void nc_join(wchar_t *dst, size_t cap, const wchar_t *a, const wchar_t *b);
int nc_is_reparse(const wchar_t *path);
int nc_is_dir(const wchar_t *path);
int nc_is_file(const wchar_t *path);
int nc_is_under(const wchar_t *path, const wchar_t *root);
void nc_init_paths(void);
const wchar_t *nc_home(void);
int nc_personal_blocked(const wchar_t *norm_path);
int nc_personal_root(const wchar_t *path);

int decide_kill(DWORD pid, const wchar_t *name, const wchar_t *user, wchar_t *reason, size_t cap);
void friendly_name(const wchar_t *exe, wchar_t *dst, size_t cap);
void monitor_start(void);
int live_copy(LiveInfo *info, ProcRow *procs, int pcap, PortRow *ports, int ocap, SvcRow *svcs, int scap);
int proc_kill_many(const DWORD *pids, int count, int gentle, int *ended, wchar_t *err, size_t errcap);
int proc_self_check(void);

int port_enum(PortRow *dst, int cap);
int service_enum(SvcRow *dst, int cap, int *ok);
int svc_name_locked(const wchar_t *name);
int svc_stop(const wchar_t *name, wchar_t *err, size_t cap);
int svc_self_check(void);

#define WM_NC_RULES (WM_APP + 1)
#define WM_NC_PROGRESS (WM_APP + 2)
#define WM_NC_AV (WM_APP + 3)
#define WM_NC_FORCE (WM_APP + 4)

#define NC_RISK_OK 0
#define NC_RISK_NOTE 1
#define NC_RISK_SUS 2

void risk_apply(ProcRow *procs, int nproc, PortRow *ports, int nport);
const wchar_t *risk_label(int risk);
int risk_self_check(void);

#define AV_IDLE 0
#define AV_SCAN 1
#define AV_DONE 2
#define AV_CLEAN 3
#define AV_ERR 4

typedef struct AvThreat {
    wchar_t kind[16];
    wchar_t name[160];
    wchar_t path[NC_PATH];
    int checked;
} AvThreat;

typedef struct AvStatus {
    int state;
    int scan_type;
    int pct;
    int defender;
    int nthreat;
    wchar_t message[400];
    wchar_t current[220];
} AvStatus;

int av_defender_ready(void);
void av_status(AvStatus *out);
int av_copy_threats(AvThreat *dst, int cap);
void av_set_checked(int index, int on);
void av_begin(HWND hwnd, int scan_type, const wchar_t *folder);
void av_begin_clean(HWND hwnd);
void av_cancel(void);
int av_self_check(void);

#define NC_MAX_LOCK 32

typedef struct ForceLock {
    DWORD pid;
    wchar_t name[72];
    int can_kill;
    wchar_t reason[80];
} ForceLock;

typedef struct ForcePreview {
    wchar_t path[NC_PATH];
    int allowed;
    int blocked;
    int truncated;
    wchar_t why[220];
    int nlock;
    ForceLock locks[NC_MAX_LOCK];
} ForcePreview;

int force_refused(const wchar_t *path, wchar_t *why, size_t cap);
int force_preview(const wchar_t *path, ForcePreview *out);
int force_execute(const wchar_t *path, wchar_t *err, size_t cap);
int force_self_check(void);

void clean_init(void);
void clean_prepare_async(HWND hwnd);
int clean_ready(void);
int clean_view_count(void);

#define CLEAN_KIND_TREE 1
#define CLEAN_KIND_EXACT 2
#define CLEAN_KIND_RECYCLE 3
#define CLEAN_KIND_REG 4

typedef struct CleanView {
    wchar_t id[40];
    wchar_t group[24];
    wchar_t name[80];
    wchar_t desc[240];
    wchar_t unit[12];
    wchar_t sample[180];
    int index;
    int checked;
    int caution;
    int kind;
    uint64_t bytes;
    int files;
    int scanned;
} CleanView;

int clean_copy_views(CleanView *dst, int cap);
void clean_set_checked(int index, int on);

#define CLEAN_IDLE 0
#define CLEAN_SCAN 1
#define CLEAN_DONE 2
#define CLEAN_RUN 3
#define CLEAN_RESULT 4
#define CLEAN_ERR 5

typedef struct CleanStatus {
    int state;
    wchar_t message[400];
    wchar_t current[120];
    uint64_t found_bytes;
    int found_files;
    uint64_t freed_bytes;
    int freed_files;
    int failed;
    int skipped_rules;
} CleanStatus;

void clean_status(CleanStatus *out);
void clean_begin_scan(void);
void clean_begin_clean(void);
void clean_cancel(void);
int clean_self_check(void);

int ui_run(HINSTANCE inst, int show);

#endif
