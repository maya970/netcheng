#include "nc.h"

#include <restartmanager.h>
#include <stdlib.h>
#include <stdio.h>

static int same_or_under(const wchar_t *path, const wchar_t *root) {
    wchar_t a[NC_PATH], b[NC_PATH];
    if (!path || !root || !path[0] || !root[0]) return 0;
    nc_norm(a, NC_PATH, path);
    nc_norm(b, NC_PATH, root);
    if (!a[0] || !b[0]) return 0;
    if (wcscmp(a, b) == 0) return 1;
    return nc_is_under(a, b);
}

static void env_path(const wchar_t *key, wchar_t *dst) {
    wchar_t buf[NC_PATH];
    dst[0] = 0;
    if (!GetEnvironmentVariableW(key, buf, NC_PATH)) return;
    nc_norm(dst, NC_PATH, buf);
}

int force_refused(const wchar_t *path, wchar_t *why, size_t cap) {
    wchar_t norm[NC_PATH];
    wchar_t windir[NC_PATH];
    wchar_t buf[NC_PATH];
    wchar_t pf[NC_PATH], pf86[NC_PATH], data[NC_PATH], ms[NC_PATH];
    nc_norm(norm, NC_PATH, path ? path : L"");
    if (wcslen(norm) < 4 || norm[1] != L':') {
        nc_copy(why, cap, L"只能删除本机磁盘上的文件夹。");
        return 1;
    }
    if (wcslen(norm) <= 3) {
        nc_copy(why, cap, L"不能删除磁盘根目录。");
        return 1;
    }
    if (GetWindowsDirectoryW(buf, NC_PATH)) {
        nc_norm(windir, NC_PATH, buf);
        if (same_or_under(norm, windir)) {
            nc_copy(why, cap, L"不能删除 Windows 目录。");
            return 1;
        }
    }
    env_path(L"ProgramFiles", pf);
    env_path(L"ProgramFiles(x86)", pf86);
    env_path(L"ProgramW6432", buf);
    if (same_or_under(norm, pf) || same_or_under(norm, pf86) || same_or_under(norm, buf)) {
        nc_copy(why, cap, L"不能删除 Program Files。");
        return 1;
    }
    env_path(L"ProgramData", data);
    if (data[0]) {
        nc_join(ms, NC_PATH, data, L"Microsoft");
        nc_norm(buf, NC_PATH, ms);
        if (same_or_under(norm, buf)) {
            nc_copy(why, cap, L"不能删除 ProgramData\\Microsoft。");
            return 1;
        }
    }
    if (nc_personal_root(norm)) {
        nc_copy(why, cap, L"不能删除用户主目录，或桌面、文档、下载、图片这些库的根目录。可以改选里面的子文件夹。");
        return 1;
    }
    if (why && cap) why[0] = 0;
    return 0;
}

static void pid_name(DWORD pid, wchar_t *name, size_t name_cap, wchar_t *user, size_t user_cap, int *got_exe) {
    HANDLE proc;
    HANDLE token = NULL;
    DWORD need = 0, nlen = 128, dlen = 128, sz = NC_PATH;
    BYTE stack[256];
    BYTE *raw = stack;
    wchar_t full[NC_PATH], account[128], domain[128];
    SID_NAME_USE use;
    *got_exe = 0;
    name[0] = 0;
    user[0] = 0;
    proc = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
    if (!proc) proc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
    if (!proc) return;
    if (QueryFullProcessImageNameW(proc, 0, full, &sz) && full[0]) {
        nc_basename(full, name, name_cap);
        *got_exe = 1;
    }
    if (OpenProcessToken(proc, TOKEN_QUERY, &token)) {
        GetTokenInformation(token, TokenUser, NULL, 0, &need);
        if (need > sizeof stack) raw = (BYTE *)malloc(need);
        if (raw && GetTokenInformation(token, TokenUser, raw, need ? need : (DWORD)sizeof stack, &need)) {
            TOKEN_USER *tu = (TOKEN_USER *)raw;
            nlen = 128;
            dlen = 128;
            if (LookupAccountSidW(NULL, tu->User.Sid, account, &nlen, domain, &dlen, &use)) {
                if (domain[0]) nc_fmt(user, user_cap, L"%s\\%s", domain, account);
                else nc_copy(user, user_cap, account);
            }
        }
        if (raw != stack) free(raw);
        CloseHandle(token);
    }
    CloseHandle(proc);
}

static void remember_pid(ForcePreview *out, DWORD pid) {
    ForceLock *lock;
    wchar_t user[128];
    int got = 0, i;
    if (pid == 0) return;
    for (i = 0; i < out->nlock; i++) if (out->locks[i].pid == pid) return;
    if (out->nlock >= NC_MAX_LOCK) {
        out->truncated = 1;
        user[0] = 0;
        {
            wchar_t name[72];
            wchar_t reason[80];
            int can;
            pid_name(pid, name, 72, user, 128, &got);
            can = got ? decide_kill(pid, name, user[0] ? user : NULL, reason, 80) : 0;
            if (!can) out->blocked = 1;
        }
        return;
    }
    lock = &out->locks[out->nlock];
    memset(lock, 0, sizeof *lock);
    lock->pid = pid;
    pid_name(pid, lock->name, 72, user, 128, &got);
    if (!got) {
        if (!lock->name[0]) nc_fmt(lock->name, 72, L"PID %u", (unsigned)pid);
        lock->can_kill = 0;
        if (pid == 4) nc_copy(lock->reason, 80, L"系统关键进程，已锁定");
        else nc_copy(lock->reason, 80, L"无法确认进程，已停止删除");
        out->blocked = 1;
        out->nlock++;
        return;
    }
    lock->can_kill = decide_kill(pid, lock->name, user[0] ? user : NULL, lock->reason, 80);
    if (!lock->can_kill) out->blocked = 1;
    out->nlock++;
}

static void rm_batch(ForcePreview *out, wchar_t paths[][NC_PATH], int count) {
    DWORD session = 0;
    WCHAR key[CCH_RM_SESSION_KEY + 1];
    LPCWSTR items[48];
    UINT need = 0, got = 0, i;
    DWORD reason = 0;
    DWORD status;
    RM_PROCESS_INFO *info = NULL;
    if (count <= 0) return;
    if (count > 48) count = 48;
    memset(key, 0, sizeof key);
    if (RmStartSession(&session, 0, key) != ERROR_SUCCESS) {
        nc_copy(out->why, 220, L"无法查询哪些程序占用了这个文件夹。");
        out->allowed = 0;
        return;
    }
    for (i = 0; i < (UINT)count; i++) items[i] = paths[i];
    status = RmRegisterResources(session, (UINT)count, items, 0, NULL, 0, NULL);
    if (status != ERROR_SUCCESS) {
        RmEndSession(session);
        return;
    }
    status = RmGetList(session, &need, &got, NULL, &reason);
    if (status == ERROR_MORE_DATA && need > 0) {
        if (need > 128) need = 128;
        info = (RM_PROCESS_INFO *)calloc(need, sizeof *info);
        if (info) {
            got = need;
            status = RmGetList(session, &need, &got, info, &reason);
        }
    }
    if (info && status == ERROR_SUCCESS) {
        for (i = 0; i < got; i++) remember_pid(out, info[i].Process.dwProcessId);
    }
    free(info);
    RmEndSession(session);
}

static int collect_paths(const wchar_t *root, wchar_t paths[][NC_PATH], int cap, int *truncated) {
    wchar_t *queue;
    int qn = 0, qcap = 64, n = 0, qi = 0;
    queue = (wchar_t *)calloc((size_t)qcap, NC_PATH * sizeof(wchar_t));
    if (!queue) return 0;
    nc_copy(queue, NC_PATH, root);
    qn = 1;
    while (qi < qn && n < cap) {
        wchar_t pattern[NC_PATH];
        HANDLE found;
        WIN32_FIND_DATAW fd;
        wchar_t *dir = queue + (size_t)qi * NC_PATH;
        qi++;
        nc_copy(paths[n], NC_PATH, dir);
        n++;
        nc_join(pattern, NC_PATH, dir, L"*");
        found = FindFirstFileW(pattern, &fd);
        if (found == INVALID_HANDLE_VALUE) continue;
        do {
            wchar_t child[NC_PATH];
            wchar_t norm_child[NC_PATH];
            if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
            nc_join(child, NC_PATH, dir, fd.cFileName);
            nc_norm(norm_child, NC_PATH, child);
            if (!same_or_under(norm_child, root)) continue;
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) continue;
            if (n >= cap) {
                *truncated = 1;
                break;
            }
            if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) && qn < qcap) {
                nc_copy(queue + (size_t)qn * NC_PATH, NC_PATH, child);
                qn++;
            } else if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                *truncated = 1;
            }
            nc_copy(paths[n], NC_PATH, child);
            n++;
        } while (n < cap && FindNextFileW(found, &fd));
        if (n >= cap) *truncated = 1;
        FindClose(found);
    }
    free(queue);
    return n;
}

int force_preview(const wchar_t *path, ForcePreview *out) {
    wchar_t keep[NC_PATH];
    wchar_t (*paths)[NC_PATH];
    int n, i, cap = 256;
    nc_copy(keep, NC_PATH, path ? path : L"");
    memset(out, 0, sizeof *out);
    nc_copy(out->path, NC_PATH, keep);
    if (!keep[0]) {
        nc_copy(out->why, 220, L"请选择一个文件夹。");
        return 0;
    }
    if (force_refused(keep, out->why, 220)) return 1;
    if (!nc_is_dir(keep)) {
        nc_copy(out->why, 220, L"请选择一个文件夹。");
        return 1;
    }
    out->allowed = 1;
    paths = (wchar_t (*)[NC_PATH])calloc((size_t)cap, sizeof *paths);
    if (!paths) {
        nc_copy(out->why, 220, L"内存不足，没有检查占用。");
        out->allowed = 0;
        return 1;
    }
    n = collect_paths(keep, paths, cap, &out->truncated);
    for (i = 0; i < n && out->allowed; i += 48) {
        int batch = n - i;
        if (batch > 48) batch = 48;
        rm_batch(out, paths + i, batch);
    }
    free(paths);
    if (!out->allowed) return 1;
    if (out->blocked) {
        for (i = 0; i < out->nlock; i++) {
            if (out->locks[i].can_kill) continue;
            nc_fmt(out->why, 220, L"「%s」正在占用这个文件夹（%s），已停止删除。",
                   out->locks[i].name, out->locks[i].reason[0] ? out->locks[i].reason : L"不能结束");
            break;
        }
        if (!out->why[0]) nc_copy(out->why, 220, L"有无法结束的程序正在占用这个文件夹，已停止删除。");
    } else if (out->nlock == 0) {
        nc_copy(out->why, 220, L"没有程序占用这个文件夹。确认后会直接删除，不进回收站。");
    } else {
        nc_copy(out->why, 220, L"确认后会结束占用它的程序，再删除文件夹，不进回收站。");
    }
    if (out->truncated) {
        wchar_t extra[220];
        nc_fmt(extra, 220, L"%s 文件很多，只检查了其中一部分。", out->why);
        nc_copy(out->why, 220, extra);
    }
    return 1;
}

static void clear_readonly(const wchar_t *path) {
    wchar_t longer[NC_PATH + 16];
    DWORD attrs;
    nc_longpath(longer, NC_PATH + 16, path);
    attrs = GetFileAttributesW(longer);
    if (attrs == INVALID_FILE_ATTRIBUTES) attrs = GetFileAttributesW(path);
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    if (attrs & FILE_ATTRIBUTE_READONLY) {
        attrs &= ~FILE_ATTRIBUTE_READONLY;
        if (!SetFileAttributesW(longer, attrs)) SetFileAttributesW(path, attrs);
    }
}

static int remove_path(const wchar_t *path, int directory) {
    wchar_t longer[NC_PATH + 16];
    nc_longpath(longer, NC_PATH + 16, path);
    clear_readonly(path);
    if (directory) {
        if (RemoveDirectoryW(longer) || RemoveDirectoryW(path)) return 1;
        return 0;
    }
    if (DeleteFileW(longer) || DeleteFileW(path)) return 1;
    return 0;
}

static int purge(const wchar_t *dir, const wchar_t *root, wchar_t *err, size_t cap) {
    wchar_t pattern[NC_PATH];
    HANDLE found;
    WIN32_FIND_DATAW fd;
    int ok = 1;
    nc_join(pattern, NC_PATH, dir, L"*");
    found = FindFirstFileW(pattern, &fd);
    if (found == INVALID_HANDLE_VALUE) return 1;
    do {
        wchar_t child[NC_PATH];
        int dirent;
        if (wcscmp(fd.cFileName, L".") == 0 || wcscmp(fd.cFileName, L"..") == 0) continue;
        nc_join(child, NC_PATH, dir, fd.cFileName);
        if (!same_or_under(child, root)) {
            ok = 0;
            continue;
        }
        dirent = (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) ? 1 : 0;
        if (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) {
            if (!remove_path(child, dirent) && err && !err[0]) nc_copy(err, cap, child);
            if (GetFileAttributesW(child) != INVALID_FILE_ATTRIBUTES) ok = 0;
            continue;
        }
        if (dirent) {
            if (!purge(child, root, err, cap)) ok = 0;
            if (!remove_path(child, 1)) {
                ok = 0;
                if (err && !err[0]) nc_copy(err, cap, child);
            }
        } else if (!remove_path(child, 0)) {
            ok = 0;
            if (err && !err[0]) nc_copy(err, cap, child);
        }
    } while (FindNextFileW(found, &fd));
    FindClose(found);
    return ok;
}

int force_execute(const wchar_t *path, wchar_t *err, size_t cap) {
    ForcePreview preview;
    DWORD pids[NC_MAX_LOCK];
    int n = 0, i, ended = 0;
    wchar_t fail[NC_PATH];
    if (err && cap) err[0] = 0;
    if (!force_preview(path, &preview) || !preview.allowed || preview.blocked) {
        nc_copy(err, cap, preview.why[0] ? preview.why : L"不能删除这个文件夹。");
        return 0;
    }
    for (i = 0; i < preview.nlock && n < NC_MAX_LOCK; i++) {
        if (preview.locks[i].can_kill) pids[n++] = preview.locks[i].pid;
    }
    if (n > 0) {
        if (!proc_kill_many(pids, n, 0, &ended, err, cap) || ended <= 0) {
            if (err && !err[0]) nc_copy(err, cap, L"占用这个文件夹的程序没有结束，已停止删除。");
            return 0;
        }
        Sleep(300);
    }
    if (force_refused(preview.path, err, cap)) return 0;
    fail[0] = 0;
    if (!purge(preview.path, preview.path, fail, NC_PATH) || !remove_path(preview.path, 1)) {
        if (nc_is_dir(preview.path)) {
            nc_fmt(err, cap, L"没有完全删除。%s", fail[0] ? fail : L"还有文件被占用。");
            return 0;
        }
    }
    if (nc_is_dir(preview.path)) {
        nc_copy(err, cap, L"文件夹还在。");
        return 0;
    }
    if (err && cap) err[0] = 0;
    return 1;
}

static void check_say(const wchar_t *text) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD n = 0;
    if (out && out != INVALID_HANDLE_VALUE) {
        WriteConsoleW(out, text, (DWORD)wcslen(text), &n, NULL);
        WriteConsoleW(out, L"\r\n", 2, &n, NULL);
    }
}

static void write_small(const wchar_t *path) {
    FILE *fp = _wfopen(path, L"wb");
    if (!fp) return;
    fputs("netcheng", fp);
    fclose(fp);
}

int force_self_check(void) {
    wchar_t why[220];
    wchar_t temp[NC_PATH];
    wchar_t dir[NC_PATH];
    wchar_t file[NC_PATH];
    wchar_t home_sub[NC_PATH];
    wchar_t err[220];
    wchar_t windir[NC_PATH];
    if (!force_refused(L"C:\\Windows", why, 220)) {
        check_say(L"force check failed: windows");
        return 1;
    }
    GetWindowsDirectoryW(windir, NC_PATH);
    if (!force_refused(windir, why, 220)) {
        check_say(L"force check failed: windir");
        return 1;
    }
    if (!nc_home()[0] || !force_refused(nc_home(), why, 220)) {
        check_say(L"force check failed: home");
        return 1;
    }
    nc_join(home_sub, NC_PATH, nc_home(), L"Downloads");
    if (!force_refused(home_sub, why, 220)) {
        check_say(L"force check failed: downloads root");
        return 1;
    }
    nc_join(home_sub, NC_PATH, nc_home(), L"Downloads\\netcheng-policy-only");
    if (force_refused(home_sub, why, 220)) {
        check_say(L"force check failed: downloads child");
        return 1;
    }
    if (!GetTempPathW(NC_PATH, temp)) {
        check_say(L"force check failed: temp");
        return 1;
    }
    nc_join(dir, NC_PATH, temp, L"netcheng-force-selftest");
    nc_join(file, NC_PATH, dir, L"a.txt");
    CreateDirectoryW(dir, NULL);
    write_small(file);
    {
        ForcePreview preview;
        force_preview(dir, &preview);
        if (!preview.allowed) {
            DeleteFileW(file);
            RemoveDirectoryW(dir);
            check_say(L"force check failed: temp dir refused");
            return 1;
        }
        if (preview.nlock > 0) {
            DeleteFileW(file);
            RemoveDirectoryW(dir);
            check_say(L"force checks passed, delete skipped because a process had the folder open");
            return 0;
        }
    }
    if (!force_execute(dir, err, 220) || nc_is_dir(dir)) {
        DeleteFileW(file);
        RemoveDirectoryW(dir);
        check_say(L"force check failed: delete");
        return 1;
    }
    check_say(L"force checks passed");
    return 0;
}
