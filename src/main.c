#include "nc.h"

int WINAPI wWinMain(HINSTANCE inst, HINSTANCE prev, LPWSTR cmd, int show) {
    (void)prev;
    nc_init_paths();
    if (cmd && wcsstr(cmd, L"--check")) {
        int code;
        if (!AttachConsole(ATTACH_PARENT_PROCESS)) AllocConsole();
        code = proc_self_check();
        if (code) return code;
        code = svc_self_check();
        if (code) return code;
        code = clean_self_check();
        if (code) return code;
        code = risk_self_check();
        if (code) return code;
        code = av_self_check();
        if (code) return code;
        return force_self_check();
    }
    clean_init();
    monitor_start();
    return ui_run(inst, show);
}
