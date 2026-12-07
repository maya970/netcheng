"""本机进程采样与结束。系统关键进程和服务不会被结束。"""

from __future__ import annotations

import os
import time
import threading
import traceback
from typing import Any

import psutil
from ctypes import wintypes, WinDLL, WINFUNCTYPE, create_unicode_buffer, byref

CORES = max(1, psutil.cpu_count(logical=True) or 1)

PROTECTED = frozenset({
    "system", "idle", "registry", "memory compression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe",
    "services.exe", "lsass.exe", "lsaiso.exe", "svchost.exe",
    "dwm.exe", "fontdrvhost.exe", "explorer.exe",
    "sihost.exe", "taskhostw.exe", "runtimebroker.exe",
    "searchhost.exe", "startmenuexperiencehost.exe",
    "textinputhost.exe", "ctfmon.exe", "shellexperiencehost.exe",
    "applicationframehost.exe", "systemsettings.exe",
    "securityhealthservice.exe", "securityhealthsystray.exe",
    "msmpeng.exe", "nissrv.exe", "sgrmbroker.exe",
    "spoolsv.exe", "audiodg.exe", "wmiprvse.exe", "dllhost.exe",
    "searchindexer.exe", "msiexec.exe", "trustedinstaller.exe",
    "tiworker.exe", "usocoreworker.exe", "logonui.exe", "userinit.exe",
    "dashost.exe", "comppkgsrv.exe", "backgroundtaskhost.exe", "lockapp.exe",
})

SERVICE_USERS = frozenset({
    "system", "local service", "network service", "local system",
})

FRIENDLY = {
    "chrome.exe": "Google Chrome",
    "msedge.exe": "Microsoft Edge",
    "firefox.exe": "Firefox",
    "brave.exe": "Brave",
    "opera.exe": "Opera",
    "qqbrowser.exe": "QQ浏览器",
    "360chrome.exe": "360极速浏览器",
    "360se.exe": "360安全浏览器",
    "wechat.exe": "微信",
    "weixin.exe": "微信",
    "qq.exe": "QQ",
    "tim.exe": "TIM",
    "dingtalk.exe": "钉钉",
    "feishu.exe": "飞书",
    "telegram.exe": "Telegram",
    "discord.exe": "Discord",
    "spotify.exe": "Spotify",
    "cloudmusic.exe": "网易云音乐",
    "steam.exe": "Steam",
    "code.exe": "Visual Studio Code",
    "cursor.exe": "Cursor",
    "windowsterminal.exe": "Windows Terminal",
    "powershell.exe": "PowerShell",
    "pwsh.exe": "PowerShell",
    "cmd.exe": "命令提示符",
    "python.exe": "Python",
    "pythonw.exe": "Python",
    "node.exe": "Node.js",
    "javaw.exe": "Java",
    "java.exe": "Java",
    "notepad.exe": "记事本",
    "explorer.exe": "资源管理器",
    "taskmgr.exe": "任务管理器",
    "searchhost.exe": "Windows 搜索",
    "startmenuexperiencehost.exe": "开始菜单",
    "textinputhost.exe": "输入法",
    "ctfmon.exe": "输入法",
    "applicationframehost.exe": "UWP 应用主机",
    "systemsettings.exe": "设置",
    "onedrive.exe": "OneDrive",
    "msedgewebview2.exe": "Edge WebView",
    "widgetboard.exe": "小组件",
    "phoneexperiencehost.exe": "手机连接",
    "securityhealthsystray.exe": "Windows 安全中心",
    "spoolsv.exe": "打印后台",
    "sihost.exe": "Shell 基础设施",
    "runtimebroker.exe": "运行时代理",
    "dllhost.exe": "COM 代理",
    "svchost.exe": "服务主机",
    "dwm.exe": "桌面窗口管理器",
    "lsass.exe": "本地安全机构",
    "services.exe": "服务控制管理器",
    "winlogon.exe": "Windows 登录",
    "audiodg.exe": "Windows 音频",
    "searchindexer.exe": "索引服务",
    "trustedinstaller.exe": "TrustedInstaller",
}

STATUS_TEXT = {
    "running": "运行中",
    "sleeping": "待机",
    "stopped": "已停止",
    "zombie": "僵尸",
    "disk-sleep": "磁盘等待",
    "idle": "空闲",
    "waking": "唤醒",
    "parked": "已挂起",
    "dead": "已结束",
}

_user32 = WinDLL("user32", use_last_error=True)
_WNDENUMPROC = WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
_user32.IsWindowVisible.argtypes = [wintypes.HWND]
_user32.IsWindowVisible.restype = wintypes.BOOL
_user32.GetWindowTextLengthW.argtypes = [wintypes.HWND]
_user32.GetWindowTextLengthW.restype = wintypes.INT
_user32.GetWindowTextW.argtypes = [wintypes.HWND, wintypes.LPWSTR, wintypes.INT]
_user32.GetWindowTextW.restype = wintypes.INT
_user32.GetWindowThreadProcessId.argtypes = [wintypes.HWND, wintypes.LPDWORD]
_user32.GetWindowThreadProcessId.restype = wintypes.DWORD
_user32.EnumWindows.argtypes = [_WNDENUMPROC, wintypes.LPARAM]
_user32.EnumWindows.restype = wintypes.BOOL


def is_admin() -> bool:
    try:
        return bool(WinDLL("shell32").IsUserAnAdmin())
    except OSError:
        return False


def is_service_account(username: str | None) -> bool:
    if not username:
        return False
    user = username.lower().split("\\")[-1]
    if user in SERVICE_USERS:
        return True
    return user.startswith("umfd-") or user.startswith("dwm-") or user.startswith("font driver host")


def decide_kill(pid: int, name: str, username: str | None) -> tuple[bool, str]:
    if pid == os.getpid():
        return False, "这是净程自己"
    lname = (name or "").lower()
    if pid in (0, 4) or lname in PROTECTED:
        return False, "系统关键进程，已锁定"
    if is_service_account(username):
        return False, "系统服务已锁定"
    if not username:
        return False, "没有足够权限，请用管理员身份启动后再结束"
    return True, ""


def _fallback_name(name: str) -> str:
    if name.lower().endswith(".exe"):
        return name[:-4]
    return name or "未知进程"


def _short_user(username: str | None) -> str:
    if not username:
        return "权限不足"
    return username.split("\\")[-1]


def visible_titles() -> dict[int, str]:
    found: dict[int, str] = {}

    @_WNDENUMPROC
    def _callback(hwnd, _lparam):
        try:
            if not _user32.IsWindowVisible(hwnd):
                return True
            length = _user32.GetWindowTextLengthW(hwnd)
            if length <= 0:
                return True
            buf = create_unicode_buffer(length + 1)
            _user32.GetWindowTextW(hwnd, buf, length + 1)
            title = buf.value.strip()
            if not title:
                return True
            pid = wintypes.DWORD()
            _user32.GetWindowThreadProcessId(hwnd, byref(pid))
            old = found.get(pid.value)
            if old is None or len(title) > len(old):
                found[pid.value] = title
        except Exception:
            return True
        return True

    _user32.EnumWindows(_callback, 0)
    return found


class Monitor:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.procs: dict[int, psutil.Process] = {}
        self.meta: dict[int, dict[str, Any]] = {}
        self.latest: dict[str, Any] | None = None
        self.cpu = 0.0
        self._thread: threading.Thread | None = None

    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._thread = threading.Thread(target=self._loop, name="netcheng-proc", daemon=True)
        self._thread.start()

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            if self.latest is None:
                return {
                    "ready": False,
                    "admin": is_admin(),
                    "self_pid": os.getpid(),
                    "cpu": 0,
                    "memory_used": 0,
                    "memory_total": 0,
                    "memory_percent": 0,
                    "rows": [],
                    "generated": time.time(),
                }
            return self.latest

    def _loop(self) -> None:
        self._sample(publish=False)
        time.sleep(0.7)
        while True:
            try:
                self._sample(publish=True)
            except Exception:
                traceback.print_exc()
            time.sleep(1.0)

    def _identity(self, proc: psutil.Process) -> dict[str, Any] | None:
        try:
            name = proc.name()
        except psutil.Error:
            return None
        cached = self.meta.get(proc.pid)
        if cached and cached.get("name") == name:
            return cached
        info: dict[str, Any] = {
            "name": name,
            "friendly": FRIENDLY.get(name.lower(), _fallback_name(name)),
        }
        try:
            info["exe"] = proc.exe()
        except psutil.Error:
            info["exe"] = ""
        try:
            info["user"] = proc.username()
        except psutil.Error:
            info["user"] = None
        try:
            info["cmd"] = " ".join(proc.cmdline())[:500]
        except psutil.Error:
            info["cmd"] = ""
        try:
            info["started"] = proc.create_time()
        except psutil.Error:
            info["started"] = 0
        self.meta[proc.pid] = info
        return info

    def _sample(self, publish: bool) -> None:
        try:
            fresh = list(psutil.process_iter())
        except psutil.Error:
            fresh = []
        titles = visible_titles() if publish else {}
        alive: set[int] = set()
        rows: list[dict[str, Any]] = []
        for item in fresh:
            pid = item.pid
            alive.add(pid)
            proc = self.procs.get(pid)
            if proc is None:
                proc = item
                self.procs[pid] = proc
                try:
                    proc.cpu_percent(None)
                except psutil.Error:
                    pass
                cpu = 0.0
            else:
                try:
                    cpu = proc.cpu_percent(None) / CORES
                except psutil.NoSuchProcess:
                    self.procs.pop(pid, None)
                    self.meta.pop(pid, None)
                    continue
                except psutil.Error:
                    cpu = 0.0
            if not publish:
                continue
            info = self._identity(proc)
            if not info:
                continue
            try:
                rss = proc.memory_info().rss
            except psutil.Error:
                rss = 0
            try:
                status = proc.status()
            except psutil.Error:
                status = "unknown"
            username = info.get("user")
            can_kill, reason = decide_kill(pid, info["name"], username)
            title = titles.get(pid, "")
            if is_service_account(username):
                category = "service"
            elif title:
                category = "window"
            else:
                category = "background"
            rows.append({
                "pid": pid,
                "name": info["name"],
                "friendly": info["friendly"],
                "cpu": round(max(0.0, cpu), 1),
                "memory": int(rss),
                "status": status,
                "status_text": STATUS_TEXT.get(status, status),
                "user": _short_user(username),
                "exe": info.get("exe") or "",
                "cmd": info.get("cmd") or "",
                "started": info.get("started") or 0,
                "window": title,
                "category": category,
                "can_kill": can_kill,
                "lock_reason": reason,
            })
        for pid in list(self.procs):
            if pid not in alive:
                self.procs.pop(pid, None)
                self.meta.pop(pid, None)
        if not publish:
            try:
                psutil.cpu_percent(None)
            except psutil.Error:
                pass
            return
        try:
            vm = psutil.virtual_memory()
            self.cpu = psutil.cpu_percent(None)
            mem_used, mem_total, mem_pct = vm.used, vm.total, vm.percent
        except psutil.Error:
            mem_used = mem_total = mem_pct = 0
        payload = {
            "ready": True,
            "admin": is_admin(),
            "self_pid": os.getpid(),
            "cpu": round(self.cpu or 0, 1),
            "memory_used": int(mem_used),
            "memory_total": int(mem_total),
            "memory_percent": round(mem_pct or 0, 1),
            "rows": rows,
            "generated": time.time(),
        }
        with self.lock:
            self.latest = payload


def kill_pids(pids: list[int]) -> dict[str, Any]:
    results = []
    for pid in pids[:30]:
        results.append(_kill_one(pid))
    ended = sum(1 for item in results if item.get("ok"))
    return {"ok": True, "ended": ended, "results": results}


def _kill_one(pid: int) -> dict[str, Any]:
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return {"pid": pid, "ok": False, "error": "无效的进程"}
    try:
        proc = psutil.Process(pid)
        name = proc.name()
        try:
            username = proc.username()
        except psutil.Error:
            username = None
    except psutil.NoSuchProcess:
        return {"pid": pid, "ok": False, "error": "进程已经退出"}
    except psutil.Error:
        return {"pid": pid, "ok": False, "error": "无法读取这个进程"}
    allowed, reason = decide_kill(pid, name, username)
    if not allowed:
        return {"pid": pid, "name": name, "ok": False, "error": reason}
    victims = []
    try:
        children = proc.children(recursive=True)
    except psutil.Error:
        children = []
    for child in children:
        try:
            cname = child.name()
            try:
                cuser = child.username()
            except psutil.Error:
                cuser = None
            ok, _why = decide_kill(child.pid, cname, cuser)
            if ok:
                victims.append(child)
        except psutil.Error:
            continue
    victims.append(proc)
    for target in victims:
        try:
            target.terminate()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(victims, timeout=2)
    for target in alive:
        try:
            target.kill()
        except psutil.Error:
            pass
    _gone, alive = psutil.wait_procs(victims, timeout=1)
    parent_alive = any(getattr(item, "pid", None) == pid for item in alive)
    if parent_alive:
        return {
            "pid": pid,
            "name": name,
            "ok": False,
            "error": "权限不足或进程拒绝退出。可以改用管理员身份启动后再试。",
        }
    return {"pid": pid, "name": name, "ok": True}


def run_self_check() -> None:
    ok, reason = decide_kill(4, "System", r"NT AUTHORITY\SYSTEM")
    assert ok is False and "锁定" in reason
    ok, reason = decide_kill(os.getpid(), "python.exe", os.environ.get("USERNAME"))
    assert ok is False and "净程" in reason
    ok, _reason = decide_kill(123456, "chrome.exe", os.environ.get("USERNAME") or "user")
    assert ok is True
    ok, _reason = decide_kill(200, "svchost.exe", os.environ.get("USERNAME") or "user")
    assert ok is False
    result = _kill_one(4)
    assert result["ok"] is False
    result = _kill_one(os.getpid())
    assert result["ok"] is False
    assert os.getpid() > 0
    print("processes checks passed")
