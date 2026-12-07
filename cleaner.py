"""安全的本机垃圾扫描与清理。

只允许白名单里的缓存、临时文件和可选痕迹。
桌面、文档、下载、图片、聊天记录、浏览器密码和书签不会进入清理范围。
"""

from __future__ import annotations

import os
import stat
import time
import shutil
import threading
import winreg
from ctypes import wintypes, WinDLL, Structure, c_longlong, byref, sizeof
from dataclasses import dataclass, field
from typing import Callable

MAX_FILES = 200_000
GROUP_ORDER = ("系统垃圾", "浏览器缓存", "应用缓存", "使用痕迹")

PERSONAL_EXT = frozenset({
    ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf",
    ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".heic", ".raw", ".cr2",
    ".mp3", ".flac", ".wav", ".aac", ".m4a",
    ".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm",
    ".zip", ".rar", ".7z", ".tar", ".gz", ".iso",
    ".psd", ".ai", ".sketch", ".dwg",
    ".pst", ".ost", ".msg",
    ".txt", ".md", ".rtf", ".csv",
})
INSTALLER_EXT = frozenset({
    ".exe", ".msi", ".msix", ".msp", ".bat", ".cmd", ".ps1", ".dll",
})
DATA_EXT = frozenset({
    ".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".ldb", ".mdf", ".ndf",
})
CONFIG_EXT = frozenset({
    ".json", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".config",
})
TEMP_EXCLUDE = PERSONAL_EXT | INSTALLER_EXT | DATA_EXT | CONFIG_EXT
LOG_EXT = frozenset({
    ".log", ".xlog", ".old", ".bak", ".dmp", ".etl", ".txt", ".1", ".2", ".3",
})
TRACE_NAMES = frozenset({
    "history", "history-journal", "cookies", "cookies-journal",
    "visited links", "top sites", "top sites-journal",
    "cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm",
})
ALLOWED_REG_KEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs",
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery",
    r"Software\Microsoft\Internet Explorer\TypedURLs",
)
BROWSER_MARKERS = (
    "\\google\\chrome\\user data\\",
    "\\google\\chrome beta\\user data\\",
    "\\microsoft\\edge\\user data\\",
    "\\microsoft\\edge beta\\user data\\",
    "\\microsoft\\edgewebview\\user data\\",
    "\\bravesoftware\\brave-browser\\user data\\",
    "\\tencent\\qqbrowser\\user data\\",
    "\\vivaldi\\user data\\",
    "\\chromium\\user data\\",
    "\\360chrome\\chrome\\user data\\",
    "\\360chromex\\chrome\\user data\\",
    "\\360se6\\user data\\",
    "\\opera software\\opera stable\\",
    "\\mozilla\\firefox\\profiles\\",
)
LOG_MARKERS = (
    "\\tencent\\wechat\\log",
    "\\tencent\\xwechat\\log",
    "\\tencent\\wecom\\log",
    "\\tencent\\qq\\log",
    "\\tencent\\qq\\logs",
    "\\dingtalk\\log",
    "\\larkshell\\log",
    "\\feishu\\log",
    "\\baidunetdisk\\log",
    "\\baidunetdisk\\logs",
)
PRUNE_BASES = frozenset({
    "temp", "tmp", "tempstate", "cache", "cache2", "gpucache", "code cache",
    "dawncache", "shadercache", "grshadercache", "graphitedawncache",
    "media cache", "cachestorage", "scriptcache", "startupcache",
    "htmlcache", "inetcache", "download", "reportqueue", "reportarchive",
    "d3dscache", "caches", "npm-cache",
})
PROFILE_CACHE_NAMES = frozenset({
    "cache", "code cache", "gpucache", "dawncache", "shadercache",
    "grshadercache", "media cache", "graphitedawncache",
})
SKIP_USER_DATA = frozenset({
    "crashpad", "crash reports", "browser metrics", "safe browsing",
    "sslerrorassistant", "subresource filter", "crowd deny",
    "certificate revocation", "optimization hints", "pnacl", "widevinecdm",
    "swreporter", "component_crx_cache", "extensions_crx_cache",
    "meipreload", "hyphen-data", "zxcvbndata", "dictionaries",
    "origin trials", "file type policies", "thirdpartymodulelist64",
    "amount extraction heuristic regexes", "safety tips",
    "privacy sandbox attestations preloaded", "pki metadata",
    "tpcd metadata", "first party sets preloaded", "autofill states",
    "cookie readiness list", "segmentation_platform",
})

_kernel32 = WinDLL("kernel32", use_last_error=True)
_kernel32.GetFileAttributesW.argtypes = [wintypes.LPCWSTR]
_kernel32.GetFileAttributesW.restype = wintypes.DWORD
_INVALID_ATTRS = 0xFFFFFFFF
_REPARSE = 0x400

_shell32 = WinDLL("shell32", use_last_error=True)


class _QueryRBInfo(Structure):
    _fields_ = [
        ("cbSize", wintypes.DWORD),
        ("i64Size", c_longlong),
        ("i64NumItems", c_longlong),
    ]


_shell32.SHQueryRecycleBinW.argtypes = [wintypes.LPCWSTR, wintypes.LPVOID]
_shell32.SHQueryRecycleBinW.restype = wintypes.LONG
_shell32.SHEmptyRecycleBinW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.DWORD]
_shell32.SHEmptyRecycleBinW.restype = wintypes.LONG
_SHERB = 0x1 | 0x2 | 0x4


class SafetyError(Exception):
    pass


@dataclass
class Rule:
    id: str
    group: str
    name: str
    desc: str
    kind: str
    default: bool = True
    risk: str = "safe"
    roots: list[str] = field(default_factory=list)
    min_age_sec: int = 0
    suffixes: tuple[str, ...] | None = None
    exclude_suffixes: tuple[str, ...] | None = None
    prefixes: tuple[str, ...] | None = None
    max_depth: int = 10
    exact_paths: tuple[str, ...] = ()
    reg_keys: tuple[str, ...] = ()
    unit: str = "个文件"
    files: list[tuple[str, int, str]] = field(default_factory=list)
    byte_count: int = 0
    file_count: int = 0
    truncated: bool = False
    samples: list[dict] = field(default_factory=list)
    skip_personal: bool = False


def human_size(n: int) -> str:
    value = float(max(0, n))
    units = ("B", "KB", "MB", "GB", "TB")
    index = 0
    while value >= 1024 and index < len(units) - 1:
        value /= 1024
        index += 1
    if index == 0:
        return f"{int(value)} B"
    if value >= 100:
        return f"{value:.0f} {units[index]}"
    if value >= 10:
        return f"{value:.1f} {units[index]}"
    return f"{value:.2f} {units[index]}"


def norm(path: str) -> str:
    return os.path.normcase(os.path.abspath(strip_long(path)))


def win_long(path: str) -> str:
    abspath = os.path.abspath(strip_long(path))
    if abspath.startswith("\\\\?\\"):
        return abspath
    if abspath.startswith("\\\\"):
        return "\\\\?\\UNC\\" + abspath[2:]
    return "\\\\?\\" + abspath


def strip_long(path: str) -> str:
    if path.startswith("\\\\?\\UNC\\"):
        return "\\\\" + path[8:]
    if path.startswith("\\\\?\\"):
        return path[4:]
    return path


def entry_path(entry: os.DirEntry) -> str:
    return os.path.abspath(strip_long(entry.path))


def is_reparse(path: str) -> bool:
    raw = path if len(path) < 240 else win_long(path)
    attrs = _kernel32.GetFileAttributesW(raw)
    if attrs == _INVALID_ATTRS:
        attrs = _kernel32.GetFileAttributesW(win_long(path))
        if attrs == _INVALID_ATTRS:
            return False
    return bool(attrs & _REPARSE)


def is_under(path: str, root: str) -> bool:
    target = norm(path)
    base = norm(root)
    if target == base:
        return False
    try:
        return os.path.commonpath([target, base]) == base
    except ValueError:
        return False


def iter_dir(path: str):
    for candidate in (path, win_long(path)):
        try:
            iterator = os.scandir(candidate)
        except OSError:
            continue
        try:
            for entry in iterator:
                yield entry
        except OSError:
            pass
        finally:
            iterator.close()
        return


def dedupe(paths: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for path in paths:
        if not path:
            continue
        abspath = os.path.abspath(path)
        key = norm(abspath)
        if key in seen:
            continue
        seen.add(key)
        out.append(abspath)
    return out


def _structural(path: str) -> None:
    if len(path) < 3:
        raise SafetyError("路径过短")
    parts = [part for part in path.split("\\") if part]
    if len(parts) < 3:
        raise SafetyError("路径过浅，已拒绝")
    if (
        "\\program files" in path
        or "\\windows\\system32" in path
        or "\\windows\\syswow64" in path
        or "\\windows\\winsxs" in path
    ):
        raise SafetyError("系统目录已排除")
    home = norm(os.path.expanduser("~"))
    if path == home:
        raise SafetyError("用户目录已排除")
    for name in (
        "desktop", "documents", "downloads", "pictures", "videos",
        "music", "favorites", "contacts", "saved games", "links", "searches",
    ):
        personal = home + "\\" + name
        if path == personal or path.startswith(personal + "\\"):
            raise SafetyError("个人文件夹已排除")
    for needle in ("\\wechat files", "\\tencent files", "\\onedrive"):
        if needle + "\\" in path + "\\" or path.endswith(needle):
            raise SafetyError("聊天或网盘目录已排除")


def _is_temp_root(path: str) -> bool:
    if path.endswith("\\windows\\temp") or path.endswith("\\appdata\\local\\temp"):
        return True
    for key in ("TEMP", "TMP"):
        env = os.environ.get(key)
        if env and path == norm(env):
            base = path.split("\\")[-1]
            if base not in {"temp", "tmp"}:
                raise SafetyError("TEMP 指向了非常规目录，已拒绝")
            return True
    return False


def _enforce_safe_temp(rule: Rule) -> None:
    if rule.suffixes is not None:
        raise SafetyError("临时目录的默认清理不能只按少量扩展名放大范围")
    if not TEMP_EXCLUDE.issubset(set(rule.exclude_suffixes or ())):
        raise SafetyError("临时目录必须保留文档、安装包和数据库")
    if rule.min_age_sec < 600:
        raise SafetyError("临时文件需要保留最近 10 分钟")
    if rule.max_depth > 16:
        raise SafetyError("递归过深")


def _enforce_leftover(rule: Rule) -> None:
    if rule.default or rule.risk != "caution":
        raise SafetyError("安装包和文档必须手动勾选")
    if rule.min_age_sec < 86400:
        raise SafetyError("安装包和文档至少保留 1 天")
    suffixes = set(rule.suffixes or ())
    if not suffixes or not suffixes.issubset(PERSONAL_EXT | INSTALLER_EXT):
        raise SafetyError("可选清理的扩展名超出范围")
    if suffixes & DATA_EXT or suffixes & CONFIG_EXT:
        raise SafetyError("数据库和配置不能清理")
    if rule.max_depth > 16:
        raise SafetyError("递归过深")


def _has_cache_marker(path: str) -> bool:
    endings = (
        "\\cache", "\\code cache", "\\gpucache", "\\dawncache",
        "\\shadercache", "\\grshadercache", "\\graphitedawncache",
        "\\media cache", "\\cachestorage", "\\scriptcache", "\\cache2",
        "\\startupcache", "\\jumplistcache", "\\htmlcache",
    )
    return any(path.endswith(item) for item in endings)


def authorize_tree(root: str, rule: Rule) -> None:
    path = norm(root)
    _structural(path)
    if path.endswith("\\windows\\prefetch"):
        if rule.default or rule.max_depth != 0 or set(rule.suffixes or ()) != {".pf"}:
            raise SafetyError("预读取文件只能按手动选项清理")
        return
    if path.endswith("\\windows\\logs\\cbs"):
        if not set(rule.suffixes or ()).issubset({".log", ".cab", ".etl"}) or not rule.suffixes:
            raise SafetyError("更新日志类型不被允许")
        if rule.min_age_sec < 3 * 86400 or rule.max_depth > 2:
            raise SafetyError("更新日志清理条件过宽")
        return
    if path.endswith("\\windows\\softwaredistribution\\download"):
        if rule.max_depth > 8 or rule.suffixes is not None:
            raise SafetyError("更新下载缓存条件不被允许")
        return
    if path.endswith("\\windows\\minidump"):
        if set(rule.suffixes or ()) != {".dmp"} or rule.max_depth > 1:
            raise SafetyError("小型转储清理条件不被允许")
        return
    if path.endswith("\\microsoft\\windows\\explorer"):
        if rule.max_depth != 0 or tuple(rule.prefixes or ()) != ("thumbcache_",):
            raise SafetyError("缩略图缓存条件不被允许")
        if set(rule.suffixes or ()) != {".db"}:
            raise SafetyError("缩略图缓存条件不被允许")
        return
    if path.endswith("\\microsoft\\windows\\inetcache") or path.endswith("\\microsoft\\windows\\inetcache\\low"):
        if rule.max_depth > 8:
            raise SafetyError("浏览器旧缓存递归过深")
        return
    if path.endswith("\\microsoft\\windows\\caches") or path.endswith("\\d3dscache"):
        if rule.max_depth > 6:
            raise SafetyError("系统缓存递归过深")
        return
    if path.endswith("\\deliveryoptimization\\cache"):
        if rule.max_depth > 6:
            raise SafetyError("传递优化缓存递归过深")
        return
    if "\\microsoft\\windows\\wer\\" in path and path.endswith((
        "\\reportqueue", "\\reportarchive", "\\temp",
    )):
        if rule.max_depth > 6:
            raise SafetyError("错误报告递归过深")
        return
    if path.endswith("\\appdata\\local\\crashdumps"):
        if not set(rule.suffixes or ()).issubset({".dmp", ".mdmp"}) or not rule.suffixes:
            raise SafetyError("崩溃转储类型不被允许")
        if rule.max_depth > 2:
            raise SafetyError("崩溃转储递归过深")
        return
    if "\\appdata\\local\\packages\\" in path and path.endswith(("\\tempstate", "\\ac\\temp")):
        _enforce_safe_temp(rule)
        return
    if "\\appdata\\local\\packages\\" in path and path.endswith("\\ac\\inetcache"):
        if rule.min_age_sec == 0 and rule.suffixes is None and rule.max_depth <= 8:
            return
        raise SafetyError("应用缓存条件不被允许")
    if "\\mozilla\\firefox\\profiles\\" in path and path.endswith((
        "\\cache2", "\\startupcache", "\\jumplistcache",
    )):
        if rule.max_depth <= 10:
            return
        raise SafetyError("Firefox 缓存递归过深")
    if any(marker in path for marker in BROWSER_MARKERS) and _has_cache_marker(path):
        if "\\mozilla\\firefox\\profiles\\" in path:
            raise SafetyError("Firefox 路径不匹配")
        if rule.max_depth > 12:
            raise SafetyError("浏览器缓存递归过深")
        return
    if "\\appdata\\roaming\\cursor\\" in path or "\\appdata\\roaming\\code\\" in path:
        if _has_cache_marker(path) and not rule.default and rule.risk == "caution" and rule.max_depth <= 8:
            return
        raise SafetyError("编辑器目录里只有缓存可以清理，并且需要手动勾选")
    if any(path.endswith(marker) for marker in LOG_MARKERS):
        suffixes = set(rule.suffixes or ())
        if not suffixes or not suffixes.issubset(LOG_EXT) or rule.max_depth > 4:
            raise SafetyError("日志清理条件不被允许")
        return
    if path.endswith("\\appdata\\local\\steam\\htmlcache"):
        if rule.max_depth <= 8:
            return
        raise SafetyError("Steam 缓存递归过深")
    if path.endswith("\\cloudmusic\\cache") and "\\netease\\" in path:
        if rule.max_depth <= 8:
            return
        raise SafetyError("音乐缓存递归过深")
    dev_ends = (
        "\\pip\\cache", "\\npm-cache", "\\yarn\\cache",
        "\\nuget\\v3-cache", "\\nuget\\http-cache",
    )
    if any(path.endswith(item) for item in dev_ends):
        if rule.default or rule.risk != "caution":
            raise SafetyError("开发缓存必须手动勾选")
        if rule.max_depth > 10:
            raise SafetyError("开发缓存递归过深")
        return
    if path.endswith("\\microsoft\\windows\\recent"):
        if rule.default or rule.max_depth != 0 or set(rule.suffixes or ()) != {".lnk"}:
            raise SafetyError("最近使用记录必须手动勾选，且只能删除快捷方式")
        return
    if path.endswith("\\automaticdestinations") or path.endswith("\\customdestinations"):
        if "\\microsoft\\windows\\recent\\" not in path or rule.default or rule.max_depth != 0:
            raise SafetyError("跳转列表必须手动勾选")
        allowed = {".automaticdestinations-ms"} if path.endswith("\\automaticdestinations") else {".customdestinations-ms"}
        if {item.lower() for item in (rule.suffixes or ())} != allowed:
            raise SafetyError("跳转列表文件类型不被允许")
        return
    if _is_temp_root(path):
        if rule.skip_personal:
            _enforce_safe_temp(rule)
        else:
            _enforce_leftover(rule)
        return
    raise SafetyError("这个位置不在清理白名单内")


def authorize_exact(path: str) -> None:
    target = norm(path)
    name = os.path.basename(target).lower()
    _structural(target)
    if target.endswith("\\windows\\memory.dmp") and name == "memory.dmp":
        return
    if name not in TRACE_NAMES:
        raise SafetyError("这个文件不是允许清理的痕迹")
    blocked = ("places.sqlite", "login data", "\\bookmarks", "\\web data", "\\history provider")
    if any(part in target for part in blocked):
        raise SafetyError("书签、密码和历史库不能删除")
    if not any(marker in target for marker in BROWSER_MARKERS):
        raise SafetyError("痕迹文件不在已知浏览器目录")


def authorize_reg(key: str) -> None:
    if key not in ALLOWED_REG_KEYS:
        raise SafetyError("这个注册表位置不能清理")
    if not key.startswith("Software\\Microsoft\\"):
        raise SafetyError("注册表位置不被允许")


def match_file(name: str, rule: Rule) -> bool:
    low = name.lower()
    if low in {"desktop.ini", "ntuser.dat", "ntuser.ini", "ntuser.dat.log"}:
        return False
    if rule.prefixes and not any(low.startswith(prefix) for prefix in rule.prefixes):
        return False
    ext = os.path.splitext(low)[1]
    if rule.suffixes is not None and ext not in {item.lower() for item in rule.suffixes}:
        return False
    if rule.exclude_suffixes and ext in {item.lower() for item in rule.exclude_suffixes}:
        return False
    return True


def walk(root: str, rule: Rule):
    root = os.path.abspath(root)
    stack = [root]
    depth_of = {norm(root): 0}
    seen_dirs: set[str] = set()
    while stack:
        current = stack.pop()
        key = norm(current)
        if key in seen_dirs:
            continue
        seen_dirs.add(key)
        depth = depth_of.get(key, 0)
        for entry in iter_dir(current):
            try:
                if entry.is_symlink():
                    continue
                path = entry_path(entry)
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue
            if is_dir:
                if is_reparse(path):
                    continue
                if depth + 1 <= rule.max_depth:
                    child = norm(path)
                    depth_of[child] = depth + 1
                    stack.append(path)
                continue
            if not match_file(entry.name, rule):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if rule.min_age_sec and (time.time() - info.st_mtime) < rule.min_age_sec:
                continue
            yield path, int(info.st_size)


def collect_tree(rule: Rule, seen: set[str], on_progress: Callable[[int], None] | None = None):
    files: list[tuple[str, int, str]] = []
    total = 0
    for root in rule.roots:
        for path, size in walk(root, rule):
            key = norm(path)
            if key in seen:
                continue
            seen.add(key)
            files.append((path, size, root))
            total += size
            if on_progress and len(files) % 400 == 0:
                on_progress(total)
            if len(files) >= MAX_FILES:
                rule.truncated = True
                return files
    return files


def _sample_name(path: str, root: str) -> str:
    if root:
        try:
            return os.path.relpath(path, root)
        except ValueError:
            pass
    return os.path.basename(path)


def _store_samples(rule: Rule) -> None:
    ranked = sorted(rule.files, key=lambda item: item[1], reverse=True)[:6]
    rule.samples = [
        {"name": _sample_name(path, root)[:180], "bytes": size}
        for path, size, root in ranked
    ]


def query_recycle() -> tuple[int, int]:
    info = _QueryRBInfo()
    info.cbSize = sizeof(_QueryRBInfo)
    code = _shell32.SHQueryRecycleBinW(None, byref(info))
    if code < 0:
        return 0, 0
    return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))


def empty_recycle() -> bool:
    code = _shell32.SHEmptyRecycleBinW(None, None, _SHERB)
    return code >= 0


def _measure_key(subkey: str) -> tuple[int, int]:
    authorize_reg(subkey)
    count = 0
    size = 0
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            index = 0
            while True:
                try:
                    name, value, _typ = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                if name == "" and value in ("", b"", None):
                    continue
                count += 1
                size += len(str(name).encode("utf-16le", errors="ignore"))
                if isinstance(value, str):
                    size += len(value.encode("utf-16le", errors="ignore"))
                elif isinstance(value, bytes):
                    size += len(value)
                else:
                    size += 32
    except OSError:
        return count, size
    return count, size


def _safe_recent_child(name: str) -> bool:
    return 0 < len(name) <= 20 and all(ch.isalnum() or ch in "._-+" for ch in name)


def _clear_values(subkey: str) -> None:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE) as key:
            names = []
            index = 0
            while True:
                try:
                    names.append(winreg.EnumValue(key, index)[0])
                except OSError:
                    break
                index += 1
            for name in names:
                if name == "":
                    continue
                try:
                    winreg.DeleteValue(key, name)
                except OSError:
                    pass
    except OSError:
        pass


def clear_registry_key(subkey: str) -> None:
    authorize_reg(subkey)
    _clear_values(subkey)
    if not subkey.endswith("\\RecentDocs"):
        return
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, subkey, 0, winreg.KEY_READ) as key:
            children = []
            index = 0
            while True:
                try:
                    children.append(winreg.EnumKey(key, index))
                except OSError:
                    break
                index += 1
    except OSError:
        return
    for child in children:
        if _safe_recent_child(child):
            _clear_values(subkey + "\\" + child)


def _unlink(path: str) -> str:
    target = win_long(path) if len(os.path.abspath(path)) >= 240 else path
    try:
        os.remove(target)
        return "ok"
    except OSError:
        try:
            os.chmod(target, stat.S_IWRITE)
            os.remove(target)
            return "ok"
        except OSError:
            return "fail"


def delete_one(path: str, root: str, rule: Rule) -> str:
    if rule.kind == "exact":
        allowed = {norm(item) for item in rule.exact_paths}
        allowed.update(norm(item[0]) for item in rule.files)
        if norm(path) not in allowed:
            return "reject"
        try:
            authorize_exact(path)
        except SafetyError:
            return "reject"
    else:
        try:
            authorize_tree(root, rule)
        except SafetyError:
            return "reject"
        if not is_under(path, root):
            return "reject"
        if not match_file(os.path.basename(path), rule):
            return "reject"
    if rule.min_age_sec:
        try:
            mtime = os.stat(path).st_mtime
        except OSError:
            return "fail"
        if time.time() - mtime < rule.min_age_sec:
            return "reject"
    if os.path.isdir(path) or is_reparse(path):
        return "reject"
    return _unlink(path)


def should_prune(root: str) -> bool:
    return os.path.basename(norm(root)) in PRUNE_BASES


def prune_empty(root: str) -> None:
    if not should_prune(root):
        return
    root_key = norm(root)
    dirs: list[str] = []
    stack = [os.path.abspath(root)]
    seen: set[str] = set()
    while stack:
        current = stack.pop()
        key = norm(current)
        if key in seen:
            continue
        seen.add(key)
        dirs.append(current)
        if key != root_key and is_reparse(current):
            continue
        for entry in iter_dir(current):
            try:
                if entry.is_symlink():
                    continue
                path = entry_path(entry)
                if entry.is_dir(follow_symlinks=False) and not is_reparse(path):
                    stack.append(path)
            except OSError:
                continue
    for folder in sorted(dirs, key=len, reverse=True):
        if norm(folder) == root_key or not is_under(folder, root):
            continue
        try:
            os.rmdir(folder if len(folder) < 240 else win_long(folder))
        except OSError:
            pass


def disk_info() -> dict:
    drive = (os.environ.get("SYSTEMDRIVE") or "C:") + "\\"
    usage = shutil.disk_usage(drive)
    return {"drive": drive[:2], "free": usage.free, "total": usage.total}


def _temp_exclude() -> tuple[str, ...]:
    return tuple(sorted(TEMP_EXCLUDE))


def _finish_tree(rule: Rule) -> Rule | None:
    kept: list[str] = []
    seen: set[str] = set()
    for root in rule.roots:
        if not root or not os.path.isdir(root):
            continue
        root = os.path.abspath(root)
        key = norm(root)
        if key in seen:
            continue
        try:
            authorize_tree(root, rule)
        except SafetyError as exc:
            print(f"[净程] 已跳过 {root}: {exc}")
            continue
        seen.add(key)
        kept.append(root)
    if not kept:
        return None
    rule.roots = kept
    return rule


def _finish_exact(rule: Rule) -> Rule | None:
    kept: list[str] = []
    for path in rule.exact_paths:
        if not os.path.isfile(path):
            continue
        try:
            authorize_exact(path)
        except SafetyError as exc:
            print(f"[净程] 已跳过 {path}: {exc}")
            continue
        kept.append(os.path.abspath(path))
    if not kept:
        return None
    rule.exact_paths = tuple(kept)
    return rule


def _looks_like_profile(name: str) -> bool:
    low = name.lower()
    return low == "default" or low == "guest profile" or low.startswith("profile")


def _cache_roots_in(folder: str) -> list[str]:
    roots: list[str] = []
    for entry in iter_dir(folder):
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            path = entry_path(entry)
            if is_reparse(path):
                continue
        except OSError:
            continue
        low = entry.name.lower()
        if low in PROFILE_CACHE_NAMES:
            roots.append(path)
        elif low == "service worker":
            for sub in ("CacheStorage", "ScriptCache"):
                candidate = os.path.join(path, sub)
                if os.path.isdir(candidate) and not is_reparse(candidate):
                    roots.append(candidate)
    return roots


def _chromium_cache_roots(user_data: str) -> list[str]:
    roots: list[str] = []
    if not os.path.isdir(user_data):
        return roots
    for entry in iter_dir(user_data):
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            path = entry_path(entry)
            if is_reparse(path):
                continue
        except OSError:
            continue
        low = entry.name.lower()
        if low in PROFILE_CACHE_NAMES:
            roots.append(path)
            continue
        if low in SKIP_USER_DATA or low.startswith("."):
            continue
        if _looks_like_profile(entry.name):
            roots.extend(_cache_roots_in(path))
    return roots


def _trace_files_in(folder: str) -> list[str]:
    rels = (
        "History", "History-journal", "Visited Links",
        "Top Sites", "Top Sites-journal", "Cookies", "Cookies-journal",
        os.path.join("Network", "Cookies"), os.path.join("Network", "Cookies-journal"),
    )
    found = []
    for rel in rels:
        path = os.path.join(folder, rel)
        if os.path.isfile(path):
            found.append(path)
    return found


def _chromium_trace_files(user_data: str) -> list[str]:
    found: list[str] = []
    if not os.path.isdir(user_data):
        return found
    for entry in iter_dir(user_data):
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            if not _looks_like_profile(entry.name):
                continue
            path = entry_path(entry)
            if is_reparse(path):
                continue
        except OSError:
            continue
        found.extend(_trace_files_in(path))
    return found


def _add_tree(rules: list[Rule], rule: Rule) -> None:
    ready = _finish_tree(rule)
    if ready:
        rules.append(ready)


def _add_exact(rules: list[Rule], rule: Rule) -> None:
    ready = _finish_exact(rule)
    if ready:
        rules.append(ready)


def _package_roots(local: str) -> tuple[list[str], list[str]]:
    temps: list[str] = []
    caches: list[str] = []
    base = os.path.join(local, "Packages")
    if not local or not os.path.isdir(base):
        return temps, caches
    for entry in iter_dir(base):
        try:
            if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                continue
            path = entry_path(entry)
            if is_reparse(path):
                continue
        except OSError:
            continue
        mapping = (
            ("TempState", temps),
            (os.path.join("AC", "Temp"), temps),
            (os.path.join("AC", "INetCache"), caches),
        )
        for rel, bucket in mapping:
            candidate = os.path.join(path, rel)
            if os.path.isdir(candidate) and not is_reparse(candidate):
                bucket.append(candidate)
    return temps, caches


def build_rules() -> list[Rule]:
    local = os.environ.get("LOCALAPPDATA") or ""
    roaming = os.environ.get("APPDATA") or ""
    windir = os.environ.get("WINDIR") or os.environ.get("SystemRoot") or r"C:\Windows"
    programdata = os.environ.get("PROGRAMDATA") or r"C:\ProgramData"
    user_temps = dedupe([
        os.environ.get("TEMP") or "",
        os.environ.get("TMP") or "",
        os.path.join(local, "Temp") if local else "",
    ])
    windows_temp = [os.path.join(windir, "Temp")]
    rules: list[Rule] = []
    exclude = _temp_exclude()

    _add_tree(rules, Rule(
        id="user-temp",
        group="系统垃圾",
        name="用户临时文件",
        desc="超过 10 分钟没再改动的临时文件。文档、图片、压缩包、安装包、数据库和配置会留下。",
        kind="tree",
        roots=user_temps,
        min_age_sec=600,
        exclude_suffixes=exclude,
        max_depth=12,
        skip_personal=True,
    ))
    _add_tree(rules, Rule(
        id="windows-temp",
        group="系统垃圾",
        name="Windows 临时文件",
        desc="系统临时目录里超过 10 分钟的文件。个人文档和安装包会留下。",
        kind="tree",
        roots=windows_temp,
        min_age_sec=600,
        exclude_suffixes=exclude,
        max_depth=12,
        skip_personal=True,
    ))
    _add_tree(rules, Rule(
        id="temp-leftovers",
        group="系统垃圾",
        name="临时目录中的安装包和文档",
        desc="临时目录里超过 1 天的安装包、脚本和文档。可能还有用，所以默认不选。",
        kind="tree",
        default=False,
        risk="caution",
        roots=user_temps + windows_temp,
        min_age_sec=86400,
        suffixes=tuple(sorted(PERSONAL_EXT | INSTALLER_EXT)),
        max_depth=12,
    ))
    _add_tree(rules, Rule(
        id="inet-cache",
        group="系统垃圾",
        name="系统和旧版浏览器缓存",
        desc="Windows 互联网缓存。不包含书签和已下载文件。",
        kind="tree",
        roots=[os.path.join(local, "Microsoft", "Windows", "INetCache")] if local else [],
        max_depth=6,
    ))
    wer_roots = []
    for base in (
        os.path.join(local, "Microsoft", "Windows", "WER") if local else "",
        os.path.join(programdata, "Microsoft", "Windows", "WER"),
    ):
        for name in ("ReportArchive", "ReportQueue", "Temp"):
            if base:
                wer_roots.append(os.path.join(base, name))
    _add_tree(rules, Rule(
        id="wer",
        group="系统垃圾",
        name="错误报告",
        desc="程序崩溃后留下的错误报告，删除不影响系统运行。",
        kind="tree",
        roots=wer_roots,
        max_depth=5,
    ))
    _add_tree(rules, Rule(
        id="crash-dumps",
        group="系统垃圾",
        name="程序崩溃转储",
        desc="应用崩溃时生成的转储文件。",
        kind="tree",
        roots=[os.path.join(local, "CrashDumps")] if local else [],
        suffixes=(".dmp", ".mdmp"),
        max_depth=1,
    ))
    _add_tree(rules, Rule(
        id="minidump",
        group="系统垃圾",
        name="系统小型转储",
        desc="系统记录的小型崩溃转储。",
        kind="tree",
        roots=[os.path.join(windir, "Minidump")],
        suffixes=(".dmp",),
        max_depth=1,
    ))
    _add_exact(rules, Rule(
        id="memory-dmp",
        group="系统垃圾",
        name="完整内存转储",
        desc="蓝屏后可能留下的大转储文件，删除不影响开机。",
        kind="exact",
        exact_paths=(os.path.join(windir, "MEMORY.DMP"),),
        unit="个文件",
    ))
    _add_tree(rules, Rule(
        id="cbs-logs",
        group="系统垃圾",
        name="系统更新日志",
        desc="超过 3 天的 Windows 更新日志和压缩包。正在使用的日志会自动跳过。",
        kind="tree",
        roots=[os.path.join(windir, "Logs", "CBS")],
        suffixes=(".log", ".cab", ".etl"),
        min_age_sec=3 * 86400,
        max_depth=1,
    ))
    _add_tree(rules, Rule(
        id="update-download",
        group="系统垃圾",
        name="Windows 更新下载缓存",
        desc="已经下载的更新安装包缓存。系统需要时会重新下载。",
        kind="tree",
        roots=[os.path.join(windir, "SoftwareDistribution", "Download")],
        max_depth=6,
    ))
    _add_tree(rules, Rule(
        id="thumbcache",
        group="系统垃圾",
        name="缩略图缓存",
        desc="资源管理器的图片缩略图缓存，之后会自动重建。",
        kind="tree",
        roots=[os.path.join(local, "Microsoft", "Windows", "Explorer")] if local else [],
        prefixes=("thumbcache_",),
        suffixes=(".db",),
        max_depth=0,
    ))
    _add_tree(rules, Rule(
        id="windows-caches",
        group="系统垃圾",
        name="Windows 文件资源缓存",
        desc="系统缓存目录，删除后会按需重建。",
        kind="tree",
        roots=[os.path.join(local, "Microsoft", "Windows", "Caches")] if local else [],
        max_depth=4,
    ))
    _add_tree(rules, Rule(
        id="d3d-cache",
        group="系统垃圾",
        name="DirectX 着色器缓存",
        desc="显卡着色器缓存，删除后会自动重建。",
        kind="tree",
        roots=[os.path.join(local, "D3DSCache")] if local else [],
        max_depth=4,
    ))
    _add_tree(rules, Rule(
        id="delivery-cache",
        group="系统垃圾",
        name="传递优化缓存",
        desc="Windows 更新传递优化留下的缓存。",
        kind="tree",
        roots=[os.path.join(
            windir, "ServiceProfiles", "NetworkService", "AppData", "Local",
            "Microsoft", "Windows", "DeliveryOptimization", "Cache",
        )],
        max_depth=4,
    ))
    package_temps, package_inet = _package_roots(local)
    _add_tree(rules, Rule(
        id="store-temp",
        group="系统垃圾",
        name="微软商店应用临时文件",
        desc="各应用 Temp 目录里超过 10 分钟的临时文件，文档和安装包会留下。",
        kind="tree",
        roots=package_temps,
        min_age_sec=600,
        exclude_suffixes=exclude,
        max_depth=8,
        skip_personal=True,
    ))
    _add_tree(rules, Rule(
        id="store-inet",
        group="系统垃圾",
        name="微软商店应用网络缓存",
        desc="商店应用自己的网页缓存。",
        kind="tree",
        roots=package_inet,
        max_depth=6,
    ))
    _add_tree(rules, Rule(
        id="prefetch",
        group="系统垃圾",
        name="预读取文件",
        desc="系统会重新生成。一般不必清理，删掉后第一次打开程序可能稍慢。",
        kind="tree",
        default=False,
        risk="caution",
        roots=[os.path.join(windir, "Prefetch")],
        suffixes=(".pf",),
        max_depth=0,
    ))
    rules.append(Rule(
        id="recycle",
        group="系统垃圾",
        name="回收站",
        desc="清空回收站里已经删除的文件。清空后无法再从回收站找回。",
        kind="recycle",
        unit="项",
    ))

    browsers = [
        ("chrome", "Google Chrome", [os.path.join(local, "Google", "Chrome", "User Data")], "chromium"),
        ("edge", "Microsoft Edge", [os.path.join(local, "Microsoft", "Edge", "User Data")], "chromium"),
        ("edge-beta", "Microsoft Edge Beta", [os.path.join(local, "Microsoft", "Edge Beta", "User Data")], "chromium"),
        ("brave", "Brave", [os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")], "chromium"),
        ("qqbrowser", "QQ浏览器", [os.path.join(local, "Tencent", "QQBrowser", "User Data")], "chromium"),
        ("vivaldi", "Vivaldi", [os.path.join(local, "Vivaldi", "User Data")], "chromium"),
        ("chromium", "Chromium", [os.path.join(local, "Chromium", "User Data")], "chromium"),
        ("webview", "Edge WebView", [os.path.join(local, "Microsoft", "EdgeWebView", "User Data")], "chromium"),
        ("360chrome", "360极速浏览器", [
            os.path.join(local, "360Chrome", "Chrome", "User Data"),
            os.path.join(local, "360ChromeX", "Chrome", "User Data"),
        ], "chromium"),
        ("360se", "360安全浏览器", [
            os.path.join(roaming, "360se6", "User Data"),
            os.path.join(local, "360se6", "User Data"),
        ], "chromium"),
        ("opera", "Opera", [os.path.join(roaming, "Opera Software", "Opera Stable")], "opera"),
    ]
    for bid, label, folders, layout in browsers:
        cache_roots: list[str] = []
        traces: list[str] = []
        for folder in folders:
            if not folder or not os.path.isdir(folder):
                continue
            if layout == "opera":
                cache_roots.extend(_cache_roots_in(folder))
                traces.extend(_trace_files_in(folder))
            else:
                cache_roots.extend(_chromium_cache_roots(folder))
                traces.extend(_chromium_trace_files(folder))
        _add_tree(rules, Rule(
            id=f"cache-{bid}",
            group="浏览器缓存",
            name=f"{label} 缓存",
            desc="只清理缓存。书签、密码、历史和已下载文件都保留。浏览器开着时，被占用的文件会跳过。",
            kind="tree",
            roots=cache_roots,
            max_depth=8,
        ))
        _add_exact(rules, Rule(
            id=f"trace-{bid}",
            group="使用痕迹",
            name=f"{label} 历史和 Cookie",
            desc="会退出网站登录。不删除书签、密码和已下载文件。",
            kind="exact",
            default=False,
            risk="caution",
            exact_paths=tuple(traces),
        ))

    firefox_profiles = os.path.join(roaming, "Mozilla", "Firefox", "Profiles") if roaming else ""
    if firefox_profiles and os.path.isdir(firefox_profiles):
        caches: list[str] = []
        cookies: list[str] = []
        for entry in iter_dir(firefox_profiles):
            try:
                if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                    continue
                base = entry_path(entry)
                if is_reparse(base):
                    continue
            except OSError:
                continue
            for sub in ("cache2", "startupCache", "jumpListCache"):
                candidate = os.path.join(base, sub)
                if os.path.isdir(candidate):
                    caches.append(candidate)
            for name in ("cookies.sqlite", "cookies.sqlite-wal", "cookies.sqlite-shm"):
                candidate = os.path.join(base, name)
                if os.path.isfile(candidate):
                    cookies.append(candidate)
        _add_tree(rules, Rule(
            id="cache-firefox",
            group="浏览器缓存",
            name="Firefox 缓存",
            desc="只清理缓存。为了保住书签，不会删除 Firefox 的历史数据库。",
            kind="tree",
            roots=caches,
            max_depth=8,
        ))
        _add_exact(rules, Rule(
            id="trace-firefox",
            group="使用痕迹",
            name="Firefox Cookie",
            desc="会退出网站登录。不删除书签，也不会删除历史数据库。",
            kind="exact",
            default=False,
            risk="caution",
            exact_paths=tuple(cookies),
        ))

    log_roots = [
        os.path.join(roaming, "Tencent", "WeChat", "log"),
        os.path.join(roaming, "Tencent", "xwechat", "log"),
        os.path.join(local, "Tencent", "WeChat", "log"),
        os.path.join(local, "Tencent", "xwechat", "log"),
        os.path.join(roaming, "Tencent", "WeCom", "log"),
        os.path.join(roaming, "Tencent", "QQ", "Log"),
        os.path.join(roaming, "Tencent", "QQ", "Logs"),
        os.path.join(roaming, "DingTalk", "log"),
        os.path.join(local, "DingTalk", "log"),
        os.path.join(roaming, "LarkShell", "log"),
        os.path.join(local, "Feishu", "log"),
        os.path.join(roaming, "baidu", "BaiduNetdisk", "log"),
        os.path.join(local, "Baidu", "BaiduNetdisk", "log"),
    ]
    _add_tree(rules, Rule(
        id="app-logs",
        group="应用缓存",
        name="聊天和办公软件日志",
        desc="只删除日志文件，不删除聊天记录、图片和收到的文件。",
        kind="tree",
        roots=log_roots,
        suffixes=tuple(sorted(LOG_EXT)),
        max_depth=3,
    ))
    _add_tree(rules, Rule(
        id="steam-html",
        group="应用缓存",
        name="Steam 页面缓存",
        desc="Steam 界面的网页缓存，不包括已安装的游戏。",
        kind="tree",
        roots=[os.path.join(local, "Steam", "htmlcache")] if local else [],
        max_depth=6,
    ))
    _add_tree(rules, Rule(
        id="netease-cache",
        group="应用缓存",
        name="网易云音乐缓存",
        desc="播放缓存。你单独下载到音乐目录里的歌曲不会动。",
        kind="tree",
        roots=[
            os.path.join(local, "NetEase", "CloudMusic", "Cache"),
            os.path.join(local, "Netease", "CloudMusic", "Cache"),
        ] if local else [],
        max_depth=6,
    ))
    dev_items = [
        ("pip-cache", "pip 缓存", [os.path.join(local, "pip", "Cache")]),
        ("npm-cache", "npm 缓存", [
            os.path.join(local, "npm-cache"),
            os.path.join(roaming, "npm-cache"),
        ]),
        ("yarn-cache", "Yarn 缓存", [os.path.join(local, "Yarn", "Cache")]),
        ("nuget-cache", "NuGet 下载缓存", [
            os.path.join(local, "NuGet", "v3-cache"),
            os.path.join(local, "NuGet", "http-cache"),
        ]),
    ]
    for did, name, folders in dev_items:
        _add_tree(rules, Rule(
            id=did,
            group="应用缓存",
            name=name,
            desc="删除后下次安装会重新下载。默认不选。",
            kind="tree",
            default=False,
            risk="caution",
            roots=folders,
            max_depth=8,
        ))
    for did, name, folders in (
        ("cursor-cache", "Cursor 缓存", [os.path.join(roaming, "Cursor")]),
        ("vscode-cache", "VS Code 缓存", [os.path.join(roaming, "Code")]),
    ):
        roots: list[str] = []
        for folder in folders:
            if folder and os.path.isdir(folder):
                roots.extend(_cache_roots_in(folder))
        _add_tree(rules, Rule(
            id=did,
            group="应用缓存",
            name=name,
            desc="编辑器界面缓存。程序开着时部分文件会被占用并跳过。默认不选。",
            kind="tree",
            default=False,
            risk="caution",
            roots=roots,
            max_depth=6,
        ))

    recent = os.path.join(roaming, "Microsoft", "Windows", "Recent") if roaming else ""
    _add_tree(rules, Rule(
        id="recent-lnk",
        group="使用痕迹",
        name="最近使用的快捷方式",
        desc="只删除“最近使用”里的快捷方式，不删除原文件。",
        kind="tree",
        default=False,
        risk="caution",
        roots=[recent] if recent else [],
        suffixes=(".lnk",),
        max_depth=0,
    ))
    _add_tree(rules, Rule(
        id="jump-auto",
        group="使用痕迹",
        name="自动跳转列表",
        desc="任务栏最近项目的自动记录。不删除原文件。",
        kind="tree",
        default=False,
        risk="caution",
        roots=[os.path.join(recent, "AutomaticDestinations")] if recent else [],
        suffixes=(".automaticdestinations-ms",),
        max_depth=0,
    ))
    _add_tree(rules, Rule(
        id="jump-custom",
        group="使用痕迹",
        name="自定义跳转列表",
        desc="任务栏跳转列表的自定义记录。不删除原文件。",
        kind="tree",
        default=False,
        risk="caution",
        roots=[os.path.join(recent, "CustomDestinations")] if recent else [],
        suffixes=(".customdestinations-ms",),
        max_depth=0,
    ))
    reg = Rule(
        id="reg-traces",
        group="使用痕迹",
        name="运行和地址栏记录",
        desc="清除“运行”历史、地址栏记录、最近文档记录和搜索记录。不删除文件本身。",
        kind="registry",
        default=False,
        risk="caution",
        reg_keys=ALLOWED_REG_KEYS,
        unit="条记录",
    )
    for key in reg.reg_keys:
        authorize_reg(key)
    rules.append(reg)

    seen_ids: set[str] = set()
    unique: list[Rule] = []
    for rule in rules:
        if rule.id in seen_ids:
            continue
        seen_ids.add(rule.id)
        unique.append(rule)
    return unique


def public_item(rule: Rule) -> dict:
    return {
        "id": rule.id,
        "name": rule.name,
        "desc": rule.desc,
        "default": rule.default,
        "risk": rule.risk,
        "kind": rule.kind,
        "bytes": rule.byte_count,
        "files": rule.file_count,
        "unit": rule.unit,
        "truncated": rule.truncated,
        "samples": rule.samples,
    }


def group_public(rules: list[Rule]) -> list[dict]:
    buckets = {name: [] for name in GROUP_ORDER}
    for rule in rules:
        if rule.byte_count <= 0 and rule.file_count <= 0:
            continue
        buckets.get(rule.group, []).append(public_item(rule))
    groups = []
    for name in GROUP_ORDER:
        if buckets[name]:
            groups.append({"name": name, "items": buckets[name]})
    return groups


class Engine:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.scan_state = "idle"
        self.clean_state = "idle"
        self.found: list[Rule] = []
        self.public = self._status("idle", 0, "尚未扫描", 0, [])
        self.clean_public: dict = {"state": "idle"}

    def view_scan(self) -> dict:
        with self.lock:
            return self.public

    def view_clean(self) -> dict:
        with self.lock:
            return self.clean_public

    def begin_scan(self) -> dict:
        with self.lock:
            if self.clean_state == "running":
                return {"state": "blocked", "error": "清理还在进行，请稍候"}
            if self.scan_state == "running":
                return self.public
            self.scan_state = "running"
            self.found = []
            self.clean_state = "idle"
            self.clean_public = {"state": "idle"}
            self.public = self._status("running", 0, "正在准备扫描", 0, [])
            public = self.public
        threading.Thread(target=self._scan_worker, name="netcheng-scan", daemon=True).start()
        return public

    def begin_clean(self, ids: list[str]) -> dict:
        with self.lock:
            if self.scan_state != "done":
                return {"state": "blocked", "error": "请等扫描完成后再清理"}
            if self.clean_state == "running":
                return self.clean_public
            wanted = set(ids)
            selected = [rule for rule in self.found if rule.id in wanted]
            if not selected:
                return {"state": "blocked", "error": "请先勾选要清理的项目"}
            self.clean_state = "running"
            self.clean_public = {
                "state": "running",
                "percent": 0,
                "message": "正在清理",
                "freed": 0,
                "deleted": 0,
                "failed": 0,
            }
            rules = list(selected)
        threading.Thread(
            target=self._clean_worker,
            args=(rules,),
            name="netcheng-clean",
            daemon=True,
        ).start()
        return self.view_clean()

    def _status(self, state: str, percent: float, message: str, current_bytes: int, found: list[Rule]) -> dict:
        done = sum(rule.byte_count for rule in found)
        groups = group_public(found)
        return {
            "state": state,
            "percent": round(percent, 1),
            "message": message,
            "current_bytes": current_bytes,
            "total_bytes": done + max(0, current_bytes),
            "groups": groups,
            "checked_rules": len(found),
            "disk": disk_info(),
        }

    def _publish(self, state: str, percent: float, message: str, current_bytes: int, found: list[Rule]) -> None:
        data = self._status(state, percent, message, current_bytes, found)
        with self.lock:
            self.scan_state = state
            self.public = data

    def _scan_worker(self) -> None:
        try:
            rules = build_rules()
            seen: set[str] = set()
            found: list[Rule] = []
            total = max(1, len(rules))
            print(f"[净程] 开始扫描，共 {len(rules)} 类")
            for index, rule in enumerate(rules):
                percent = index / total * 100
                self._publish("running", percent, f"正在扫描 {rule.name}", 0, found)
                try:
                    self._scan_rule(rule, seen, found, percent)
                except Exception as exc:
                    print(f"[净程] {rule.name} 扫描失败: {exc}")
            self.found = found
            discovered = sum(rule.byte_count for rule in found)
            self._publish("done", 100, "扫描完成", 0, found)
            print(f"[净程] 扫描完成，可清理 {human_size(discovered)}")
        except Exception as exc:
            with self.lock:
                self.scan_state = "error"
                self.public = {
                    "state": "error",
                    "percent": 0,
                    "message": "扫描失败",
                    "error": str(exc),
                    "current_bytes": 0,
                    "total_bytes": 0,
                    "groups": [],
                    "disk": disk_info(),
                }
            print(f"[净程] 扫描失败: {exc}")

    def _scan_rule(self, rule: Rule, seen: set[str], found: list[Rule], percent: float) -> None:
        if rule.kind == "recycle":
            size, count = query_recycle()
            rule.byte_count = size
            rule.file_count = count
        elif rule.kind == "registry":
            count = 0
            size = 0
            for key in rule.reg_keys:
                part_count, part_size = _measure_key(key)
                count += part_count
                size += part_size
            rule.byte_count = size
            rule.file_count = count
        elif rule.kind == "exact":
            files = []
            for path in rule.exact_paths:
                try:
                    authorize_exact(path)
                except SafetyError:
                    continue
                key = norm(path)
                if key in seen or not os.path.isfile(path):
                    continue
                try:
                    size = os.path.getsize(path)
                except OSError:
                    continue
                seen.add(key)
                files.append((path, int(size), ""))
            rule.files = files
            rule.byte_count = sum(item[1] for item in files)
            rule.file_count = len(files)
            _store_samples(rule)
        else:
            def on_progress(current: int) -> None:
                self._publish("running", percent, f"正在扫描 {rule.name}", current, found)

            files = collect_tree(rule, seen, on_progress)
            rule.files = files
            rule.byte_count = sum(item[1] for item in files)
            rule.file_count = len(files)
            _store_samples(rule)
        if rule.byte_count > 0 or rule.file_count > 0:
            found.append(rule)

    def _clean_worker(self, rules: list[Rule]) -> None:
        freed = 0
        deleted = 0
        failed = 0
        errors: list[str] = []
        total_steps = 0
        for rule in rules:
            if rule.kind in {"recycle", "registry"}:
                total_steps += 1
            else:
                total_steps += max(1, len(rule.files))
        total_steps = max(1, total_steps)
        done_steps = 0

        def publish(message: str) -> None:
            percent = min(100, done_steps / total_steps * 100)
            with self.lock:
                self.clean_public = {
                    "state": "running",
                    "percent": round(percent, 1),
                    "message": message,
                    "freed": freed,
                    "deleted": deleted,
                    "failed": failed,
                }

        try:
            for rule in rules:
                publish(f"正在清理 {rule.name}")
                if rule.kind == "recycle":
                    before = rule.byte_count
                    if empty_recycle():
                        freed += before
                        deleted += rule.file_count
                        rule.byte_count = 0
                        rule.file_count = 0
                    else:
                        failed += 1
                        errors.append("回收站正在使用或没有权限")
                    done_steps += 1
                elif rule.kind == "registry":
                    before = rule.byte_count
                    count = rule.file_count
                    try:
                        for key in rule.reg_keys:
                            clear_registry_key(key)
                        freed += before
                        deleted += count
                        rule.byte_count = 0
                        rule.file_count = 0
                        rule.files = []
                    except SafetyError:
                        failed += 1
                        errors.append(rule.name)
                    done_steps += 1
                else:
                    remaining = []
                    for path, size, root in rule.files:
                        result = delete_one(path, root, rule)
                        if result == "ok":
                            freed += size
                            deleted += 1
                        else:
                            failed += 1
                            remaining.append((path, size, root))
                            if len(errors) < 6:
                                errors.append(os.path.basename(path))
                        done_steps += 1
                        if done_steps % 200 == 0:
                            publish(f"正在清理 {rule.name}")
                    rule.files = remaining
                    rule.byte_count = sum(item[1] for item in remaining)
                    rule.file_count = len(remaining)
                    _store_samples(rule)
                    if rule.kind == "tree":
                        for root in rule.roots:
                            prune_empty(root)
            self.found = [rule for rule in self.found if rule.byte_count > 0 or rule.file_count > 0]
            groups = group_public(self.found)
            remaining_bytes = sum(rule.byte_count for rule in self.found)
            with self.lock:
                self.public = self._status("done", 100, "扫描完成", 0, self.found)
                self.clean_state = "done"
                self.clean_public = {
                    "state": "done",
                    "percent": 100,
                    "message": "清理完成",
                    "freed": freed,
                    "deleted": deleted,
                    "failed": failed,
                    "errors": errors,
                    "groups": groups,
                    "total_bytes": remaining_bytes,
                    "disk": disk_info(),
                }
            print(f"[净程] 清理完成，释放 {human_size(freed)}")
        except Exception as exc:
            with self.lock:
                self.clean_state = "error"
                self.clean_public = {
                    "state": "error",
                    "error": str(exc),
                    "freed": freed,
                    "deleted": deleted,
                    "failed": failed,
                }


def run_self_check() -> None:
    import shutil as _shutil
    import tempfile

    home = os.path.expanduser("~")
    documents = os.path.join(home, "Documents")
    bad_rule = Rule(
        id="bad", group="系统垃圾", name="bad", desc="", kind="tree",
        roots=[documents], min_age_sec=600, exclude_suffixes=_temp_exclude(),
        max_depth=4, skip_personal=True,
    )
    for bad in (r"C:\Windows", home, documents, r"C:\Windows\System32", os.path.join(home, "Desktop")):
        try:
            authorize_tree(bad, bad_rule)
        except SafetyError:
            pass
        else:
            raise AssertionError("危险路径没有被拒绝: " + bad)
    try:
        authorize_exact(os.path.join(home, "places.sqlite"))
        raise AssertionError("places.sqlite 应被拒绝")
    except SafetyError:
        pass
    try:
        clear_registry_key(r"Software\Microsoft\Windows\CurrentVersion\Run")
        raise AssertionError("启动项注册表应被拒绝")
    except SafetyError:
        pass

    rules = build_rules()
    ids = {rule.id for rule in rules}
    temp_root = os.environ.get("TEMP") or ""
    assert os.path.isdir(temp_root), "TEMP 不存在"
    assert "user-temp" in ids, "用户临时文件规则缺失"
    user_rule = next(rule for rule in rules if rule.id == "user-temp")
    assert user_rule.default is True and user_rule.min_age_sec >= 600
    for rule in rules:
        for root in rule.roots:
            authorize_tree(root, rule)
        for path in rule.exact_paths:
            authorize_exact(path)
        for key in rule.reg_keys:
            authorize_reg(key)
        if rule.id == "prefetch":
            assert rule.default is False
        if rule.id.startswith("trace-"):
            assert rule.default is False
    prefetch = next((rule for rule in rules if rule.id == "prefetch"), None)
    if prefetch:
        assert prefetch.default is False

    sandbox = tempfile.mkdtemp(prefix="netcheng-check-")
    old_name = "netcheng-selftest-old.tmp"
    new_name = "netcheng-selftest-new.tmp"
    pdf_name = "netcheng-selftest-note.pdf"
    old_path = os.path.join(temp_root, old_name)
    new_path = os.path.join(temp_root, new_name)
    pdf_path = os.path.join(temp_root, pdf_name)
    try:
        nested = os.path.join(sandbox, "sub")
        os.makedirs(nested)
        old_sandbox = os.path.join(sandbox, "old.tmp")
        new_sandbox = os.path.join(sandbox, "new.tmp")
        pdf_sandbox = os.path.join(sandbox, "note.pdf")
        log_sandbox = os.path.join(nested, "x.log")
        desktop = os.path.join(sandbox, "desktop.ini")
        for path, content in (
            (old_sandbox, b"old"),
            (new_sandbox, b"new"),
            (pdf_sandbox, b"pdf"),
            (log_sandbox, b"log"),
            (desktop, b"ini"),
        ):
            with open(path, "wb") as handle:
                handle.write(content)
        old_stamp = time.time() - 7200
        os.utime(old_sandbox, (old_stamp, old_stamp))
        os.utime(log_sandbox, (old_stamp, old_stamp))
        os.utime(pdf_sandbox, (old_stamp, old_stamp))
        sandbox_rule = Rule(
            id="sandbox", group="系统垃圾", name="sandbox", desc="", kind="tree",
            roots=[sandbox], min_age_sec=600, exclude_suffixes=_temp_exclude(),
            max_depth=4, skip_personal=True,
        )
        names = {os.path.basename(path) for path, _size in walk(sandbox, sandbox_rule)}
        assert "old.tmp" in names, names
        assert "x.log" in names, names
        assert "new.tmp" not in names, names
        assert "note.pdf" not in names, names
        assert "desktop.ini" not in names, names

        with open(old_path, "wb") as handle:
            handle.write(b"junk")
        with open(new_path, "wb") as handle:
            handle.write(b"fresh")
        with open(pdf_path, "wb") as handle:
            handle.write(b"keep")
        os.utime(old_path, (old_stamp, old_stamp))
        assert delete_one(old_path, user_rule.roots[0] if is_under(old_path, user_rule.roots[0]) else temp_root, user_rule) == "ok"
        assert not os.path.exists(old_path)
        fresh_root = next(root for root in user_rule.roots if is_under(new_path, root))
        assert delete_one(new_path, fresh_root, user_rule) == "reject"
        assert os.path.exists(new_path)
        assert delete_one(pdf_path, fresh_root, user_rule) == "reject"
        assert os.path.exists(pdf_path)
        notepad = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "notepad.exe")
        assert delete_one(notepad, user_rule.roots[0], user_rule) == "reject"
        assert os.path.exists(notepad)
        size, count = query_recycle()
        assert size >= 0 and count >= 0
    finally:
        for path in (old_path, new_path, pdf_path):
            try:
                os.remove(path)
            except OSError:
                pass
        _shutil.rmtree(sandbox, ignore_errors=True)
    print("cleaner checks passed")
