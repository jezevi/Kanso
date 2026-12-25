"""Zero-dependency native Windows System Tray icon (ctypes Win32) and Task Scheduler autostart."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
from pathlib import Path
import subprocess
import sys
import threading
import time
from typing import Callable

AUTOSTART_TASK_NAME = "KansoAutoStart"
LEGACY_AUTOSTART_TASK_NAME = "OpenGateAutoStart"

_WM_USER = 0x0400
_WM_TRAY = _WM_USER + 20
_WM_COMMAND = 0x0111
_WM_CLOSE = 0x0010
_WM_QUERYENDSESSION = 0x0011
_WM_ENDSESSION = 0x0016
_WM_DESTROY = 0x0002
_WM_POWERBROADCAST = 0x0218
_PBT_APMRESUMESUSPEND = 0x0007
_PBT_APMRESUMEAUTOMATIC = 0x0012
_WM_LBUTTONUP = 0x0202
_WM_LBUTTONDBLCLK = 0x0203
_WM_RBUTTONUP = 0x0205

_NIM_ADD = 0x00000000
_NIM_MODIFY = 0x00000001
_NIM_DELETE = 0x00000002

_NIF_MESSAGE = 0x00000001
_NIF_ICON = 0x00000002
_NIF_TIP = 0x00000004

_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x00000010
_LR_DEFAULTSIZE = 0x00000040
_IDI_APPLICATION = 32512

_MF_STRING = 0x00000000
_MF_SEPARATOR = 0x00000800
_TPM_LEFTALIGN = 0x0000
_TPM_BOTTOMALIGN = 0x0020
_TPM_RETURNCMD = 0x0100
_TPM_NONOTIFY = 0x0080

_ID_SHOW = 1001
_ID_TOGGLE = 1002
_ID_EXIT = 1003

_HWND_MESSAGE = wintypes.HWND(-3)

if sys.platform == "win32":
    _LRESULT = ctypes.c_ssize_t
    _WNDPROC = ctypes.WINFUNCTYPE(
        _LRESULT,
        wintypes.HWND,
        wintypes.UINT,
        wintypes.WPARAM,
        wintypes.LPARAM,
    )

    class _WNDCLASSEXW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.UINT),
            ("style", wintypes.UINT),
            ("lpfnWndProc", _WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
            ("hIconSm", wintypes.HICON),
        ]

    class _NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", ctypes.c_byte * 16),
            ("hBalloonIcon", wintypes.HICON),
        ]


def _scheduler_path() -> str:
    directory = ctypes.create_unicode_buffer(32768)
    size = ctypes.windll.kernel32.GetSystemDirectoryW(directory, len(directory))
    if not 0 < size < len(directory):
        raise OSError("Не удалось определить системную папку Windows")
    return str(Path(directory.value) / "schtasks.exe")


def get_autostart_enabled() -> bool:
    """Return True if the Kanso Task Scheduler logon task exists."""
    if sys.platform != "win32":
        return False
    try:
        proc = subprocess.run(
            [_scheduler_path(), "/Query", "/TN", AUTOSTART_TASK_NAME],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            timeout=3,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _extract_task_executable(xml_text: str) -> str:
    """Extract <Exec><Command> path from a Task Scheduler XML export."""
    import xml.etree.ElementTree as ET

    root = ET.fromstring(xml_text)
    for elem in root.iter():
        tag = elem.tag.split("}", 1)[-1]
        if tag == "Command" and elem.text:
            return elem.text.strip().strip('"')
    return ""


def repair_autostart_if_stale(target_cmd: str) -> tuple[bool, str]:
    """Rewrite KansoAutoStart task only when its recorded executable path no longer exists."""
    if sys.platform != "win32":
        return False, ""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            [_scheduler_path(), "/Query", "/TN", AUTOSTART_TASK_NAME, "/XML"],
            capture_output=True,
            creationflags=flags,
            timeout=3,
        )
        if proc.returncode != 0 or not proc.stdout:
            return False, ""
        raw_xml = proc.stdout
        if isinstance(raw_xml, bytes):
            if raw_xml.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in raw_xml[:100]:
                xml_text = raw_xml.decode("utf-16", errors="replace")
            else:
                xml_text = raw_xml.decode("utf-8", errors="replace")
        else:
            xml_text = str(raw_xml)
        recorded_exe = _extract_task_executable(xml_text)
        if not recorded_exe:
            return False, ""
        if Path(recorded_exe).exists():
            return False, ""
        return set_autostart_enabled(True, target_cmd)
    except Exception:
        return False, ""


def set_autostart_enabled(enabled: bool, target_cmd: str) -> tuple[bool, str]:
    """Create or remove the elevated Task Scheduler logon entry for Kanso."""
    if sys.platform != "win32":
        return False, "Автозапуск поддерживается только в Windows"

    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        # Clean up legacy OpenGateAutoStart task if present.
        subprocess.run(
            [_scheduler_path(), "/Delete", "/TN", LEGACY_AUTOSTART_TASK_NAME, "/F"],
            capture_output=True,
            creationflags=flags,
            timeout=3,
        )
        if enabled:
            proc = subprocess.run(
                [
                    _scheduler_path(),
                    "/Create",
                    "/TN",
                    AUTOSTART_TASK_NAME,
                    "/TR",
                    target_cmd,
                    "/SC",
                    "ONLOGON",
                    "/RL",
                    "HIGHEST",
                    "/F",
                ],
                capture_output=True,
                text=True,
                encoding="cp866",
                errors="replace",
                creationflags=flags,
                timeout=5,
            )
            if proc.returncode == 0:
                return True, "Автозапуск с Windows включён (Планировщик задач)"
            err = (proc.stderr or proc.stdout or "").strip() or f"код {proc.returncode}"
            return False, f"Не удалось включить автозапуск ({err})"

        proc = subprocess.run(
            [_scheduler_path(), "/Delete", "/TN", AUTOSTART_TASK_NAME, "/F"],
            capture_output=True,
            text=True,
            encoding="cp866",
            errors="replace",
            creationflags=flags,
            timeout=5,
        )
        if proc.returncode == 0 or not get_autostart_enabled():
            return True, "Автозапуск с Windows отключён"
        err = (proc.stderr or proc.stdout or "").strip() or f"код {proc.returncode}"
        return False, f"Не удалось отключить автозапуск ({err})"
    except Exception as exc:
        return False, f"Ошибка планировщика задач: {exc}"


def _configure_win32_apis() -> tuple[Any, Any, Any]:
    """Configure explicit 64-bit-safe ctypes signatures for Win32 tray calls."""
    user32 = ctypes.windll.user32
    shell32 = ctypes.windll.shell32
    kernel32 = ctypes.windll.kernel32

    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE

    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.DefWindowProcW.restype = _LRESULT
    user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
    user32.RegisterWindowMessageW.restype = wintypes.UINT
    user32.RegisterClassExW.argtypes = [ctypes.POINTER(_WNDCLASSEXW)]
    user32.RegisterClassExW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.DWORD,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        wintypes.HMENU,
        wintypes.HINSTANCE,
        wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.PostQuitMessage.restype = None
    user32.GetMessageW.argtypes = [
        ctypes.POINTER(wintypes.MSG),
        wintypes.HWND,
        wintypes.UINT,
        wintypes.UINT,
    ]
    user32.GetMessageW.restype = ctypes.c_int
    user32.TranslateMessage.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.TranslateMessage.restype = wintypes.BOOL
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
    user32.DispatchMessageW.restype = _LRESULT
    user32.LoadImageW.argtypes = [
        wintypes.HINSTANCE,
        wintypes.LPCWSTR,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.UINT,
    ]
    user32.LoadImageW.restype = wintypes.HANDLE
    user32.LoadIconW.argtypes = [wintypes.HINSTANCE, ctypes.c_void_p]
    user32.LoadIconW.restype = wintypes.HICON
    user32.DestroyIcon.argtypes = [wintypes.HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    user32.CreatePopupMenu.argtypes = []
    user32.CreatePopupMenu.restype = wintypes.HMENU
    user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.AppendMenuW.restype = wintypes.BOOL
    user32.TrackPopupMenu.argtypes = [
        wintypes.HMENU,
        wintypes.UINT,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        wintypes.HWND,
        ctypes.c_void_p,
    ]
    user32.TrackPopupMenu.restype = wintypes.BOOL
    user32.DestroyMenu.argtypes = [wintypes.HMENU]
    user32.DestroyMenu.restype = wintypes.BOOL
    user32.GetCursorPos.argtypes = [ctypes.POINTER(wintypes.POINT)]
    user32.GetCursorPos.restype = wintypes.BOOL
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.SetForegroundWindow.restype = wintypes.BOOL
    user32.GetSystemMetrics.argtypes = [ctypes.c_int]
    user32.GetSystemMetrics.restype = ctypes.c_int

    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(_NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    return user32, shell32, kernel32


class WindowsTrayIcon:
    """Minimal native Win32 system tray icon running on its own message thread."""

    def __init__(
        self,
        *,
        icon_path: Path | None,
        active_icon_path: Path | None = None,
        on_show: Callable[[], None],
        on_toggle: Callable[[], None],
        on_exit: Callable[[], None],
        is_running: Callable[[], bool],
        on_resume: Callable[[], None] | None = None,
    ) -> None:
        self._icon_path = icon_path
        self._active_icon_path = active_icon_path
        self._on_show = on_show
        self._on_toggle = on_toggle
        self._on_exit = on_exit
        self._is_running = is_running
        self._on_resume = on_resume
        self._lock = threading.Lock()
        self._hwnd: int | None = None
        self._hicon: int | None = None
        self._hicon_active: int | None = None
        self._owned_icons: list[int] = []
        self._last_running: bool | None = None
        self._thread: threading.Thread | None = None
        self._ready = threading.Event()
        self._stopped = False
        self._last_resume_ts: float = 0.0
        self._nid: Any = None
        self._wndproc_ref: Any = None

    def start(self) -> None:
        if sys.platform != "win32" or self._thread is not None:
            return
        self._thread = threading.Thread(
            target=self._run_loop, name="kanso-tray", daemon=True
        )
        self._thread.start()
        self._ready.wait(timeout=2.0)

    def update_tooltip(self, running: bool) -> None:
        if sys.platform != "win32":
            return
        state_bool = bool(running)
        with self._lock:
            if not self._hwnd or self._nid is None:
                return
            if self._last_running is state_bool:
                return
            self._last_running = state_bool
            try:
                tip = "Kanso — Обход активен" if state_bool else "Kanso — Отключено"
                flags = _NIF_TIP
                if state_bool and self._hicon_active:
                    self._nid.hIcon = self._hicon_active
                    flags |= _NIF_ICON
                elif self._hicon:
                    self._nid.hIcon = self._hicon
                    flags |= _NIF_ICON
                self._nid.uFlags = flags
                self._nid.szTip = tip[:127]
                ctypes.windll.shell32.Shell_NotifyIconW(_NIM_MODIFY, ctypes.byref(self._nid))
            except Exception:
                pass

    def stop(self) -> None:
        if self._stopped or sys.platform != "win32":
            return
        self._stopped = True
        hwnd = self._hwnd
        if hwnd:
            try:
                ctypes.windll.user32.PostMessageW(hwnd, _WM_CLOSE, 0, 0)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None

    def _show_menu(self, hwnd: int) -> None:
        user32 = ctypes.windll.user32
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        try:
            running = False
            try:
                running = bool(self._is_running())
            except Exception:
                pass
            toggle_label = "Остановить обход" if running else "Включить обход"
            user32.AppendMenuW(menu, _MF_STRING, _ID_SHOW, "Открыть Kanso")
            user32.AppendMenuW(menu, _MF_STRING, _ID_TOGGLE, toggle_label)
            user32.AppendMenuW(menu, _MF_SEPARATOR, 0, None)
            user32.AppendMenuW(menu, _MF_STRING, _ID_EXIT, "Полный выход (выгрузить драйвер)")

            pt = wintypes.POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(hwnd)
            cmd = user32.TrackPopupMenu(
                menu,
                _TPM_LEFTALIGN | _TPM_BOTTOMALIGN | _TPM_RETURNCMD | _TPM_NONOTIFY,
                pt.x,
                pt.y,
                0,
                hwnd,
                None,
            )
            user32.PostMessageW(hwnd, 0, 0, 0)
        finally:
            user32.DestroyMenu(menu)

        if cmd == _ID_SHOW:
            threading.Thread(target=self._on_show, daemon=True).start()
        elif cmd == _ID_TOGGLE:
            threading.Thread(target=self._on_toggle, daemon=True).start()
        elif cmd == _ID_EXIT:
            threading.Thread(target=self._on_exit, daemon=True).start()

    def _run_loop(self) -> None:
        user32, shell32, kernel32 = _configure_win32_apis()
        wm_taskbar_created = user32.RegisterWindowMessageW("TaskbarCreated")

        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"KansoTray_{id(self)}"

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if msg == _WM_TRAY:
                ev = lparam & 0xFFFF
                if ev in (_WM_LBUTTONUP, _WM_LBUTTONDBLCLK):
                    threading.Thread(target=self._on_show, daemon=True).start()
                    return 0
                if ev == _WM_RBUTTONUP:
                    self._show_menu(hwnd)
                    return 0
            elif msg == _WM_POWERBROADCAST:
                if wparam in (_PBT_APMRESUMESUSPEND, _PBT_APMRESUMEAUTOMATIC) and self._on_resume:
                    now = time.monotonic()
                    if now - self._last_resume_ts >= 2.0:
                        self._last_resume_ts = now
                        threading.Thread(target=self._on_resume, daemon=True).start()
                return 1
            elif msg == _WM_QUERYENDSESSION:
                return 1
            elif msg == _WM_ENDSESSION:
                if wparam:
                    threading.Thread(target=self._on_exit, daemon=True).start()
                return 0
            elif wm_taskbar_created and msg == wm_taskbar_created:
                # Explorer restarted — re-register tray icon so it does not vanish.
                with self._lock:
                    if self._nid is not None:
                        self._nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
                        shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(self._nid))
                return 0
            elif msg == _WM_CLOSE:
                user32.DestroyWindow(hwnd)
                return 0
            elif msg == _WM_DESTROY:
                with self._lock:
                    if self._nid is not None:
                        shell32.Shell_NotifyIconW(_NIM_DELETE, ctypes.byref(self._nid))
                        self._nid = None
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

        self._wndproc_ref = _WNDPROC(_wnd_proc)

        wc = _WNDCLASSEXW()
        wc.cbSize = ctypes.sizeof(_WNDCLASSEXW)
        wc.lpfnWndProc = self._wndproc_ref
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        atom = user32.RegisterClassExW(ctypes.byref(wc))
        if not atom:
            self._ready.set()
            return

        # Hidden top-level window (style=0, parent=None) so it receives TaskbarCreated broadcasts
        # without appearing in the taskbar or Alt+Tab.
        hwnd = user32.CreateWindowExW(
            0, cls_name, cls_name, 0, 0, 0, 0, 0, None, None, hinst, None
        )
        if not hwnd:
            user32.UnregisterClassW(cls_name, hinst)
            self._ready.set()
            return
        self._hwnd = hwnd

        cx_sm = int(user32.GetSystemMetrics(49)) or 16
        cy_sm = int(user32.GetSystemMetrics(50)) or 16

        def _load_tray_icon(path: Path | None) -> int | None:
            if path is None or not path.is_file():
                return None
            handle = user32.LoadImageW(
                None,
                str(path),
                _IMAGE_ICON,
                cx_sm,
                cy_sm,
                _LR_LOADFROMFILE,
            )
            if handle:
                self._owned_icons.append(handle)
            return handle or None

        hicon = _load_tray_icon(self._icon_path)
        if not hicon:
            hicon = user32.LoadIconW(None, ctypes.c_void_p(_IDI_APPLICATION))
        self._hicon = hicon
        self._hicon_active = _load_tray_icon(self._active_icon_path) or hicon

        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = _NIF_MESSAGE | _NIF_ICON | _NIF_TIP
        nid.uCallbackMessage = _WM_TRAY
        nid.hIcon = hicon
        nid.szTip = "OpenGate — Отключено"
        with self._lock:
            self._nid = nid
            shell32.Shell_NotifyIconW(_NIM_ADD, ctypes.byref(nid))
        self._ready.set()

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

        with self._lock:
            self._hwnd = None
            for handle in self._owned_icons:
                try:
                    user32.DestroyIcon(handle)
                except Exception:
                    pass
            self._owned_icons.clear()
        user32.UnregisterClassW(cls_name, hinst)
