"""Kanso desktop application — resizable EdgeChromium window («Бланк») + Win32 tray."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import os
from pathlib import Path
import signal
import sys
import threading
from typing import Any

from engine import BypassEngine
import main as core_main
from paths import ensure_writable_config, get_bundle_dir, get_ui_index, is_frozen
from tray import (
    WindowsTrayIcon,
    get_autostart_enabled,
    repair_autostart_if_stale,
    set_autostart_enabled,
)

_SINGLE_INSTANCE_MUTEX = "Local\\KansoSingleInstance"
_ERROR_ALREADY_EXISTS = 183
_DWMWA_WINDOW_CORNER_PREFERENCE = 33
_DWMWCP_DONOTROUND = 1
_WM_SETICON = 0x0080
_ICON_SMALL = 0
_ICON_BIG = 1
_IMAGE_ICON = 1
_LR_LOADFROMFILE = 0x0010
_LR_DEFAULTSIZE = 0x0040


def _build_launch_command(*, minimized: bool = False) -> str:
    """Build command line used by Task Scheduler autostart."""
    flag = " --minimized" if minimized else ""
    if is_frozen():
        return f'"{Path(sys.executable).resolve()}"{flag}'
    gui_script = Path(__file__).resolve()
    pyw = Path(sys.executable).with_name("pythonw.exe")
    interp = pyw if pyw.is_file() else Path(sys.executable)
    return f'"{interp}" "{gui_script}"{flag}'


def _acquire_single_instance_mutex() -> int | None:
    """Acquire per-user named mutex; focus existing Kanso window if already running."""
    if sys.platform != "win32":
        return 1
    k32 = ctypes.windll.kernel32
    k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
    k32.CreateMutexW.restype = wintypes.HANDLE
    k32.GetLastError.argtypes = []
    k32.GetLastError.restype = wintypes.DWORD
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    handle = k32.CreateMutexW(None, False, _SINGLE_INSTANCE_MUTEX)
    if not handle:
        return 1
    if k32.GetLastError() == _ERROR_ALREADY_EXISTS:
        u32 = ctypes.windll.user32
        u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u32.FindWindowW.restype = wintypes.HWND
        u32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
        u32.ShowWindow.restype = wintypes.BOOL
        u32.SetForegroundWindow.argtypes = [wintypes.HWND]
        u32.SetForegroundWindow.restype = wintypes.BOOL
        hwnd = u32.FindWindowW(None, "Kanso")
        if hwnd:
            u32.ShowWindow(hwnd, 9)  # SW_RESTORE
            u32.SetForegroundWindow(hwnd)
        k32.CloseHandle(handle)
        return None
    return int(handle)


def _release_single_instance_mutex(handle: int | None) -> None:
    if sys.platform != "win32" or not handle or handle == 1:
        return
    try:
        k32 = ctypes.windll.kernel32
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        k32.CloseHandle.restype = wintypes.BOOL
        k32.CloseHandle(wintypes.HANDLE(handle))
    except Exception:
        pass


def _relaunch_as_admin() -> bool:
    """Trigger UAC elevation for Kanso (x64-safe ctypes signature)."""
    if sys.platform != "win32":
        return False
    shell32 = ctypes.windll.shell32
    shell32.ShellExecuteW.argtypes = [
        wintypes.HWND,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        wintypes.LPCWSTR,
        ctypes.c_int,
    ]
    shell32.ShellExecuteW.restype = ctypes.c_void_p

    if is_frozen():
        exe = str(Path(sys.executable).resolve())
        params = " ".join(f'"{a}"' for a in sys.argv[1:])
    else:
        pyw = Path(sys.executable).with_name("pythonw.exe")
        exe = str(pyw if pyw.is_file() else Path(sys.executable))
        extra = " ".join(f'"{a}"' for a in sys.argv[1:])
        params = f'"{Path(__file__).resolve()}" {extra}'.strip()

    rc = shell32.ShellExecuteW(None, "runas", exe, params, None, 1)
    return bool(rc and int(rc) > 32)


def _apply_win11_window_styles(title: str = "Kanso", icon_path: Path | None = None) -> None:
    """Force crisp 0px editorial corners (DWMWCP_DONOTROUND) and attach Kanso icon."""
    if sys.platform != "win32":
        return
    try:
        u32 = ctypes.windll.user32
        u32.FindWindowW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
        u32.FindWindowW.restype = wintypes.HWND
        hwnd = u32.FindWindowW(None, title)
        if not hwnd:
            return
        try:
            dwm = ctypes.windll.dwmapi
            dwm.DwmSetWindowAttribute.argtypes = [
                wintypes.HWND,
                wintypes.DWORD,
                ctypes.c_void_p,
                wintypes.DWORD,
            ]
            dwm.DwmSetWindowAttribute.restype = ctypes.c_long
            pref = wintypes.DWORD(_DWMWCP_DONOTROUND)
            dwm.DwmSetWindowAttribute(
                hwnd, _DWMWA_WINDOW_CORNER_PREFERENCE, ctypes.byref(pref), ctypes.sizeof(pref)
            )
        except Exception:
            pass
        if icon_path is not None and icon_path.is_file():
            u32.LoadImageW.argtypes = [
                wintypes.HINSTANCE,
                wintypes.LPCWSTR,
                wintypes.UINT,
                ctypes.c_int,
                ctypes.c_int,
                wintypes.UINT,
            ]
            u32.LoadImageW.restype = wintypes.HANDLE
            u32.SendMessageW.argtypes = [
                wintypes.HWND,
                wintypes.UINT,
                wintypes.WPARAM,
                wintypes.LPARAM,
            ]
            u32.SendMessageW.restype = ctypes.c_ssize_t
            h_big = u32.LoadImageW(None, str(icon_path), _IMAGE_ICON, 48, 48, _LR_LOADFROMFILE)
            h_sm = u32.LoadImageW(None, str(icon_path), _IMAGE_ICON, 16, 16, _LR_LOADFROMFILE)
            if h_big:
                u32.SendMessageW(hwnd, _WM_SETICON, _ICON_BIG, h_big)
            if h_sm:
                u32.SendMessageW(hwnd, _WM_SETICON, _ICON_SMALL, h_sm)
    except Exception:
        pass


class DesktopBridge:
    """JS-to-Python API exposed to pywebview (also aliased as KansoApi)."""

    def __init__(self, engine: BypassEngine, *, check_autostart: bool = True) -> None:
        self._engine = engine
        self._window: Any = None
        self._tray: WindowsTrayIcon | None = None
        self._exit_lock = threading.Lock()
        self._exiting = False
        # Cache autostart state so 1-second UI polls NEVER spawn schtasks.exe!
        self._autostart_cached: bool = get_autostart_enabled() if check_autostart else False
        if check_autostart and self._autostart_cached:
            repair_autostart_if_stale(_build_launch_command(minimized=True))

    def attach(self, window: Any, tray: WindowsTrayIcon | None = None) -> None:
        self._window = window
        self._tray = tray

    attach_window = attach

    def _enrich_state(self, state: dict[str, Any]) -> dict[str, Any]:
        state["autostart"] = self._autostart_cached
        return state

    def get_state(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.get_state())

    def start(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.start())

    def stop(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.stop())

    def set_strategy(self, strategy: str) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_settings(strategy=str(strategy)))

    def set_udp(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_settings(udp_enabled=bool(enabled)))

    def set_quic_drop(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_settings(quic_drop=bool(enabled)))

    def set_game_mode(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_settings(game_mode=bool(enabled)))

    def set_game_udp_profile(self, profile: str) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(game_udp_profile=str(profile))
        )

    def set_discord_fake_blob(self, blob_name: str) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(discord_fake_blob=str(blob_name))
        )

    def set_services(self, services: dict[str, bool]) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_settings(services=services))

    def set_anticheat_auto_pause(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(auto_pause_anticheat=bool(enabled))
        )

    def set_ru_bypass_protect(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(ru_bypass_protect=bool(enabled))
        )

    def set_minimize_to_tray(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(minimize_to_tray=bool(enabled))
        )

    def set_lists(
        self, custom_domains: list[str], excluded_processes: list[str]
    ) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(
                custom_domains=custom_domains, excluded_processes=excluded_processes
            )
        )

    def set_tg_ws_enabled(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_settings(tg_ws_enabled=bool(enabled)))

    def set_autostart(self, enabled: bool) -> dict[str, Any]:
        ok, msg = set_autostart_enabled(bool(enabled), _build_launch_command(minimized=True))
        if ok:
            self._autostart_cached = bool(enabled)
            self._engine._logger.info(msg)
        else:
            self._autostart_cached = get_autostart_enabled()
            self._engine._last_error = msg
            self._engine._logger.warning(msg)
        st = self.get_state()
        st["autostart_message"] = msg
        return st

    def open_telegram_proxy(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.open_telegram_proxy(launch_uri=True))

    def run_diagnostics(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.run_diagnostics())

    def fix_system_proxy(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.fix_system_proxy())

    def test_tg_worker(self, raw_worker: str) -> dict[str, Any]:
        return self._enrich_state(self._engine.test_tg_worker(str(raw_worker or "")))

    def set_tg_tcp_fallback(self, enabled: bool) -> dict[str, Any]:
        return self._enrich_state(
            self._engine.update_settings(tg_ws_allow_tcp_fallback=bool(enabled))
        )

    def probe_tg_dcs(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.probe_tg_dcs())

    def check_updates(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.check_updates())

    def export_diagnostics(self, include_private: bool = False) -> dict[str, Any]:
        return self._engine.export_diagnostics(include_private=bool(include_private))

    def auto_tune(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.auto_tune())

    def update_registry(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.update_registry())

    def clear_logs(self) -> dict[str, Any]:
        return self._enrich_state(self._engine.clear_logs())

    def relaunch_as_admin(self) -> bool:
        if _relaunch_as_admin():
            self.quit_app()
            return True
        return False

    def minimize(self) -> None:
        if self._window is not None:
            try:
                self._window.minimize()
            except Exception:
                pass

    def show_window(self) -> None:
        if self._window is not None:
            try:
                self._window.show()
                self._window.restore()
            except Exception:
                pass

    def close(self) -> None:
        raw = self._engine._read_raw_config_ro()
        if bool(raw.get("minimize_to_tray", True)) and self._window is not None:
            try:
                self._window.hide()
                return
            except Exception:
                pass
        self.quit_app()

    def quit_app(self) -> None:
        with self._exit_lock:
            if self._exiting:
                return
            self._exiting = True
        try:
            self._engine.shutdown()
        finally:
            try:
                if self._tray is not None:
                    self._tray.stop()
            finally:
                if self._window is not None:
                    try:
                        self._window.destroy()
                    except Exception:
                        pass


KansoApi = DesktopBridge


def run_gui() -> int:
    start_minimized = "--minimized" in sys.argv[1:]
    if sys.platform == "win32" and not core_main.is_admin_windows() and "--no-elevate" not in sys.argv[1:]:
        if _relaunch_as_admin():
            return 0

    mutex_handle = _acquire_single_instance_mutex()
    if mutex_handle is None:
        return 0

    try:
        return _run_window(start_minimized=start_minimized)
    finally:
        _release_single_instance_mutex(mutex_handle)


def _run_window(*, start_minimized: bool = False) -> int:
    import webview

    config_path = ensure_writable_config("config.json")
    engine = BypassEngine(config_path)
    try:
        return _serve_window(webview, engine, start_minimized=start_minimized)
    finally:
        engine.shutdown()


def _serve_window(webview: Any, engine: BypassEngine, *, start_minimized: bool = False) -> int:
    api = DesktopBridge(engine)

    def _on_signal(_sig: int, _frame: Any) -> None:
        api.quit_app()

    try:
        signal.signal(signal.SIGINT, _on_signal)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _on_signal)
        if hasattr(signal, "SIGBREAK"):
            signal.signal(signal.SIGBREAK, _on_signal)
    except ValueError:
        pass

    bundle_ui = get_bundle_dir() / "ui"
    icon_idle = bundle_ui / "kanso.ico"
    icon_active = bundle_ui / "kanso_active.ico"
    if not icon_idle.is_file():
        icon_idle = bundle_ui / "opengate.ico"
    if not icon_active.is_file():
        icon_active = icon_idle

    tray = WindowsTrayIcon(
        icon_path=icon_idle,
        active_icon_path=icon_active,
        on_show=api.show_window,
        on_toggle=lambda: engine.stop() if engine.is_running else engine.start(),
        on_exit=api.quit_app,
        is_running=lambda: engine.is_running,
        on_resume=lambda: engine.on_network_change("пробуждение Windows"),
    )
    engine.set_on_state_change(tray.update_tooltip)

    window = webview.create_window(
        title="Kanso",
        url=get_ui_index().as_uri(),
        js_api=api,
        width=440,
        height=640,
        min_size=(400, 420),
        resizable=True,
        frameless=True,
        easy_drag=False,
        hidden=start_minimized,
        background_color="#f4f1ea",
    )
    api.attach(window, tray)

    def _on_started() -> None:
        _apply_win11_window_styles("Kanso", icon_idle)
        tray.start()
        if start_minimized:
            threading.Thread(target=engine.start, daemon=True).start()

    try:
        webview.start(
            func=_on_started,
            gui="edgechromium" if sys.platform == "win32" else None,
            debug=False,
        )
    finally:
        tray.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(run_gui())
