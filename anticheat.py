"""Read-only process detection. Kanso never owns the shared driver service."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import sys
from typing import Iterable

_TH32CS_SNAPPROCESS = 0x00000002
# Strict Ring-0 anti-cheats that actively conflict with loaded WinDivert kernel drivers.
STRICT_ANTICHEAT_PROCESSES: dict[str, str] = {
    "vgc.exe": "Riot Vanguard",
    "valorant.exe": "Riot Vanguard",
    "valorant-win64-shipping.exe": "Riot Vanguard",
    "faceitclient.exe": "FACEIT AC",
    "faceitservice.exe": "FACEIT AC",
    "faceit.exe": "FACEIT AC",
}

# Informational anti-cheat processes (detected for UI telemetry; normally safe with WinDivert
# port-filtered bypass, unless user chooses to pause).
ADVISORY_ANTICHEAT_PROCESSES: dict[str, str] = {
    "easyanticheat.exe": "Easy Anti-Cheat",
    "easyanticheat_eos.exe": "Easy Anti-Cheat",
    "beservice.exe": "BattlEye",
}


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", wintypes.LONG),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


def snapshot_process_names() -> set[str]:
    """Return lowercase executable names via read-only Toolhelp32 snapshot (no OpenProcess)."""
    if sys.platform != "win32":
        return set()
    k32 = ctypes.windll.kernel32
    k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32FirstW.restype = wintypes.BOOL
    k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    k32.Process32NextW.restype = wintypes.BOOL
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.CloseHandle.restype = wintypes.BOOL

    snap = k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    invalid = wintypes.HANDLE(-1).value
    if not snap or snap == invalid:
        return set()

    names: set[str] = set()
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    try:
        ok = bool(k32.Process32FirstW(snap, ctypes.byref(entry)))
        while ok:
            exe = str(entry.szExeFile).strip().lower()
            if exe:
                names.add(exe)
            ok = bool(k32.Process32NextW(snap, ctypes.byref(entry)))
    finally:
        k32.CloseHandle(snap)
    return names


def detect_active_anticheats(
    process_names: Iterable[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Return ``(strict_conflicts, advisory_detected)`` from current process snapshot."""
    names = (
        {n.strip().lower() for n in process_names}
        if process_names is not None
        else snapshot_process_names()
    )

    strict: list[str] = []
    advisory: list[str] = []
    for exe in sorted(names):
        if exe in STRICT_ANTICHEAT_PROCESSES:
            label = STRICT_ANTICHEAT_PROCESSES[exe]
            if label not in strict:
                strict.append(label)
        elif exe in ADVISORY_ANTICHEAT_PROCESSES:
            label = ADVISORY_ANTICHEAT_PROCESSES[exe]
            if label not in advisory:
                advisory.append(label)
    return strict, advisory
