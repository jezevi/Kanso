"""Frozen-safe (PyInstaller) and source-safe path resolution helpers for Kanso."""

from __future__ import annotations

import os
import tempfile
import shutil
import sys
from pathlib import Path


def is_frozen() -> bool:
    """Return True when running inside a PyInstaller bundle."""
    return bool(getattr(sys, "frozen", False))


def get_bundle_dir() -> Path:
    """Return directory containing bundled read-only assets (ui, bin, default lists)."""
    meipass = getattr(sys, "_MEIPASS", None)
    if meipass:
        return Path(meipass).resolve()
    return Path(__file__).resolve().parent


def _is_dir_writable(path: Path) -> bool:
    try:
        path.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path, prefix=".kanso_write_"):
            pass
        return True
    except OSError:
        return False


def _migrate_legacy_appdata(target_dir: Path, legacy_dir: Path) -> None:
    """One-time copy of config, network profiles, and lists from legacy %LOCALAPPDATA%\\OpenGate."""
    if not legacy_dir.is_dir():
        return
    try:
        target_dir.mkdir(parents=True, exist_ok=True)
        for name in ("config.json", "network_profiles.json"):
            src, dst = legacy_dir / name, target_dir / name
            if src.is_file() and not dst.is_file():
                shutil.copy2(src, dst)
        legacy_lists, target_lists = legacy_dir / "lists", target_dir / "lists"
        if legacy_lists.is_dir() and not target_lists.exists():
            shutil.copytree(legacy_lists, target_lists, dirs_exist_ok=True)
    except OSError:
        pass


def get_app_dir() -> Path:
    """Return directory for writable config, logs, and downloaded registry lists.

    Falls back to ``%LOCALAPPDATA%\\Kanso`` (migrating from legacy ``OpenGate`` if present)
    when the frozen executable resides in a read-only directory (e.g. ``Program Files``).
    """
    if is_frozen():
        exe_dir = Path(sys.executable).resolve().parent
        if _is_dir_writable(exe_dir):
            return exe_dir
        local_app = os.environ.get("LOCALAPPDATA") or os.environ.get("APPDATA")
        if local_app:
            base = Path(local_app)
            fallback = base / "Kanso"
            if not fallback.exists():
                _migrate_legacy_appdata(fallback, base / "OpenGate")
            if _is_dir_writable(fallback):
                return fallback
        return exe_dir
    return Path(__file__).resolve().parent


def get_config_path(filename: str = "config.json") -> Path:
    """Return the path to ``config.json`` in the writable application directory."""
    safe_name = Path(filename).name or "config.json"
    return get_app_dir() / safe_name


def ensure_writable_config(filename: str = "config.json") -> Path:
    """Return writable config path, copying the bundled default if absent."""
    safe_name = Path(filename).name or "config.json"
    app_cfg = get_app_dir() / safe_name
    if not app_cfg.is_file():
        bundled = get_bundle_dir() / safe_name
        if bundled.is_file():
            shutil.copy2(bundled, app_cfg)
    return app_cfg


def resolve_safe_log_path(base_dir: Path, raw_log_file: str) -> Path | None:
    """Confine log file writes to a single filename inside ``base_dir`` (no traversal)."""
    cleaned = (raw_log_file or "").strip()
    if not cleaned:
        return None
    leaf = Path(cleaned).name
    if not leaf or leaf in (".", ".."):
        return None
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / leaf).resolve()
    if candidate.parent != resolved_base:
        return None
    return candidate


def get_ui_index() -> Path:
    """Return path to ``ui/index.html``."""
    local = get_app_dir() / "ui" / "index.html"
    if local.is_file():
        return local
    return get_bundle_dir() / "ui" / "index.html"


def get_lists_dir() -> Path:
    """Return writable ``lists/`` directory, seeding bundled lists if missing."""
    app_lists = get_app_dir() / "lists"
    bundle_lists = get_bundle_dir() / "lists"
    if not app_lists.exists() and bundle_lists.is_dir():
        shutil.copytree(bundle_lists, app_lists, dirs_exist_ok=True)
    else:
        app_lists.mkdir(parents=True, exist_ok=True)
        if bundle_lists.is_dir():
            for item in bundle_lists.iterdir():
                target = app_lists / item.name
                if item.is_file() and not target.is_file():
                    shutil.copy2(item, target)
    return app_lists


def get_bin_dirs(extra_bin_dir: str | Path = "") -> list[Path]:
    """Return ordered candidate directories for zapret ``.bin`` decoy patterns (traversal-safe)."""
    app_dir = get_app_dir().resolve()
    bundle_dir = get_bundle_dir().resolve()
    candidates: list[Path] = [app_dir / "bin"]
    bundle_bin = bundle_dir / "bin"
    if bundle_bin not in candidates:
        candidates.append(bundle_bin)
    extra = str(extra_bin_dir).strip() if extra_bin_dir else ""
    if extra:
        extra_path = Path(extra)
        if not extra_path.is_absolute():
            resolved = (app_dir / extra_path).resolve()
            try:
                resolved.relative_to(app_dir)
                if resolved not in candidates:
                    candidates.append(resolved)
            except ValueError:
                pass
    return candidates
