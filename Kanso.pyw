"""Windowless launcher for Kanso desktop application."""

from __future__ import annotations

import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
os.chdir(ROOT)

from gui import run_gui  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(run_gui())
