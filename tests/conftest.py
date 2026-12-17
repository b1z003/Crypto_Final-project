from __future__ import annotations

import sys
from pathlib import Path

# Make the application package importable without installing it.
SRC = Path(__file__).resolve().parents[1] / "password_manager" / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))
