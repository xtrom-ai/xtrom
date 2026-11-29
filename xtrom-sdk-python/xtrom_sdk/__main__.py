"""Module entrypoint: ``python -m xtrom_sdk`` == the ``xtrom`` console script.

Lets Windows users (and anyone whose per-user Scripts dir isn't on PATH) run the
CLI without the installed ``xtrom``/``xtrom.exe`` launcher being resolvable.
"""

from __future__ import annotations

from .local.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
