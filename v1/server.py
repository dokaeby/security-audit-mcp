"""Development entry point — run from source with `uv run server.py`.

The installed console script uses secaudit.server:main directly; this shim exists
so source checkouts and existing client configs referencing server.py keep working.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from secaudit.server import main

if __name__ == "__main__":
    main()
