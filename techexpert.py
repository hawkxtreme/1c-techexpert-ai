"""Run directly from a checkout; no dependency installation is required."""
from pathlib import Path
import sys

# The same entrypoint runs inside the verified installation cache.
if __name__ == '__main__':
    sys.dont_write_bytecode = True
    # Safe-path and embedded Python may omit the script directory.
    sys.path.insert(0, str(Path(__file__).resolve().parent))

from src.techexpert.cli import main

if __name__ == '__main__':
    raise SystemExit(main())
