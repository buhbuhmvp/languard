"""Package entry point: `python -m languard`."""
import sys

from .cli import main

if __name__ == "__main__":
    sys.exit(main())
