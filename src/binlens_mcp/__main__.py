"""Allow ``python -m binlens_mcp`` and ``python -m binlens_mcp serve``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
