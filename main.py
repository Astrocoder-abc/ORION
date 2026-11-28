#!/usr/bin/env python3
"""Orion entry point.

    python main.py          open the desktop application
    python main.py status   print component health and exit
"""
import argparse
import sys

from orion import __version__


def run_status() -> int:
    from orion.core.application import Application

    app = Application()
    app.start()
    print(app.status_report())
    app.shutdown()
    return 0


def run_gui() -> int:
    try:
        import tkinter  # noqa: F401
    except ImportError:
        print("Tkinter is not available. On Debian/Ubuntu: sudo apt install python3-tk", file=sys.stderr)
        return 1
    from orion.ui.app import run

    return run()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="orion", description="Orion")
    parser.add_argument("--version", action="version", version=f"Orion {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="print component health and exit")
    args = parser.parse_args(argv)
    if args.command == "status":
        return run_status()
    return run_gui()


if __name__ == "__main__":
    sys.exit(main())
