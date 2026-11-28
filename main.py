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

    try:
        return run()
    except tkinter.TclError as exc:
        print(f"Cannot open the desktop app: {exc}", file=sys.stderr)
        return 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="orion", description="Orion")
    parser.add_argument("--version", action="version", version=f"Orion {__version__}")
    sub = parser.add_subparsers(dest="command")
    sub.add_parser("status", help="print component health and exit")
    from orion.offline_cli import configure, run as run_offline
    configure(sub)
    args = parser.parse_args(argv)
    if args.command == "status":
        return run_status()
    if args.command == "voice-check":
        from orion.wordlist_voice import voice_status
        print(voice_status())
        return 0
    if args.command == "wordlist-gui":
        try:
            from orion.wordlist_ui import run
            return run()
        except (ImportError, RuntimeError) as exc:
            print(f"Cannot open Wordlist Studio: {exc}", file=sys.stderr)
            return 1
    from orion.tools.workbench import BY_COMMAND
    if args.command == "wordlist" or args.command in BY_COMMAND:
        try:
            return run_offline(args)
        except (OSError, UnicodeError, ValueError) as exc:
            print(f"Cannot process input: {exc}", file=sys.stderr)
            return 1
    return run_gui()


if __name__ == "__main__":
    sys.exit(main())
