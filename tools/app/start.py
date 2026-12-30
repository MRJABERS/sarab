"""The program inside sarab.exe and sarab-cli.exe. Without a command it opens the app window."""
import multiprocessing
import sys

from sarab.__main__ import main

if __name__ == "__main__":
    multiprocessing.freeze_support()                    # Sarab scans big folders with several processes
    raise SystemExit(main(sys.argv[1:] or ["web", "--window"]))
