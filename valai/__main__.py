"""Start VALAI on this computer. Use --demo to run with the synthetic scam-site lab."""

import argparse
import threading
import webbrowser
from pathlib import Path

import uvicorn

from . import db
from .app import create_app


def main():
    p = argparse.ArgumentParser(prog="valai", description=__doc__)
    p.add_argument("--demo", action="store_true", help="run with the synthetic lab, in a separate data folder")
    p.add_argument("--port", type=int, default=8400)
    p.add_argument("--data", type=Path, help="data folder")
    p.add_argument("--no-browser", action="store_true", help="do not open the browser")
    args = p.parse_args()
    lab, path = None, args.data or db.DATA
    if args.demo:
        from lab import INTELLIGENCE, Lab
        lab, path = Lab(), args.data or db.DATA.with_name(db.DATA.name + "-demo")
    db.init(path)
    if lab:
        db.conn().executemany("INSERT OR IGNORE INTO intel_entries(type,value,status,source,reliability,reason,at) VALUES(?,?,?,?,?,?,?)",
                              [(*e, db.now()) for e in INTELLIGENCE])
    url = f"http://127.0.0.1:{args.port}"
    print(f"VALAI is running at {url}\nData folder: {path}\nPress Ctrl+C to stop.")
    if not args.no_browser:
        threading.Timer(1.5, webbrowser.open, [url]).start()
    uvicorn.run(create_app(lab), host="127.0.0.1", port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
