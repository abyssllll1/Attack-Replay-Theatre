"""Starts the simulator and opens the dashboard in the browser."""
import argparse
import sys
import urllib.request
import webbrowser
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit("This project needs Python 3.10 or newer.")

from nidps.server import make_server

DATA = Path(__file__).resolve().parent / "data" / "private"


def already_running(address: str) -> bool:
    """Two copies would write to the same log, so only one may run."""
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(address + "api/session", timeout=2) as reply:
            return reply.headers.get("Server", "").startswith("NIDPS")
    except OSError:
        return False


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--reset-accounts", action="store_true",
                        help="delete the accounts, then show the setup page again")
    args = parser.parse_args()

    for port in range(args.port, args.port + 10):
        address = f"http://127.0.0.1:{port}/"
        try:
            server = make_server(DATA, port)
            break
        except OSError:
            if already_running(address):
                print(f"The simulator is already running at {address}")
                if args.reset_accounts:
                    print("Stop it first, then reset the accounts.")
                elif not args.no_browser:
                    webbrowser.open(address)
                return
            print(f"Port {port} is in use, trying the next one.")
    else:
        sys.exit("No free port found.")
    if args.reset_accounts:
        server.app.auth.reset()
        print("Accounts deleted. You will create new ones in the browser.")

    print(f"\n  Attack Replay Theatre is running at {address}")
    print("  Simulated traffic only. Nothing is sent to any network.")
    print("  Press Ctrl+C in this window to stop.\n")
    if not args.no_browser:
        webbrowser.open(address)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopped.")


if __name__ == "__main__":
    main()
