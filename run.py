"""Starts the simulator and opens the dashboard in the browser."""
import argparse
import os
import sys
import urllib.request
import webbrowser
from pathlib import Path

if sys.version_info < (3, 10):
    sys.exit("This project needs Python 3.10 or newer.")

from nidps.auth import AuthError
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


def run_public(host: str):
    """Hosted mode, chosen automatically on Render. The accounts come from the
    environment, because files there are lost whenever the service restarts."""
    server = make_server(DATA, int(os.environ.get("PORT", 10000)), public_host=host)
    server.app.auth.reset()
    people = [(os.environ.get(f"{who}_NAME", who.lower()), os.environ[f"{who}_PASSWORD"], who.lower())
              for who in ("ADMIN", "ANALYST") if os.environ.get(f"{who}_PASSWORD")]
    if not os.environ.get("ADMIN_PASSWORD"):
        print("There is no admin yet. Set ADMIN_PASSWORD in the hosting settings.")
    if people:
        try:
            server.app.auth.setup(people)
            server.app.audit.write("SETUP", "SUCCESS", accounts=len(people))
            print("Accounts are ready: " + ", ".join(role for _, _, role in people))
        except AuthError as err:             # the message never contains a password
            print(f"Accounts were not created: {err}")
    print(f"Attack Replay Theatre is running at https://{host}/", flush=True)
    server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--reset-accounts", action="store_true",
                        help="delete the accounts, then show the setup page again")
    args = parser.parse_args()
    if os.environ.get("RENDER") and os.environ.get("RENDER_EXTERNAL_HOSTNAME"):
        return run_public(os.environ["RENDER_EXTERNAL_HOSTNAME"])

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
