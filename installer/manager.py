"""Root helper. Only the local, unprivileged wizard handles HTTP."""
import argparse
import json
import os
from pathlib import Path
import pwd
import secrets
import subprocess
import sys
import time

from provision import install

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--wizard-port", type=int, default=18743)
    args = parser.parse_args()
    if not 1024 <= args.wizard_port <= 65535:
        parser.error("Choose a wizard port between 1024 and 65535.")
    runner = pwd.getpwnam("nobody")
    token = secrets.token_urlsafe(27)
    env = {"PATH":"/usr/bin:/bin", "PYTHONDONTWRITEBYTECODE":"1", "PYTHONUNBUFFERED":"1"}
    with subprocess.Popen([sys.executable, "-I", str(Path(__file__).with_name("wizard.py")), str(args.wizard_port)],
                          user=runner.pw_uid, group=runner.pw_gid, extra_groups=[], cwd="/", env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8") as child:
        def reply(**message):
            child.stdin.write(json.dumps(message) + "\n")
            child.stdin.flush()

        reply(token=token)
        line = child.stdout.readline()
        if not line or json.loads(line).get("ready") is not True:
            raise SystemExit("Cannot start the wizard. Verify the port or supply --wizard-port PORT.")
        print(f"From your computer: ssh -N -L {args.wizard_port}:127.0.0.1:{args.wizard_port} USER@SERVER", flush=True)
        print(f"Open http://127.0.0.1:{args.wizard_port}/ and enter this single-use code (15 min):\n{token}", flush=True)
        for line in child.stdout:
            try:
                payload = json.loads(line)
                url = install(payload, lambda msg: reply(progress=msg))
            except Exception as exc:
                from provision import InstallError
                label = str(exc) if isinstance(exc, (InstallError,ValueError)) else type(exc).__name__
                print("Installation stopped:", label, file=sys.stderr, flush=True)
                reply(error=label)
                continue
            reply(url=url)
            print("Panel:", url, flush=True)
            return
        if not Path("/etc/hosting-support-toolkit/installed").exists():
            raise SystemExit("Wizard closed. Re-run install.sh to resume.")

if __name__ == "__main__":
    main()

