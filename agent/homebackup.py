"""Opt-in account file archives. Only the child running as the account opens home files."""
import json
import os
import pwd
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath

BASE = Path("/var/lib/hst-agent/backups")
MAX_BYTES = 2 * 1024**3
MAX_FILES = 100000
KEEP = 3
ARCHIVE = re.compile(r"[0-9a-f]{32}")


def account(username, home):
    entry = pwd.getpwnam(username)
    if entry.pw_uid < 1000 or Path(entry.pw_dir) != Path(home) or not Path(home).is_absolute():
        raise ValueError("Invalid hosting account")
    return entry


def inventory(username, home):
    if os.environ.get("HST_HOME_BACKUPS") != "1":
        return []
    entry = account(username, home)
    folder = BASE / str(entry.pw_uid) / entry.pw_name
    items = sorted(folder.glob("*.tar"), key=lambda p: p.stat().st_mtime, reverse=True)
    return [{"backup_id": p.stem, "size_bytes": p.stat().st_size,
             "created_at": datetime.fromtimestamp(p.stat().st_mtime, timezone.utc).isoformat(),
             "scope": "home_regular_files"} for p in items if ARCHIVE.fullmatch(p.stem)]


def archive(home):
    # fwalk and openat keep reads relative to the directory that was inspected.
    count = total = 0
    device = os.stat(home).st_dev
    def fail(error):
        raise error
    with tarfile.open(fileobj=sys.stdout.buffer, mode="w|") as out:
        for directory, dirs, files, parent in os.fwalk(home, onerror=fail):
            dirs[:] = [n for n in dirs if not n.startswith(".hst-restore-") and
                       os.stat(n, dir_fd=parent, follow_symlinks=False).st_dev == device]
            for name in files:
                st = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if not stat.S_ISREG(st.st_mode) or st.st_dev != device:
                    continue
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
                with os.fdopen(fd, "rb") as src:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode) or st.st_dev != device:
                        continue
                    count += 1
                    total += st.st_size
                    if count > MAX_FILES or total > MAX_BYTES:
                        raise ValueError("Account exceeds archive limits")
                    info = tarfile.TarInfo(os.path.relpath(os.path.join(directory, name), home))
                    info.size, info.mtime, info.mode = st.st_size, int(st.st_mtime), 0o600
                    out.addfile(info, src)


def restore(home):
    destination = Path(tempfile.mkdtemp(prefix=".hst-restore-", dir=home))
    try:
        with tarfile.open(fileobj=sys.stdin.buffer, mode="r|") as src:
            for member in src:
                name = PurePosixPath(member.name)
                if not member.isfile() or name.is_absolute() or ".." in name.parts:
                    raise ValueError("Invalid archive entry")
                path = destination.joinpath(*name.parts)
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as out:
                    shutil.copyfileobj(src.extractfile(member), out)
        print(json.dumps({"directory": destination.name}))
    except BaseException:
        shutil.rmtree(destination, ignore_errors=True)
        raise


def execute(kind, username, home, params):
    if os.environ.get("HST_HOME_BACKUPS") != "1":
        raise ValueError("Home file backups are disabled")
    entry = account(username, home)
    folder = BASE / str(entry.pw_uid) / entry.pw_name
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    # The interpreter must be able to read this installed module after dropping privileges.
    command = [sys.executable, "-I", str(Path(__file__).resolve()), kind, home]
    opts = dict(user=entry.pw_uid, group=entry.pw_gid, extra_groups=[], cwd=home,
                env={"PATH": "/usr/bin:/bin", "HOME": home}, umask=0o077,
                stderr=subprocess.DEVNULL, check=True, timeout=600)
    if kind == "backup_home":
        backup_id = uuid.uuid4().hex
        partial = folder / (backup_id + ".partial")
        try:
            if shutil.disk_usage(folder).free < MAX_BYTES + 128 * 1024**2:
                raise ValueError("Insufficient free space in backup storage")
            with partial.open("xb") as out:
                subprocess.run(command, stdin=subprocess.DEVNULL, stdout=out, **opts)
                out.flush()
                os.fsync(out.fileno())
            os.replace(partial, folder / (backup_id + ".tar"))
            for item in inventory(username, home)[KEEP:]:
                (folder / (item["backup_id"] + ".tar")).unlink(missing_ok=True)
        finally:
            partial.unlink(missing_ok=True)
        return {"backup_id": backup_id, "scope": "home_regular_files"}
    if kind == "restore_preview":
        name = params.get("backup_id", "")
        if not ARCHIVE.fullmatch(name):
            raise ValueError("Invalid archive ID")
        with (folder / (name + ".tar")).open("rb") as src:
            result = subprocess.run(command, stdin=src, stdout=subprocess.PIPE, **opts)
        return json.loads(result.stdout)
    raise ValueError("Unsupported operation")


if __name__ == "__main__":
    if os.getuid() == 0:
        raise SystemExit("Account child cannot run as root")
    action, home_path = sys.argv[1:]
    if action == "backup_home":
        archive(home_path)
    elif action == "restore_preview":
        restore(home_path)
    else:
        raise SystemExit(2)

