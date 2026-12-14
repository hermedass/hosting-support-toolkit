"""Bounded Linux procfs sampling. All byte counts use binary kernel units."""
import shutil
import subprocess


def read_text(path):
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def counters(path):
    result = {}
    for line in read_text(path).splitlines():
        key, _, value = line.partition(":")
        fields = value.split()
        if fields and fields[0].isdigit():
            result[key] = int(fields[0])
    return result


def host_metrics(root, previous):
    metrics = {}
    cpu = next(iter(read_text(root / "proc/stat").splitlines()), "").split()
    current = None
    if cpu[:1] == ["cpu"] and len(cpu) >= 5:
        numbers = [int(x) for x in cpu[1:9]]
        current = (sum(numbers), numbers[3] + (numbers[4] if len(numbers) > 4 else 0))
        if previous and current[0] > previous[0]:
            busy = 1 - (current[1] - previous[1]) / (current[0] - previous[0])
            metrics["cpu_percent"] = round(max(0, min(1, busy)) * 100, 2)
    ram = counters(root / "proc/meminfo")
    if ram.get("MemTotal") and "MemAvailable" in ram:
        metrics["memory_percent"] = round(100 * (1 - ram["MemAvailable"] / ram["MemTotal"]), 2)
        metrics["memory_total_bytes"] = ram["MemTotal"] * 1024
    load = read_text(root / "proc/loadavg").split()
    if len(load) >= 3:
        for index, key in enumerate(("load1", "load5", "load15")):
            metrics[key] = float(load[index])
    disk = shutil.disk_usage(root)
    if disk.total:
        metrics["disk_percent"] = round(100 * disk.used / disk.total, 2)
        metrics["disk_free_bytes"] = disk.free
    rx = tx = 0
    devices = 0
    for line in read_text(root / "proc/net/dev").splitlines():
        name, sep, values = line.partition(":")
        fields = values.split()
        if sep and name.strip() != "lo" and len(fields) >= 16:
            rx += int(fields[0])
            tx += int(fields[8])
            devices += 1
    if devices:
        metrics.update(network_rx_bytes=rx, network_tx_bytes=tx)
    return metrics, current


def parse_stat(text):
    end = text.rfind(")")
    start = text.find("(")
    if start < 0 or end < start:
        return None
    fields = text[end + 2:].split()
    if len(fields) < 22:
        return None
    return (text[start + 1:end][:32], fields[0], int(fields[11]) + int(fields[12]),
            int(fields[19]), max(0, int(fields[21])))


def process_metrics(root, accounts, previous, elapsed, ticks, page_size):
    by_uid = {row["uid"]: row for row in accounts.values() if row["uid"] is not None}
    now = {}
    uptime = read_text(root / "proc/uptime").split()
    for row in by_uid.values():
        row["metrics"].update(memory_bytes=0, process_count=0, php_processes=0)
        if elapsed is not None:
            row["metrics"]["cpu_percent"] = 0.0
    for path in (root / "proc").iterdir():
        if not path.name.isdecimal():
            continue
        try:
            # UID in status is authoritative even for a non-dumpable process.
            # Recheck after reading multiple proc files to protect against PID reuse.
            uid = counters(path / "status").get("Uid")
            if uid not in by_uid:
                continue
            stat = parse_stat(read_text(path / "stat"))
            if not stat:
                continue
            name, state, cpu, start, rss = stat
            io = counters(path / "io")
            again = parse_stat(read_text(path / "stat"))
            if not again or again[3] != start or counters(path / "status").get("Uid") != uid:
                continue
            pid = int(path.name)
            key = (pid, start, uid)
            now[key] = (cpu, io.get("read_bytes"), io.get("write_bytes"))
            row = by_uid[uid]
            proc = dict(pid=pid, name="".join(ch for ch in name if ch.isprintable()), state=state,
                        memory_bytes=rss * page_size)
            if uptime:
                proc["elapsed_seconds"] = max(0, int(float(uptime[0]) - start / ticks))
            if key in previous and elapsed and elapsed > 0:
                prev = previous[key]
                proc["cpu_percent"] = round(max(0, cpu - prev[0]) * 100 / ticks / elapsed, 2)
                row["metrics"]["cpu_percent"] += proc["cpu_percent"]
                for idx, metric in [(1, "read_bytes_per_second"), (2, "write_bytes_per_second")]:
                    if now[key][idx] is not None and prev[idx] is not None:
                        rate = max(0, now[key][idx] - prev[idx]) / elapsed
                        row["metrics"][metric] = row["metrics"].get(metric, 0) + round(rate)
            row["metrics"]["memory_bytes"] += proc["memory_bytes"]
            row["metrics"]["process_count"] += 1
            row["metrics"]["php_processes"] += int("php" in name.lower())
            row["processes"].append(proc)
        except (OSError, ValueError):
            continue
    for row in by_uid.values():
        row["processes"].sort(key=lambda p: (p.get("cpu_percent", 0), p["memory_bytes"]), reverse=True)
        del row["processes"][20:]
        if row["metrics"]["process_count"] and not any("cpu_percent" in proc for proc in row["processes"]):
            row["metrics"].pop("cpu_percent", None)
    return now


UNITS = ("httpd", "nginx", "lsws", "php-fpm", "mariadb", "mysqld", "exim", "postfix",
         "dovecot", "named", "crond", "cpanel", "directadmin")


def service_states():
    args = ["/usr/bin/systemctl", "show", "--property=Id,LoadState,ActiveState"]
    try:
        proc = subprocess.run(args + [name + ".service" for name in UNITS], timeout=6,
                              capture_output=True, text=True, env={"LC_ALL": "C", "PATH": "/usr/bin"})
    except (OSError, subprocess.SubprocessError):
        return {}
    states = {}
    for record in proc.stdout.strip().split("\n\n"):
        fields = dict(line.split("=", 1) for line in record.splitlines() if "=" in line)
        if fields.get("LoadState") == "loaded":
            states[fields.get("Id", "").removesuffix(".service")] = fields.get("ActiveState", "unknown")
    return states
