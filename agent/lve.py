"""Header-based decoder for CloudLinux /proc/lve/list v4/6/8/10."""
from .metrics import read_text


def collect(path, rows):
    lines = read_text(path).splitlines()
    if not lines:
        return False
    version, sep, header = lines[0].partition(":")
    if not sep or version not in {"4", "6", "8", "10"} or not header.startswith("LVE "):
        return False
    columns = header.split()
    accounts = {row["uid"]: row for row in rows.values() if row["uid"] is not None}
    for line in lines[1:]:
        data = dict(zip(columns, line.split()))
        identifier = data.get("LVE", "").split(",")[-1]
        if not identifier.isdecimal() or int(identifier) not in accounts:
            continue
        target = accounts[int(identifier)]["metrics"]
        for label, key, factor in [
            ("EP", "entry_processes", 1), ("lEP", "entry_process_limit", 1),
            ("fEP", "entry_process_faults", 1), ("MEMPHY", "lve_memory_bytes", 4096),
            ("lMEMPHY", "lve_memory_limit_bytes", 4096), ("fMEMPHY", "physical_memory_faults", 1),
            ("lNPROC", "process_limit", 1), ("lIOPS", "iops_limit", 1),
            ("IOPS", "io_operations_total", 1),
        ]:
            if data.get(label, "").isdecimal():
                target[key] = int(data[label]) * factor
        if version in {"8", "10"} and data.get("lCPU", "").isdecimal():
            target["cpu_limit_percent"] = int(data["lCPU"]) / 100
    return True
