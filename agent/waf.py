"""Extract only denial metadata from native serial ModSecurity audit transactions."""
import datetime as dt
import os
import re
from .adapters import regular

RELATIVE = "etc/apache2/logs/modsec_audit.log"
BOUNDARY = re.compile(rb"--([A-Fa-f0-9]{8,32})-([A-Z])--$")
HEADER = re.compile(rb"\[([^\]]{20,40})\] ([A-Za-z0-9_@.-]{1,128}) ")
HOST = re.compile(rb"Host:\s*([a-z0-9.-]{1,253})(?::\d+)?\s*$",re.I)
DENY = re.compile(rb"Message: Access denied with code (4\d\d|5\d\d) \(phase (\d)\)")


def parse(lines, state):
    results = []
    for line in lines:
        boundary = BOUNDARY.fullmatch(line)
        if boundary:
            token, section = (part.decode() for part in boundary.groups())
            if section=="A" and not state:
                state = {"token":token}
            if state.get("token")!=token:
                continue
            state["section"] = section
            if section=="Z":
                if all(state.get(k) for k in ("observed_at","domain","code","transaction_id")):
                    results.append({k:v for k,v in state.items() if k not in ("token","section")})
                state = {}
            continue
        section = state.get("section")
        if section=="A" and (match:=HEADER.match(line)):
            try:
                state["observed_at"] = dt.datetime.strptime(match[1].decode("ascii"),"%d/%b/%Y:%H:%M:%S %z").astimezone(dt.timezone.utc).isoformat()
                state["transaction_id"] = match[2].decode()
            except (UnicodeError, ValueError):
                state = {}
        elif section=="B":
            if match:=HOST.fullmatch(line):
                state["domain"] = match[1].decode().lower().rstrip(".") if "domain" not in state else ""
            elif match:=re.match(rb"^(GET|HEAD|PUT|POST|DELETE|PATCH|OPTIONS) [^ ]+ HTTP/[\d.]+$",line):
                state["method"] = match[1].decode()
        elif section=="H":
            rule=re.search(rb' \[id "(\d{1,12})"\]',line)
            if match:=DENY.match(line):
                state.update(code=match[1].decode(),phase=match[2].decode())
                if rule:
                    state["rule_id"] = rule[1].decode()
            elif rule and line.startswith(b"Message: Warning."):
                tag=re.search(rb' \[tag "(attack-[a-z0-9_-]{1,32})"\]',line)
                item=rule[1].decode() + (" ("+tag[1].decode()+")" if tag else "")
                warnings=state.setdefault("warnings",[])
                if item not in warnings and len(warnings)<12:
                    warnings.append(item)
    return results,state


def collect(root, owners, previous, checkpoints):
    path = root/RELATIVE
    key = "waf-native:"+str(path)
    prior = previous.get(key,{})
    try:
        with regular(path) as f:
            info = os.fstat(f.fileno())
            identity = [info.st_dev,info.st_ino]
            offset = prior.get("offset",info.st_size)
            same = prior.get("identity")==identity and offset<=info.st_size
            f.seek(offset if same or not prior else 0)
            block = f.read(4*1024*1024)
            end = block.rfind(b"\n")+1
            events,state = parse(block[:end].splitlines(),prior.get("state",{}) if same else {})
            if end==0 and len(block)==4*1024*1024:
                end,state = len(block),{}
            checkpoints[key] = dict(identity=identity,offset=f.tell()-len(block)+end,state=state)
    except OSError:
        if prior:
            checkpoints[key] = prior
        return []
    rows = []
    for record in events:
        names = owners.get(record["domain"],set())
        if len(names)==1:
            if warnings:=record.pop("warnings",[]):
                record["warning_rules"]=", ".join(warnings)
            rows.append(dict(record,username=next(iter(names)),source="modsecurity",kind="waf_denied",
                        severity="warning",log_file=str(path),count=1,message="ModSecurity: Access denied · HTTP "+record["code"]))
    return rows
