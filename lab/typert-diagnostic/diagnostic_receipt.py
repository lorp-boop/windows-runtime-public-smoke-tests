"""Independent, closed-schema host oracle for the diagnostic receipt and leaf markers."""
import json
from pathlib import Path
import re
import stat

SEQUENCES = {
    "stdio-worker": ["PRELOAD", "WORKER_START", "WORKER_ROUNDTRIP"],
    "paths": ["PRELOAD", "PATHS_START", "PATHS_RESULT"],
    "native-strip": ["PRELOAD"],
    "native-transform": ["PRELOAD", "TS_EVALUATED"],
    "typescript": ["PRELOAD", "TYPESCRIPT_IMPORT_START", "TYPESCRIPT_IMPORTED", "TYPESCRIPT_PARSE_RESULT"],
    "tsx-import": ["PRELOAD", "TSX_CLI_ENTRY"],
}
CODES = {"EPERM", "EACCES", "ENOENT", "ELOOP", "EINVAL", "ETIMEDOUT", "MAX_BUFFER", "OTHER",
         "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX", "ERR_UNKNOWN_FILE_EXTENSION",
         "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING", "ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND"}


def need(condition):
    if not condition:
        raise ValueError("RECEIPT_MARKERS")


def plain(path, is_dir):
    st = path.lstat()
    need(not getattr(st, "st_file_attributes", 0) & 0x400
         and (stat.S_ISDIR if is_dir else stat.S_ISREG)(st.st_mode))
    return st


def pairs(items):
    obj = {}
    for key, value in items:
        need(key not in obj)
        obj[key] = value
    return obj


def from_file(path, cap):
    st = plain(path, False)
    need(0 < st.st_size <= cap)
    with path.open("rb") as source:
        raw = source.read(cap + 1)
    need(len(raw) == st.st_size)
    return json.loads(raw, object_pairs_hook=pairs)


def path_facts(data):
    need(type(data) is dict and set(data) == {"ordinary", "junction"})
    for fact in data.values():
        need(type(fact) is dict and set(fact) == {"identity", "js", "native"}
             and fact["identity"] is True
             and fact["js"] in CODES | {"TARGET", "LOGICAL_ALIAS", "OTHER_TARGET"}
             and fact["native"] in CODES | {"TARGET", "LOGICAL_ALIAS", "OTHER_TARGET"})
    return data


def verify_phase(case, lane, markers):
    need(type(case) is dict and case.get("lane") == lane and type(case.get("ms")) is int
         and 0 <= case["ms"] <= 120000 and case.get("failure") in CODES | {None})
    allowed = {"lane", "ms", "transport", "status", "events", "failure", "registerHooksAvailable",
               "outputsVerified", "paths"}
    need(set(case) <= allowed)
    events = []
    for item in markers:
        need(type(item) is dict and set(item) == {"lane", "event", "data"} and item["lane"] == lane
             and isinstance(item["event"], str))
        event, data = item["event"], item["data"]
        need(event not in events)
        if event == "PRELOAD":
            need(type(data) is dict and set(data) == {"synchronousHooks"}
                 and type(data["synchronousHooks"]) is bool)
        elif event == "UNCAUGHT":
            need(data in CODES)
        elif event == "PATHS_RESULT" and lane == "paths":
            path_facts(data)
        else:
            need(data is None)
        events.append(event)

    need(case.get("events") == events
         and (not events or events[0] == "PRELOAD")
         and ("UNCAUGHT" not in events or events[-1] == "UNCAUGHT")
         and ("NET_CLIENT_CREATED" not in events or lane == "tsx-import"))
    sequence = [event for event in events if event not in {"NET_CLIENT_CREATED", "UNCAUGHT"}]
    need(sequence == SEQUENCES[lane][:len(sequence)])
    status, transport = case["status"], case["transport"]
    need(transport in {"COMPLETE", "FAILED", "TIMEOUT"}
         and (transport == "TIMEOUT") == (status == "TIMEOUT"))
    if status == "OBSERVED":
        need(lane != "native-strip" and sequence == SEQUENCES[lane] and "UNCAUGHT" not in events
             and events[-1] == SEQUENCES[lane][-1] and case["failure"] is None and transport == "COMPLETE")
        if lane == "paths":
            need(case.get("paths") == markers[-1]["data"])
        else:
            need("paths" not in case)
        if lane == "stdio-worker":
            need(case.get("outputsVerified") is True)
    elif status == "EXPECTED_STRIP_REJECTION":
        need(lane == "native-strip" and sequence == ["PRELOAD"] and transport == "COMPLETE"
             and case["failure"] == "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX")
    else:
        need(status in {"FAILED", "TIMEOUT"} and "paths" not in case
             and (lane != "stdio-worker" or transport != "COMPLETE"))
    if status != "EXPECTED_STRIP_REJECTION":
        expected_hooks = bool(markers and markers[0]["data"]["synchronousHooks"])
        need(case.get("registerHooksAvailable") is expected_hooks)
    result = {k: case[k] for k in ("lane", "ms", "transport", "status", "failure")}
    result["events"] = events
    if lane == "tsx-import":
        result["socketCreationObserved"] = "NET_CLIENT_CREATED" in events
        result["transmissionAttributedToSocketEvent"] = False
    for field in ("paths", "registerHooksAvailable", "outputsVerified"):
        if field in case:
            if field == "outputsVerified":
                need(type(case[field]) is bool and (lane == "stdio-worker" or case[field] is False))
            result[field] = case[field]
    return result


def read_receipt(allowed: Path, temp: Path, tag: str, nonce: str):
    need(re.fullmatch(r"[a-f0-9]{32}", tag) and re.fullmatch(r"[a-f0-9]{64}", nonce))
    plain(allowed, True)
    plain(temp, True)
    slot = temp / ("typert-diag-" + tag)
    plain(slot, True)
    raw = from_file(allowed / "typert-diagnostic-result.json", 16384)
    setup = {"nonce": nonce, "scope": "DIAGNOSTIC_ONLY", "runtimeAdmission": False,
             "tsxTransform": "HELD_NATIVE_EXECUTABLE", "production": "NOT_RUN"}
    need(type(raw) is dict and set(raw) == set(setup) | {"phases", "transportStopped"}
         and all(raw[key] == expected for key, expected in setup.items())
         and raw["runtimeAdmission"] is False and type(raw["transportStopped"]) is bool)
    phases = raw["phases"]
    need(type(phases) is list and 1 <= len(phases) <= len(SEQUENCES))
    lanes = list(SEQUENCES)[:len(phases)]
    need({child.name for child in slot.iterdir()} == set(lanes))
    checked = []
    for lane, case in zip(lanes, phases):
        leaf = slot / lane
        plain(leaf, True)
        paths = sorted(p for p in leaf.iterdir() if p.name.startswith("stage-"))
        need(len(paths) <= 16)
        need([p.name for p in paths] == [f"stage-{n:02}.json" for n in range(1, len(paths) + 1)])
        checked.append(verify_phase(case, lane, [from_file(p, 1024) for p in paths]))
    transports = [case["transport"] for case in checked]
    need(all(status == "COMPLETE" for status in transports[:-1])
         and raw["transportStopped"] == (transports[-1] != "COMPLETE")
         and (raw["transportStopped"] or len(phases) == len(SEQUENCES)))
    return {"complete": not raw["transportStopped"], "phases": checked,
            "tsxTransform": setup["tsxTransform"], "production": setup["production"]}
