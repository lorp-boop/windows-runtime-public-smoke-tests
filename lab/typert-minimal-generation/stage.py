"""Add one sealed fixture and an independent generation oracle to the proven data stage."""
import importlib.util
import json
import os
from pathlib import Path
import re
import sys

STAGE_SHA = "df91ac4949d28c6153909a67712a36201393e11ed2bbf083d6a640be39a9611f"
CONTRACT_SHA = "6b4c720a70c393bcbddd4b7520754266d63cf571a3809f398249392863e39e24"
CODES = {"EPERM", "EACCES", "ENOENT", "ENOTDIR", "EISDIR", "ERR_MODULE_NOT_FOUND", "MODULE_NOT_FOUND",
         "ERR_UNSUPPORTED_TYPESCRIPT_SYNTAX", "ERR_UNKNOWN_FILE_EXTENSION",
         "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING", "ERR_PACKAGE_PATH_NOT_EXPORTED",
         "ERR_INVALID_PACKAGE_CONFIG", "ERR_INVALID_MODULE_SPECIFIER", "FIXTURE_ORACLE",
         "TypertAnalysisError", "TypertEmitError", "OTHER"}
SYSCALLS = {None, "lstat", "stat", "realpath", "open", "read", "write", "mkdir", "unlink"}


def need(ok, tag):
    if not ok:
        raise ValueError(tag)


def load_prior():
    import hashlib
    path = Path(__file__).with_name("stage-base.py")
    need(hashlib.sha256(path.read_bytes()).hexdigest() == STAGE_SHA, "STAGE_DIGEST")
    spec = importlib.util.spec_from_file_location("reviewed_prior_stage", path)
    prior = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(prior)
    return prior


def contract_bytes(lib):
    raw = lib.read_bounded(Path(__file__).with_name("workspace-contract.json"), 16384)
    need(lib.sha(raw) == CONTRACT_SHA, "FIXTURE_CONTRACT_DIGEST")
    return raw


def unique_fields(fields):
    value = {}
    for key, item in fields:
        need(key not in value, "DUPLICATE_JSON_FIELD")
        value[key] = item
    return value


def read_json(path, lib, cap):
    return json.loads(lib.read_bounded(path, cap), object_pairs_hook=unique_fields)


def scan_markers(slot, phases, expected, nonce, lib):
    allowed_paths = {"workspace"}
    done = []
    events = []
    failure = None
    digests = None
    active = None
    for phase in phases:
        found = {}
        for state in ("BEGIN", "DONE", "FAILED"):
            file = slot / (phase.lower() + "-" + state.lower() + ".json")
            allowed_paths.add(file.name)
            if not os.path.lexists(file):
                continue
            actual = read_json(file, lib, 1024)
            keys = {"phase", "state", "nonce"}
            if state == "FAILED":
                keys |= {"code", "syscall", "realpathEperm"}
                need(actual.get("code") in CODES and actual.get("syscall") in SYSCALLS
                     and type(actual.get("realpathEperm")) is bool
                     and (not actual["realpathEperm"] or actual["code"] == "EPERM"), "ERROR_FACTS")
            elif state == "DONE" and phase == "GENERATE":
                keys.add("digests")
                recorded = actual["digests"]
                need(type(recorded) is dict and set(recorded) == set(expected["outputs"])
                     and all(re.fullmatch(r"[a-f0-9]{64}", value) for value in recorded.values()), "OUTPUT_DIGESTS")
                digests = recorded
            need(set(actual) == keys and (actual["phase"], actual["state"], actual["nonce"]) == (phase, state, nonce),
                 "MARKER_CONTENT")
            found[state] = actual
        if not found:
            active = active or phase
            continue
        need(active is None and "BEGIN" in found and not {"DONE", "FAILED"} <= found.keys(), "MARKER_ORDER")
        events.append(found["BEGIN"])
        if "DONE" in found:
            events.append(found["DONE"])
            done.append(phase)
        else:
            active = phase
            if "FAILED" in found:
                failure = found["FAILED"]
                events.append(failure)
    need({entry.name for entry in slot.iterdir()} <= allowed_paths, "LANE_INVENTORY")
    return events, done, active, failure, digests


def inspect_workspace(workspace, contract, lib):
    files = contract["files"]
    expected = contract["expected"]
    parent_dirs = {d.as_posix() for name in files for d in Path(name).parents} - {"."}
    output_dir = expected["root"] + "/lib"
    lib.ordinary(workspace, True)
    directories = [workspace]
    collected = {}
    seen = set()
    while directories:
        for item in directories.pop().iterdir():
            rel = item.relative_to(workspace).as_posix()
            if rel in parent_dirs or rel == output_dir:
                lib.ordinary(item, True)
                directories.append(item)
            elif rel in files:
                need(lib.read_bounded(item, 16384) == files[rel].encode(), "FIXTURE_INPUT_CHANGED")
                seen.add(rel)
            elif rel.startswith(output_dir + "/") and rel.removeprefix(output_dir + "/") in expected["outputs"]:
                collected[item.name] = lib.read_bounded(item, expected["maxOutputBytes"])
            else:
                raise ValueError("FIXTURE_OUTPUT_INVENTORY")
    need(seen == files.keys(), "FIXTURE_INPUT_MISSING")
    return collected


def verify_artifacts(output, expected, digests, lib):
    need(set(output) == set(expected["outputs"]), "OUTPUT_FILES")
    actual = {name: lib.sha(data) for name, data in sorted(output.items())}
    need(actual == digests, "DISK_OUTPUT_DIGESTS")
    js = output["typert.host.js"].decode("utf-8")
    dts = output["typert.host.d.ts"].decode("utf-8")
    name = re.escape(expected["schemaExport"])
    field = re.escape(expected["stringField"])
    need(set(re.findall(r"^export const ([A-Za-z0-9_$]+) =", js, re.M)) == {"TYPERT", expected["schemaExport"]}
         and re.findall(r"^import .+$", js, re.M) == ["import { z } from 'zod'"]
         and re.search(r"(?m)^\s*['\"]?" + field + r"['\"]?: z\.string\(\),$", js) is not None
         and f"  package: '{expected['name']}',\n  face: '{expected['face']}'," in js
         and f"{{ name: '{expected['schemaExport']}', create: {expected['schemaExport']} }}" in js
         and re.search(r"(?m)^export declare const " + name + r": \(\) => z\.ZodType<" + name + r"\$source>$", dts)
         and re.search(r"(?m)^export declare const TYPERT: unknown$", dts)
         and f"from '{expected['name']}'" in dts, "OUTPUT_SCHEMA_ORACLE")
    return actual


def receipt(allowed, temp, tag, nonce, lib, contract):
    need(re.fullmatch(r"[a-f0-9]{32}", tag) and re.fullmatch(r"[a-f0-9]{64}", nonce), "RECEIPT_SCOPE")
    lib.ordinary(allowed, True)
    lib.ordinary(temp, True)
    slot = temp / ("typert-import-lane-" + tag)
    lib.ordinary(slot, True)
    result = read_json(allowed / "minimal-generation-result.json", lib, 16384)
    need(set(result) == {"nonce", "scope", "transport", "status", "ms", "stdoutEmpty", "markers"}
         and (result["nonce"], result["scope"]) == (nonce, "SYNTHETIC_GENERATION")
         and result["transport"] in {"CLOSED", "TIMEOUT", "ERROR"}
         and (result["status"] is None or type(result["status"]) is int and 0 <= result["status"] < 256)
         and type(result["ms"]) is int and 0 <= result["ms"] <= 120000
         and type(result["stdoutEmpty"]) is bool, "RECEIPT_SHAPE")
    events, done, active, failure, digests = scan_markers(slot, contract["phases"], contract["expected"], nonce, lib)
    need(events == result["markers"], "MARKER_READBACK")
    outputs = inspect_workspace(slot / "workspace", contract, lib)
    write_started = any(mark["phase"] == "WRITE" for mark in events)
    need(write_started or not outputs, "EARLY_OUTPUT")
    observed = result["transport"] == "CLOSED" and result["stdoutEmpty"]
    success = observed and result["status"] == 0 and done == contract["phases"]
    stopped = observed and result["status"] == 41 and failure is not None
    hashes = verify_artifacts(outputs, contract["expected"], digests, lib) if success else None
    outcome = ("GENERATED_SYNTHETIC" if success else "STOPPED" if stopped else
               "TRANSPORT_TIMEOUT" if result["transport"] == "TIMEOUT" else "INCOMPLETE")
    return {"complete": success or stopped, "outcome": outcome, "ms": result["ms"], "completedStages": done,
            "lastStage": events[-1]["phase"] if events else None,
            "errorCode": failure["code"] if failure else None,
            "syscall": failure["syscall"] if failure else None,
            "realpathEperm": failure["realpathEperm"] if failure else False,
            "artifactOracle": "PASS" if success else "NOT_REACHED",
            "outputCount": len(outputs), "outputSha256": hashes,
            "runtimeAdmission": False}


def main(args):
    prior = load_prior()
    if args and args[0] == "receipt" and len(args) == 5:
        lib = prior.library()
        lib.hosted_environment()
        _, allowed, temp, tag, nonce = args
        result = receipt(Path(allowed), Path(temp), tag, nonce, lib, json.loads(contract_bytes(lib)))
        print(json.dumps(result, separators=(",", ":")))
    else:
        prior.main(args)
        if args and args[0] == "place" and len(args) == 4:
            lib = prior.library()
            controls = Path(args[2])
            lib.ordinary(controls, True)
            lib.file_write(controls / "workspace-contract.json", contract_bytes(lib))


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except Exception as error:
        known = {"STAGE_DIGEST", "FIXTURE_CONTRACT_DIGEST", "FIXTURE_INPUT_CHANGED", "FIXTURE_OUTPUT_INVENTORY",
                 "MARKER_CONTENT", "MARKER_ORDER", "MARKER_READBACK", "DISK_OUTPUT_DIGESTS", "OUTPUT_SCHEMA_ORACLE",
                 "MANIFEST_DIGEST", "SOURCE_DIGEST", "TAR_DIGEST", "PACKAGE_SRI", "HTTPS_RESPONSE", "HTTPS_SIZE"}
        tag = str(error) if isinstance(error, ValueError) and str(error) in known else "CHECK_FAILED"
        print("PUBLIC_TY_MINIMAL_STAGE_FAILURE_V1:" + tag, file=sys.stderr)
        sys.exit(1)
