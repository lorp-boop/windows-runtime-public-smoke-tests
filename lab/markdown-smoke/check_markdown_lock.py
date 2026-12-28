"""Fail-closed structural verification for the public Markdown pnpm v9 candidate."""
import json
from pathlib import Path
import re
import sys

KATEX_SRI = ("sha512-3snve4y0SXTMequLim1FMiPvLGElySam0blN5xQZBqEY3lOJz1"
             "TnuaaiugnBZBqHzlSAGmFTYL7MCQkORuLKCA==")
YAUZL_SELECTOR = "@types/yauzl@3.4.0>@types/node"


def need(ok, reason):
    if not ok:
        raise ValueError(reason)


def parts(text):
    match = re.fullmatch(r"""('(?:[^']|'')*'|"(?:[^"\\]|\\.)*"|[^: ][^:]*):(?: (.*))?""", text)
    need(match is not None, "malformed YAML mapping row")
    key, value = match.groups()
    if key.startswith("'"):
        key = key[1:-1].replace("''", "'")
    elif key.startswith('"'):
        key = json.loads(key)
    else:
        need(key[0] not in "@\x60", "unquoted reserved YAML key")
    if value and value.startswith("'") and value.endswith("'"):
        value = value[1:-1].replace("''", "'")
    elif value and value.startswith('"') and value.endswith('"'):
        value = json.loads(value)
    return key, value or ""


def extract(text):
    sections = {}
    section = None
    item = None
    retain = re.compile(r"""^ {2}(['"]?)(katex@[^:'"]+|@types/yauzl@3\.4\.0(?:\([^'"]+\))?)\1(?:\s*):""")
    for line in text.splitlines():
        if not line:
            continue
        if not line.startswith(" "):
            section = parts(line)[0]
            need(section not in sections, "duplicate YAML top-level key")
            sections[section] = {}
            item = None
            continue
        if section not in {"packages", "snapshots", "overrides"}:
            continue
        if line.startswith("  ") and not line.startswith("   "):
            item = None
            if section != "overrides" and not retain.match(line):
                continue
            key, value = parts(line[2:])
            need(key not in sections[section], "duplicate relevant YAML key")
            sections[section][key] = value if section == "overrides" else []
            item = key
        elif item is not None and section != "overrides":
            sections[section][item].append(line)
    need({"packages", "snapshots", "overrides"} <= sections.keys(), "missing required pnpm sections")
    return sections


def evaluate(text):
    sections = extract(text)
    packages = sections["packages"]
    snapshots = sections["snapshots"]
    overrides = sections["overrides"]
    integrity_values = []
    for line in packages.get("katex@0.18.2", []):
        if line.startswith("    resolution: "):
            match = re.fullmatch(r"    resolution: \{(.*)\}", line)
            need(match is not None, "unexpected KaTeX resolution grammar")
            fields = [parts(row) for row in match[1].split(", ")]
            record = dict(fields)
            need(len(record) == len(fields), "duplicate KaTeX resolution key")
            integrity_values.append(record.get("integrity"))
    node_versions = []
    for name, lines in snapshots.items():
        if name.split("(", 1)[0] != "@types/yauzl@3.4.0":
            continue
        block = None
        found = []
        for line in lines:
            if line.startswith("    ") and not line.startswith("     "):
                block = parts(line[4:])[0]
            elif block == "dependencies" and line.startswith("      ") and not line.startswith("       "):
                key, value = parts(line[6:])
                if key == "@types/node":
                    found.append(value)
        node_versions.append(found)
    return {
        "held_katex_absent": not any(
            key.split("(", 1)[0] == "katex@0.16.47" for key in (*packages, *snapshots)
        ),
        "fixed_katex_present": "katex@0.18.2" in packages and "katex@0.18.2" in snapshots,
        "fixed_katex_local_sri": integrity_values == [KATEX_SRI],
        "katex_override_exact": overrides.get("katex@0.16.47") == "0.18.2",
        "yauzl_override_exact": overrides.get(YAUZL_SELECTOR) == "22.20.1",
        "yauzl_snapshot_edges_exact": bool(node_versions) and all(v == ["22.20.1"] for v in node_versions),
    }


if __name__ == "__main__":
    path = Path(sys.argv[1])
    need(path.is_file() and path.stat().st_size <= 16 * 1024 * 1024, "lock size")
    tests = evaluate(path.read_text(encoding="utf-8-sig"))
    print(json.dumps(tests, sort_keys=True))
    sys.exit(0 if all(tests.values()) else 1)
