"""Derive one diagnostic runtime importer from the authenticated public lock."""
import hashlib
import json
import posixpath
import re

BASE_LAYOUT_SHA = "9381cc422667ff2310d8e5e19d5e7f2bc0e60fc4508ad3d3b1a25335a10f018d"
RUNTIME_LOCK_SHA = "d4c6ce449fbcf1b88a0911a92f3ffda57205d4e899993cae42807a67c42ec03b"
RUNTIME_IMPORTER = "packages/boot/remote-config"
PLACEMENTS_BASE, EDGES_BASE, ARTIFACTS = 873, 3908, 472
PLACEMENTS_DERIVED, EDGES_DERIVED = 874, 3913


def layout_need(ok, code):
    if not ok:
        raise ValueError(code)


def layout_hash(raw):
    return hashlib.sha256(raw).hexdigest()


def workspace_name(value):
    return re.fullmatch(r"(?:packages|apps|vendor)/[a-z0-9._/-]+", value) is not None and all(
        part not in ("", ".", "..", ".git", "node_modules") and not part.endswith(".")
        for part in value.split("/")
    )


def runtime_aliases(lock, importer, placements):
    layout_need(workspace_name(importer), "RUNTIME_IMPORTER_PATH")
    lock_text = lock.decode("utf-8")
    top_level = re.search(r"^importers:\n(.*?)(?=^[^\s#])", lock_text, re.M | re.S)
    layout_need(top_level is not None, "RUNTIME_LOCK_IMPORTERS")
    blocks = re.findall(r"^  " + re.escape(importer) + r":\n((?:^ {4}.*\n|^\n)*)", top_level[1], re.M)
    layout_need(len(blocks) == 1, "RUNTIME_LOCK_IMPORTER")
    sections = re.findall(r"^    dependencies:\n((?:^ {6}.*\n)+)", blocks[0], re.M)
    layout_need(len(sections) == 1, "RUNTIME_LOCK_DEPENDENCIES")
    lines = sections[0].splitlines()
    layout_need(0 < len(lines) <= 144 and len(lines) % 3 == 0, "RUNTIME_LOCK_SHAPE")
    aliases = {}
    for alias_line, specifier, version_line in zip(lines[::3], lines[1::3], lines[2::3], strict=True):
        alias = re.fullmatch(r"      (?:'([^']+)'|([^':]+)):", alias_line)
        version = re.fullmatch(r"        version: ([a-zA-Z0-9.@_/:()=-]+)", version_line)
        layout_need(alias is not None and version is not None and specifier.startswith("        specifier: "),
                    "RUNTIME_LOCK_SHAPE")
        name, resolved = alias[1] or alias[2], version[1]
        layout_need(re.fullmatch(r"(?:@[a-z0-9._-]+/)?[a-z0-9._-]+",name) is not None
                    and name not in aliases,"RUNTIME_ALIAS")
        if resolved.startswith("link:"):
            destination = posixpath.normpath(posixpath.join(importer, resolved[5:]))
            layout_need(workspace_name(destination) and destination != importer,"RUNTIME_LINK_PATH")
            target = "workspace:" + destination
        else:
            target = "snapshot:" + name + "@" + resolved
        layout_need(target in placements,"RUNTIME_TARGET_NOT_ADMITTED")
        aliases[name] = target
    return aliases


def extend_runtime_layout(layout_bytes, lock, expected_sha=None):
    layout_need(layout_hash(layout_bytes) == BASE_LAYOUT_SHA and layout_hash(lock) == RUNTIME_LOCK_SHA,
                "RUNTIME_INPUT_DIGEST")
    layout = json.loads(layout_bytes)
    placements = layout["placements"]
    key = "workspace:" + RUNTIME_IMPORTER
    layout_need(len(placements) == PLACEMENTS_BASE and sum(map(len,placements.values())) == EDGES_BASE
                and len(layout["artifact_integrities"]) == ARTIFACTS and key not in placements,
                "RUNTIME_BASE_GRAPH")
    aliases = runtime_aliases(lock,RUNTIME_IMPORTER,placements)
    updated = {**placements,key:aliases}
    layout_need(len(updated) == PLACEMENTS_DERIVED and sum(map(len,updated.values())) == EDGES_DERIVED,
                "RUNTIME_DELTA")
    # Keep every previously admitted node, edge and artifact byte identity.
    result = (json.dumps({**layout,"placements":updated},sort_keys=True,separators=(",",":")) + "\n").encode()
    layout_need(expected_sha is None or layout_hash(result) == expected_sha,"RUNTIME_LAYOUT_READBACK")
    return result
