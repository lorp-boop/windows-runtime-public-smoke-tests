"""Exact, bounded, in-memory application of the reviewed text-only patches."""
import hashlib
import re
import unicodedata

FORBIDDEN = re.compile(r'[\\:<>"|?*\x00-\x1f\x7f-\x9f]')
DEVICE = re.compile(r"^(?:CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³])$", re.I)
HUNK = re.compile(rb"@@ -([0-9]+)(?:,([0-9]+))? \+([0-9]+)(?:,([0-9]+))? @@(?: .*)?\n")


def need(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def safe_path(relative):
    need(isinstance(relative, str) and 0 < len(relative.encode("utf-8")) <= 512,
         "relative path length")
    parts = relative.split("/")
    for part in parts:
        stem = part.split(".", 1)[0].rstrip(" ")
        need(part and part not in {".", ".."} and not part.endswith((".", " "))
             and len(part.encode("utf-16-le")) <= 510 and not FORBIDDEN.search(part)
             and not DEVICE.fullmatch(stem)
             and part.casefold() not in {".git", "node_modules"}, "unsafe Windows path")
    return relative


def collision_key(relative):
    return unicodedata.normalize("NFC", safe_path(relative)).casefold()


def unique_paths(paths):
    names = {}
    files = set()
    for path in paths:
        key = collision_key(path)
        need(key not in files, "duplicate Windows file")
        files.add(key)
        parts = path.split("/")
        for i in range(1, len(parts) + 1):
            spelling = "/".join(parts[:i])
            name = collision_key(spelling)
            need(names.setdefault(name, spelling) == spelling, "Windows directory alias")
    for path in files:
        segments = path.split("/")
        need(all("/".join(segments[:i]) not in files for i in range(1, len(segments))),
             "file as directory")


def apply_hunks(content, rows, max_shift=0):
    need(len(content) <= 8 * 1024**2 and b"\x00" not in content, "invalid patch input")
    need(max_shift in {0, 1}, "unexpected patch offset policy")
    origin = content.splitlines(keepends=True)
    output = []
    position = 0
    cursor = 0
    while cursor < len(rows):
        header = HUNK.fullmatch(rows[cursor])
        need(header is not None, "expected unified hunk")
        old, length, new, new_length = header.groups()
        old_count = int(length or b"1")
        new_count = int(new_length or b"1")
        expected_old = int(old) - int(old_count != 0)
        expected_new = int(new) - int(new_count != 0)
        if max_shift:
            need(old_count > 0, "offset patch requires source context")
        cursor += 1
        before = []
        after = []
        while cursor < len(rows) and rows[cursor][:1] in (b" ", b"-", b"+"):
            row = rows[cursor]
            marker, value = row[:1], row[1:]
            need(row.endswith(b"\n"), "unterminated patch row")
            if marker != b"+":
                before.append(value)
            if marker != b"-":
                after.append(value)
            cursor += 1
        need((len(before), len(after)) == (old_count, new_count), "patch hunk count")
        matches = [start for start in range(expected_old-max_shift, expected_old+max_shift+1)
                   if position <= start <= len(origin) and origin[start:start+old_count] == before]
        need(len(matches) == 1, "patch context mismatch or ambiguity")
        old_position = matches[0]
        output.extend(origin[position:old_position])
        need(len(output) == expected_new + old_position - expected_old, "patch target position")
        output.extend(after)
        position = old_position + old_count
    result = b"".join(output + origin[position:])
    need(result != content and len(result) <= 8 * 1024**2, "patch effect")
    return result


def patch_files(patch):
    need(0 < len(patch) <= 128 * 1024 and b"\x00" not in patch, "patch byte bound")
    patch = patch.replace(b"\r\n", b"\n")
    sections = re.split(rb"(?m)(?=^diff --git )", patch)
    need(sections[0] == b"" and len(sections) > 1, "unexpected patch preamble")
    result = {}
    for block in sections[1:]:
        lines = block.splitlines(keepends=True)
        record = re.fullmatch(rb"diff --git a/([^ \r\n]+) b/([^ \r\n]+)\n", lines[0])
        need(record is not None and record[1] == record[2], "only same-path patch edits allowed")
        raw = record[1]
        name = safe_path(raw.decode("utf-8"))
        cursor = 1
        if lines[cursor].startswith(b"index "):
            need(re.fullmatch(rb"index [a-f0-9]+\.\.[a-f0-9]+(?: 100(?:644|755))?\n", lines[cursor]),
                 "unexpected patch index metadata")
            cursor += 1
        need(lines[cursor:cursor + 2] == [b"--- a/" + raw + b"\n", b"+++ b/" + raw + b"\n"]
             and len(lines) > cursor + 2 and name not in result, "invalid patch file headers")
        result[name] = lines[cursor + 2:]
    unique_paths(result)
    return result


def apply_patch(files, patch, expected, max_shift=0):
    hunks = patch_files(patch)
    need(set(hunks) == set(expected) and set(hunks) <= files.keys(), "reviewed patch file set changed")
    result = dict(files)
    for name, rows in hunks.items():
        record = expected[name]
        need(sha(files[name]) == record["before"], "patch preimage digest mismatch")
        updated = apply_hunks(files[name], rows, max_shift)
        need(sha(updated) == record["after"], "patch postimage digest mismatch")
        result[name] = updated
    return result
