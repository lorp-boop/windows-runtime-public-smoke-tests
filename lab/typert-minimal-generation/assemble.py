"""Keep the proven controller byte-identical and change only its diagnostic payload."""
import hashlib
import importlib.util
from pathlib import Path
import stat
import sys

ASSEMBLER_SHA = "63f995ae2d059542ee8a2505aabd88cbc0c5ce8fc988aafcaba69710c6ef169b"
STAGE_SHA = "df91ac4949d28c6153909a67712a36201393e11ed2bbf083d6a640be39a9611f"
HOST_SHA = "dc02130d068e98d888b4a2eddeb07451f27a7a150c7cf7c2eaa22d657f7e9981"
CONTRACT_SHA = "6b4c720a70c393bcbddd4b7520754266d63cf571a3809f398249392863e39e24"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def data_file(path):
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400 or not 0 < info.st_size <= 131072:
        raise ValueError("ASSEMBLY_PATH")
    return path.read_bytes()


def assemble(reference, diagnostic, import_only, adapter, output):
    for path in (reference, diagnostic, import_only, adapter, output.parent):
        info = path.lstat()
        if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise ValueError("ASSEMBLY_DIRECTORY")
    prior = import_only / "assemble.py"
    if sha(data_file(prior)) != ASSEMBLER_SHA:
        raise ValueError("ASSEMBLY_BASE")
    contract = data_file(adapter / "workspace-contract.json")
    if sha(contract) != CONTRACT_SHA:
        raise ValueError("CONTRACT_DIGEST")
    replacements = {name: data_file(adapter / name) for name in
                    ("stage.py", "build-driver.cjs", "import-fixture.mjs")}
    spec = importlib.util.spec_from_file_location("reviewed_assembler", prior)
    lib = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lib)
    lib.assemble(reference, diagnostic, import_only, output)
    host = data_file(output / "host.ps1")
    stage = data_file(output / "stage.py")
    if sha(host) != HOST_SHA or sha(stage) != STAGE_SHA:
        raise ValueError("PROVEN_CONTROLLER")
    for name, raw in {"stage-base.py": stage, "workspace-contract.json": contract}.items():
        with (output / name).open("xb") as target:
            target.write(raw)
    for name, raw in replacements.items():
        path = output / name
        data_file(path)
        path.write_bytes(raw)
        if data_file(path) != raw:
            raise ValueError("ASSEMBLY_READBACK")
    if data_file(output / "host.ps1") != host:
        raise ValueError("CONTROLLER_CHANGED")
    print("PUBLIC_AC_TYPERT_MINIMAL_ASSEMBLY_V1:" + sha(host))


if __name__ == "__main__":
    assemble(*(Path(arg) for arg in sys.argv[1:]))
