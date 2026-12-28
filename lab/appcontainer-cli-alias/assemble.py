"""Assemble the fixed read-only Windows alias diagnostic, from reviewed public files only."""
import hashlib
import pathlib
import stat
import sys
BASE = {
  "worker.ps1": "0d4fccb787aae64f0cac1665423adeb89d0c71a696f574d3a3e3f99eddeb1ce6",
  "native.cs": "540bf41ab2c1bb7de668b40a6edf86f51f4874def6550f5d40e2e2ff68c080ae",
  "verify-cleanup.ps1": "199fe9e3a39913b7b8811b489818079bcdf33cbdb217d5b0825fbe254f4ee41f",
  "probe.cjs": "31e998a6dad4bac9b08d6879fe92901d63629ccd6c33a80929515680841d2c8b",
  "compat.cjs": "4356088790648c28fbf005d5a8997474c80b8e501abdc6c64a836930e8629a07",
  "fixture.cjs": "d8ba574f0d3f0f0f6efee8cb42cd4f197a83fc6e4bc8a76a1bc69f409cdf4a57",
  "fixture.mjs": "e25ccbf7800286c390ba1041c9ea9bea079494c15bec75553f1293078064f5b8",
  "fixture.json": "7df4c3a5d2d577e3d08a941a2c77ba83defcee03618320b2e3643854336df3e4",
  "run-owned.cjs": "1ebcb2bf151623ee75195041ca0806fdd41ed6cea7b6f54be9807681c54b7e69",
  "path-guard.cjs": "7769ef4355e6fb89719ac354b549c45d128131ffa17fec38294e9b8a12bab4e2"
}
DERIVED = {
  "host.ps1": "28f1829d8800f01f920ff80912ea8a31df12e140a151cae20810b5ed2cf902d9",
  "prepare.ps1": "096512ccf8d7c1e6613a1bb058eb970c8d00ad5d2fa8745f52f0e9179eabb56d",
  "build-driver.cjs": "1736a7b73c10ce2f95f5cf25b92cc6b301d7486c6decc14c248cdbd4af29ed1a",
  "placement-host.cjs": "fe26d0320fe9a0ff95bbf65befa45d4d1407c49087569ca56c7041e7933cf5f5",
  "host-layout.py": "cc1bdf62d8da8de563e068be158d661042c1a14dc8323578d804c13d06bf2c28",
  "alias-plan.cjs": "c0dba89eea26d7f33aeea97f5c25fac7679a8d117d2853789f2e6d92ea5c5d90",
  "alias-plan.json": "636398c8ead4fd7f9b1c9c50043dd7c57e1fec51a1bbabb6d73c4e6b92ea4cb7",
  "alias-walker.cjs": "473f3b34b4457c2c6c9fb16917e1f49e46ce41e4e95b89308f5fd8a52a0387dc",
  "alias-witness-host.cjs": "4c09519cb3a63eac9616d95416ae8b33bc28317356a64cea08e5add0ba7bf9f3",
  "alias-witness-leaf.cjs": "16ddf2c81fe8721ef2284a4aad91cd37fd92c3a6ef6718fdd2eefb86336e3e4a"
}

def need(ok,reason):
    if not ok: raise ValueError(reason)
def sha(b): return hashlib.sha256(b).hexdigest()
def ordinary(p):
    s=p.lstat()
    need(stat.S_ISDIR(s.st_mode) and not getattr(s,"st_file_attributes",0)&0x400,"ASM_DIR")
def get(p,digest):
    s=p.lstat()
    need(stat.S_ISREG(s.st_mode) and not getattr(s,"st_file_attributes",0)&0x400 and 0<s.st_size<=131072,"ASM_FILE")
    b=p.read_bytes()
    need(len(b)==s.st_size and sha(b)==digest,"ASM_DIGEST")
    return b
def main(ref,adapter,out):
    for p in (ref,adapter,out.parent): ordinary(p)
    need(not out.exists(),"ASM_COLLISION")
    data={n:get(ref/n,h) for n,h in BASE.items()}
    for n,h in DERIVED.items():
        need(n not in data,"ASM_DUPLICATE")
        data[n]=get(adapter/n,h)
    old=get(ref/"host.ps1","670d0b383865656c0afcf4f82ae4c236914726be17294c1d8a56eaf890149cea")
    start=b"   $stage='compile-monitor'\n"
    end=b"   $stage='compile-exited'\n"
    def region(b):
        need(b.count(start)==1 and b.count(end)==1,"ASM_MONITOR_ANCHOR")
        return b[b.index(start):b.index(end)]
    need(region(old)==region(data["host.ps1"]),"ASM_MONITOR_CHANGED")
    out.mkdir()
    for n,b in data.items():
        with (out/n).open("xb") as f: f.write(b)
        need(get(out/n,sha(b))==b,"ASM_READBACK")
    print("PUBLIC_ALIAS_CONTROLLER_V1:"+sha(data["host.ps1"]))
if __name__=="__main__":
    main(*(pathlib.Path(x) for x in sys.argv[1:]))
