"""Pure evidence gate for the synthetic hosted isolation protocol."""
import copy
import json
import re
import sys
import unittest

POLICY = "public-hyperv-none-two-phase-v1"
ACTION = "synthetic-marker-only"
IMAGE = "sha256:cc15688f7b59064f06dbeeb79b065a5901bd995842606fd12c9ddf0a029f80ee"
HEX = r"[a-f0-9]{64}"
GUID = r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}"
CHECKS = {"hyperv", "user", "none", "mounts", "bindings", "ports", "privilege", "environment"}
LINK_FIELDS = {"ipv4", "ipv6", "gateway4", "gateway6", "mac", "aliases", "prefixes"}
GUEST_ZERO = {"nonloopback", "defaultRoutes", "foreignRoutes", "nonloopbackDns"}
IDENTITY = {"policy", "id", "owner", "imageId", "imageDigest", "nonce", "manifestSha", "action", "expires"}


class Block(ValueError):
    pass


def require(ok, code):
    if not ok:
        raise Block(code)


def match(pattern, value):
    return isinstance(value, str) and re.fullmatch(pattern, value) is not None


def zero(value):
    return type(value) is int and value == 0


def observation_time(value, start, end):
    return type(value) is int and start <= value <= end


def identity(claim):
    require(set(claim) == IDENTITY
            and claim["policy"] == POLICY and claim["action"] == ACTION and claim["imageDigest"] == IMAGE
            and all(match(HEX, claim[k]) for k in ("id", "nonce", "manifestSha"))
            and match(r"sha256:" + HEX, claim["imageId"])
            and match(r"[0-9]+-1", claim["owner"])
            and type(claim["expires"]) is int, "CLAIM")


def same_fields(proof, claim):
    return all(proof.get(key) == value for key, value in claim.items())


def engine(evidence):
    require(evidence["os"] == "windows" and evidence["arch"] == "amd64"
            and match(r"\d+\.\d+\.\d+(?:[-+][.a-zA-Z0-9-]+)?", evidence["version"])
            and match(r"[a-f0-9]{7,40}", evidence["commit"])
            and match(r"10\.0\.\d+\.\d+", evidence["hostBuild"]), "ENGINE_UNKNOWN")


def docker(proof, claim, state):
    require(proof["id"] == claim["id"] and proof["owner"] == claim["owner"]
            and proof["imageId"] == claim["imageId"] and proof["nonce"] == claim["nonce"]
            and proof["state"] == state and zero(proof["restarts"]), "CONTAINER")
    checks = proof["checks"]
    require(set(checks) == CHECKS and all(v is True for v in checks.values()), "BOUNDARY")
    net = proof["net"]
    require(net["name"] == "none" and net["driver"] == "null" and net["scope"] == "local"
            and match(HEX, net["id"]) and net["containerNetworkId"] in ("", net["id"]), "NULL_DRIVER_OR_ID")
    require(set(net["attachment"]) == LINK_FIELDS
            and all(v is False for v in net["attachment"].values()), "ADDRESS_OR_ATTACHMENT")
    ep = net["endpointId"]
    members = net["members"]
    require(isinstance(members, list), "MEMBERSHIP_UNPROVEN")
    if state == "created":
        require(ep == "" and members == [], "PRESTART_ENDPOINT")
    elif ep != "":
        require(match(HEX, ep) and net["containerNetworkId"] == net["id"]
                and members == [{"id": claim["id"], "endpointId": ep}], "MEMBERSHIP_UNPROVEN")
    else:
        require(members == [], "MEMBERSHIP_UNPROVEN")


def independent(proof, claim, start, end):
    require(proof.get("status") != "attached", "HNS_OR_VNIC_ATTACHED")
    require(proof.get("status") == "observed" and proof.get("source") == "HCS/HNS/HyperV"
            and proof.get("containerId") == claim["id"]
            and all(match(GUID, proof.get(k)) for k in ("namespace", "vm"))
            and observation_time(proof.get("observedAt"), start, end), "HNS_OR_VNIC_UNKNOWN")
    require(zero(proof.get("endpointCount")) and zero(proof.get("vnicCount")), "HNS_OR_VNIC_ATTACHED")


def guest(proofs, claim, start, end):
    require(isinstance(proofs, list) and len(proofs) == 1, "GUEST_PROOF_COUNT")
    proof = decode(proofs[0]) if isinstance(proofs[0], str) else proofs[0]
    require(same_fields(proof, claim) and observation_time(proof.get("observedAt"), start, end),
            "GUEST_NONCE_OR_TIME")
    require(proof.get("identity") is True and proof.get("loopback4") is True and proof.get("loopback6") is True
            and set(proof["network"]) == GUEST_ZERO and all(zero(v) for v in proof["network"].values()),
            "GUEST_TOPOLOGY")
    return proof["observedAt"]


def created(record):
    claim = record["claim"]
    identity(claim)
    engine(record["engine"])
    require(zero(record["dispatchCount"]) and observation_time(record["now"], record["start"], claim["expires"]), "CREATED_WINDOW")
    docker(record["created"], claim, "created")
    return "CREATED_SYNTHETIC"


def authorize(record):
    claim = record["claim"]
    identity(claim)
    now = record["now"]
    start = record["start"]
    require(type(start) is int and observation_time(now, start, claim["expires"])
            and 0 < claim["expires"] - start <= 100 and now - start <= 70, "STALE")
    require(zero(record["dispatchCount"]), "DUPLICATE_DISPATCH")
    engine(record["engine"])
    docker(record["created"], claim, "created")
    before, last = record["running"]
    first = guest(record["guest"], claim, start, now)
    prior_hns = None
    prior_time = first
    for sample in (before, last):
        docker(sample, claim, "running")
        require(match(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?Z", sample["startedAt"])
                and observation_time(sample["observedAt"], prior_time, now), "RUNNING_WINDOW")
        require(sample["net"]["id"] == record["created"]["net"]["id"], "NETWORK_CHANGED")
        independent(sample["physical"], claim, sample["observedAt"], now)
        prior_time = sample["physical"]["observedAt"]
        if prior_hns is not None:
            require(all(sample["physical"][key] == prior_hns[key] for key in ("namespace", "vm")), "OWNERSHIP_CHANGED")
        prior_hns = sample["physical"]
    require(before["startedAt"] == last["startedAt"] and before["net"] == last["net"]
            and now - prior_time <= 5, "PRE_DISPATCH_CHANGED")
    return "AUTHORIZED_SYNTHETIC"


def complete(record):
    claim = record["claim"]
    identity(claim)
    now = record["now"]
    require(record["dispatchCount"] == 1 and type(record["dispatchCount"]) is int
            and observation_time(now, record["start"], claim["expires"]), "DISPATCH_COUNT_OR_TIME")
    delivered = record["receipt"]
    if isinstance(delivered, str):
        delivered = decode(delivered)
    require(same_fields(delivered, claim) and delivered.get("identity") is True
            and delivered.get("result") == "SYNTHETIC_ONLY"
            and observation_time(delivered.get("observedAt"), record["dispatchAt"], now), "DISPATCH_RECEIPT")
    after = record["after"]
    prior = record["running"][-1]
    docker(after, claim, "running")
    require(after["startedAt"] == prior["startedAt"] and after["net"] == prior["net"]
            and observation_time(after["observedAt"], delivered["observedAt"], now), "POST_DISPATCH_CHANGED")
    independent(after["physical"], claim, after["observedAt"], now)
    require(all(after["physical"][k] == prior["physical"][k] for k in ("namespace", "vm")), "OWNERSHIP_CHANGED")
    require(record["cleanup"] == {"id": claim["id"], "verified": True} and
            record["cleanup"]["verified"] is True, "CLEANUP")
    return "SYNTHETIC_COMPLETE"


def decode(text):
    def pairs(items):
        row = dict(items)
        require(len(row) == len(items), "DUPLICATE_FIELD")
        return row
    return json.loads(text, object_pairs_hook=pairs, parse_constant=lambda _: None)


def fixture():
    claim = dict(policy=POLICY, id="a"*64, owner="321-1", imageId="sha256:"+"b"*64,
                 imageDigest=IMAGE, nonce="c"*64, manifestSha="d"*64, action=ACTION, expires=195)
    net = dict(name="none", driver="null", scope="local", id="e"*64, containerNetworkId="e"*64,
               endpointId="f"*64, members=[{"id": claim["id"], "endpointId": "f"*64}],
               attachment={k:False for k in LINK_FIELDS})
    running = {k:claim[k] for k in ("id","owner","imageId","nonce")}
    running.update(state="running", restarts=0, checks={k:True for k in CHECKS},
                   net=net, startedAt="2026-02-01T10:00:00.1234567Z", observedAt=106,
                   physical=dict(status="observed", source="HCS/HNS/HyperV",
                                 containerId=claim["id"], namespace="a"*8+"-aaaa-aaaa-aaaa-"+"a"*12,
                                 vm="b"*8+"-bbbb-bbbb-bbbb-"+"b"*12,
                                 endpointCount=0, vnicCount=0, observedAt=107))
    later = copy.deepcopy(running)
    later.update(observedAt=110)
    later["physical"]["observedAt"]=111
    created = copy.deepcopy(running)
    created.update(state="created")
    created["net"].update(containerNetworkId="", endpointId="",members=[])
    observed = dict(claim, identity=True, loopback4=True, loopback6=True, observedAt=105,
                    network={k:0 for k in GUEST_ZERO})
    return dict(claim=claim, start=100, now=112, dispatchCount=0, created=created,
                running=[running,later], guest=[observed],
                engine=dict(os="windows",arch="amd64",version="27.0.1",commit="1234567",hostBuild="10.0.26100.1"))


class Tests(unittest.TestCase):
    def test_created_gate(self):
        doc=fixture()
        self.assertEqual(created(doc),"CREATED_SYNTHETIC")
        doc["created"]["net"]["endpointId"]="f"*64
        with self.assertRaisesRegex(Block,"PRESTART_ENDPOINT"):
            created(doc)

    def test_allowed_logical_metadata(self):
        self.assertEqual(authorize(fixture()), "AUTHORIZED_SYNTHETIC")

    def test_allowed_no_logical_endpoint(self):
        doc=fixture()
        for sample in doc["running"]:
            sample["net"].update(endpointId="",members=[])
        self.assertEqual(authorize(doc), "AUTHORIZED_SYNTHETIC")

    def test_address_driver_membership(self):
        for key in ("ipv4","ipv6","gateway4","gateway6","mac"):
            with self.subTest(key=key):
                doc=fixture()
                doc["running"][0]["net"]["attachment"][key]=True
                with self.assertRaisesRegex(Block,"ADDRESS_OR_ATTACHMENT"):
                    authorize(doc)
        for key,value,code in (("driver","nat","NULL_DRIVER_OR_ID"),
                               ("containerNetworkId","a"*64,"NULL_DRIVER_OR_ID"),
                               ("members",[],"MEMBERSHIP_UNPROVEN"),
                               ("endpointId","a"*64,"MEMBERSHIP_UNPROVEN")):
            with self.subTest(key=key):
                doc=fixture()
                doc["running"][0]["net"][key]=value
                with self.assertRaisesRegex(Block,code):
                    authorize(doc)

    def test_hns_unknown_and_real_links(self):
        for key,value,code in (("status","unknown","HNS_OR_VNIC_UNKNOWN"),
                               ("endpointCount",1,"HNS_OR_VNIC_ATTACHED"),
                               ("vnicCount",1,"HNS_OR_VNIC_ATTACHED"),
                               ("containerId","b"*64,"HNS_OR_VNIC_UNKNOWN")):
            with self.subTest(key=key):
                doc=fixture()
                doc["running"][1]["physical"][key]=value
                with self.assertRaisesRegex(Block,code):
                    authorize(doc)

    def test_stale_restart_and_ownership(self):
        doc=fixture()
        doc["now"]=150
        with self.assertRaisesRegex(Block,"PRE_DISPATCH_CHANGED"):
            authorize(doc)
        doc=fixture()
        doc["running"][1]["restarts"]=1
        with self.assertRaisesRegex(Block,"CONTAINER"):
            authorize(doc)
        doc=fixture()
        doc["running"][1]["physical"]["namespace"]="b"*8+"-bbbb-bbbb-bbbb-"+"b"*12
        with self.assertRaisesRegex(Block,"OWNERSHIP_CHANGED"):
            authorize(doc)

    def test_missing_duplicate_and_bad_nonce(self):
        for operation,code in (
            (lambda d:d["guest"].clear(),"GUEST_PROOF_COUNT"),
            (lambda d:d["guest"].append(d["guest"][0]),"GUEST_PROOF_COUNT"),
            (lambda d:d["guest"][0].pop("nonce"),"GUEST_NONCE_OR_TIME"),
            (lambda d:d["guest"][0].update(nonce="a"*64),"GUEST_NONCE_OR_TIME"),
            (lambda d:d["guest"][0]["network"].update(foreignRoutes=1),"GUEST_TOPOLOGY"),
        ):
            with self.subTest(code=code):
                doc=fixture()
                operation(doc)
                with self.assertRaisesRegex(Block,code):
                    authorize(doc)
        doc=fixture()
        doc["guest"]=['{"nonce":"one","nonce":"two"}']
        with self.assertRaisesRegex(Block,"DUPLICATE_FIELD"):
            authorize(doc)

    def test_early_and_replay(self):
        doc=fixture()
        doc["running"][0]["observedAt"]=104
        with self.assertRaisesRegex(Block,"RUNNING_WINDOW"):
            authorize(doc)
        doc=fixture()
        doc["dispatchCount"]=1
        with self.assertRaisesRegex(Block,"DUPLICATE_DISPATCH"):
            authorize(doc)

    def test_cleanup_required(self):
        doc=fixture()
        doc.update(dispatchAt=112, dispatchCount=1,now=117,
                   receipt=dict(doc["claim"],identity=True,result="SYNTHETIC_ONLY",observedAt=113),
                   after=copy.deepcopy(doc["running"][-1]),cleanup=dict(id=doc["claim"]["id"],verified=True))
        doc["after"].update(observedAt=115)
        doc["after"]["physical"].update(observedAt=116)
        self.assertEqual(complete(doc),"SYNTHETIC_COMPLETE")
        doc["cleanup"]["verified"]=False
        with self.assertRaisesRegex(Block,"CLEANUP"):
            complete(doc)


def main():
    if sys.argv[1:] == ["--selftest"]:
        unittest.main(argv=[sys.argv[0]])
        return
    try:
        require(sys.argv[1:] in (["created"], ["authorize"], ["complete"]), "MODE")
        payload=sys.stdin.read(65537)
        require(len(payload)<=65536, "SIZE")
        doc=decode(payload)
        print({"created":created,"authorize":authorize,"complete":complete}[sys.argv[1]](doc))
    except Block as exc:
        print("BLOCKED:"+str(exc))
        sys.exit(2)
    except (ValueError, KeyError, TypeError, IndexError, AttributeError):
        print("BLOCKED:SCHEMA")
        sys.exit(2)


if __name__=="__main__":
    main()
