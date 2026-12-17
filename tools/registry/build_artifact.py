#!/usr/bin/env python3
"""Build the canonical chain-registry.json and the unsigned chains.json from a registry tree.

This tool never signs (REQ-CIR-044: keys live only on the signer host). Signer interface:
  1. build_artifact(...) returns the exact bytes M to sign (SLH-DSA-SHAKE-128s, ctx VNB-CHAINREG-v1, no pre-hash).
  2. The signer host signs M with its own tooling and calls assemble_sig_file(M, [(key_id, sig_bytes)])
     to get the canonical chain-registry.json.sig bytes (1 or 2 signatures).
  3. The release job self-verifies and publishes only if the verification passes (REQ-CRS-007; not here).

Usage:
  build_artifact.py --tree DIR --out-dir DIR --registry staging|devnet|production --serial N
      --issued-at UNIX --expires-at UNIX [--prev HEX|null] --repo URL --tag TAG --commit SHA
      [--max-validity SECONDS] [--next-key-file JSON] [--retired-key KEYID ...]
Full-tree checks C-1..C-12 run first; a failing tree is never built (REQ-CIR-074).
"""
import argparse
import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canon  # noqa: E402
import check  # noqa: E402
import names  # noqa: E402

ARTIFACT_VERSION = 1
CTX = "VNB-CHAINREG-v1"
ALG = "slh-dsa-shake-128s"
SIG_BYTES = 7856  # SLH-DSA-SHAKE-128s signature size
PK_BYTES = 32
REGISTRIES = ("production", "staging", "devnet")
MAX_VALIDITY = {"staging": 31 * 86400, "devnet": 86400}  # production: set at the mainnet gate, must be explicit
VNB_FIRST = (1, 1447969364)  # ADR-0064: VNB mainnet then testnet; id 2 is released
RE_HEX64 = re.compile(r"[0-9a-f]{64}\Z")
RE_SHA = re.compile(r"[0-9a-f]{40}\Z")


class BuildError(Exception):
    pass


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def key_id_of(pk_hex):
    return sha256_hex(bytes.fromhex(pk_hex))


def _entry_order(e):
    return (0 if e["chainId"] in VNB_FIRST else 1, e["chainId"])


def load_tree(tree):
    """Run the full-tree checks and return (entries, reserved list, protected list). Raises BuildError."""
    errs, _ = check.run(tree, live=True)  # never a zero genesisHash in a signable artifact (M-2)
    if errs:
        raise BuildError("tree fails the registry checks:\n" + "\n".join(e.line() for e in errs))
    files = check.read_tree(tree)
    reserved = canon.strict_loads(files["reserved.json"])
    protected = canon.strict_loads(files["protected-names.json"])
    entries = [canon.strict_loads(files[p]) for p in sorted(files) if p.startswith("chains/")]
    return entries, reserved, protected


def build_artifact(tree, registry, serial, issued_at, expires_at, prev, repo, tag, commit,
                   max_validity=None, next_key=None, retired_keys=()):
    """Return the canonical artifact bytes. Deterministic: same inputs, same bytes."""
    if registry not in REGISTRIES:
        raise BuildError("registry must be one of %s" % ", ".join(REGISTRIES))
    for n, v in (("serial", serial), ("issued_at", issued_at), ("expires_at", expires_at)):
        if not check.is_int(v) or v < 0:
            raise BuildError("%s must be a non-negative integer" % n)
    if serial < 1:
        raise BuildError("serial starts at 1")
    if not issued_at < expires_at:
        raise BuildError("issued_at must be before expires_at")
    mv = max_validity if max_validity is not None else MAX_VALIDITY.get(registry)
    if mv is None:
        raise BuildError("production needs an explicit --max-validity (set at the mainnet gate)")
    if expires_at - issued_at > mv:
        raise BuildError("validity %d s exceeds MAX_VALIDITY %d s" % (expires_at - issued_at, mv))
    if serial == 1 and prev is not None:
        raise BuildError("prev must be null for serial 1")
    if serial > 1 and not (isinstance(prev, str) and RE_HEX64.match(prev)):
        raise BuildError("prev must be the 64-hex SHA-256 of the previous artifact for serial > 1")
    if not (isinstance(repo, str) and repo and isinstance(tag, str) and tag and isinstance(commit, str) and RE_SHA.match(commit)):
        raise BuildError("source needs repo, tag and a 40-hex commit")
    if next_key is not None:
        ok = (isinstance(next_key, dict) and set(next_key) == {"alg", "pk", "key_id", "activate_serial"}
              and next_key["alg"] == ALG and isinstance(next_key["pk"], str) and re.match(r"[0-9a-f]{%d}\Z" % (2 * PK_BYTES), next_key["pk"])
              and check.is_int(next_key["activate_serial"]))
        if not ok or key_id_of(next_key["pk"]) != next_key["key_id"]:
            raise BuildError("next_key must be {alg, pk (64 hex), key_id = sha256(pk), activate_serial}")
    retired = sorted(set(retired_keys))
    if not all(isinstance(k, str) and RE_HEX64.match(k) for k in retired):
        raise BuildError("retired_keys must be 64-hex key ids")

    entries, reserved, protected = load_tree(tree)
    out_entries = []
    notice_items = names.with_derived(protected, entries, [r["chainId"] for r in reserved])
    for e in sorted(entries, key=_entry_order):
        e = dict(e)
        e["notices"] = names.notices(e, notice_items)  # computed here, never read from the source file
        out_entries.append(e)
    art = {
        "v": ARTIFACT_VERSION,
        "registry": registry,
        "serial": serial,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "prev": prev,
        "source": {"repo": repo, "tag": tag, "commit": commit},
        "next_key": next_key,
        "retired_keys": retired,
        "reserved": sorted(reserved, key=lambda r: r["chainId"]),
        "entries": out_entries,
    }
    return canon.dumps(art)


def build_chains_json(artifact_bytes):
    """Unsigned Ethereum-style aggregate: a JSON array of the artifact's entries, field by field."""
    art = canon.strict_loads(artifact_bytes)
    return (json.dumps(art["entries"], indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")


def assemble_sig_file(artifact_bytes, signatures):
    """Canonical chain-registry.json.sig bytes from [(key_id_hex, signature_bytes)] made by the signer host.
    Checks shape only; it does not verify the signatures (the signer self-verifies before upload)."""
    if not (1 <= len(signatures) <= 2):
        raise BuildError("a signature file has 1 or 2 signatures")
    sigs = []
    for kid, sig in signatures:
        if not (isinstance(kid, str) and RE_HEX64.match(kid)):
            raise BuildError("key_id must be 64 lowercase hex")
        if not (isinstance(sig, (bytes, bytearray)) and len(sig) == SIG_BYTES):
            raise BuildError("signature must be %d bytes" % SIG_BYTES)
        sigs.append({"key_id": kid, "sig": bytes(sig).hex()})
    return canon.dumps({"alg": ALG, "ctx": CTX, "sha256": sha256_hex(artifact_bytes), "sigs": sigs, "v": 1})


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", required=True)
    ap.add_argument("--out-dir", required=True)
    ap.add_argument("--registry", required=True, choices=REGISTRIES)
    ap.add_argument("--serial", type=int, required=True)
    ap.add_argument("--issued-at", type=int, required=True)
    ap.add_argument("--expires-at", type=int, required=True)
    ap.add_argument("--prev", default="null")
    ap.add_argument("--repo", required=True)
    ap.add_argument("--tag", required=True)
    ap.add_argument("--commit", required=True)
    ap.add_argument("--max-validity", type=int)
    ap.add_argument("--next-key-file")
    ap.add_argument("--retired-key", action="append", default=[])
    a = ap.parse_args(argv)
    nk = None
    if a.next_key_file:
        with open(a.next_key_file, "rb") as f:
            nk = canon.strict_loads(f.read())
    try:
        data = build_artifact(a.tree, a.registry, a.serial, a.issued_at, a.expires_at,
                              None if a.prev == "null" else a.prev, a.repo, a.tag, a.commit,
                              a.max_validity, nk, a.retired_key)
    except BuildError as e:
        print("build refused: %s" % e, file=sys.stderr)
        return 1
    os.makedirs(a.out_dir, exist_ok=True)
    with open(os.path.join(a.out_dir, "chain-registry.json"), "wb") as f:
        f.write(data)
    with open(os.path.join(a.out_dir, "chains.json"), "wb") as f:
        f.write(build_chains_json(data))
    print("chain-registry.json %d bytes sha256 %s (unsigned; sign with the signer host)" % (len(data), sha256_hex(data)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
