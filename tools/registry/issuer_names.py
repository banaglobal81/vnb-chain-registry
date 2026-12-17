"""Issuer-layer name collision check (issuer-layer-specification 5.4.5, ISS-034).

Library plus the data the Rust/other callers must reproduce. Standard library only. The key is ALWAYS computed
by names.issuer_key with the non-None `skeleton` below (never a second fold table). `skeleton` is a SMALL
subset of the UTS #39 confusables (Cyrillic and Greek letters that look like Latin letters); the standard
library has no confusables data. Extending the map is a data change here and in the golden vectors only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import names  # noqa: E402

MIN_DISTANCE_LEN = 4  # edit distance <= 1 applies to keys of 4 or more characters (5.4.5)

# lower-case Cyrillic and Greek letters -> Latin look-alike (visually identical in common fonts)
_CONFUSABLES = {
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0443": "y", "\u0445": "x",
    "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u04bb": "h", "\u0501": "d", "\u051b": "q", "\u051d": "w",
    "\u03b1": "a", "\u03b5": "e", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03bf": "o", "\u03c1": "p",
    "\u03c4": "t", "\u03c5": "u", "\u03c7": "x",
}


def skeleton(s):
    """Non-None skeleton callable passed to names.issuer_key: lower-case, then map the confusable letters."""
    return "".join(_CONFUSABLES.get(c, c) for c in s.lower())


def key(s):
    return names.issuer_key(s, skeleton=skeleton)


def _similar(a, b):
    if a == b:
        return "exact"
    if len(a) >= MIN_DISTANCE_LEN and len(b) >= MIN_DISTANCE_LEN and names.edit_distance_is_one(a, b):
        return "distance1"
    return None


def collisions(existing, candidate, exempt=()):
    """Collisions of `candidate` with each string of `existing` (an iterable of names or symbols).

    Returns a list of {existing, kind ('exact'|'distance1'), key, existing_key}. An empty key (nothing
    left after folding) is reported as kind 'empty' so it can never silently pass. Strings in `exempt`
    (the protected entries the token's verified issuer owns) are skipped."""
    ck = key(candidate)
    if not ck:
        return [{"existing": None, "kind": "empty", "key": ck, "existing_key": ""}]
    skip = set(exempt)
    out = []
    for e in existing:
        if e in skip:
            continue
        ek = key(e)
        kind = _similar(ck, ek) if ek else None
        if kind:
            out.append({"existing": e, "kind": kind, "key": ck, "existing_key": ek})
    return out


def main(argv):
    import argparse
    import json
    ap = argparse.ArgumentParser(prog="issuer-name-check",
                                 description="Report ISS-034 collisions of a candidate name or symbol with an existing set.")
    ap.add_argument("candidate")
    ap.add_argument("--existing", required=True, help="file with one existing name or symbol per line, or a JSON array")
    ap.add_argument("--exempt", action="append", default=[], help="existing entry the issuer owns (repeatable)")
    a = ap.parse_args(argv)
    try:
        with open(a.existing, encoding="utf-8") as f:
            txt = f.read()
        ex = json.loads(txt) if txt.lstrip().startswith("[") else [l for l in txt.splitlines() if l.strip()]
        if not isinstance(ex, list) or not all(isinstance(x, str) for x in ex):
            raise ValueError("existing must be strings")
    except (OSError, ValueError) as e:
        print("error: %s" % e, file=sys.stderr)
        return 64
    hits = collisions(ex, a.candidate, a.exempt)
    print(json.dumps({"candidate": a.candidate, "key": key(a.candidate), "collisions": hits}, ensure_ascii=True))
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
