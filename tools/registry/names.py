"""Lookalike-name logic of the chain registry (chain-id-registry.md Addendum A).

One module for CI, the artifact builder and the tests (REQ-CIR-077): the fold function f, the protected
list matching (C-11), and the similarity notices. Standard library only, no network, no data files
(the protected list is a data file read by the caller and passed in as a parsed list).
"""
import re

FOLD_VERSION = 1

_SEPARATORS = " -_.()"
_SINGLE = {"0": "o", "1": "l", "i": "l", "5": "s", "8": "b"}
_PAIRS = (("rn", "m"), ("vv", "w"), ("cl", "d"))
_WORD_SPLIT = re.compile(r"[ \-_.()]+")

PROTECTED_CLASSES = ("vnb", "external")
PROTECTED_MODES = ("substring", "token")
VNB_FIELDS = ("name", "chain", "shortName", "nativeCurrency.name", "nativeCurrency.symbol",
              "explorers[].name")
EXTERNAL_FIELDS = ("name", "nativeCurrency.name")
EXTERNAL_SUBSTRING_MIN = 5  # folded characters; shorter external terms must use token mode

NAME_CHARSET = re.compile(r"[A-Za-z0-9 .()_\-]+\Z")
SYMBOL_CHARSET = re.compile(r"[A-Za-z0-9]{2,12}\Z")


def fold(s):
    """f(s): lowercase, drop separators, map single lookalikes, then replace pairs left to right."""
    s = s.lower()
    s = "".join(c for c in s if c not in _SEPARATORS)
    s = "".join(_SINGLE.get(c, c) for c in s)
    out = []
    i = 0
    while i < len(s):
        two = s[i:i + 2]
        for src, dst in _PAIRS:
            if two == src:
                out.append(dst)
                i += 2
                break
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def issuer_key(s, skeleton=None):
    """Issuer-layer lookalike key (OQ-A2, issuer-layer-specification 5.4.5): NFKC, drop zero-width characters,
    the UTS #39 skeleton (the `skeleton` callable; the standard library has no confusables data, so the
    indexer injects it), then the project fold f on top. Reuses fold(); there is no second fold table.
    Two names look alike for the issuer layer when their keys are equal."""
    import unicodedata
    s = unicodedata.normalize("NFKC", s)
    s = "".join(c for c in s if unicodedata.category(c) != "Cf")
    if skeleton is not None:
        s = skeleton(s)
    return fold(s)


def words(s):
    return [w for w in _WORD_SPLIT.split(s) if w]


def checked_values(entry, fields):
    """Yield (field label, value) for the named checked fields of an entry (string values only)."""
    for f in fields:
        if f == "explorers[].name":
            ex = entry.get("explorers")
            if isinstance(ex, list):
                for i, e in enumerate(ex):
                    if isinstance(e, dict) and isinstance(e.get("name"), str):
                        yield "explorers[%d].name" % i, e["name"]
        elif "." in f:
            a, b = f.split(".", 1)
            sub = entry.get(a)
            if isinstance(sub, dict) and isinstance(sub.get(b), str):
                yield f, sub[b]
        elif isinstance(entry.get(f), str):
            yield f, entry[f]


def validate_protected_list(items):
    """Return a list of error strings for the protected list (schema of REQ-CIR-078)."""
    errs = []
    if not isinstance(items, list):
        return ["protected-names.json must be a JSON array"]
    seen = set()
    for i, it in enumerate(items):
        p = "[%d]" % i
        if not isinstance(it, dict) or set(it) != {"term", "class", "mode", "exempt"}:
            errs.append("%s: item must have exactly term, class, mode, exempt" % p)
            continue
        t, c, m, ex = it["term"], it["class"], it["mode"], it["exempt"]
        if not isinstance(t, str) or not t or not fold(t):
            errs.append("%s: term must be a non-empty string with a non-empty fold" % p)
            continue
        if c not in PROTECTED_CLASSES:
            errs.append("%s: unknown class %r" % (p, c))
        if m not in PROTECTED_MODES:
            errs.append("%s: unknown mode %r" % (p, m))
        if not (isinstance(ex, list) and all(isinstance(x, int) and not isinstance(x, bool) and x >= 1 for x in ex)):
            errs.append("%s: exempt must be a list of chain IDs" % p)
        if c == "external" and m == "substring" and len(fold(t)) < EXTERNAL_SUBSTRING_MIN:
            errs.append("%s: external substring term %r folds to fewer than %d characters; use mode token"
                        % (p, t, EXTERNAL_SUBSTRING_MIN))
        key = (t.lower(), c)
        if key in seen:
            errs.append("%s: duplicate term %r in class %s" % (p, t, c))
        seen.add(key)
    return errs


def derived_vnb_terms(entries, reserved_ids):
    """Class `vnb` substring terms derived from entries whose ID is reserved: name, nativeCurrency.name
    and .symbol (not typed in the list). Returns items shaped like list items, exempt for their own ID."""
    out = []
    for e in entries:
        cid = e.get("chainId")
        if cid not in reserved_ids:
            continue
        for _, v in checked_values(e, ("name", "nativeCurrency.name", "nativeCurrency.symbol")):
            if fold(v):
                out.append({"term": v, "class": "vnb", "mode": "substring", "exempt": [cid]})
    return out


def with_derived(protected, entries, reserved_ids):
    """Protected list plus the derived class `vnb` terms of reserved-ID entries. C-11 and the notices
    (REQ-CIR-081) must use this same set (REQ-CIR-078), so both call it."""
    return list(protected) + derived_vnb_terms(list(entries), set(reserved_ids))


def _match(item, field_value):
    """Return the folded text matched, or None. item mode decides substring vs whole-word."""
    ft = fold(item["term"])
    if item["mode"] == "substring":
        return ft if ft in fold(field_value) else None
    for w in words(field_value):
        if fold(w) == ft:
            return ft
    return None


def protected_hits(entry, items):
    """C-11: list of dicts {field, term, class, folded_field, folded_term} for non-exempt matches."""
    hits = []
    cid = entry.get("chainId")
    for it in items:
        if cid in it["exempt"]:
            continue
        fields = VNB_FIELDS if it["class"] == "vnb" else EXTERNAL_FIELDS
        for label, val in checked_values(entry, fields):
            if _match(it, val) is not None:
                hits.append({"field": label, "term": it["term"], "class": it["class"],
                             "folded_field": fold(val), "folded_term": fold(it["term"])})
    return hits


def edit_distance_is_one(a, b):
    """True when the Damerau-Levenshtein (optimal string alignment) distance of a and b is exactly 1."""
    if a == b:
        return False
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diff = [i for i in range(la) if a[i] != b[i]]
        if len(diff) == 1:
            return True
        return (len(diff) == 2 and diff[1] == diff[0] + 1
                and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    if la > lb:
        a, b = b, a
    i = 0
    while i < len(a) and a[i] == b[i]:
        i += 1
    return a[i:] == b[i + 1:]


def notices(entry, items):
    """Computed `notices` for an entry (never read from the source file): sorted unique strings
    `similar:<term>` (distance 1 to a protected term whose fold has >= 5 chars) and `symbol:<term>`
    (nativeCurrency.symbol equals an external term after folding). Exempt items are skipped."""
    cid = entry.get("chainId")
    out = set()
    for it in items:
        if cid in it["exempt"]:
            continue
        ft = fold(it["term"])
        fields = VNB_FIELDS if it["class"] == "vnb" else EXTERNAL_FIELDS
        if len(ft) >= 5:
            for _, val in checked_values(entry, fields):
                cands = {fold(val)} | {fold(w) for w in words(val)}
                if any(edit_distance_is_one(c, ft) for c in cands if c):
                    out.add("similar:" + it["term"])
        if it["class"] == "external":
            sym = entry.get("nativeCurrency", {}).get("symbol") if isinstance(entry.get("nativeCurrency"), dict) else None
            if isinstance(sym, str) and fold(sym) == ft:
                out.add("symbol:" + it["term"])
    return sorted(out)
