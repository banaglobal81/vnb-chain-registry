#!/usr/bin/env python3
"""Chain registry CI: checks C-1..C-12 (chain-id-registry.md REQ-CIR-070/071, Addendum A).

Usage:
  check.py --tree DIR                          full-tree mode (signer re-check, REQ-CIR-074): C-1..C-8, C-10..C-12
  check.py --tree HEAD --base-tree MAIN --author LOGIN [--maintainer]
                                               PR mode: changed files only, plus the change rules C-9
  check.py --print-canonical FILE              print FILE in the canonical entry format (C-1)
Options: --json for machine-readable output. No network access; standard library only.

Tree layout: chains/vnb-<id>.json, icons/*, reserved.json, protected-names.json.
Exit code: 0 = pass; otherwise the lowest failing check number (1..12); 64 = usage error.
"""
import argparse
import ipaddress
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import canon  # noqa: E402
import names  # noqa: E402

MAX_CHAIN_ID = 4503599627370476
MAX_ENTRY_BYTES = 64 * 1024
RESERVED_REASONS = ("vnb-mainnet", "internal", "retired")
KINDS = ("mainnet", "testnet")
STATUSES = ("active", "deprecated", "revoked")

REQUIRED = ("name", "chain", "shortName", "chainId", "networkId", "genesisHash", "kind", "rpc",
            "nativeCurrency", "infoURL", "owners")
OPTIONAL = ("explorers", "faucets", "icon", "status", "revocation", "genesisHistory", "tokenList")

RE_FILE = re.compile(r"vnb-(0|[1-9][0-9]*)\.json\Z")
RE_HASH = re.compile(r"0x[0-9a-f]{64}\Z")
RE_SHORT = re.compile(r"[a-z0-9-]{2,20}\Z")
RE_HANDLE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\Z")
RE_ICON = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}\.(?:png|svg|webp)\Z")
RE_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}(?:T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?\Z")
RE_REASON = re.compile(r"[A-Za-z0-9_-]{1,32}\Z")
RE_AUDIT = re.compile(r"[A-Za-z0-9_.:-]{1,64}\Z")
RE_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)\Z")
RE_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]*)\Z")  # decimal, octal or hex number forms (inet_aton)

# Icon limits (decided under the 2026-12-07 delegation; the spec only says "a file under icons/"):
# png, svg or webp (RE_ICON), at most MAX_ICON_BYTES, content must match the extension.
MAX_ICON_BYTES = 128 * 1024
_SVG_BAD = (re.compile(rb"<\s*script", re.I), re.compile(rb"<\s*foreignObject", re.I),
            re.compile(rb"<!\s*(?:DOCTYPE|ENTITY)", re.I), re.compile(rb"\son[a-z]+\s*=", re.I),
            re.compile(rb"javascript\s*:", re.I), re.compile(rb"(?:xlink:)?href\s*=\s*[\"']\s*(?!#)", re.I),
            re.compile(rb"url\(\s*[\"']?\s*(?!#)", re.I), re.compile(rb"<\s*(?:image|use|style)\b", re.I))


class Err:
    def __init__(self, check, code, file, field, message, **extra):
        self.check, self.code, self.file, self.field, self.message = check, code, file, field, message
        self.extra = extra

    def num(self):
        return int(self.check.split("-")[1])

    def as_dict(self):
        d = {"check": self.check, "code": self.code, "file": self.file, "field": self.field,
             "message": self.message}
        d.update(self.extra)
        return d

    def line(self):
        return "FAIL %s %s %s%s: %s" % (self.check, self.code, self.file,
                                         (" " + self.field) if self.field else "", self.message)


def is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# ---------------------------------------------------------------- tree loading

def read_tree(root):
    """Return {relative path: bytes} for chains/, icons/, reserved.json, protected-names.json."""
    files = {}
    for sub in ("chains", "icons"):
        d = os.path.join(root, sub)
        if os.path.isdir(d):
            for n in sorted(os.listdir(d)):
                p = os.path.join(d, n)
                if os.path.isfile(p) and not os.path.islink(p):
                    with open(p, "rb") as f:
                        files["%s/%s" % (sub, n)] = f.read()
    for n in ("reserved.json", "protected-names.json"):
        p = os.path.join(root, n)
        if os.path.isfile(p):
            with open(p, "rb") as f:
                files[n] = f.read()
    return files


def canonical_entry_text(obj):
    """Canonical entry format: 2-space indent, keys sorted by code point, raw UTF-8, one final newline."""
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _walk_strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, list):
        for x in v:
            yield from _walk_strings(x)
    elif isinstance(v, dict):
        for k, x in v.items():
            yield k
            yield from _walk_strings(x)


def _walk_ints(v):
    if is_int(v):
        yield v
    elif isinstance(v, list):
        for x in v:
            yield from _walk_ints(x)
    elif isinstance(v, dict):
        for x in v.values():
            yield from _walk_ints(x)


def parse_entry_file(path, data, errs):
    """C-1. Returns the parsed object or None."""
    if len(data) > MAX_ENTRY_BYTES:
        errs.append(Err("C-1", "file_too_large", path, "", "file is %d bytes, limit %d" % (len(data), MAX_ENTRY_BYTES)))
        return None
    try:
        obj = canon.strict_loads(data)
    except canon.CanonError as e:
        errs.append(Err("C-1", "json_invalid", path, "", str(e)))
        return None
    if not isinstance(obj, dict):
        errs.append(Err("C-1", "json_invalid", path, "", "top level must be an object"))
        return None
    for s in _walk_strings(obj):
        if any(0xD800 <= ord(c) <= 0xDFFF for c in s):
            errs.append(Err("C-1", "json_invalid", path, "", "lone surrogate in a string"))
            return None
    for n in _walk_ints(obj):
        if n < 0 or n > canon.MAX_INT:
            errs.append(Err("C-1", "json_invalid", path, "", "integer %d outside [0, 2^53-1]" % n))
            return None
    want = canonical_entry_text(obj).encode("utf-8")
    if want != data:
        errs.append(Err("C-1", "not_canonical", path, "",
                        "file is not in the canonical format (2-space indent, sorted keys, UTF-8, one final "
                        "newline); run: check.py --print-canonical %s" % path))
    return obj


# ---------------------------------------------------------------- C-8 URLs

def url_problem(url, schemes):
    """Return None when url is acceptable, else a short reason. Purely syntactic, no DNS or network."""
    if not isinstance(url, str) or not url:
        return "must be a non-empty string"
    if len(url) > 2048:
        return "longer than 2048 characters"
    if any(ord(c) <= 0x20 or ord(c) >= 0x7F or c == "\\" for c in url):
        return "contains whitespace, control, non-ASCII or backslash characters"
    m = re.match(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#]*)([/?#].*)?\Z", url)
    if not m:
        return "not an absolute URL with //authority"
    scheme, authority = m.group(1).lower(), m.group(2)
    if scheme not in schemes:
        return "scheme %r is not allowed (allowed: %s)" % (scheme, ", ".join(schemes))
    if "@" in authority:
        return "credentials in the URL are not allowed"
    if authority.startswith("["):
        return "IP literal hosts are not allowed"
    host, sep, port = authority.partition(":")
    if sep:
        if not port.isdigit() or not (1 <= int(port) <= 65535):
            return "invalid port"
    if not host:
        return "empty host"
    host = host.lower().rstrip(".")
    try:
        ipaddress.ip_address(host)
        return "IP literal hosts are not allowed"
    except ValueError:
        pass
    if host == "localhost" or host.endswith(".localhost"):
        return "localhost is not allowed"
    labels = host.split(".")
    if all(RE_NUMERIC_LABEL.match(l) for l in labels) or RE_NUMERIC_LABEL.match(labels[-1]):
        return "numeric or hex host forms (such as 0x7f.0x0.0x0.0x1) are IP forms and are not allowed"
    if len(labels) < 2 or not all(RE_LABEL.match(l) for l in labels):
        return "host is not a valid multi-label DNS name"
    if not re.search(r"[a-z]", labels[-1]):
        return "last host label must contain a letter (numeric hosts are IP forms)"
    return None


# ---------------------------------------------------------------- C-2/C-3/C-4/C-8/C-10 per-entry

ZERO_HASH = "0x" + "00" * 32


def check_entry(path, obj, files, errs):
    """Schema (C-2), file name (C-3), id range (C-4), URLs (C-8), charset (C-10) for one entry."""
    def e2(code, field, msg, **x):
        errs.append(Err("C-2", code, path, field, msg, **x))

    for k in sorted(set(obj) - set(REQUIRED) - set(OPTIONAL)):
        e2("unknown_field", k, "field is not in the entry schema (computed fields such as notices cannot be set)")
    for k in REQUIRED:
        if k not in obj:
            e2("missing_field", k, "required field is missing")

    cid = obj.get("chainId")
    if "chainId" in obj:
        if not is_int(cid):
            errs.append(Err("C-4", "chain_id_type", path, "chainId", "chainId must be an integer"))
            cid = None
        elif not (1 <= cid <= MAX_CHAIN_ID):
            errs.append(Err("C-4", "chain_id_range", path, "chainId",
                            "chainId %d is outside 1..%d" % (cid, MAX_CHAIN_ID)))
    base = os.path.basename(path)
    m = RE_FILE.match(base)
    if not m:
        errs.append(Err("C-3", "bad_filename", path, "", "file name must be vnb-<chainId>.json (decimal, no leading zeros)"))
    elif is_int(cid) and int(m.group(1)) != cid:
        errs.append(Err("C-3", "filename_mismatch", path, "chainId",
                        "file name says %s but chainId is %d" % (m.group(1), cid)))
    nid = obj.get("networkId")
    if "networkId" in obj and (not is_int(nid) or (is_int(cid) and nid != cid)):
        e2("network_id", "networkId", "networkId must be an integer equal to chainId")

    # strings with charset rules (C-10); type problems are C-2
    def disp(field, value, lo, hi):
        if not isinstance(value, str):
            e2("type", field, "must be a string")
            return
        bad = sorted({c for c in value if not names.NAME_CHARSET.match(c)})
        shown = ", ".join("U+%04X" % ord(c) for c in bad)
        why = None
        if len(value) < lo or len(value) > hi:
            errs.append(Err("C-10", "name_length", path, field,
                            "length %d is outside %d..%d" % (len(value), lo, hi), value=value))
            return
        elif bad:
            why = "characters outside [A-Za-z0-9 .()_-]: %s" % shown
        elif value != value.strip(" ") or "  " in value:
            why = "leading, trailing or double spaces are not allowed"
        if why:
            errs.append(Err("C-10", "name_charset", path, field, why, value=value))

    if "name" in obj:
        disp("name", obj["name"], 3, 60)
    if "chain" in obj:
        disp("chain", obj["chain"], 1, 60)
    if "shortName" in obj:
        sn = obj["shortName"]
        if not isinstance(sn, str) or not RE_SHORT.match(sn):
            e2("short_name", "shortName", "shortName must match [a-z0-9-]{2,20}")
    if "genesisHash" in obj and not (isinstance(obj["genesisHash"], str) and RE_HASH.match(obj["genesisHash"])):
        errs.append(Err("C-6", "genesis_hash_format", path, "genesisHash",
                        "genesisHash must be 0x followed by 64 lowercase hex characters"))
    if "kind" in obj and obj["kind"] not in KINDS:
        e2("kind", "kind", "kind must be mainnet or testnet")

    nc = obj.get("nativeCurrency")
    if "nativeCurrency" in obj:
        if not isinstance(nc, dict) or set(nc) != {"name", "symbol", "decimals"}:
            e2("native_currency", "nativeCurrency", "must be an object with exactly name, symbol, decimals")
        else:
            disp("nativeCurrency.name", nc["name"], 1, 60)
            if not isinstance(nc["symbol"], str) or not names.SYMBOL_CHARSET.match(nc["symbol"]):
                errs.append(Err("C-10", "name_charset", path, "nativeCurrency.symbol",
                                "symbol must match [A-Za-z0-9]{2,12}", value=nc["symbol"]))
            if not is_int(nc["decimals"]) or not (0 <= nc["decimals"] <= 36):
                e2("native_currency", "nativeCurrency.decimals", "decimals must be an integer 0..36")

    def urls(field, value, schemes, code="url_invalid"):
        why = url_problem(value, schemes)
        if why:
            errs.append(Err("C-8", code, path, field, why, value=value if isinstance(value, str) else None))

    rpc = obj.get("rpc")
    if "rpc" in obj:
        if not isinstance(rpc, list) or not (1 <= len(rpc) <= 20):
            e2("rpc", "rpc", "rpc must be a list of 1..20 URLs")
        else:
            for i, u in enumerate(rpc):
                urls("rpc[%d]" % i, u, ("https", "wss"))
            if len(set(x for x in rpc if isinstance(x, str))) != len(rpc):
                e2("rpc", "rpc", "rpc contains a duplicate URL")
    if "infoURL" in obj:
        urls("infoURL", obj["infoURL"], ("https",))
    if "tokenList" in obj:
        urls("tokenList", obj["tokenList"], ("https",))
    if "faucets" in obj:
        if not isinstance(obj["faucets"], list) or len(obj["faucets"]) > 20:
            e2("faucets", "faucets", "faucets must be a list of at most 20 URLs")
        else:
            for i, u in enumerate(obj["faucets"]):
                urls("faucets[%d]" % i, u, ("https",))
    if "explorers" in obj:
        ex = obj["explorers"]
        if not isinstance(ex, list) or len(ex) > 20:
            e2("explorers", "explorers", "explorers must be a list of at most 20 objects")
        else:
            for i, x in enumerate(ex):
                p = "explorers[%d]" % i
                if not isinstance(x, dict) or not {"name", "url"} <= set(x) or not set(x) <= {"name", "url", "standard"}:
                    e2("explorers", p, "must be an object with name, url and optional standard")
                    continue
                disp(p + ".name", x["name"], 1, 60)
                urls(p + ".url", x["url"], ("https",))
                if "standard" in x and x["standard"] not in ("none", "EIP3091"):
                    e2("explorers", p + ".standard", "standard must be none or EIP3091")
    if "icon" in obj:
        ic = obj["icon"]
        if not isinstance(ic, str) or not RE_ICON.match(ic):
            e2("icon", "icon", "icon must be a file name (png, svg or webp) with no path")
        elif "icons/" + ic not in files:
            e2("icon_missing", "icon", "icons/%s is not in the tree" % ic)
    if "owners" in obj:
        ow = obj["owners"]
        if (not isinstance(ow, list) or not ow or len(ow) > 10
                or not all(isinstance(x, str) and RE_HANDLE.match(x) for x in ow)
                or len({x.lower() for x in ow}) != len(ow)):
            e2("owners", "owners", "owners must be 1..10 distinct Git account handles")
    st = obj.get("status", "active")
    if st not in STATUSES:
        e2("status", "status", "status must be active, deprecated or revoked")
    rv = obj.get("revocation")
    if st == "revoked":
        if not (isinstance(rv, dict) and set(rv) == {"reason_code", "date", "audit_id"}
                and isinstance(rv["reason_code"], str) and RE_REASON.match(rv["reason_code"])
                and isinstance(rv["date"], str) and RE_DATE.match(rv["date"])
                and isinstance(rv["audit_id"], str) and RE_AUDIT.match(rv["audit_id"])):
            e2("revocation", "revocation", "revoked entries need revocation {reason_code, date, audit_id}")
    elif "revocation" in obj:
        e2("revocation", "revocation", "revocation is only allowed with status revoked")
    gh = obj.get("genesisHistory")
    if "genesisHistory" in obj:
        if obj.get("kind") != "testnet":
            e2("genesis_history", "genesisHistory", "genesisHistory is only allowed on testnet entries")
        if (not isinstance(gh, list) or len(gh) > 100
                or not all(isinstance(x, dict) and set(x) == {"genesisHash", "until"}
                           and isinstance(x["genesisHash"], str) and RE_HASH.match(x["genesisHash"])
                           and isinstance(x["until"], str) and RE_DATE.match(x["until"]) for x in gh)):
            e2("genesis_history", "genesisHistory", "must be a list of {genesisHash (0x+64 hex), until (YYYY-MM-DD)}")


def all_hashes(obj):
    """Current plus historical genesis hashes of an entry (only well-formed strings)."""
    hs = []
    if isinstance(obj.get("genesisHash"), str):
        hs.append(obj["genesisHash"])
    gh = obj.get("genesisHistory")
    if isinstance(gh, list):
        hs += [x["genesisHash"] for x in gh if isinstance(x, dict) and isinstance(x.get("genesisHash"), str)]
    return hs


# ---------------------------------------------------------------- icon files (C-2) and owner rule (C-9)

def check_icon_file(path, data, errs):
    """Name, size and content-type limits for one icons/ file (C-2). Content is sniffed, not trusted."""
    def e2(code, msg):
        errs.append(Err("C-2", code, path, "", msg))

    name = path.split("/", 1)[1]
    if not RE_ICON.match(name):
        e2("icon_name", "icon file name must match %s (png, svg or webp, no path)" % RE_ICON.pattern)
        return
    if len(data) > MAX_ICON_BYTES:
        e2("icon_too_large", "icon is %d bytes, limit %d" % (len(data), MAX_ICON_BYTES))
        return
    ext = name.rsplit(".", 1)[1]
    if ext == "png":
        ok = data.startswith(b"\x89PNG\r\n\x1a\n")
    elif ext == "webp":
        ok = data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    else:
        ok = _svg_ok(data)
        if not ok:
            e2("icon_svg_unsafe", "svg must be UTF-8 text with an <svg root and no script, style, image, use, "
               "foreignObject, DOCTYPE/ENTITY, event handler, javascript: or external reference")
            return
    if not ok:
        e2("icon_type", "file content does not match the .%s extension" % ext)


def _svg_ok(data):
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    if not re.search(r"<svg[\s>]", text) or text.startswith("\ufeff"):
        return False
    return not any(r.search(data) for r in _SVG_BAD)


def icon_owners(entries, icon_name):
    """Lower-cased owners of every entry that references icons/<icon_name>."""
    out = set()
    for e in entries.values():
        if e.get("icon") == icon_name and isinstance(e.get("owners"), list):
            out |= {str(o).lower() for o in e["owners"]}
    return out


# ---------------------------------------------------------------- reserved.json and protected list

def load_reserved(files, errs):
    data = files.get("reserved.json")
    if data is None:
        errs.append(Err("C-2", "missing_reserved", "reserved.json", "", "reserved.json is missing"))
        return {}
    try:
        arr = canon.strict_loads(data)
    except canon.CanonError as e:
        errs.append(Err("C-1", "json_invalid", "reserved.json", "", str(e)))
        return {}
    ok = isinstance(arr, list)
    out = {}
    if ok:
        for i, it in enumerate(arr):
            if (not isinstance(it, dict) or set(it) != {"chainId", "reason", "note"} or not is_int(it["chainId"])
                    or not (1 <= it["chainId"] <= MAX_CHAIN_ID) or it["reason"] not in RESERVED_REASONS
                    or not isinstance(it["note"], str) or it["chainId"] in out):
                errs.append(Err("C-2", "reserved_schema", "reserved.json", "[%d]" % i,
                                "item must be {chainId (unique), reason in %s, note}" % "|".join(RESERVED_REASONS)))
            else:
                out[it["chainId"]] = it
    else:
        errs.append(Err("C-2", "reserved_schema", "reserved.json", "", "must be a JSON array"))
    return out


def load_protected(files, errs):
    data = files.get("protected-names.json")
    if data is None:
        errs.append(Err("C-2", "missing_protected", "protected-names.json", "", "protected-names.json is missing"))
        return []
    try:
        items = canon.strict_loads(data)
    except canon.CanonError as e:
        errs.append(Err("C-1", "json_invalid", "protected-names.json", "", str(e)))
        return []
    probs = names.validate_protected_list(items)
    for p in probs:
        errs.append(Err("C-2", "protected_schema", "protected-names.json", "", p))
    return [] if probs else items


# ---------------------------------------------------------------- cross-entry checks

def check_cross(paths, entries, reserved, errs):
    """C-5, C-6, C-7, C-12 for the files in `paths` against all `entries` (path -> obj)."""
    for path in paths:
        obj = entries[path]
        cid = obj.get("chainId")
        if is_int(cid):
            if cid in reserved:
                errs.append(Err("C-5", "reserved_id", path, "chainId",
                                "chainId %d is reserved (%s)" % (cid, reserved[cid]["reason"])))
            for op, o in entries.items():
                if op != path and o.get("chainId") == cid:
                    errs.append(Err("C-5", "duplicate_chain_id", path, "chainId",
                                    "chainId %d is already used by %s" % (cid, op)))
        mine = all_hashes(obj)
        if len(set(mine)) != len(mine):
            errs.append(Err("C-6", "duplicate_genesis", path, "genesisHistory",
                            "a genesis hash appears more than once in this entry"))
        for op, o in entries.items():
            if op == path:
                continue
            for h in set(mine) & set(all_hashes(o)):
                errs.append(Err("C-6", "duplicate_genesis", path, "genesisHash",
                                "genesis hash %s is already used by chain %s (%s)" % (h, o.get("chainId"), op)))
            for field, code in (("name", "duplicate_name"), ("shortName", "duplicate_shortname")):
                a, b = obj.get(field), o.get(field)
                if isinstance(a, str) and isinstance(b, str) and a.lower() == b.lower():
                    errs.append(Err("C-7", code, path, field,
                                    "%s %r equals the one of chain %s (%s), case-insensitive" % (field, a, o.get("chainId"), op)))
                if isinstance(a, str) and isinstance(b, str) and names.fold(a) == names.fold(b) and names.fold(a) \
                        and a.lower() != b.lower():
                    errs.append(Err("C-12", "name_confusable" if field == "name" else "shortname_confusable",
                                    path, field,
                                    "%s %r looks the same as %r of chain %s (%s): folded %r == %r"
                                    % (field, a, b, o.get("chainId"), op, names.fold(a), names.fold(b)),
                                    folded_self=names.fold(a), folded_other=names.fold(b), other_chain_id=o.get("chainId")))


def check_protected(paths, entries, protected, reserved, errs):
    """C-11 for the files in `paths`."""
    items = protected + names.derived_vnb_terms(list(entries.values()), set(reserved))
    for path in paths:
        for h in names.protected_hits(entries[path], items):
            errs.append(Err("C-11", "name_protected", path, h["field"],
                            "field matches protected %s term %r: f(field)=%r, f(term)=%r"
                            % (h["class"], h["term"], h["folded_field"], h["folded_term"]),
                            term=h["term"], folded_field=h["folded_field"], folded_term=h["folded_term"]))


# ---------------------------------------------------------------- change rules (C-9)

def check_changes(base_files, head_files, base_entries, head_entries, author, maintainer, errs):
    """C-9 over the difference between the base tree and the head tree."""
    def e9(code, path, field, msg):
        errs.append(Err("C-9", code, path, field, msg))

    changed = sorted(p for p in set(base_files) | set(head_files) if base_files.get(p) != head_files.get(p))
    new_entries = []
    for p in changed:
        in_base, in_head = p in base_files, p in head_files
        is_entry = p.startswith("chains/")
        if p in ("reserved.json", "protected-names.json"):
            if not maintainer:
                e9("protected_file_changed", p, "", "only a maintainer commit may change %s" % p)
            continue
        if p.startswith("icons/"):
            # Icon rule (decided under the 2026-12-07 delegation): the owner of an icon is an owner of a chain
            # entry (in the base tree) that references it. A new icon must be referenced by an entry the same
            # PR adds or edits; an existing icon can be replaced or deleted only by such an owner.
            if maintainer:
                continue
            name = p.split("/", 1)[1]
            if not in_base:
                touched = {q: e for q, e in head_entries.items() if q in changed}
                if not any(e.get("icon") == name for e in touched.values()):
                    e9("icon_unreferenced", p, "", "a new icon must be referenced by the chain entry this PR adds or edits")
            elif author is None or author.lower() not in icon_owners(base_entries, name):
                e9("icon_not_owner", p, "",
                   "%s an existing icon needs the author %r to own the chain entry that references it"
                   % ("deleting" if not in_head else "replacing", author))
            continue
        if not is_entry:
            e9("not_entry_file", p, "", "a PR may only touch chains/vnb-<id>.json and icons/*")
            continue
        if in_base and not in_head:
            e9("file_deleted", p, "", "deleting or renaming a chain file is not allowed")
            continue
        if not in_base:
            new_entries.append(p)
            h = head_entries.get(p)
            if h is None or maintainer:
                continue
            if author is not None and (not h.get("owners") or str(h["owners"][0]).lower() != author.lower()):
                e9("owner_mismatch", p, "owners", "owners[0] must be the PR author %r" % author)
            if h.get("status", "active") == "revoked":
                e9("revoked_changed", p, "status", "a new entry cannot be created as revoked")
            continue
        b, h = base_entries.get(p), head_entries.get(p)
        if b is None or h is None:
            continue  # unparsable side: C-1/C-2 already reported
        if b.get("chainId") != h.get("chainId"):
            e9("chain_id_changed", p, "chainId", "chainId cannot change (%r -> %r)" % (b.get("chainId"), h.get("chainId")))
        if maintainer:
            continue
        if author is None or author.lower() not in [str(o).lower() for o in b.get("owners", [])]:
            e9("not_owner", p, "owners", "PR author %r is not in the owners of the current file" % author)
        if b.get("kind") != h.get("kind"):
            e9("kind_changed", p, "kind", "kind cannot change by PR (%r -> %r)" % (b.get("kind"), h.get("kind")))
        if b.get("kind") == "mainnet" and b.get("genesisHash") != h.get("genesisHash"):
            e9("mainnet_genesis_changed", p, "genesisHash", "a mainnet genesisHash cannot change by PR")
        if b.get("kind") == "testnet" and b.get("genesisHash") != h.get("genesisHash"):
            hist = h.get("genesisHistory") or []
            if not any(isinstance(x, dict) and x.get("genesisHash") == b.get("genesisHash") for x in hist):
                e9("genesis_history_missing", p, "genesisHistory",
                   "rebinding a testnet requires moving the old hash to genesisHistory")
        bh = b.get("genesisHistory") or []
        hh = h.get("genesisHistory") or []
        if hh[:len(bh)] != bh:
            e9("genesis_history_missing", p, "genesisHistory", "genesisHistory is append-only")
        if (b.get("status") == "revoked") != (h.get("status") == "revoked") or \
                (b.get("status") == "revoked" and b.get("revocation") != h.get("revocation")):
            e9("revoked_changed", p, "status", "only a maintainer fix may set, clear or edit revoked")
    if len(new_entries) > 1 and not maintainer:
        for p in new_entries:
            e9("multiple_entries", p, "", "a PR adds exactly one chain file")


# ---------------------------------------------------------------- driver

def run(tree, base_tree=None, author=None, maintainer=False, added=(), live=False):
    """Return (errors, info). Pure function over directories; no network.

    `added`: paths the PR adds according to the bot's diff (git status A). One that already exists in the
    base tree is a lost race on the same ID: red C-5 duplicate_chain_id (REQ-CIR-072)."""
    errs = []
    head_files = read_tree(tree)
    reserved = load_reserved(head_files, errs)
    protected = load_protected(head_files, errs)

    entries = {}
    for p in sorted(x for x in head_files if x.startswith("chains/")):
        if not p.endswith(".json"):
            errs.append(Err("C-3", "bad_filename", p, "", "only vnb-<chainId>.json files belong in chains/"))
            continue
        obj = parse_entry_file(p, head_files[p], errs)
        if obj is not None:
            entries[p] = obj

    base_files, base_entries = {}, {}
    if base_tree is not None:
        base_files = read_tree(base_tree)
        scratch = []
        for p in sorted(x for x in base_files if x.startswith("chains/") and x.endswith(".json")):
            try:
                obj = canon.strict_loads(base_files[p])
            except canon.CanonError:
                continue
            if isinstance(obj, dict):
                base_entries[p] = obj
        changed = {p for p in set(base_files) | set(head_files) if base_files.get(p) != head_files.get(p)}
        full = ("reserved.json" in changed or "protected-names.json" in changed)
        scope = sorted(entries) if full else sorted(p for p in entries if p in changed)
        if author is None and not maintainer and any(p.startswith(("chains/", "icons/")) for p in changed):
            raise SystemExit_usage("PR mode needs --author (or --maintainer)")
    else:
        scope = sorted(entries)

    icon_scope = sorted(p for p in head_files if p.startswith("icons/") and
                        (base_tree is None or base_files.get(p) != head_files[p]))
    for p in icon_scope:
        check_icon_file(p, head_files[p], errs)
    for p in sorted(set(added)):
        if p in base_files:
            errs.append(Err("C-5", "duplicate_chain_id", p, "chainId",
                            "%s was added by this PR but already exists on the current main: the first merged PR "
                            "owns this chainId (first come, first served)" % p))
    per_file = []
    for p in scope:
        check_entry(p, entries[p], head_files, per_file)
        if live and entries[p].get("genesisHash") == ZERO_HASH:
            per_file.append(Err("C-6", "genesis_hash_placeholder", p, "genesisHash",
                                "the all-zero genesisHash is a pre-reset placeholder; a live entry needs the real "
                                "block 0 hash (run pin-profiles --apply first)"))
    errs += per_file
    check_cross(scope, entries, reserved, errs)
    check_protected(scope, entries, protected, reserved, errs)
    if base_tree is not None:
        check_changes(base_files, head_files, base_entries, entries, author, maintainer, errs)
    return errs, {"files": len(scope), "mode": "pr" if base_tree is not None else "full"}


class SystemExit_usage(Exception):
    pass


def maintainer_not_allowed(author, allowlist_file):
    """Interface for the merge bot: --maintainer is only honoured for an allow-listed account.
    Returns None when allowed, else the reason. The allow-list file is a JSON array of logins."""
    if not author:
        return "--maintainer needs --author (the account the bot authenticated)"
    if not allowlist_file:
        return "--maintainer needs --maintainer-allowlist FILE"
    try:
        with open(allowlist_file, "rb") as f:
            lst = canon.strict_loads(f.read())
    except (OSError, canon.CanonError) as e:
        return "cannot read the maintainer allow-list: %s" % e
    if not isinstance(lst, list) or not all(isinstance(x, str) for x in lst):
        return "the maintainer allow-list must be a JSON array of logins"
    if author.lower() not in {x.lower() for x in lst}:
        return "author %r is not in the maintainer allow-list" % author
    return None


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--tree", help="registry tree (head) to check")
    ap.add_argument("--base-tree", help="exported main tree; enables PR mode and the change rules C-9")
    ap.add_argument("--author", help="PR author's Git login (owner rule C-9)")
    ap.add_argument("--maintainer", action="store_true",
                    help="maintainer fix: the owner, mainnet-genesis, kind and revoked rules are bypassed; "
                         "deletion and chainId change stay forbidden. The flag is NOT authenticated here: only the "
                         "merge bot may set it, and only for an allow-listed account (needs --author and "
                         "--maintainer-allowlist, else exit 64)")
    ap.add_argument("--maintainer-allowlist", metavar="FILE",
                    help="JSON array of maintainer Git logins kept by the bot operator (not in the registry tree)")
    ap.add_argument("--added", action="append", default=[], metavar="PATH",
                    help="path the PR adds (from the bot's git diff); one already on main is red duplicate_chain_id")
    ap.add_argument("--live", action="store_true",
                    help="release mode: refuse the all-zero genesisHash placeholder (build_artifact always does)")
    ap.add_argument("--json", action="store_true", help="print errors as JSON")
    ap.add_argument("--print-canonical", metavar="FILE", help="print FILE in the canonical entry format")
    a = ap.parse_args(argv)
    if a.print_canonical:
        with open(a.print_canonical, "rb") as f:
            obj = canon.strict_loads(f.read())
        sys.stdout.write(canonical_entry_text(obj))
        return 0
    if not a.tree:
        ap.error("--tree is required")
    if a.base_tree is None and (a.author or a.maintainer):
        ap.error("--author and --maintainer need --base-tree")
    if a.maintainer:
        why = maintainer_not_allowed(a.author, a.maintainer_allowlist)
        if why:
            print("usage error: %s" % why, file=sys.stderr)
            return 64
    try:
        errs, info = run(a.tree, a.base_tree, a.author, a.maintainer, a.added, live=a.live)
    except SystemExit_usage as e:
        print("usage error: %s" % e, file=sys.stderr)
        return 64
    if a.json:
        print(json.dumps({"ok": not errs, "info": info, "errors": [e.as_dict() for e in errs]}, indent=2))
    else:
        for e in errs:
            print(e.line())
        print("%s: %d file(s) checked (%s mode), %d error(s)" % ("FAIL" if errs else "OK", info["files"], info["mode"], len(errs)))
    return min(e.num() for e in errs) if errs else 0


if __name__ == "__main__":
    sys.exit(main())
