"""Restricted RFC 8785 canonical JSON (docs/specs/chain-registry-signing.md section 4).

Rules: UTF-8, no BOM, no whitespace outside strings, no trailing newline, keys sorted by code point,
duplicate keys refused, object keys ASCII only (refused at parse and at encode), numbers are integers in [0, 2^53 - 1] (no floats, exponents, -0, leading zeros),
JCS string escaping, no lone surrogates, at most MAX_ARTIFACT bytes. Standard library only.
"""
import json

MAX_ARTIFACT = 4 * 1024 * 1024
MAX_INT = 2**53 - 1
_ESC = {'"': '\\"', "\\": "\\\\", "\b": "\\b", "\f": "\\f", "\n": "\\n", "\r": "\\r", "\t": "\\t"}


class CanonError(ValueError):
    pass


def _enc_str(s):
    out = ['"']
    for ch in s:
        o = ord(ch)
        if 0xD800 <= o <= 0xDFFF:
            raise CanonError("lone surrogate in string")
        if ch in _ESC:
            out.append(_ESC[ch])
        elif o < 0x20:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _enc(v, out):
    if v is None:
        out.append("null")
    elif v is True:
        out.append("true")
    elif v is False:
        out.append("false")
    elif isinstance(v, int):
        if v < 0 or v > MAX_INT:
            raise CanonError("integer out of range [0, 2^53-1]: %r" % (v,))
        out.append(str(v))
    elif isinstance(v, float):
        raise CanonError("floats are not allowed")
    elif isinstance(v, str):
        out.append(_enc_str(v))
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, x in enumerate(v):
            if i:
                out.append(",")
            _enc(x, out)
        out.append("]")
    elif isinstance(v, dict):
        out.append("{")
        for i, k in enumerate(sorted(v)):
            if not isinstance(k, str):
                raise CanonError("object keys must be strings")
            if not k.isascii():
                raise CanonError("non-ASCII object key %r" % k)
            if i:
                out.append(",")
            out.append(_enc_str(k))
            out.append(":")
            _enc(v[k], out)
        out.append("}")
    else:
        raise CanonError("unsupported type %s" % type(v).__name__)


def dumps(obj):
    """Canonical bytes of obj. Raises CanonError on anything outside the profile."""
    out = []
    _enc(obj, out)
    data = "".join(out).encode("utf-8")
    if len(data) > MAX_ARTIFACT:
        raise CanonError("artifact larger than MAX_ARTIFACT")
    return data


def _no_dups(pairs):
    d = {}
    for k, v in pairs:
        if not k.isascii():
            raise CanonError("non-ASCII object key %r" % k)
        if k in d:
            raise CanonError("duplicate key %r" % k)
        d[k] = v
    return d


def _bad_const(name):
    raise CanonError("non-finite number %s" % name)


def _bad_float(s):
    raise CanonError("float %s is not allowed" % s)


MAX_INT_DIGITS = 40  # longer integers are refused before conversion (Python's own limit raises a bare ValueError)


def _parse_int(s):
    if s == "-0":
        raise CanonError("negative zero is not allowed")
    if len(s.lstrip("-")) > MAX_INT_DIGITS:
        raise CanonError("integer has more than %d digits" % MAX_INT_DIGITS)
    return int(s)


def strict_loads(data):
    """Strict parse of bytes or str: no BOM, no duplicate keys, no floats; returns the object."""
    if isinstance(data, bytes):
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError as e:
            raise CanonError("invalid UTF-8: %s" % e)
    else:
        text = data
    if text.startswith("﻿"):
        raise CanonError("BOM is not allowed")
    try:
        obj = json.loads(text, object_pairs_hook=_no_dups, parse_float=_bad_float,
                         parse_int=_parse_int, parse_constant=_bad_const)
    except json.JSONDecodeError as e:
        raise CanonError("malformed JSON: %s" % e)
    except ValueError as e:  # any other parser ValueError is still a clean refusal
        if isinstance(e, CanonError):
            raise
        raise CanonError("unparsable number: %s" % e)
    except RecursionError:
        raise CanonError("nesting too deep")
    return obj


def loads_canonical(data):
    """Parse and require byte-identical re-serialisation (verifier steps 5 and 6)."""
    obj = strict_loads(data)
    if dumps(obj) != data:
        raise CanonError("bytes are not canonical")
    return obj
