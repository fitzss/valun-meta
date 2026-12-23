"""Reject ambiguous JSON before it reaches policy, hashing, or storage."""

import json
import math
from typing import Any

from ._valun_loader import jcs_encode
from .errors import ValunMetaError

MAX_INT = (1 << 63) - 1


def require_int(value, *, name: str, allow_zero: bool = False, max_val: int = MAX_INT) -> int:
    minimum = 0 if allow_zero else 1
    if type(value) is not int or not minimum <= value <= max_val:
        raise ValunMetaError("E_JSON_FORMAT", f"{name} must be an integer in [{minimum}, {max_val}]")
    return value


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValunMetaError("E_DUPLICATE_JSON_KEY", "Duplicate JSON member")
        result[key] = value
    return result


def _nonfinite(_):
    raise ValunMetaError("E_JSON_FORMAT", "Non-finite JSON number")


def _forbid_float(_):
    raise ValunMetaError("E_FLOAT_FORBIDDEN", "Fractional and exponent forms are forbidden")


def _validate(obj, max_depth: int, allow_bool: bool, allow_floats: bool) -> bool:
    require_int(max_depth, name="max_depth", allow_zero=True)
    has_float = False
    stack = [(obj, 0)]
    while stack:
        item, depth = stack.pop()
        kind = type(item)
        if item is None or kind is int or (kind is bool and allow_bool):
            continue
        if kind is str:
            item.encode("utf-8")  # rejects unpaired surrogates, including escaped ones
        elif kind is float:
            if not allow_floats:
                _forbid_float(item)
            if not math.isfinite(item):
                _nonfinite(item)
            has_float = True
        elif kind in (dict, list):
            if depth >= max_depth:
                raise ValunMetaError("E_JSON_FORMAT", "JSON nesting limit exceeded")
            if kind is dict:
                for key in item:
                    if type(key) is not str:
                        raise ValunMetaError("E_JSON_FORMAT", "JSON keys must be strings")
                    key.encode("utf-8")
                item = item.values()
            stack.extend((value, depth + 1) for value in item)
        else:
            raise ValunMetaError("E_JSON_FORMAT", "Unsupported JSON value")
    return has_float


def strict_json_loads(raw: bytes | str, *, max_bytes: int = 65536, max_depth: int = 64,
                      allow_floats: bool = False) -> Any:
    require_int(max_bytes, name="max_bytes", allow_zero=True)
    try:
        if type(raw) not in (str, bytes):
            raise ValunMetaError("E_JSON_FORMAT", "Expected UTF-8 JSON")
        if len(raw) > max_bytes or (type(raw) is str and len(raw.encode("utf-8")) > max_bytes):
            raise ValunMetaError("E_JSON_FORMAT", "JSON frame too large")
        result = json.loads(
            raw.decode("utf-8") if type(raw) is bytes else raw,
            object_pairs_hook=_object, parse_constant=_nonfinite,
            parse_float=float if allow_floats else _forbid_float,
        )
        _validate(result, max_depth, True, allow_floats)
        return result
    except ValunMetaError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValunMetaError("E_JSON_FORMAT", "Invalid UTF-8 JSON") from exc


def _utf16_order(obj):
    if isinstance(obj, dict):
        keys = sorted(obj, key=lambda key: key.encode("utf-16-be"))
        return {key: _utf16_order(obj[key]) for key in keys}
    if isinstance(obj, list):
        return [_utf16_order(item) for item in obj]
    return obj


def strict_jcs_bytes(obj: Any, *, allow_bool: bool = True, allow_floats: bool = False,
                     max_depth: int = 64, utf16_keys: bool = False) -> bytes:
    try:
        has_float = _validate(obj, max_depth, allow_bool, allow_floats)
        if utf16_keys or has_float:
            # Core 1.2.1 sorts by code point. Schema pins shared with the SDK
            # need UTF-16 order. Retain the core encoding for signed records.
            if utf16_keys:
                obj = _utf16_order(obj)
            return json.dumps(obj, ensure_ascii=False, sort_keys=not utf16_keys, separators=(",", ":"),
                              allow_nan=False).encode("utf-8")
        return jcs_encode(obj, max_depth=max_depth)
    except ValunMetaError:
        raise
    except (ValueError, RecursionError, OverflowError) as exc:
        raise ValunMetaError("E_JSON_FORMAT", "Invalid canonical JSON") from exc
