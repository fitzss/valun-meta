"""Single import boundary for the pinned Valun runtime."""

import hmac
import sys
from importlib.util import find_spec
from pathlib import Path

sys.dont_write_bytecode = True

if find_spec("valun_core") is None:
    _site = Path(__file__).resolve().parents[1] / ".venv" / "Lib" / "site-packages"
    if (_site / "valun_core").is_dir():
        sys.path.insert(0, str(_site))

import valun_core

if getattr(valun_core, "__version__", None) != "1.2.1":
    raise ImportError("valun-meta-daemon requires valun-core==1.2.1")

from valun_core import schnorr
from valun_core.cbor import blake2b256, domain_hash_jcs_sha256, jcs_encode, sha256
from valun_core.clearing import ClearingEdge, compute_residuals, solve_canonical_circulation
from valun_core.erc8004_accountability import (
    MAX_PROOF_BUNDLE_BYTES, decode_proof_fragment, encode_proof_fragment,
)
from valun_core.passport import normalize_domain, parse_target_url
from valun_core.schnorr import KeyPair, decode_point, encode_point, schnorr_sign, schnorr_verify

__all__ = [
    "KeyPair", "blake2b256", "domain_hash_jcs_sha256", "jcs_encode", "sha256",
    "encode_point", "decode_point", "schnorr_sign", "schnorr_verify", "schnorr_verify_ct",
    "encode_proof_fragment", "decode_proof_fragment", "MAX_PROOF_BUNDLE_BYTES",
    "ClearingEdge", "compute_residuals", "solve_canonical_circulation",
    "normalize_domain", "parse_target_url",
]


def schnorr_verify_ct(signature: bytes, message: bytes, pubkey: bytes) -> bool:
    """Compare compressed points in constant time and require core agreement.

    Only the byte comparison has this timing property. Python arithmetic and
    the independent core verification have no constant-time guarantee.
    """
    try:
        if not isinstance(signature, (bytes, bytearray)) or len(signature) != 65:
            return False
        if not isinstance(message, bytes) or not isinstance(pubkey, (bytes, bytearray)):
            return False
        signature, pubkey = bytes(signature), bytes(pubkey)
        a_bytes, z_bytes = signature[:33], signature[33:]
        if not schnorr.is_ergoscript_positive_be32(z_bytes):
            return False
        z = int.from_bytes(z_bytes, "big")
        if not 1 <= z < schnorr.N:
            return False
        x_point = decode_point(pubkey)
        a_point = decode_point(a_bytes)
        e_bytes = schnorr.compute_challenge(a_bytes, message, pubkey)
        if not schnorr.is_ergoscript_positive_be32(e_bytes):
            return False
        e = int.from_bytes(e_bytes, "big")
        if not 1 <= e < schnorr.N:
            return False
        lhs = schnorr._point_mul(z, schnorr.G)
        rhs = schnorr._point_add(a_point, schnorr._point_mul(e, x_point))
        if lhs is None or rhs is None:
            return False
        matches = hmac.compare_digest(encode_point(lhs), encode_point(rhs))
        agrees = schnorr.schnorr_verify(signature, message, pubkey)
        return matches and agrees is True
    except Exception:
        return False
