"""Single, version-pinned boundary to valun-core."""

import hmac
import sys
from importlib.util import find_spec
from pathlib import Path

sys.dont_write_bytecode = True
_REQUIRES = "valun-subcent-endpoints requires valun-core==1.2.2"
if find_spec("valun_core") is None:
    _venv = Path(__file__).resolve().parents[1] / ".venv"
    for _site in (_venv / "Lib/site-packages", *_venv.glob("lib/python*/site-packages")):
        if (_site / "valun_core").is_dir():
            sys.path.insert(0, str(_site))
            break

try:
    import valun_core
except ImportError as exc:
    raise ImportError(_REQUIRES) from exc

if getattr(valun_core, "__version__", None) != "1.2.2":
    raise ImportError(_REQUIRES)

from valun_core import schnorr
from valun_core.cbor import blake2b256, check_json_depth, domain_hash_jcs_sha256, jcs_encode, sha256
from valun_core.clearing import ClearingEdge, compute_residuals, solve_canonical_circulation
from valun_core.erc8004_accountability import (
    MAX_PROOF_BUNDLE_BYTES,
    MAX_PROOF_FRAGMENT_CHARS,
    decode_proof_fragment,
    encode_proof_fragment,
)
from valun_core.lightning import (
    DEFAULT_DELTA_NODE,
    DEFAULT_DELTA_SAFETY,
    AcceptedHtlc,
    Bolt11Error,
    Bolt11Invoice,
    Bolt11ValidationError,
    HoldInvoiceDurationError,
    HoldInvoiceSnapshot,
    LightningCapabilityError,
    LightningError,
    LndNodeCapabilities,
    LndRestAdapter,
    LndRpcError,
    compute_force_settle_height,
    encode_test_bolt11,
    parse_bolt11,
    validate_valun_bolt11,
    verify_preimage,
)
from valun_core.passport import normalize_domain, parse_target_url
from valun_core.schnorr import KeyPair, decode_point, encode_point, schnorr_sign, schnorr_verify


def schnorr_verify_ct(signature: bytes, message: bytes, pubkey: bytes) -> bool:
    """Compare compressed points in constant time and require core agreement.

    The comparison guarantee does not extend to Python big-integer operations.
    """
    if not all(isinstance(v, bytes) for v in (signature, message, pubkey)):
        return False
    if len(signature) != 65 or len(pubkey) != 33:
        return False
    a_bytes, z_bytes = signature[:33], signature[33:]
    e_bytes = schnorr.compute_challenge(a_bytes, message, pubkey)
    if not all(schnorr.is_ergoscript_positive_be32(v) for v in (z_bytes, e_bytes)):
        return False
    z, e = int.from_bytes(z_bytes, "big"), int.from_bytes(e_bytes, "big")
    if not (0 < z < schnorr.N and 0 < e < schnorr.N):
        return False
    try:
        a, x = decode_point(a_bytes), decode_point(pubkey)
        lhs = schnorr._point_mul(z, schnorr.G)
        rhs = schnorr._point_add(a, schnorr._point_mul(e, x))
        match = hmac.compare_digest(encode_point(lhs), encode_point(rhs))
        return match and schnorr.schnorr_verify(signature, message, pubkey) is True
    except schnorr.CryptoError:
        return False
