"""JWS sign/verify backed by PyJWT algorithm implementations (RS256/384/512, ES256/384/512)."""

from typing import Any, Dict, Optional, Set, Union, cast

from . import utils
from .exceptions import SignatureError, MissingKey, MissingSigner, MissingVerifier, RouteMissingError

from jwt.algorithms import RSAAlgorithm, ECAlgorithm, OKPAlgorithm
from jwt.exceptions import InvalidKeyError

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)

from ..keys import KeyType, detect_key_type, is_ml_dsa, key_to_pem
from ..errors import UnknownKeyType

# Key objects PyJWT's ``prepare_key`` accepts as-is (its own supported backends).
# A live one of these can be handed straight to prepare_key, skipping a PEM
# round-trip; a PEM str/bytes passes through too. Anything else falls to
# key_to_pem, which since 4.0.0 accepts only cryptography objects and PEM and so
# rejects it (UnknownKeyType) — including the pycryptodome / python-ecdsa
# objects PyJWT never recognised.
_CRYPTOGRAPHY_KEY_TYPES = (
    rsa.RSAPrivateKey, rsa.RSAPublicKey,
    ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey,
    Ed25519PrivateKey, Ed25519PublicKey,
)


def _prepare_key_arg(key: Any) -> Any:
    """Return the value to feed a PyJWT algorithm's ``prepare_key``.

    ``prepare_key`` accepts a PEM (str/bytes) *and* a live ``cryptography`` key
    object directly, returning the latter untouched. Passing an already-loaded
    object straight through skips a ``key_to_pem`` re-serialisation plus a
    ``load_pem_private_key`` re-parse on every sign: the OB1 path hands in
    ``Badge.priv_key`` — a cryptography object loaded once at construction — so
    round-tripping it back to a PEM here only to re-parse it wasted ~45 ms per
    RSA badge (#215). A PEM str/bytes passes through unchanged; anything else
    falls to ``key_to_pem``, which since 4.0.0 accepts only cryptography objects
    and PEM (a live pycryptodome/python-ecdsa object now raises UnknownKeyType).
    """
    if isinstance(key, (bytes, str)):
        return key
    if isinstance(key, _CRYPTOGRAPHY_KEY_TYPES):
        return key
    return key_to_pem(key)


# Each entry is (algorithm class, hash id, expected_curve). EdDSA's
# OKPAlgorithm takes no hash or curve — both are None and _algo_for constructs
# it with no args. RSA has no curve. EC algorithms bind the NIST curve that
# RFC 7518 §3.4 pairs with each ES* alg (ES256→P-256, ES384→P-384, ES512→P-521)
# so a P-521 key cannot "verify" an ES256 header and a P-256 key cannot sign
# ES512 — the same defence jwt.decode() gets from PyJWT's default registry
# (#284). Without expected_curve, ECAlgorithm accepts any EC key for any ES*
# hash, which is a lost defence-in-depth layer and an interop asymmetry with
# conformant verifiers.
_ALGORITHMS = {
    'RS256': (RSAAlgorithm, RSAAlgorithm.SHA256, None),
    'RS384': (RSAAlgorithm, RSAAlgorithm.SHA384, None),
    'RS512': (RSAAlgorithm, RSAAlgorithm.SHA512, None),
    'ES256': (ECAlgorithm,  ECAlgorithm.SHA256,  ec.SECP256R1),
    'ES384': (ECAlgorithm,  ECAlgorithm.SHA384,  ec.SECP384R1),
    'ES512': (ECAlgorithm,  ECAlgorithm.SHA512,  ec.SECP521R1),
    'EdDSA': (OKPAlgorithm,  None,               None),
}


def _algo_for(alg_name: str) -> Any:
    entry = _ALGORITHMS.get(alg_name)
    if entry is None:
        raise RouteMissingError(f"Algorithm {alg_name!r} is not supported")
    cls, hash_id, expected_curve = entry
    if hash_id is None:
        return cls()
    if expected_curve is not None:
        return cls(hash_id, expected_curve)
    return cls(hash_id)


def _allowed_algs_for_key(key: Any) -> Set[str]:
    """Signature algorithms permitted for a verification key, bound to its type.

    Binding the accepted algorithm to the key type stops a forged JWS header
    from dictating the algorithm (cross-type confusion, and—were a symmetric
    entry ever added to _ALGORITHMS—the classic RS256->HS256 downgrade).
    """
    try:
        key_type = detect_key_type(key_to_pem(key))
    except UnknownKeyType:
        return set()
    if key_type is KeyType.RSA:
        return {'RS256', 'RS384', 'RS512'}
    if key_type is KeyType.ECC:
        return {'ES256', 'ES384', 'ES512'}
    if key_type is KeyType.ED25519:
        return {'EdDSA'}
    return set()


def _is_ml_dsa_key(key: Any) -> bool:
    try:
        return is_ml_dsa(detect_key_type(key_to_pem(key)))
    except UnknownKeyType:
        return False


def sign(header_dict: Dict[str, Any], payload_dict: Dict[str, Any], key: Any) -> bytes:
    """Sign header+payload dicts and return raw signature bytes."""
    if key is None:
        raise MissingKey("No signing key provided")
    alg_name = header_dict.get('alg')
    if not alg_name:
        raise MissingSigner("Header is missing 'alg'")

    signing_input = utils.encode(header_dict) + b'.' + utils.encode(payload_dict)
    algo = _algo_for(alg_name)
    try:
        prepared = algo.prepare_key(_prepare_key_arg(key))
        return cast(bytes, algo.sign(signing_input, prepared))
    except (InvalidKeyError, ValueError, TypeError, AttributeError) as exc:
        # prepare_key raises a bare TypeError ("Expecting a PEM-formatted key.")
        # when handed a live cryptography object of the wrong family — the OB1
        # path passes Badge.priv_key as a live object via _prepare_key_arg
        # (#215). Mirror verify_block's except tuple so a mismatched key family
        # surfaces as SignatureError, not a raw traceback out of the signer
        # (#288).
        raise SignatureError(str(exc)) from exc


def verify_block(msg: Union[str, bytes], key: Optional[Any] = None) -> bool:
    """Verify a JWS compact serialization (bytes or str). Returns True or raises SignatureError."""
    if isinstance(msg, str):
        try:
            msg = msg.encode('utf-8')
        except UnicodeEncodeError as exc:       # a lone surrogate
            raise SignatureError("Malformed JWS") from exc
    # Transport whitespace around the whole token (a trailing newline from a
    # file or a third-party baker) is not part of any signed segment; inside
    # a segment it still fails the strict base64url decode.
    msg = msg.strip()

    try:
        head_b64, payload_b64, sig_b64 = msg.split(b'.')
    except ValueError:
        raise SignatureError("Malformed JWS: expected header.payload.signature")

    if key is None:
        raise MissingKey("No verification key provided")

    try:
        header = utils.decode(head_b64)
    except (ValueError, TypeError) as exc:
        raise SignatureError("Malformed JWS header") from exc
    if not isinstance(header, dict):
        raise SignatureError("Malformed JWS header")

    alg_name = header.get('alg')
    if not isinstance(alg_name, str) or not alg_name:
        # A non-string 'alg' (JSON array/object) is truthy but unhashable, so
        # it would raise a raw TypeError at the `not in allowed` membership
        # test below. Reject any non-string/empty alg here as a clean JWSException.
        raise MissingVerifier("JWS header 'alg' is missing or not a string")

    allowed = _allowed_algs_for_key(key)
    if not allowed and _is_ml_dsa_key(key):
        # Recognised, but not a JWS key type for OB 1.0/2.0. Fail closed before
        # any crypto, with a message that says why (not "cannot determine").
        raise SignatureError(
            "ML-DSA keys are not supported for OpenBadges 1.0/2.0 JWS "
            "(RFC 9964 ML-DSA is defined for OB 3.0 JWT-VC only)")
    if not allowed:
        # Fail closed: if the key type cannot be classified we cannot pin the
        # algorithm to it, so refuse rather than let the header's 'alg' dictate
        # verification. Skipping the check here would reopen the cross-type
        # confusion / RS256->HS256 downgrade this guard exists to stop, were a
        # key type ever added without a matching branch in _allowed_algs_for_key.
        raise SignatureError(
            "Cannot determine the verification key type; refusing to verify a "
            "JWS whose algorithm cannot be pinned to the key")
    if alg_name not in allowed:
        raise SignatureError(
            "Algorithm %r in JWS header is not allowed for this key type"
            % alg_name)

    # RFC 7515 §4.1.11: a verifier MUST reject a JWS whose 'crit' header names
    # extensions it does not understand. This library understands none, so any
    # present 'crit' (even an empty list — non-conformant but still a signal the
    # issuer intended critical processing) fails closed rather than silently
    # dropping the constraint while a conformant verifier would reject (#292).
    if 'crit' in header:
        raise SignatureError(
            "JWS header requires unsupported 'crit' extensions: %r"
            % (header.get('crit'),))

    signing_input = head_b64 + b'.' + payload_b64
    try:
        raw_sig = utils.from_base64(sig_b64)
    except (ValueError, TypeError) as exc:
        raise SignatureError("Malformed JWS signature") from exc

    algo = _algo_for(alg_name)
    try:
        prepared = algo.prepare_key(_prepare_key_arg(key))
        valid = algo.verify(signing_input, prepared, raw_sig)
    except (InvalidKeyError, ValueError, AttributeError, TypeError) as exc:
        # A private key served where a public key is expected reaches
        # RSAAlgorithm.verify() as an RSAPrivateKey, which has no .verify()
        # method — PyJWT lets the resulting AttributeError escape. Treat any
        # such key/algorithm mismatch as a failed signature, never a crash.
        raise SignatureError(str(exc)) from exc

    if not valid:
        raise SignatureError("Signature verification failed")

    return True
