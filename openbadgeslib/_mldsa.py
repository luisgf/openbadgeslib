#!/usr/bin/env python3
"""
        OpenBadges Library

        Copyright (c) 2014-2026, Luis González Fernández, luisgf@luisgf.es
        Copyright (c) 2014-2026, Jesús Cea Avión, jcea@jcea.es

        All rights reserved.

        This library is free software; you can redistribute it and/or
        modify it under the terms of the GNU Lesser General Public
        License as published by the Free Software Foundation; either
        version 3.0 of the License, or (at your option) any later version.

        This library is distributed in the hope that it will be useful,
        but WITHOUT ANY WARRANTY; without even the implied warranty of
        MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
        Lesser General Public License for more details.

        You should have received a copy of the GNU Lesser General Public
        License along with this library.
"""

# ML-DSA (FIPS 204) for JOSE, exactly as RFC 9964 defines it — the single place
# this library touches ML-DSA crypto. What RFC 9964 fixes, and this follows:
#
#   * JOSE ``alg`` values ML-DSA-44 / ML-DSA-65 / ML-DSA-87 (§5, §8.1.4);
#   * pure ML-DSA (FIPS 204 Algorithm 2) with an EMPTY context string — never
#     HashML-DSA (§5, §7.2) — and the raw FIPS 204 signature bytes as the JWS
#     signature (no DER wrapping);
#   * the AKP JWK key type: ``alg`` REQUIRED, ``pub`` REQUIRED (the FIPS 204
#     public key, base64url), ``priv`` the 32-byte seed and MUST NOT appear in
#     a public key (§3, §4);
#   * the JWK thumbprint over ``alg``, ``kty``, ``pub`` (§6, RFC 7638);
#   * key parameters validated before use (§7.3): the public key and signature
#     lengths per parameter set are checked here, not left to the backend.
#
# PyJWT (2.15.1, the floor) knows none of this: it has no ML-DSA algorithm and
# PyJWK refuses ``kty: "AKP"``. The algorithms are therefore registered on a
# PRIVATE PyJWT instance (``jwt_encode`` / ``jwt_decode``), never on PyJWT's
# process-global registry: another library in the same process calling
# ``jwt.decode`` must not suddenly start accepting ML-DSA tokens because this
# module was imported.

import base64
import functools
import hashlib
import json
from typing import Any, Iterable, Literal, Mapping, Optional, Sequence, Union, overload

import jwt
from cryptography.exceptions import InvalidSignature
from cryptography.exceptions import UnsupportedAlgorithm as _CryptoUnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as _crypto_serialization
from cryptography.hazmat.primitives.asymmetric import mldsa
from jwt.algorithms import Algorithm
from jwt.exceptions import InvalidAlgorithmError, InvalidKeyError
from jwt.types import JWKDict

from .errors import PublicKeyReadError, UnsupportedAlgorithm

MLDSA_ALGS: frozenset[str] = frozenset({'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'})

# FIPS 204 Table 2, repeated in RFC 9964 §5 Table 1.
PUBLIC_KEY_LENGTHS: Mapping[str, int] = {
    'ML-DSA-44': 1312,
    'ML-DSA-65': 1952,
    'ML-DSA-87': 2592,
}
SIGNATURE_LENGTHS: Mapping[str, int] = {
    'ML-DSA-44': 2420,
    'ML-DSA-65': 3309,
    'ML-DSA-87': 4627,
}
# RFC 9964 §4: the only private key form JOSE defines is the 32-byte seed.
SEED_LENGTH = 32

MLDSAPrivateKey = Union[
    mldsa.MLDSA44PrivateKey, mldsa.MLDSA65PrivateKey, mldsa.MLDSA87PrivateKey]
MLDSAPublicKey = Union[
    mldsa.MLDSA44PublicKey, mldsa.MLDSA65PublicKey, mldsa.MLDSA87PublicKey]

PRIVATE_KEY_CLASSES: Mapping[str, type[MLDSAPrivateKey]] = {
    'ML-DSA-44': mldsa.MLDSA44PrivateKey,
    'ML-DSA-65': mldsa.MLDSA65PrivateKey,
    'ML-DSA-87': mldsa.MLDSA87PrivateKey,
}
PUBLIC_KEY_CLASSES: Mapping[str, type[MLDSAPublicKey]] = {
    'ML-DSA-44': mldsa.MLDSA44PublicKey,
    'ML-DSA-65': mldsa.MLDSA65PublicKey,
    'ML-DSA-87': mldsa.MLDSA87PublicKey,
}
# For isinstance(): every ML-DSA key class of any parameter set.
PRIVATE_KEY_TYPES: tuple[type[MLDSAPrivateKey], ...] = tuple(PRIVATE_KEY_CLASSES.values())
PUBLIC_KEY_TYPES: tuple[type[MLDSAPublicKey], ...] = tuple(PUBLIC_KEY_CLASSES.values())

# What a cryptography PEM load raises on a bad / unsupported key (see the note
# on keys._PEM_LOAD_ERRORS for why UnsupportedAlgorithm is listed separately).
_PEM_LOAD_ERRORS = (ValueError, TypeError, _CryptoUnsupportedAlgorithm)


def mldsa_alg_of(key: Any) -> Optional[str]:
    """Return the JOSE alg (``'ML-DSA-65'``, …) of an ML-DSA ``cryptography``
    key object, public or private; ``None`` for anything else."""
    for alg in sorted(MLDSA_ALGS):
        if isinstance(key, (PRIVATE_KEY_CLASSES[alg], PUBLIC_KEY_CLASSES[alg])):
            return alg
    return None


@functools.lru_cache(maxsize=1)
def mldsa_available() -> bool:
    """True when the ``cryptography`` backend can actually do ML-DSA.

    The module imports on every supported ``cryptography`` (>=50), but a build
    linked against an OpenSSL without ML-DSA (< 3.5) raises
    ``UnsupportedAlgorithm`` on use — so this probes with a throwaway keygen.
    Cached: the backend cannot change within a process.
    """
    try:
        mldsa.MLDSA44PrivateKey.generate()
    except _CryptoUnsupportedAlgorithm:
        return False
    return True


# The DER prefix of an RFC 9881 ML-DSA PKCS#8 OneAsymmetricKey after its outer
# SEQUENCE header: version 0 or 1, then the AlgorithmIdentifier SEQUENCE holding
# only the OID 2.16.840.1.101.3.4.3.{17,18,19} (RFC 9881 §2: parameters absent).
_PKCS8_VERSIONS = (b'\x02\x01\x00', b'\x02\x01\x01')
_PKCS8_MLDSA_ALG_ID = b'\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03'
_PKCS8_MLDSA_OID_LAST: Mapping[int, str] = {
    0x11: 'ML-DSA-44', 0x12: 'ML-DSA-65', 0x13: 'ML-DSA-87'}
_PEM_PRIVATE_BEGIN = b'-----BEGIN PRIVATE KEY-----'


def pkcs8_mldsa_alg(pem_data: Union[str, bytes]) -> Optional[str]:
    """The ML-DSA alg a PKCS#8 ``PRIVATE KEY`` PEM's AlgorithmIdentifier names,
    or None — for error messages only, never to load or accept a key.

    ``cryptography`` loads only the seed form of RFC 9881 §6's three private
    key forms (seed, expandedKey, both), so the other two fail as an unknown
    key. This tells a caller why. It is a fixed-prefix match on the first 24
    DER bytes (outer SEQUENCE header, version, AlgorithmIdentifier), not an
    ASN.1 parser: anything that does not match exactly is None."""
    data = pem_data.encode('ascii', 'replace') if isinstance(pem_data, str) else pem_data
    start = data.find(_PEM_PRIVATE_BEGIN)
    if start < 0:
        return None
    # 32 base64 characters are the first 24 DER bytes, all the prefix needs.
    body = b''.join(data[start + len(_PEM_PRIVATE_BEGIN):].split())[:32]
    if len(body) != 32:
        return None
    try:
        der = base64.b64decode(body, validate=True)
    except ValueError:
        return None
    if der[0] != 0x30:
        return None
    # The outer SEQUENCE length: short form, or long form in one or two bytes
    # (an expanded ML-DSA-87 key is under 64 KiB).
    header = {0x81: 3, 0x82: 4}.get(der[1], 2 if der[1] < 0x80 else 0)
    if not header:
        return None
    rest = der[header:]
    if rest[:3] not in _PKCS8_VERSIONS or rest[3:15] != _PKCS8_MLDSA_ALG_ID:
        return None
    return _PKCS8_MLDSA_OID_LAST.get(rest[15]) if len(rest) > 15 else None


def _b64url_decode_strict(value: str, what: str) -> bytes:
    # Imported here, not at module top: _jws/__init__ imports keys, which imports
    # this module, so a top-level import would make the import order matter.
    from ._jws.utils import base64url_decode
    # RFC 7515 §2 base64url is unpadded; the shared decoder (strict alphabet,
    # canonical trailing bits) also tolerates canonical padding, so '=' is
    # refused here first — one byte string has exactly one accepted encoding.
    if '=' in value:
        raise PublicKeyReadError('AKP JWK %r must be unpadded base64url' % what)
    try:
        return base64url_decode(value)
    except (ValueError, TypeError) as exc:
        raise PublicKeyReadError(
            'AKP JWK %r is not valid base64url: %s' % (what, exc)) from exc


def _b64url_encode(data: bytes) -> str:
    from ._jws.utils import base64url_encode
    return base64url_encode(data).decode('ascii')


def _validated_alg_and_pub(jwk: Any, expected_alg: Optional[str]) -> tuple[str, bytes]:
    """Check the members every AKP ML-DSA JWK must carry (RFC 9964 §3, §5,
    §7.3) and return ``(alg, raw public key bytes)``."""
    if not isinstance(jwk, dict):
        raise PublicKeyReadError('AKP JWK must be a JSON object, not %s' % type(jwk).__name__)
    kty = jwk.get('kty')
    if kty != 'AKP':
        raise PublicKeyReadError('JWK kty must be "AKP", got %r' % (kty,))
    alg = jwk.get('alg')
    # alg is REQUIRED for every AKP key (§3): the key type alone does not say
    # how to read pub, so a JWK without it cannot be interpreted at all.
    if not isinstance(alg, str):
        raise PublicKeyReadError('AKP JWK is missing a string "alg"')
    if alg not in MLDSA_ALGS:
        raise PublicKeyReadError('AKP JWK alg %r is not an ML-DSA algorithm' % (alg,))
    if expected_alg is not None and alg != expected_alg:
        raise PublicKeyReadError(
            'AKP JWK alg %r does not match the expected %r' % (alg, expected_alg))
    pub = jwk.get('pub')
    if not isinstance(pub, str):
        raise PublicKeyReadError('AKP JWK is missing a string "pub"')
    raw = _b64url_decode_strict(pub, 'pub')
    if len(raw) != PUBLIC_KEY_LENGTHS[alg]:
        raise PublicKeyReadError(
            'AKP JWK pub is %d bytes; an %s public key is %d bytes'
            % (len(raw), alg, PUBLIC_KEY_LENGTHS[alg]))
    return alg, raw


def akp_public_jwk(public_key: MLDSAPublicKey) -> dict[str, str]:
    """Serialise an ML-DSA public key as an RFC 9964 AKP public JWK:
    ``{"kty": "AKP", "alg": <alg>, "pub": <unpadded base64url>}``.

    A private key is refused (PublicKeyReadError), never silently reduced to
    its public half: a caller that means the public key says so with
    ``.public_key()``, and the seed cannot leak through this function.
    """
    alg = mldsa_alg_of(public_key)
    if alg is None or not isinstance(public_key, PUBLIC_KEY_TYPES):
        raise PublicKeyReadError(
            'not an ML-DSA public key: %s' % type(public_key).__name__)
    return {'kty': 'AKP', 'alg': alg,
            'pub': _b64url_encode(public_key.public_bytes_raw())}


def public_key_from_akp_jwk(jwk: Any, *, expected_alg: Optional[str] = None) -> MLDSAPublicKey:
    """Load an RFC 9964 AKP *public* JWK into a ``cryptography`` public key.

    Strict: a JSON object with ``kty == "AKP"``, an ML-DSA ``alg`` (equal to
    ``expected_alg`` when given), and a ``pub`` that is unpadded canonical
    base64url of exactly the parameter set's public-key length. A JWK carrying
    ``priv`` is refused — §3 says it MUST NOT be present in a public key, and a
    verifier handed a seed is a leak upstream, not an input to accept. Raises
    PublicKeyReadError for every malformed input; ``cryptography``'s
    UnsupportedAlgorithm (no ML-DSA in the backend) is mapped to it too.
    """
    alg, raw = _validated_alg_and_pub(jwk, expected_alg)
    if 'priv' in jwk:
        raise PublicKeyReadError('a public AKP JWK must not contain "priv"')
    try:
        return PUBLIC_KEY_CLASSES[alg].from_public_bytes(raw)
    except (ValueError, _CryptoUnsupportedAlgorithm) as exc:
        raise PublicKeyReadError('cannot load %s public key: %s' % (alg, exc)) from exc


def akp_thumbprint(jwk: Any) -> str:
    """RFC 7638 JWK thumbprint of an AKP ML-DSA JWK (RFC 9964 §6).

    SHA-256 over the canonical JSON of the required members in lexicographic
    order — ``alg``, ``kty``, ``pub`` — base64url without padding. The members
    are validated first (as in ``public_key_from_akp_jwk``) so a thumbprint is
    never computed over a key that would not load. A ``priv`` member is
    ignored, not refused: the thumbprint is defined on public members only,
    and RFC 9964's own examples compute the ``kid`` of a private JWK.

    Used to check the RFC vectors (their ``kid`` is this thumbprint); not used
    on any verification path.
    """
    alg, _ = _validated_alg_and_pub(jwk, None)
    canonical = json.dumps(
        {'alg': alg, 'kty': 'AKP', 'pub': jwk['pub']},
        separators=(',', ':'), sort_keys=True, ensure_ascii=True)
    return _b64url_encode(hashlib.sha256(canonical.encode('ascii')).digest())


class MLDSAAlgorithm(Algorithm):
    """PyJWT ``Algorithm`` for ONE ML-DSA parameter set.

    Bound at construction (``MLDSAAlgorithm('ML-DSA-65')``) so the key is
    pinned to the alg: an ML-DSA-44 key is never usable under ML-DSA-65, and
    an RSA/EC/EdDSA key is never usable at all (``InvalidKeyError``). Signs
    with pure ML-DSA and an empty context (RFC 9964 §5).
    """

    def __init__(self, alg: str) -> None:
        if alg not in MLDSA_ALGS:
            raise UnsupportedAlgorithm('not an ML-DSA algorithm: %r' % (alg,))
        self.alg = alg
        self._private_cls = PRIVATE_KEY_CLASSES[alg]
        self._public_cls = PUBLIC_KEY_CLASSES[alg]

    def prepare_key(self, key: Any) -> Union[MLDSAPrivateKey, MLDSAPublicKey]:
        """Accept a PEM (str/bytes: SPKI public or unencrypted PKCS#8 private)
        or a ``cryptography`` key object, of exactly this parameter set."""
        if isinstance(key, str):
            key = key.encode('utf-8')
        if isinstance(key, bytes):
            loaded: Any = None
            for load in (_crypto_serialization.load_pem_public_key,
                         lambda d: _crypto_serialization.load_pem_private_key(d, password=None)):
                try:
                    loaded = load(key)
                    break
                except _PEM_LOAD_ERRORS:
                    continue
            if loaded is None:
                raise InvalidKeyError('%s: not a readable PEM key' % self.alg)
            key = loaded
        if not isinstance(key, (self._private_cls, self._public_cls)):
            raise InvalidKeyError(
                '%s requires an %s key, got %s' % (self.alg, self.alg, type(key).__name__))
        return key

    def sign(self, msg: bytes, key: Any) -> bytes:
        if not isinstance(key, self._private_cls):
            raise InvalidKeyError('%s signing requires an %s private key' % (self.alg, self.alg))
        # context=None is the empty context string RFC 9964 §5 mandates.
        return key.sign(msg)

    def verify(self, msg: bytes, key: Any, sig: bytes) -> bool:
        if isinstance(key, self._private_cls):
            key = key.public_key()
        if not isinstance(key, self._public_cls):
            raise InvalidKeyError('%s verification requires an %s key' % (self.alg, self.alg))
        # FIPS 204 signatures have one fixed length per parameter set; anything
        # else is not a signature of this alg, decided here before the backend.
        if len(sig) != SIGNATURE_LENGTHS[self.alg]:
            return False
        try:
            key.verify(sig, msg)
        except InvalidSignature:
            return False
        return True

    @overload
    @staticmethod
    def to_jwk(key_obj: Any, as_dict: Literal[True]) -> JWKDict: ...

    @overload
    @staticmethod
    def to_jwk(key_obj: Any, as_dict: Literal[False] = False) -> str: ...

    @staticmethod
    def to_jwk(key_obj: Any, as_dict: bool = False) -> Union[JWKDict, str]:
        """Public AKP JWK of an ML-DSA public key. A private key is refused
        (InvalidKeyError) rather than emitted with its seed: nothing in this
        library needs a private JWK, and a header ``jwk`` must never leak one."""
        try:
            jwk: JWKDict = dict(akp_public_jwk(key_obj))
        except PublicKeyReadError as exc:
            raise InvalidKeyError(str(exc)) from exc
        return jwk if as_dict else json.dumps(jwk)

    @staticmethod
    def from_jwk(jwk: Union[str, JWKDict]) -> MLDSAPublicKey:
        """Public key from an AKP public JWK (dict or JSON text); every
        validation failure is an InvalidKeyError, PyJWT's contract."""
        if isinstance(jwk, str):
            from ._jws.utils import from_json
            try:
                jwk = from_json(jwk)
            except ValueError as exc:
                raise InvalidKeyError('AKP JWK is not valid JSON') from exc
        try:
            return public_key_from_akp_jwk(jwk)
        except PublicKeyReadError as exc:
            raise InvalidKeyError(str(exc)) from exc


# The private PyJWT instance, built on first use by _private_jwt(), never at
# import: building it touches PyJWT's internals (the instance's ``_jws``), and
# keys.py imports this module at top level, so a PyJWT internal change must
# break ML-DSA only — never make the whole library, classical paths included,
# unimportable.
_JWT: Optional[jwt.PyJWT] = None


def _build_private_jwt() -> jwt.PyJWT:
    """A PyJWT whose JWS layer knows the three ML-DSA algorithms and nothing
    else, checked before it is returned.

    PyJWT's public constructors cannot say which JWS object a ``PyJWT`` uses:
    ``PyJWT.__init__`` builds a fresh ``PyJWS`` per instance (only the module
    global ``jwt.PyJWT`` object is rebound to ``api_jws._jws_global_obj``), and
    the one way to give it another is the ``_jws`` attribute. The JWS itself
    is built with public arguments only: ``algorithms=[]`` drops every default
    (``none`` and HS* included) and its default options equal what PyJWT's
    defaults would pass. Then the ML-DSA algorithms are registered on it — so
    the global registry is untouched and this instance cannot be steered into
    HS256/RS256/``none`` by a header.

    Any failure — of building it, or of the self-check — raises
    errors.UnsupportedAlgorithm: ML-DSA is then unavailable (fail closed),
    and PyJWT's global registry is never used as a fallback.
    """
    try:
        instance = jwt.PyJWT()
        jws = jwt.PyJWS(algorithms=[])
        for alg in sorted(MLDSA_ALGS):
            jws.register_algorithm(alg, MLDSAAlgorithm(alg))
        instance._jws = jws
        _check_private_jwt(instance, jws)
    except UnsupportedAlgorithm:
        raise
    except Exception as exc:
        # Exception, not a list: what an incompatible PyJWT raises here is
        # unknowable in advance (AttributeError, TypeError, ...).
        raise UnsupportedAlgorithm(
            'ML-DSA JWS is unavailable with this PyJWT version: cannot build its '
            'private PyJWT instance (%s: %s)' % (type(exc).__name__, exc)) from exc
    return instance


def _check_private_jwt(instance: jwt.PyJWT, jws: jwt.PyJWS) -> None:
    """Check that *instance* really is isolated from PyJWT's global registry
    and knows exactly the ML-DSA algorithms; UnsupportedAlgorithm otherwise.

    The attribute checks are not enough on their own — PyJWT could keep the
    ``_jws`` attribute and stop using it — so the last check is behavioural:
    the instance must refuse HS256, which the global registry signs."""
    if getattr(instance, '_jws', None) is not jws or jws is jwt.api_jws._jws_global_obj:
        raise UnsupportedAlgorithm('the private PyJWT instance does not use its own JWS object')
    if set(jws.get_algorithms()) != MLDSA_ALGS:
        raise UnsupportedAlgorithm(
            'the private PyJWT instance knows %r, not exactly the ML-DSA algorithms'
            % (sorted(jws.get_algorithms()),))
    if MLDSA_ALGS & set(jwt.api_jws._jws_global_obj.get_algorithms()):
        raise UnsupportedAlgorithm("ML-DSA is registered on PyJWT's global registry")
    try:
        # A 32-byte key, so a non-isolated instance signs without a key-length
        # warning and the check fails on what matters.
        instance.encode({}, b'\0' * 32, algorithm='HS256')
    except NotImplementedError:
        return
    raise UnsupportedAlgorithm(
        "the private PyJWT instance signed HS256: it is not isolated from PyJWT's global registry")


def _private_jwt() -> jwt.PyJWT:
    """The private PyJWT instance, built and checked on first use, then cached
    (only a successful build is cached: a failure is raised again next time)."""
    global _JWT
    if _JWT is None:
        _JWT = _build_private_jwt()
    return _JWT


def jwt_encode(payload: dict[str, Any], key: Any, alg: str,
               headers: Optional[dict[str, Any]] = None) -> str:
    """``jwt.encode`` for ML-DSA only, without touching PyJWT's global registry.

    ``key``: an ML-DSA private key PEM or ``cryptography`` object of exactly
    ``alg``'s parameter set. A header ``alg`` that differs from ``alg`` is
    refused (PyJWT would silently prefer the header's). Raises
    errors.UnsupportedAlgorithm for a non-ML-DSA ``alg``, and when ML-DSA JWS
    is unavailable (the private PyJWT instance cannot be built, fails its
    self-check, or is not the one PyJWT signed with); PyJWT's own
    exceptions (``jwt.exceptions.PyJWTError``, e.g. InvalidKeyError for a key of
    the wrong type or parameter set) propagate unchanged, as from jwt.encode.
    """
    if alg not in MLDSA_ALGS:
        raise UnsupportedAlgorithm('not an ML-DSA algorithm: %r' % (alg,))
    if headers and 'alg' in headers and headers['alg'] != alg:
        raise UnsupportedAlgorithm(
            'header alg %r does not match the requested %r' % (headers['alg'], alg))
    try:
        return _private_jwt().encode(payload, key, algorithm=alg, headers=headers)
    except NotImplementedError as exc:
        # PyJWS's "Algorithm not supported": the instance in use does not know
        # this ML-DSA alg, so PyJWT is no longer honouring the private JWS
        # object. A typed error, not a raw NotImplementedError callers miss.
        raise UnsupportedAlgorithm(
            'ML-DSA signing is unavailable: PyJWT did not use the private ML-DSA '
            'JWS object (%s)' % (exc,)) from exc


def jwt_decode(token: Union[str, bytes], key: Any, algorithms: Sequence[str],
               options: Optional[dict[str, Any]] = None, *,
               audience: Optional[Union[str, Iterable[str]]] = None,
               issuer: Optional[Union[str, Sequence[str]]] = None,
               leeway: float = 0) -> dict[str, Any]:
    """``jwt.decode`` for ML-DSA tokens only, without touching PyJWT's global
    registry.

    Same contract as ``jwt.decode``: signature check against ``key`` (an
    ML-DSA public key PEM or object), then PyJWT's claim validation (exp, nbf,
    iat, aud, iss, … per ``options``). ``algorithms`` must be a non-empty
    subset of MLDSA_ALGS — anything else raises jwt InvalidAlgorithmError, as
    does a token whose header ``alg`` is not in it. Raises only PyJWT's
    exceptions (``jwt.exceptions.InvalidTokenError`` and subclasses), so a
    caller's existing ``jwt.decode`` handlers apply unchanged — plus
    errors.UnsupportedAlgorithm when ML-DSA JWS is unavailable (the private
    PyJWT instance cannot be built or fails its self-check), never a fallback
    to PyJWT's global registry.
    """
    if isinstance(algorithms, str) or not algorithms:
        raise InvalidAlgorithmError('algorithms must be a non-empty list of ML-DSA algs')
    if not set(algorithms) <= MLDSA_ALGS:
        raise InvalidAlgorithmError(
            'jwt_decode accepts only ML-DSA algorithms, got %r' % (list(algorithms),))
    return _private_jwt().decode(token, key, algorithms=list(algorithms),
                                 options=options,  # type: ignore[arg-type]
                                 audience=audience, issuer=issuer, leeway=leeway)
