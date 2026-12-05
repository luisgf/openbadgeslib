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

# Key material generation and parsing. All backed by ``cryptography`` (already
# a hard dependency through PyJWT[crypto]); pycryptodome and python-ecdsa were
# dropped in the 3.7 port (#167) — they only ever generated/parsed keys here,
# never signed, and python-ecdsa carried a permanent pip-audit CVE flag
# (CVE-2024-23342, Minerva). 4.0.0 removed the last soft-import shim, so
# ``key_to_pem`` now takes only ``cryptography`` key objects and PEM bytes/str.

from typing import Any, Optional, Tuple, Union, cast
from . import _mldsa
from .errors import (
    GenPrivateKeyError, PrivateKeyReadError, PublicKeyReadError, UnknownKeyType)
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as _crypto_serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey, Ed25519PublicKey)
from enum import Enum

# What a failed PEM load raises depends on the `cryptography` version: up to v46
# an unsupported key algorithm came back as ValueError; **v47 changed the
# contract** to UnsupportedAlgorithm (which is NOT a ValueError). The floor (50)
# is past that change, but both stay caught in one place and mapped onto the
# library's own taxonomy (#244) — a caller must never have to know which
# cryptography it resolved, and a raw crypto exception must never escape as a
# traceback.
_PEM_LOAD_ERRORS = (ValueError, TypeError, UnsupportedAlgorithm)


def _unloadable_mldsa_message(data: Union[str, bytes]) -> Optional[str]:
    """The reason to give for a private PEM that failed to load but names an
    ML-DSA algorithm: cryptography reads only the seed form (see KeyMLDSA)."""
    alg = _mldsa.pkcs8_mldsa_alg(data)
    # Without ML-DSA in the backend even a seed-form key fails to load, and
    # cryptography's own message ("not supported by this backend") is the
    # right one then.
    if alg is None or not _mldsa.mldsa_available():
        return None
    return ('this %s PKCS#8 private key could not be loaded: only the seed-form '
            'ML-DSA PKCS#8 private key (the form RFC 9881 §6 recommends) is '
            'supported, not the expandedKey or both forms' % alg)


def _load_private_pem(data: bytes) -> Any:
    """Load a private key PEM, mapping any load failure to PrivateKeyReadError."""
    try:
        return _crypto_serialization.load_pem_private_key(data, password=None)
    except _PEM_LOAD_ERRORS as exc:
        reason = _unloadable_mldsa_message(data)
        raise PrivateKeyReadError(
            'Unable to read private key PEM: %s' % (reason or exc)) from exc


def _load_public_pem(data: bytes) -> Any:
    """Load a public key PEM, mapping any load failure to PublicKeyReadError."""
    try:
        return _crypto_serialization.load_pem_public_key(data)
    except _PEM_LOAD_ERRORS as exc:
        raise PublicKeyReadError(
            'Unable to read public key PEM: %s' % exc) from exc


class KeyType(Enum):
    RSA = 'RSA 2048'
    ECC = 'ECC NIST256p'
    ED25519 = 'Ed25519'
    # ML-DSA (FIPS 204) parameter sets; each value is the RFC 9964 JOSE alg
    # name, because for ML-DSA the parameter set *is* the algorithm — one key
    # signs under exactly one alg.
    ML_DSA_44 = 'ML-DSA-44'
    ML_DSA_65 = 'ML-DSA-65'
    ML_DSA_87 = 'ML-DSA-87'


ML_DSA_KEY_TYPES: frozenset[KeyType] = frozenset(
    {KeyType.ML_DSA_44, KeyType.ML_DSA_65, KeyType.ML_DSA_87})


def is_ml_dsa(key_type: object) -> bool:
    """True for the three ML-DSA KeyType members (any other value: False)."""
    return key_type in ML_DSA_KEY_TYPES


def KeyFactory(key_type: 'KeyType' = KeyType.RSA) -> 'Union[KeyRSA, KeyECC, KeyEd25519, KeyMLDSA]':
    """ Key Factory Object, Return a Given object type passing a name
        to the constructor. """
    if key_type == KeyType.ECC:
        return KeyECC()
    if key_type == KeyType.RSA:
        return KeyRSA()
    if key_type == KeyType.ED25519:
        return KeyEd25519()
    if is_ml_dsa(key_type):
        return KeyMLDSA(key_type)
    else:
        raise UnknownKeyType()


def _pem_bytes(key_pem: Union[str, bytes]) -> bytes:
    return key_pem.encode('utf-8') if isinstance(key_pem, str) else key_pem


def _private_pem(key: Any) -> bytes:
    """Serialise an RSA/EC private key to a TraditionalOpenSSL PEM — PKCS#1
    ``RSA PRIVATE KEY`` / SEC1 ``EC PRIVATE KEY``, exactly what pycryptodome and
    python-ecdsa emitted, so existing key files round-trip unchanged."""
    return cast(bytes, key.private_bytes(
        _crypto_serialization.Encoding.PEM,
        _crypto_serialization.PrivateFormat.TraditionalOpenSSL,
        _crypto_serialization.NoEncryption()))


def _public_pem(key: Any) -> bytes:
    """Serialise a public key to a SubjectPublicKeyInfo ``PUBLIC KEY`` PEM."""
    return cast(bytes, key.public_bytes(
        _crypto_serialization.Encoding.PEM,
        _crypto_serialization.PublicFormat.SubjectPublicKeyInfo))


class KeyBase():
    def __init__(self) -> None:
        self.priv_key: Any = None         # crypto Object
        self.pub_key: Any = None          # crypto Object

    def get_priv_key(self) -> Any:
        """ Return the crypto object """
        return self.priv_key

    def get_pub_key(self) -> Any:
        """ Return the crypto object """
        return self.pub_key


class KeyRSA(KeyBase):
    def __init__(self, key_size: int = 2048) -> None:
        self._key_size = key_size
        super().__init__()

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """ Generate a RSA Key, returning in PEM Format """
        try:
            self.priv_key = rsa.generate_private_key(
                public_exponent=65537, key_size=self._key_size)
        except (ValueError, UnsupportedAlgorithm) as exc:
            # cryptography v48 enforces a 1024-bit floor on key_size; below it
            # (and on any other refused parameter) this must be a library error,
            # not a raw traceback out of the CLI.
            raise GenPrivateKeyError(
                'Unable to generate a %d-bit RSA key: %s'
                % (self._key_size, exc)) from exc
        self.pub_key = self.priv_key.public_key()
        return self.get_priv_key_pem(), self.get_pub_key_pem()

    def read_private_key(self, key_pem: Any = None) -> None:
        """ Read the private key from param in PEM format """
        self.priv_key = _load_private_pem(_pem_bytes(key_pem))

    def read_public_key(self, key_pem: Any = None) -> None:
        """ Read the public key from param in PEM format """
        self.pub_key = _load_public_pem(_pem_bytes(key_pem))

    def get_priv_key_pem(self) -> bytes:
        return _private_pem(self.priv_key)

    def get_pub_key_pem(self) -> bytes:
        return _public_pem(self.pub_key)


class KeyECC(KeyBase):
    """ Elliptic Curve Cryptography Factory class (NIST P-256 / ES256) """

    def __init__(self, key_curve: Any = None) -> None:
        self._key_curve = key_curve or ec.SECP256R1()
        super().__init__()

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """ Generate an ECDSA keypair """
        self.priv_key = ec.generate_private_key(self._key_curve)
        self.pub_key = self.priv_key.public_key()
        return self.get_priv_key_pem(), self.get_pub_key_pem()

    def read_private_key(self, key_pem: Any = None) -> None:
        """ Read the private key from param in PEM format """
        self.priv_key = _load_private_pem(_pem_bytes(key_pem))

    def read_public_key(self, key_pem: Any = None) -> None:
        """ Read the public key from param in PEM format """
        self.pub_key = _load_public_pem(_pem_bytes(key_pem))

    def get_priv_key_pem(self) -> bytes:
        return _private_pem(self.priv_key)

    def get_pub_key_pem(self) -> bytes:
        return _public_pem(self.pub_key)


def _load_ed25519_private_key(key_pem: Optional[Union[str, bytes]]) -> Ed25519PrivateKey:
    if key_pem is None:
        raise UnknownKeyType('No Ed25519 private key PEM provided')
    key = _load_private_pem(_pem_bytes(key_pem))
    if not isinstance(key, Ed25519PrivateKey):
        raise UnknownKeyType('PEM is not an Ed25519 private key')
    return key


def _load_ed25519_public_key(key_pem: Optional[Union[str, bytes]]) -> Ed25519PublicKey:
    if key_pem is None:
        raise UnknownKeyType('No Ed25519 public key PEM provided')
    key = _load_public_pem(_pem_bytes(key_pem))
    if not isinstance(key, Ed25519PublicKey):
        raise UnknownKeyType('PEM is not an Ed25519 public key')
    return key


class KeyEd25519(KeyBase):
    """Edwards-curve Ed25519 (EdDSA) key class, backed by ``cryptography``.

    Kept separate from KeyECC: Ed25519 is an EdDSA curve, not an ECDSA NIST
    curve. It maps to the JWS ``EdDSA`` algorithm, and its PEM is PKCS#8
    (Ed25519 has no TraditionalOpenSSL encoding).
    """

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """ Generate an Ed25519 keypair, returning PEM (private, public). """
        self.priv_key = Ed25519PrivateKey.generate()
        self.pub_key = self.priv_key.public_key()
        return self.get_priv_key_pem(), self.get_pub_key_pem()

    def read_private_key(self, key_pem: Optional[Union[str, bytes]] = None) -> None:
        """ Read the private key from param in PEM format """
        self.priv_key = _load_ed25519_private_key(key_pem)

    def read_public_key(self, key_pem: Optional[Union[str, bytes]] = None) -> None:
        """ Read the public key from param in PEM format """
        self.pub_key = _load_ed25519_public_key(key_pem)

    def get_priv_key_pem(self) -> bytes:
        return cast(bytes, self.priv_key.private_bytes(
            _crypto_serialization.Encoding.PEM,
            _crypto_serialization.PrivateFormat.PKCS8,
            _crypto_serialization.NoEncryption()))

    def get_pub_key_pem(self) -> bytes:
        return _public_pem(self.pub_key)


class KeyMLDSA(KeyBase):
    """ML-DSA (FIPS 204) key class for one parameter set, backed by
    ``cryptography``.

    ``KeyMLDSA(KeyType.ML_DSA_65)``. The private PEM is unencrypted PKCS#8 in
    the 32-byte seed form (RFC 9881 §6 RECOMMENDED, and the only private form
    RFC 9964 §4 defines for JOSE); the public PEM is SubjectPublicKeyInfo.
    RFC 9881 §6 also allows the expandedKey and both forms; ``cryptography``
    loads only the seed form, so the other two are refused, with an error
    that says so (they are not parsed here).
    Reading a PEM of another parameter set is refused (UnknownKeyType), as is
    reading a non-ML-DSA PEM: a KeyMLDSA must never carry a key of a different
    alg than the one it was built for.
    """

    def __init__(self, key_type: 'KeyType') -> None:
        if not is_ml_dsa(key_type):
            raise UnknownKeyType('Not an ML-DSA key type: %r' % (key_type,))
        self.key_type = key_type
        self._alg: str = key_type.value
        super().__init__()

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """ Generate an ML-DSA keypair, returning PEM (private, public). """
        try:
            self.priv_key = _mldsa.PRIVATE_KEY_CLASSES[self._alg].generate()
        except UnsupportedAlgorithm as exc:
            # A cryptography built against an OpenSSL without ML-DSA (< 3.5)
            # imports the module but refuses every operation.
            raise GenPrivateKeyError(
                'Unable to generate an %s key: %s' % (self._alg, exc)) from exc
        self.pub_key = self.priv_key.public_key()
        return self.get_priv_key_pem(), self.get_pub_key_pem()

    def read_private_key(self, key_pem: Optional[Union[str, bytes]] = None) -> None:
        """ Read the private key from param in PEM format """
        if key_pem is None:
            raise UnknownKeyType('No %s private key PEM provided' % self._alg)
        key = _load_private_pem(_pem_bytes(key_pem))
        if not isinstance(key, _mldsa.PRIVATE_KEY_CLASSES[self._alg]):
            raise UnknownKeyType('PEM is not an %s private key' % self._alg)
        self.priv_key = key

    def read_public_key(self, key_pem: Optional[Union[str, bytes]] = None) -> None:
        """ Read the public key from param in PEM format """
        if key_pem is None:
            raise UnknownKeyType('No %s public key PEM provided' % self._alg)
        key = _load_public_pem(_pem_bytes(key_pem))
        if not isinstance(key, _mldsa.PUBLIC_KEY_CLASSES[self._alg]):
            raise UnknownKeyType('PEM is not an %s public key' % self._alg)
        self.pub_key = key

    def get_priv_key_pem(self) -> bytes:
        return _pkcs8_pem(self.priv_key)

    def get_pub_key_pem(self) -> bytes:
        return _public_pem(self.pub_key)


def _pkcs8_pem(key: Any) -> bytes:
    """Serialise a private key to an unencrypted PKCS#8 ``PRIVATE KEY`` PEM
    (for ML-DSA, ``cryptography`` emits the seed-only form)."""
    return cast(bytes, key.private_bytes(
        _crypto_serialization.Encoding.PEM,
        _crypto_serialization.PrivateFormat.PKCS8,
        _crypto_serialization.NoEncryption()))


def alg_for_key_type(key_type: 'KeyType') -> str:
    """Return the JWS algorithm the library signs with for a given key type."""
    if key_type is KeyType.RSA:
        return 'RS256'
    if key_type is KeyType.ECC:
        return 'ES256'
    if key_type is KeyType.ED25519:
        return 'EdDSA'
    if is_ml_dsa(key_type):
        return cast(str, key_type.value)      # the RFC 9964 alg name
    raise UnknownKeyType('No signing algorithm for key type: %r' % (key_type,))


def key_to_pem(key: Any) -> Union[str, bytes]:
    """Convert a key object to PEM bytes.

    Handles ``cryptography`` key objects (what keys.py and ob1.badge produce)
    and passes bytes/str through unchanged. Centralised here so the OB1/OB2 JWS
    layer and both OB3 signer/verifier share one implementation instead of
    hand-maintained copies. Raises UnknownKeyType for anything else — since
    4.0.0 that includes live pycryptodome/python-ecdsa objects (dropped as
    dependencies in #167); pass a cryptography key object or PEM bytes/str.
    """
    if isinstance(key, (bytes, str)):
        return key
    if isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        return _private_pem(key)
    if isinstance(key, (rsa.RSAPublicKey, ec.EllipticCurvePublicKey)):
        return _public_pem(key)
    if isinstance(key, Ed25519PrivateKey):
        return key.private_bytes(
            _crypto_serialization.Encoding.PEM,
            _crypto_serialization.PrivateFormat.PKCS8,
            _crypto_serialization.NoEncryption())
    if isinstance(key, Ed25519PublicKey):
        return _public_pem(key)
    if isinstance(key, _mldsa.PRIVATE_KEY_TYPES):
        return _pkcs8_pem(key)
    if isinstance(key, _mldsa.PUBLIC_KEY_TYPES):
        return _public_pem(key)
    raise UnknownKeyType('Unsupported key object type: %r' % type(key))


def public_jwk_from_pem(pubkey_pem: Union[str, bytes]) -> dict[str, Any]:
    """Serialise a public key PEM as a public JWK dict.

    Counterpart of the OB3 signer's private-key-based JWK derivation, for
    when only the public half is at hand — e.g. publishing the badges'
    verification keys in a did:web DID document.
    """
    import json
    from jwt.algorithms import ECAlgorithm, OKPAlgorithm, RSAAlgorithm
    try:
        pub = _load_public_pem(_pem_bytes(pubkey_pem))
        if isinstance(pub, rsa.RSAPublicKey):
            jwk_json = RSAAlgorithm.to_jwk(pub)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            jwk_json = ECAlgorithm.to_jwk(pub)
        elif isinstance(pub, Ed25519PublicKey):
            jwk_json = OKPAlgorithm.to_jwk(pub)
        elif isinstance(pub, _mldsa.PUBLIC_KEY_TYPES):
            # RFC 9964 AKP public JWK; PyJWT has no ML-DSA serialiser.
            return dict(_mldsa.akp_public_jwk(pub))
        else:
            raise PublicKeyReadError(
                'unsupported public key type: %r' % type(pub))
    except PublicKeyReadError:
        raise
    except Exception as exc:
        raise PublicKeyReadError(
            'could not read public key PEM: %s' % exc) from exc
    return cast(dict[str, Any], json.loads(jwk_json))


def ec_curve_from_pem(pem_data: Union[str, bytes]) -> Optional[str]:
    """Return the NIST curve name of an elliptic-curve key PEM, else ``None``.

    The name is ``cryptography``'s (``'secp256r1'`` for P-256, ``'secp384r1'``
    for P-384, …); ``None`` if the PEM is not an EC key (RSA, Ed25519 or
    unreadable). Accepts a public or private PEM. The SD-JWT VC (EUDI) track
    uses this to pick the ES256 vs ES384 signing backend — the ECDSA curve
    fixes the JOSE algorithm.
    """
    data = _pem_bytes(pem_data)
    for load in (_load_public_pem, _load_private_pem):
        try:
            key = load(data)
        except Exception:
            continue
        if isinstance(key, (ec.EllipticCurvePublicKey,
                            ec.EllipticCurvePrivateKey)):
            return key.curve.name
        return None                                   # readable, but not EC
    return None


def detect_key_type(pem_data: Union[str, bytes]) -> 'KeyType':
    """Positive key-type detection via ``cryptography``'s PEM loaders.

    Accepts a public or private PEM and distinguishes Ed25519/RSA/EC by the
    loaded key's concrete type — cryptography's loaders are unambiguous, unlike
    the old python-ecdsa loader which accepted an Ed25519 PEM as an EC key and
    forced the wrong (ES*) algorithm family. An ML-DSA key maps to the KeyType
    of its own parameter set (ML_DSA_44/65/87).
    """
    data = _pem_bytes(pem_data)
    key: Any = None
    for load in (_load_public_pem, _load_private_pem):
        try:
            key = load(data)
            break
        except Exception:
            continue

    if isinstance(key, (Ed25519PrivateKey, Ed25519PublicKey)):
        return KeyType.ED25519
    if isinstance(key, (rsa.RSAPrivateKey, rsa.RSAPublicKey)):
        return KeyType.RSA
    if isinstance(key, (ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey)):
        return KeyType.ECC
    mldsa_alg = _mldsa.mldsa_alg_of(key)
    if mldsa_alg is not None:
        return KeyType(mldsa_alg)
    reason = _unloadable_mldsa_message(data) if key is None else None
    if reason is not None:
        raise UnknownKeyType('Unable to guess Key type: %s' % reason)
    raise UnknownKeyType('Unable to guess Key type')
