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

# OB 3.0 badges in the EUDI **SD-JWT VC** format, delegated to the generic
# openvc-core library (https://pypi.org/project/openvc-core/).
#
# This is an *additive* track: it does not touch the native OB 3.0 VC-JWT or
# Data Integrity issuance (those stay in signer.py / ldp.py). It maps an
# OpenBadgeCredential into an IETF SD-JWT VC — the format the EU Digital Identity
# Wallet / ARF converges on — and back, using openvc-core's SdJwtVcProofSuite for
# the crypto. Selective disclosure lets a holder prove the achievement while
# withholding their identity.
#
# Requires the optional ``[eudi]`` extra (``pip install openbadgeslib[eudi]``),
# which pulls ``openvc-core``. SD-JWT allows only Ed25519 (EdDSA) and the NIST
# curves P-256 (ES256) / P-384 (ES384) — RSA is not in its algorithm set.
#
# ML-DSA (RFC 9964: ML-DSA-44/65/87, JWK kty "AKP") is an EXPERIMENTAL opt-in on
# this track. RFC 9901 §9.1 calls the choice of JWS algorithm "an application-
# specific decision", "including post-quantum algorithms, when they are ready",
# and SD-JWT VC mandates none. The EUDI profile is narrower: HAIP 1.0 §7 says
# implementations "MUST, at a minimum, support" ES256; the EUDI ARF (Annex 2,
# OIA_03) says parties "SHALL only use cryptographic algorithms included in"
# the ECCG Agreed Cryptographic Mechanisms v2.0, whose §5.2 notes say ML-DSA
# "shouldn't be used in a standalone way" but "should be combined with a
# classicaly secure cryptographic mechanism" (preferring ML-DSA-87 or -65).
# Composite JOSE signatures are still an IETF draft, so a badge signed with
# ML-DSA alone cannot follow that note, and an ML-DSA-only issuer does not
# offer the ES256 HAIP requires. Choosing an
# ML-DSA issuer key is the issuer's opt-in; a verifier opts in with
# ``verify_badge_sd_jwt(..., allow_pq=True)``. The same opt-in covers an ML-DSA
# holder key (an AKP ``cnf.jwk`` and its Key Binding JWT), an ML-DSA ``x5c``
# chain (RFC 9881) and an ML-DSA-signed status-list token, all of which need
# openvc-core >=1.39.0, the floor of the extra.
#
# Revocation on this track is the **IETF OAuth Token Status List** (the JOSE
# status format SD-JWT VC uses), not the W3C Bitstring Status List the OB 3.0
# JWT-VC / Data Integrity tracks use — see ``issue_badge_sd_jwt(status=…)``.

import base64
import hashlib
import json
import math
import time

from datetime import datetime, timezone
from typing import Any, Callable, Iterable, Mapping, Optional, Union, cast

from .credential import OpenBadgeCredential
from .._jsonmodel import _parse_iso
from .._jws.utils import base64url_decode, from_json
from ..errors import LibOpenBadgesException, UnknownKeyType
from .._mldsa import MLDSA_ALGS, PRIVATE_KEY_TYPES, public_key_from_akp_jwk
from ..keys import (
    KeyType, detect_key_type, ec_curve_from_pem, is_ml_dsa, public_jwk_from_pem)
from ..util import CLOCK_SKEW_LEEWAY, download_file

# A vct (Verifiable Credential Type) for Open Badges expressed as SD-JWT VC.
OB3_SD_JWT_VCT = "https://purl.imsglobal.org/spec/ob/v3p0#OpenBadgeCredential"

# The OpenID4VCI / DCQL format identifier for an IETF SD-JWT VC credential.
OB3_SD_JWT_FORMAT = "dc+sd-jwt"

# Claims made selectively disclosable by default: the recipient's identity, so a
# holder can present the achievement while withholding who they are.
DEFAULT_DISCLOSABLE = ("credentialSubject",)

# Claims issue_badge_sd_jwt refuses to make selectively disclosable. A holder
# may withhold any disclosure and a withheld one is indistinguishable from a
# decoy (RFC 9901 §9.7), so a disclosable validFrom/validUntil lets the holder
# present an expired or not-yet-valid badge as one with no validity window; the
# achievement and its name are what the badge IS, and the Type Metadata marks
# them mandatory. Only the recipient identity is meant to be withheld.
_NEVER_DISCLOSABLE = ("name", "achievement", "validFrom", "validUntil")

# The largest leeway_s openvc-core accepts for a status-list token (one day).
_MAX_LEEWAY_S = 86400

# The longest validity timestamp worth parsing ("2026-10-16T12:34:56.123456+00:00"
# is 32); anything longer is not one and is not echoed back in an error message.
_MAX_TIMESTAMP_CHARS = 64

# A bound on expires_in_s (about 317 years): enough for any real credential, and
# it keeps the exp a number every verifier can read.
_MAX_EXPIRES_IN_S = 10 ** 10

# JWK members that only ever hold private or symmetric key material: the EC/OKP
# and RSA private exponent "d" and the RSA CRT ones, "oth" among them (RFC 7518
# §6.2.2 and §6.3.2, RFC 8037 §2), the symmetric key "k" (§6.4.1) and the "priv"
# of an RFC 9964 AKP key. A holder key is signed into the credential and travels
# with it, so one of these in it is published by the issuer.
_PRIVATE_JWK_MEMBERS = ("d", "k", "p", "q", "dp", "dq", "qi", "oth", "priv")

# The key types a cnf.jwk may name: the asymmetric ones (RFC 7800 §3.2 wants a
# public key there). "oct" is a shared secret, whether or not it shows its "k".
# "AKP" (RFC 9964) is the EXPERIMENTAL ML-DSA holder key; it is checked apart.
_CLASSICAL_HOLDER_JWK_KTYS = ("EC", "OKP", "RSA")
_HOLDER_JWK_KTYS = _CLASSICAL_HOLDER_JWK_KTYS + ("AKP",)

_INSTALL_HINT = (
    "SD-JWT VC support needs the [eudi] extra: pip install openbadgeslib[eudi]")

# Why a verifier refuses an ML-DSA issuer key unless it asked for one: see the
# module header. Formatted with the key's parameter set.
_PQ_OPT_IN_REQUIRED = (
    "the issuer key is %s (ML-DSA, RFC 9964): post-quantum SD-JWT VC is "
    "EXPERIMENTAL and not EUDI/HAIP-conformant on its own, so it is refused by "
    "default; pass allow_pq=True to opt in")
_PQ_KB_OPT_IN_REQUIRED = (
    "the Key Binding JWT is signed with %s (ML-DSA, RFC 9964): post-quantum "
    "holder binding is EXPERIMENTAL, so it is refused by default; pass "
    "allow_pq=True to opt in")
_PQ_STATUS_OPT_IN_REQUIRED = (
    "the status-list key is %s (ML-DSA, RFC 9964): a post-quantum status-list "
    "token is EXPERIMENTAL, so it is refused by default; pass allow_pq=True to "
    "opt in")


class EudiError(LibOpenBadgesException):
    """Raised on SD-JWT VC issuance/verification problems (the EUDI track)."""


def _require_openvc() -> Any:
    """Import the openvc-core pieces, or raise with an actionable hint."""
    try:
        from openvc.keys import (
            Ed25519SigningKey, P256SigningKey, P384SigningKey)
        from openvc.proof.sd_jwt import SdJwtVcProofSuite
    except ImportError as exc:
        raise EudiError(_INSTALL_HINT) from exc
    return Ed25519SigningKey, P256SigningKey, P384SigningKey, SdJwtVcProofSuite


def _require_openvc_mldsa() -> Any:
    """Import openvc-core's ML-DSA signing key, or raise with a hint.

    Separate from :func:`_require_openvc` so a classical-only install never
    needs it; ``MLDSASigningKey`` (in ``openvc.keys``) is what lets the suite
    sign under an ML-DSA alg."""
    try:
        from openvc.keys import MLDSASigningKey
    except ImportError as exc:
        raise EudiError(
            "%s (an openvc-core with openvc.keys.MLDSASigningKey for ML-DSA)"
            % _INSTALL_HINT) from exc
    return MLDSASigningKey


def _mldsa_signing_key(privkey_pem: Any, kid: str, alg: str) -> Any:
    """An openvc ``MLDSASigningKey`` for an ML-DSA private PEM.

    openvc builds the key from its 32-byte seed (the only private form RFC 9964
    defines), so the seed is read out of the PEM rather than the PEM handed
    over. A PEM that holds no seed (an expanded-key-only encoding) cannot
    produce one and is refused."""
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    MLDSASigningKey = _require_openvc_mldsa()
    data = privkey_pem.encode("ascii") if isinstance(privkey_pem, str) else privkey_pem
    try:
        key = load_pem_private_key(data, password=None)
        if not isinstance(key, PRIVATE_KEY_TYPES):
            raise ValueError("not an ML-DSA private key")
        return MLDSASigningKey.from_seed(key.private_bytes_raw(), kid, alg=alg)
    except Exception as exc:
        raise EudiError(
            "cannot use this %s key for SD-JWT VC (it must be an unencrypted "
            "private key PEM that carries the 32-byte seed): %s" % (alg, exc)) from exc


def _require_openvc_status() -> Any:
    """Import openvc-core's IETF Token Status List pieces, or raise with a hint.

    Needs openvc-core >=1.22, where the status-list codec grew the IETF token
    flavour alongside the W3C Bitstring one.
    """
    try:
        from openvc.status.token_status_list import (
            check_token_status, parse_token_status_ref)
    except ImportError as exc:
        raise EudiError(
            "%s (>=1.22 for IETF Token Status List support)" % _INSTALL_HINT
        ) from exc
    return check_token_status, parse_token_status_ref


def _signing_key(privkey_pem: Any, kid: str) -> Any:
    """Build the openvc SigningKey matching the PEM's key type / curve.

    Ed25519 -> EdDSA; NIST P-256 -> ES256; NIST P-384 -> ES384. The ECDSA
    curve is read from the key itself, since it fixes the JOSE algorithm. An
    ML-DSA key -> its own parameter set (ML-DSA-44/65/87): experimental, see
    the module header.
    """
    Ed25519SigningKey, P256SigningKey, P384SigningKey, _ = _require_openvc()
    try:
        key_type = detect_key_type(privkey_pem)
    except UnknownKeyType as exc:
        # Malformed / empty PEMs raise UnknownKeyType; a supported-but-wrong
        # family (RSA) raises EudiError below. Map both through EudiError so
        # callers of issue_badge_sd_jwt only need to trap one type (#287).
        raise EudiError("unparseable signing key: %s" % exc) from exc
    if key_type is KeyType.ED25519:
        return Ed25519SigningKey.from_pem(privkey_pem, kid=kid)
    if key_type is KeyType.ECC:                       # NIST curve -> ES256/ES384
        curve = ec_curve_from_pem(privkey_pem)
        if curve == "secp256r1":                      # P-256 -> ES256
            return P256SigningKey.from_pem(privkey_pem, kid=kid)
        if curve == "secp384r1":                      # P-384 -> ES384
            return P384SigningKey.from_pem(privkey_pem, kid=kid)
        raise EudiError(
            "SD-JWT VC over ECDSA needs a NIST P-256 (ES256) or P-384 (ES384) "
            "key; got curve %r." % curve)
    if is_ml_dsa(key_type):
        return _mldsa_signing_key(privkey_pem, kid, cast(str, key_type.value))
    raise EudiError(
        "SD-JWT VC allows only Ed25519 (EdDSA), NIST P-256/P-384 (ES256/ES384) "
        "or, experimentally, ML-DSA-44/65/87 keys; got %s." % key_type.value)


def badge_to_sd_jwt_claims(credential: OpenBadgeCredential) -> dict[str, Any]:
    """Map an OpenBadgeCredential to a flat SD-JWT VC claim set.

    The ``achievement`` (the badge itself) is always disclosed; the recipient's
    identity is kept under ``credentialSubject`` — both ``id`` and the hashed
    ``identifier`` entries — so it can be made selectively disclosable
    (``DEFAULT_DISCLOSABLE`` covers the whole ``credentialSubject``).
    ``iss``/``vct``/``iat`` are set by the suite at issuance.

    The credential's W3C ``credentialStatus`` is NOT mapped: this track revokes
    through the **IETF Token Status List**, a different wire format pointing at a
    different list (see :func:`issue_badge_sd_jwt`, which takes that reference as
    ``status=`` and emits it as an always-disclosed ``status`` claim). A
    credential carrying a W3C entry is still rejected at issuance rather than
    silently dropped here.
    """
    vc = credential.to_vc()
    subject = vc.get("credentialSubject", {})
    claims: dict[str, Any] = {
        "iss": credential.issuer.id,
        "name": vc.get("name"),
        "achievement": subject.get("achievement"),
        "validFrom": vc.get("validFrom"),
    }
    # Keep the recipient's identity: credentialSubject.id AND the hashed
    # identifier entries — a badge whose subject travelled via identifier (no id)
    # would otherwise end up with no checkable recipient.
    subject_claims: dict[str, Any] = {}
    recipient = subject.get("id")
    if recipient is not None:
        subject_claims["id"] = recipient
    identifier = subject.get("identifier")
    if identifier:
        subject_claims["identifier"] = identifier
    if subject_claims:
        claims["credentialSubject"] = subject_claims
    if "validUntil" in vc:
        claims["validUntil"] = vc["validUntil"]
    return claims


# ── SD-JWT VC Type Metadata (draft-ietf-oauth-sd-jwt-vc §4) ──────────────────
# A wallet/verifier resolves the Type Metadata a badge's ``vct`` points to and
# validates the badge against it — fail-closed (openvc-core >=1.2 does this).
# These build that document for the OB 3.0 badge claim set plus its
# ``vct#integrity`` SRI pin: the issuer serves ``type_metadata_document_bytes``
# at the ``vct`` URL and pins it via ``issue_badge_sd_jwt(vct_integrity=…)``.
# Pure-Python — no ``[eudi]`` extra needed to build or hash the document.


def badge_type_metadata(vct: str = OB3_SD_JWT_VCT, *, name: str = "Open Badge 3.0",
                        description: Optional[str] = None) -> dict[str, Any]:
    """Build the SD-JWT VC Type Metadata document for the OB 3.0 badge type.

    Its ``claims`` describe the payload :func:`badge_to_sd_jwt_claims` emits:
    ``name`` / ``achievement`` / ``validFrom`` are always disclosed (``mandatory``),
    the recipient ``credentialSubject`` and ``validUntil`` are optional (``sd:
    allowed``). The document is deliberately left as published: :func:`issue_badge_sd_jwt`
    never makes ``validUntil`` disclosable even though the document permits it
    (nothing that reads Type Metadata enforces ``sd``), because a byte change here
    would break the ``vct#integrity`` pin of every badge already issued against
    the old bytes. ``vct`` is the type identifier a wallet resolves this from — it
    must equal the issued badge's ``vct`` (openvc-core enforces that identity
    check). Serve :func:`type_metadata_document_bytes` of this document at *vct*
    and pin it with :func:`type_metadata_integrity`.
    """
    document: dict[str, Any] = {
        "vct": vct,
        "name": name,
        "claims": [
            {"path": ["name"], "mandatory": True},
            {"path": ["achievement"], "mandatory": True},
            {"path": ["achievement", "name"], "mandatory": True},
            {"path": ["validFrom"], "mandatory": True},
            {"path": ["credentialSubject"], "sd": "allowed"},
            {"path": ["validUntil"], "sd": "allowed"},
        ],
    }
    if description is not None:
        document["description"] = description
    return document


def type_metadata_document_bytes(document: Mapping[str, Any]) -> bytes:
    """The exact UTF-8 bytes to serve for a Type Metadata *document*.

    SRI integrity is checked over the literal transferred bytes (the spec does
    no canonicalization), so the issuer MUST serve these bytes verbatim — the
    same ones :func:`type_metadata_integrity` hashes. Serialized deterministically
    (sorted keys, compact, ASCII) so the served document and its integrity pin
    cannot drift apart, and the bytes are ASCII like the other published
    artifacts.
    """
    return json.dumps(dict(document), sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True).encode("ascii")


def type_metadata_integrity(document: Mapping[str, Any]) -> str:
    """The ``vct#integrity`` value (W3C SRI, SHA-256) for a Type Metadata
    *document*, hashed over :func:`type_metadata_document_bytes`. Pass it to
    :func:`issue_badge_sd_jwt` (``vct_integrity=``) and serve those same bytes at
    the ``vct`` URL."""
    digest = hashlib.sha256(type_metadata_document_bytes(document)).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def _status_claim(status: Mapping[str, Any]) -> dict[str, Any]:
    """Normalize and validate an IETF Token Status List reference.

    Accepts either the wrapper ``openvc.status.issue.build_token_status_reference``
    returns (``{"status": {"status_list": {"uri": …, "idx": …}}}``) or the inner
    ``{"status_list": …}`` object, and returns the wrapper form. The reference is
    parsed by openvc-core's ``parse_token_status_ref``, so a malformed one
    (missing ``uri``/``idx``, a negative or non-integer index) is rejected **here**
    rather than producing a badge whose status can never be read.
    """
    if not isinstance(status, Mapping):
        raise EudiError(
            "status must be the mapping build_token_status_reference() returns, "
            "got %s" % type(status).__name__)
    inner = status["status"] if "status" in status else status
    if not isinstance(inner, Mapping):
        raise EudiError(
            "status.status must be a mapping, got %s" % type(inner).__name__)
    claim: dict[str, Any] = dict(inner)
    _, parse_token_status_ref = _require_openvc_status()
    try:
        ref = parse_token_status_ref({"status": claim})
    except Exception as exc:
        raise EudiError("invalid status reference: %s" % exc) from exc
    if ref is None:
        raise EudiError(
            "status carries no status_list reference; build it with "
            "openvc.status.issue.build_token_status_reference(uri=…, index=…)")
    return claim


# ── OpenID4VCI credential configuration (Credential Issuer Metadata) ─────────
# An OpenID4VCI issuer advertises what it can issue in
# ``credential_configurations_supported``, and a wallet picks one by
# ``credential_configuration_id``. The *content* of the Open Badge entry is Open
# Badges knowledge — the vct, the claim set, which claims are disclosable — so it
# is built here, from the same constants issuance uses, instead of hand-written
# once per deployment. The *document* that embeds it
# (``/.well-known/openid-credential-issuer``: credential_issuer, endpoints,
# authorization servers, per-tenant display) is deployment policy and stays the
# application's; so are the Credential Offer, the Credential Response and the
# nonce store. Pure-Python — no ``[eudi]`` extra needed.

# Human labels for the badge claim paths, so a wallet has something to show.
_CLAIM_DISPLAY_NAMES: dict[tuple[str, ...], str] = {
    ("name",): "Credential name",
    ("achievement",): "Achievement",
    ("achievement", "name"): "Achievement name",
    ("validFrom",): "Valid from",
    ("validUntil",): "Valid until",
    ("credentialSubject",): "Recipient",
}

# The only two constraints OpenID4VCI 1.0 Appendix D.2 defines inside
# ``key_attestations_required``. The *values* are deliberately extensible there
# ("ecosystems may define their own values"), so only the shape is checked here,
# never the level strings themselves.
_KEY_ATTESTATION_CONSTRAINTS = ("key_storage", "user_authentication")


def _key_attestations_required(value: Mapping[str, Any]) -> dict[str, Any]:
    """Validate and copy a ``key_attestations_required`` object.

    Empty is legal and meaningful — OpenID4VCI 1.0 §12.2.4: with both
    ``key_storage`` and ``user_authentication`` absent the object indicates "a key
    attestation is needed without additional constraints". What is rejected is the
    shape a wallet cannot act on: an unknown key, an empty array where the spec
    says non-empty, or a bare string where an array belongs — that last one is
    silent otherwise, since ``list("iso_18045_moderate")`` is a list of letters.
    """
    if not isinstance(value, Mapping):
        raise EudiError(
            "key_attestations_required must be a mapping (use {} for 'required, "
            "no additional constraints'), got %s" % type(value).__name__)
    unknown = sorted(k for k in value if k not in _KEY_ATTESTATION_CONSTRAINTS)
    if unknown:
        raise EudiError(
            "unknown key_attestations_required key(s) %s; OpenID4VCI 1.0 D.2 "
            "defines only %s" % (", ".join(unknown),
                                 ", ".join(_KEY_ATTESTATION_CONSTRAINTS)))
    required: dict[str, Any] = {}
    for name in _KEY_ATTESTATION_CONSTRAINTS:
        if name not in value:
            continue
        levels = value[name]
        if isinstance(levels, (str, bytes)) or not isinstance(levels, (list, tuple)):
            raise EudiError(
                "key_attestations_required.%s must be a list of attack potential "
                "resistance values, got %s" % (name, type(levels).__name__))
        if not levels:
            raise EudiError(
                "key_attestations_required.%s must be a non-empty array; omit the "
                "key entirely to leave it unconstrained" % name)
        for level in levels:
            if not isinstance(level, str):
                raise EudiError(
                    "key_attestations_required.%s values must be strings, got %s"
                    % (name, type(level).__name__))
        required[name] = list(levels)
    return required


def badge_credential_configuration(
    *,
    vct: str = OB3_SD_JWT_VCT,
    signing_alg_values: Iterable[str] = ("ES256",),
    proof_signing_alg_values: Optional[Iterable[str]] = None,
    key_attestations_required: Optional[Mapping[str, Any]] = None,
    cryptographic_binding_methods: Iterable[str] = ("jwk",),
    display: Optional[Iterable[Mapping[str, Any]]] = None,
    scope: Optional[str] = None,
    locale: str = "en",
) -> dict[str, Any]:
    """Build the ``credential_configurations_supported`` **entry** for an Open
    Badge issued as SD-JWT VC (OpenID4VCI 1.0, Appendix A.3 — ``dc+sd-jwt``).

    Returns one configuration object: ``format``, ``vct``,
    ``credential_signing_alg_values_supported``,
    ``cryptographic_binding_methods_supported``, ``proof_types_supported``
    (``jwt``, whose ``proof_signing_alg_values_supported`` defaults to
    *signing_alg_values*), ``claims`` and ``display``, plus ``scope`` and the
    proof type's ``key_attestations_required`` when given.
    Put it in your metadata document under the ``credential_configuration_id`` you
    want wallets to request::

        {"credential_configurations_supported": {
            "openbadge_sd_jwt_vc": badge_credential_configuration()}}

    The two facts this exists to keep straight are the ones a hand-written copy
    gets wrong: the ``vct`` is the one :func:`issue_badge_sd_jwt` actually stamps,
    and the ``claims`` are exactly what :func:`badge_to_sd_jwt_claims` emits —
    both derived here from :func:`badge_type_metadata`, so the Type Metadata
    document an issuer serves and the configuration it advertises cannot drift
    apart. ``mandatory`` mirrors that document: the achievement is always
    disclosed, the recipient (``credentialSubject``) is the selectively
    disclosable one (``DEFAULT_DISCLOSABLE``).

    *display* defaults to a generic English label; an issuer with a badge in hand
    passes its own name, logo and locales. *signing_alg_values* defaults to
    ``ES256``, the algorithm HAIP pins for EUDI wallets.

    An issuer that signs with an ML-DSA key (the experimental opt-in, see the
    module header) advertises that key's parameter set — e.g.
    ``signing_alg_values=("ML-DSA-65",)`` — since one ML-DSA key signs under
    exactly one alg. These are registered JWS algorithm names, which is what
    OpenID4VCI's ``credential_signing_alg_values_supported`` asks for, but such
    an entry alone does not offer ES256, which HAIP 1.0 §7 says implementations
    "MUST, at a minimum, support". Holder key proofs
    stay classical whatever the issuer signs with: when
    *proof_signing_alg_values* is not given it defaults to the non-ML-DSA
    entries of *signing_alg_values*, or ``ES256`` when ML-DSA entries were all
    there was (with no ML-DSA entry it is *signing_alg_values* as given), and an
    ML-DSA alg passed in it raises :class:`EudiError` — the credential
    endpoint of this library verifies wallet key proofs against the classical
    algorithms only.

    *key_attestations_required* is omitted by default, and that default is
    normative rather than conservative: OpenID4VCI 1.0 §12.2.4 says the parameter
    "MUST NOT be present in the metadata" unless the issuer requires a key
    attestation, and an **empty** object is not a neutral placeholder — it is the
    positive claim "a key attestation is needed without additional constraints".
    Emitting it unasked would have every badge issuer demand a hardware-backed
    attestation from every holder and lock out software wallets. An issuer that
    does require one passes ``{}``, or ``{"key_storage": [...],
    "user_authentication": [...]}`` with the Appendix D.2 resistance values it
    accepts; the shape is validated (:class:`EudiError`), the values are not —
    D.2 lets each ecosystem define its own.

    Two things this deliberately does NOT do. It does not build the enclosing
    ``/.well-known/openid-credential-issuer`` document — ``credential_issuer``,
    the endpoints, the authorization servers and per-tenant display are
    deployment policy, and a multi-tenant issuer has one document per tenant. And
    it does not declare the revocation ``status`` claim
    (:func:`issue_badge_sd_jwt`'s ``status=``): it is machine-read, never
    displayed, and declaring it would also change the Type Metadata document's
    bytes and therefore every already-published ``vct#integrity`` pin.

    Note on layout: OpenID4VCI 1.0 Final carries ``claims`` and ``display`` at
    the top level of the configuration, which is what this emits. The EU
    reference issuer has moved them under a ``credential_metadata`` object; if
    you must match that deployment, nest them yourself — it is a pure dict.
    """
    algs = list(signing_alg_values)
    if proof_signing_alg_values is not None:
        proof_algs = list(proof_signing_alg_values)
        pq_proofs = sorted(a for a in proof_algs if _is_mldsa_alg(a))
        if pq_proofs:
            raise EudiError(
                "proof_signing_alg_values names %s, but wallet key proofs are "
                "verified against classical algorithms only (ES256, ES384, "
                "EdDSA): an ML-DSA key proof would never be accepted"
                % ", ".join(pq_proofs))
    else:
        # The holder's key is not the issuer's: an ML-DSA issuer key says nothing
        # about what a wallet can prove possession with, so it is not copied.
        # Without an ML-DSA entry this is the earlier behaviour unchanged (the
        # signing algs as given, an empty list included); ES256 fills in only
        # when dropping the ML-DSA entries left nothing to advertise.
        classical = [a for a in algs if not _is_mldsa_alg(a)]
        if len(classical) == len(algs):
            proof_algs = algs
        else:
            # Filtering is new (ML-DSA) behaviour, so it may be strict: what it
            # copies to the holder's side has to be an alg name it could judge.
            odd = sorted({type(a).__name__ for a in classical if not isinstance(a, str)})
            if odd:
                raise EudiError(
                    "signing_alg_values entries must be JOSE alg names (strings), "
                    "got %s" % ", ".join(odd))
            proof_algs = classical or ["ES256"]
    proof_jwt: dict[str, Any] = {"proof_signing_alg_values_supported": proof_algs}
    if key_attestations_required is not None:
        proof_jwt["key_attestations_required"] = _key_attestations_required(
            key_attestations_required)
    claims: list[dict[str, Any]] = []
    for claim in badge_type_metadata(vct)["claims"]:
        path = list(claim["path"])
        entry: dict[str, Any] = {
            "path": path,
            "mandatory": bool(claim.get("mandatory", False)),
        }
        label = _CLAIM_DISPLAY_NAMES.get(tuple(path))
        if label is not None:
            entry["display"] = [{"name": label, "locale": locale}]
        claims.append(entry)
    configuration: dict[str, Any] = {
        "format": OB3_SD_JWT_FORMAT,
        "vct": vct,
        "credential_signing_alg_values_supported": algs,
        "cryptographic_binding_methods_supported": list(cryptographic_binding_methods),
        "proof_types_supported": {"jwt": proof_jwt},
        "claims": claims,
        "display": ([dict(d) for d in display] if display is not None
                    else [{"name": "Open Badge 3.0", "locale": locale}]),
    }
    if scope is not None:
        configuration["scope"] = scope
    return configuration


def _is_mldsa_alg(value: Any) -> bool:
    """True for an ML-DSA JOSE alg name. Anything that is not a string is not
    one — and is passed through as before rather than hashed into a TypeError,
    since these lists were never type-checked element by element."""
    return isinstance(value, str) and value in MLDSA_ALGS


def _timestamp(value: Any, name: str) -> datetime:
    """Parse a badge's validity timestamp (ISO 8601 with a UTC offset, as
    ``datetime.fromisoformat`` reads it: stricter before Python 3.11), raising
    ValueError with a short message whatever the value: it came from the
    token and is never echoed back whole."""
    if not isinstance(value, str):
        raise ValueError("%s must be an ISO 8601 string, got a %s"
                         % (name, type(value).__name__))
    if len(value) > _MAX_TIMESTAMP_CHARS:
        raise ValueError("%s is not an ISO 8601 timestamp (%d characters)"
                         % (name, len(value)))
    return _parse_iso(value, name)


def _expiry(claims: Mapping[str, Any], expires_in_s: Optional[float]) -> Optional[int]:
    """The issuer JWT ``exp`` for a badge: its ``validUntil`` and/or now plus
    *expires_in_s*, whichever is earlier; None when it has neither."""
    candidates: list[int] = []
    if "validUntil" in claims:
        try:
            candidates.append(int(_timestamp(claims["validUntil"], "validUntil").timestamp()))
        except (ValueError, OverflowError) as exc:
            raise EudiError("cannot derive the expiry of this badge: %s" % exc) from exc
    if expires_in_s is not None:
        if (isinstance(expires_in_s, bool) or not isinstance(expires_in_s, (int, float))
                or (isinstance(expires_in_s, float) and not math.isfinite(expires_in_s))
                or abs(expires_in_s) > _MAX_EXPIRES_IN_S):
            raise EudiError(
                "expires_in_s must be a number of seconds within %d of now, got %r"
                % (_MAX_EXPIRES_IN_S, expires_in_s))
        candidates.append(int(time.time() + expires_in_s))
    return min(candidates) if candidates else None


def _not_before(claims: Mapping[str, Any]) -> Optional[int]:
    """The issuer JWT ``nbf`` for a badge whose ``validFrom`` is still ahead:
    the claim every SD-JWT VC verifier enforces, so a verifier that does not
    know ``validFrom`` refuses it too. None for a badge valid from now or
    earlier — setting it there would only turn a verifier's clock skew into a
    refusal of a freshly issued badge."""
    if "validFrom" not in claims:
        return None
    try:
        starts = _timestamp(claims["validFrom"], "validFrom")
    except ValueError as exc:
        raise EudiError("cannot derive the start of this badge: %s" % exc) from exc
    if starts <= datetime.now(timezone.utc):
        return None
    try:
        return int(starts.timestamp())
    except OverflowError as exc:
        raise EudiError("cannot derive the start of this badge: %s" % exc) from exc


def _private_jwk_members(jwk: Any) -> list[str]:
    """The names of the private-key members *jwk* carries, sorted; none for a
    public JWK (and for anything that is not a mapping, which is not a JWK).

    Names only: the values are key material and never belong in a message."""
    if not isinstance(jwk, Mapping):
        return []
    return sorted(name for name in _PRIVATE_JWK_MEMBERS if name in jwk)


def _public_holder_jwk(holder_jwk: Any) -> dict[str, Any]:
    """*holder_jwk* as the ``cnf.jwk`` of a credential, or :class:`EudiError`.

    Whatever goes into ``cnf`` is signed and handed to everyone the credential
    is shown to, so it has to be a public key (RFC 7800 §3.2). A key that is
    not one is REFUSED, not reduced to its public half: stripping would bind,
    and publish, a key the caller did not mean to hand over, and would hide
    from both sides that a private key was sent to the issuer.

    A denylist of private members rather than an allowlist of public ones: a
    public JWK legitimately carries ``kid``, ``use``, ``alg``, ``key_ops`` or
    ``x5c`` (RFC 7517 §4), and they are bound as given. Returns a copy.
    """
    if not isinstance(holder_jwk, Mapping):
        raise EudiError(
            "holder_jwk must be a JWK object (a mapping), not %s"
            % type(holder_jwk).__name__)
    leaked = _private_jwk_members(holder_jwk)
    if leaked:
        raise EudiError(
            "holder_jwk carries private members %s; cnf.jwk must be a public "
            "key, and it is signed into the credential. Refusing rather than "
            "stripping them: pass the holder's public JWK." % leaked)
    kty = holder_jwk.get("kty")
    if not isinstance(kty, str) or kty not in _HOLDER_JWK_KTYS:
        raise EudiError(
            "holder_jwk has an unsupported kty; cnf.jwk must be an asymmetric "
            "public key (kty %s)" % ", ".join(_HOLDER_JWK_KTYS))
    if kty == "AKP":
        # EXPERIMENTAL ML-DSA holder key. RFC 9964 makes "alg" a REQUIRED part
        # of the key and fixes the length of "pub" per parameter set; a key
        # that does not load is refused here, not bound into a credential that
        # no Key Binding JWT could then be verified against.
        try:
            public_key_from_akp_jwk(holder_jwk)
        except Exception as exc:
            raise EudiError(
                "holder_jwk is not a valid RFC 9964 AKP public key: %s" % exc) from exc
    elif "pub" in holder_jwk:
        # "pub" is the AKP (RFC 9964 §4) public key member, never one of an EC,
        # OKP or RSA key. A classical cnf.jwk carrying it could be read as an
        # ML-DSA key by a verifier that keys off the proof's alg, not the kty
        # ("priv" is already refused above as a private member).
        raise EudiError(
            "holder_jwk of kty %s carries the AKP member 'pub'; a holder JWK "
            "must contain only members of its own key type" % kty)
    return dict(holder_jwk)


def issue_badge_sd_jwt(
    credential: OpenBadgeCredential,
    *,
    privkey_pem: Any,
    kid: Optional[str] = None,
    disclosable: Iterable[str] = DEFAULT_DISCLOSABLE,
    holder_jwk: Optional[Mapping[str, Any]] = None,
    expires_in_s: Optional[int] = None,
    vct: str = OB3_SD_JWT_VCT,
    vct_integrity: Optional[str] = None,
    x5c: Optional[Iterable[str]] = None,
    status: Optional[Mapping[str, Any]] = None,
) -> str:
    """Issue *credential* as an SD-JWT VC.

    Returns the compact SD-JWT (``<issuer-jwt>~<disclosure>~…``). Only claims in
    *disclosable* that are actually present are made selectively disclosable, and
    ``name``, ``achievement``, ``validFrom`` and ``validUntil`` are not eligible:
    naming one raises :class:`EudiError`, because a holder could withhold it
    undetected (an expired badge would present as one with no expiry). Pass
    *holder_jwk* to bind the credential to a holder key (``cnf``) for a later
    Key-Binding presentation. Ed25519, P-256 or P-384 keys — or, as an
    EXPERIMENTAL opt-in, an ML-DSA-44/65/87 key (RFC 9964).

    POST-QUANTUM: an ML-DSA *privkey_pem* signs the issuer JWT under that key's
    parameter set (``alg: ML-DSA-65`` …); passing one is the issuer's opt-in.
    Such a badge verifies only for a verifier that opts in too
    (``verify_badge_sd_jwt(..., allow_pq=True)``), and it is outside the
    EUDI/HAIP profile (see the module header for what those documents say).
    *x5c* may then carry an ML-DSA chain (RFC 9881), which a verifier accepts
    only with ``allow_pq=True`` as well. *holder_jwk* may be an ML-DSA key too
    (an RFC 9964 ``AKP`` public JWK, with its REQUIRED ``alg``), whatever the
    issuer key is; a presentation made with it likewise verifies only under
    ``allow_pq=True``. *status* is allowed, and the status-list token it
    points at may be signed with either kind of key (see
    :func:`status_list_token_resolver`).

    HOLDER KEY: *holder_jwk* is signed into the credential as ``cnf.jwk`` exactly
    as given and travels with it, so it must be the holder's **public** JWK
    (RFC 7800 §3.2): a JWK object of ``kty`` ``EC``, ``OKP`` or ``RSA``. One
    that carries a private member (``d``, ``k``, ``p``, ``q``, ``dp``, ``dq``,
    ``qi``, ``oth``, ``priv``), a symmetric ``oct`` key, or anything that is not
    a JWK object raises :class:`EudiError` and nothing is issued. The private
    members are refused, never stripped — strip them yourself if the public
    half is what you mean to bind. Public members such as ``kid``, ``use``,
    ``alg``, ``key_ops`` and ``x5c`` are kept.

    EXPIRY: the credential's ``validUntil`` is also written as the issuer JWT's
    ``exp``, the claim every SD-JWT VC verifier enforces (a flat IETF payload's
    ``validUntil`` is not read as a bound by the delegate). *expires_in_s* sets an
    earlier expiry still; when both are present the earlier one wins, so neither
    can lengthen the other. A credential whose ``validUntil`` is already past is
    issued as it stands and fails verification as expired. A ``validFrom`` still
    ahead is written as ``nbf`` for the same reason (not when it is now or past:
    that would only turn a verifier's clock skew into a refusal).

    Pass *vct_integrity* (from :func:`type_metadata_integrity`) to embed a
    ``vct#integrity`` claim that pins the Type Metadata served at *vct*, so a
    wallet resolving it fails closed on any tampering — always disclosed,
    alongside ``vct``.

    Pass *x5c* — an X.509 certificate chain (base64 DER, leaf first) — to anchor
    the issuer in the issuer JWT header, so a verifier validates the badge in one
    call via ``verify_badge_sd_jwt(token, x5c_trust_anchors=[…])`` (eIDAS / EU
    Trusted List trust). The leaf's key must be *privkey_pem* and the issuer id
    must be in the leaf SAN, or verification fails closed. Needs openvc-core
    >=1.18. This closes the loop with the verify-side x5c support (#178).

    REVOCATION: pass *status* — the reference
    ``openvc.status.issue.build_token_status_reference(uri=…, index=…)`` builds —
    to make the badge revocable through an **IETF Token Status List** (the JOSE
    status format of the SD-JWT VC track). It is emitted as a ``status`` claim
    that is **always disclosed**, never selectively disclosable: a holder able to
    withhold the pointer could present a revoked badge as an unrevokable one,
    which is worse than no status at all. Publish the list as a status-list token
    (``openvc.status.issue.build_status_list_token``) at that ``uri`` and flip the
    badge's bit to revoke it; the verifier side is
    ``verify_badge_sd_jwt(..., resolve_status_list_token=…)``.

    Two status formats, two lists — the boundary an issuer must know before
    allocating indices: the W3C **Bitstring** Status List (the JWT-VC / Data
    Integrity tracks) and the IETF **Token** Status List (this one) differ in bit
    order and compression, so a badge issued on both tracks needs *two* status
    entries pointing at *two* lists, not one list read two ways. Accordingly a
    credential carrying a W3C ``credentialStatus`` is still refused here (#226's
    reasoning does not expire): its Bitstring entry cannot be honoured by an
    SD-JWT verifier, and silently dropping it would issue a badge the issuer
    believes is revocable. Issue the wallet copy from a credential without one
    (``dataclasses.replace(cred, credential_status=[])``) and give it its own
    index in the status-list token.
    """
    if credential.credential_status:
        raise EudiError(
            "this credential carries a W3C credentialStatus (Bitstring Status "
            "List), which an SD-JWT VC verifier cannot honour: the SD-JWT VC "
            "track revokes through the IETF Token Status List, a different wire "
            "format pointing at a different list. Refusing to silently drop it — "
            "issue this copy from a credential without credentialStatus and pass "
            "status=build_token_status_reference(uri=…, index=…) with its own "
            "index in the status-list token.")
    if isinstance(disclosable, (str, bytes)):
        raise EudiError(
            "disclosable must be an iterable of claim names, not a single "
            "string (it would be read one character at a time)")
    requested = list(disclosable)
    refused = [name for name in requested if name in _NEVER_DISCLOSABLE]
    if refused:
        raise EudiError(
            "%s cannot be selectively disclosable: a holder could withhold %s "
            "undetected, so a verifier could not tell a badge without %s from "
            "one that hides it. Only the recipient (credentialSubject) is "
            "meant to be withheld."
            % (", ".join(refused), "it" if len(refused) == 1 else "them",
               "it" if len(refused) == 1 else "them"))
    cnf_jwk = _public_holder_jwk(holder_jwk) if holder_jwk is not None else None
    status_claim = _status_claim(status) if status is not None else None
    _, _, _, SdJwtVcProofSuite = _require_openvc()
    signing_key = _signing_key(privkey_pem, kid or ("%s#key-1" % credential.issuer.id))
    post_quantum = signing_key.alg in MLDSA_ALGS
    claims = badge_to_sd_jwt_claims(credential)
    if vct_integrity is not None:
        claims["vct#integrity"] = vct_integrity
    if status_claim is not None:
        claims["status"] = status_claim
    expiry = _expiry(claims, expires_in_s)
    if expiry is not None:
        claims["exp"] = expiry
    not_before = _not_before(claims)
    if not_before is not None:
        claims["nbf"] = not_before
    # "status" is never made selectively disclosable, whatever the caller passed
    # in *disclosable* — see the docstring.
    present = [name for name in requested if name in claims and name != "status"]
    # allow_pq only for an ML-DSA key — choosing one is the issuer's explicit
    # opt-in. A classical key keeps the default suite, whose allow-list has no
    # ML-DSA in it at all.
    suite = SdJwtVcProofSuite(allow_pq=True) if post_quantum else SdJwtVcProofSuite()
    try:
        return cast(str, suite.issue(
            claims, signing_key=signing_key, disclosable=present, vct=vct,
            holder_jwk=cnf_jwk, x5c=x5c))
    except EudiError:
        raise
    except Exception as exc:
        raise EudiError("could not issue SD-JWT VC badge: %s" % exc) from exc


def status_list_token_resolver(
    *,
    pubkey_pem: Union[str, bytes],
    download: Optional[Callable[[str], bytes]] = None,
    leeway_s: int = 60,
    allow_pq: bool = False,
) -> Callable[[str], dict[str, Any]]:
    """Build the ``resolve_status_list_token`` callable :func:`verify_badge_sd_jwt`
    takes: fetch the status-list token at a URI and **verify** it with
    *pubkey_pem* before its bits are read.

    The verification is openvc-core's ``verify_status_list_token`` — algorithm
    allow-list, ``typ: statuslist+jwt``, signature, ``exp`` — plus the IETF
    anti-swap check that the token's ``sub`` equals the URI it was fetched from,
    which this passes for you: without it a status list served at one URL could
    be replayed at another to un-revoke a badge. *download* defaults to
    :func:`openbadgeslib.util.download_file` (HTTPS-only, SSRF-guarded,
    size-capped) and is injectable for testing or for a private deployment.

    A resolver is deliberately caller-supplied rather than implicit: the key that
    signs the status list is a trust decision (typically the badge issuer's own
    key, as ``openbadges-publish`` does for the Bitstring track). Writing your
    own is fine — it must return the verified token's claims dict.

    *pubkey_pem* is a classical key (Ed25519, P-256, P-384) or, as an
    EXPERIMENTAL opt-in, an ML-DSA-44/65/87 one (RFC 9964). An ML-DSA key
    raises :class:`EudiError` here unless *allow_pq* is ``True`` (exactly
    ``True`` or ``False``; anything else raises). With a classical key the flag
    widens nothing: an ML-DSA-signed token is still refused. The token is built
    with openvc-core's ``build_status_list_token(..., allow_pq=True)``.
    """
    if type(allow_pq) is not bool:
        raise EudiError("allow_pq must be True or False, got %s"
                        % type(allow_pq).__name__)
    pq_alg = _pinned_mldsa_alg(pubkey_pem)
    if pq_alg is not None and not allow_pq:
        raise EudiError(_PQ_STATUS_OPT_IN_REQUIRED % pq_alg)
    # The delegate validates this too (a whole number of seconds, 0 to 86400,
    # from openvc-core 1.35.0; older releases clamped or took any number, so an
    # infinite leeway made an expired list verify). Fail when the resolver is
    # built, not on the first status check of some later badge.
    if (isinstance(leeway_s, bool) or not isinstance(leeway_s, int)
            or not 0 <= leeway_s <= _MAX_LEEWAY_S):
        raise EudiError("leeway_s must be a whole number of seconds from 0 to %d, "
                        "got %r" % (_MAX_LEEWAY_S, leeway_s))
    fetch = download if download is not None else download_file

    def resolve(uri: str) -> dict[str, Any]:
        try:
            from openvc.status.issue import verify_status_list_token
        except ImportError as exc:
            raise EudiError(_INSTALL_HINT) from exc
        raw = fetch(uri)
        token = (raw.decode("ascii").strip() if isinstance(raw, bytes)
                 else str(raw).strip())
        # The widened allow-list only for an ML-DSA pinned key, and then only
        # for that key's own parameter set (checked before any crypto).
        widen: dict[str, Any] = {}
        if pq_alg is not None:
            _require_status_token_alg(token, pq_alg)
            widen["allow_pq"] = True
        claims: dict[str, Any] = verify_status_list_token(
            token, public_key_jwk=public_jwk_from_pem(pubkey_pem),
            expected_uri=uri, leeway_s=leeway_s, **widen)
        return claims

    return resolve


def _require_status_token_alg(token: str, alg: str) -> None:
    """Refuse, before any crypto, a status-list token whose ``alg`` is not
    *alg* — the pinned ML-DSA key's own parameter set (RFC 9964)."""
    try:
        header = from_json(base64url_decode(token.split(".", 1)[0]))
    except (ValueError, TypeError) as exc:
        raise EudiError("could not parse the status-list token header: %s" % exc) from exc
    found = header.get("alg") if isinstance(header, dict) else None
    if found != alg:
        shown = found if isinstance(found, str) and len(found) <= 32 else "(not a JOSE alg)"
        raise EudiError(
            "the status-list token is signed with alg %s but the pinned key is %s"
            % (shown, alg))


def _check_sd_jwt_status(claims: Mapping[str, Any], *, require_status: bool,
                         resolve_status_list_token: Any) -> Any:
    """Check the IETF ``status`` reference on a verified badge's claims.

    Mirrors what openvc-core's ``verify_credential`` does for the x5c path, for
    the pinned-key path (whose suite-level verify has no status stage): resolve
    the status-list token and raise :class:`EudiError` if this badge's bit says
    revoked or suspended. Returns openvc-core's ``TokenStatusResult`` (or None
    when the badge declares no status).

    Fail-closed: a declared status with no resolver raises when *require_status*
    is set, and any resolve/decode failure raises whenever a resolver is given —
    an unreadable list is never read as "not revoked".
    """
    check_token_status, parse_token_status_ref = _require_openvc_status()
    try:
        ref = parse_token_status_ref(dict(claims))
    except Exception as exc:                          # malformed reference
        raise EudiError("badge carries a malformed status reference: %s" % exc) from exc
    if ref is None:
        # A `status` claim of an unrecognised shape is not "no status": treat it
        # like the delegate does and fail closed when status is required.
        if require_status and claims.get("status") is not None:
            raise EudiError(
                "badge declares a status of an unrecognised shape and it cannot "
                "be checked (pass require_status=False to skip)")
        if require_status and claims.get("credentialStatus") is not None:
            raise EudiError(
                "badge declares a W3C credentialStatus, which this track does "
                "not check: SD-JWT VC status is the IETF Token Status List "
                "(pass require_status=False to skip)")
        return None
    if resolve_status_list_token is None:
        if require_status:
            raise EudiError(
                "badge declares a revocation status (%s) but no "
                "resolve_status_list_token was supplied to check it" % ref.uri)
        return None
    try:
        result = check_token_status(
            dict(claims), resolve_status_list_token=resolve_status_list_token)
    except EudiError:
        raise
    except Exception as exc:
        raise EudiError(
            "could not check the badge's revocation status at %s: %s"
            % (ref.uri, exc)) from exc
    if result is not None and result.revoked:
        raise EudiError("badge is revoked (status list %s, index %d)"
                        % (result.ref.uri, result.ref.index))
    if result is not None and result.suspended:
        raise EudiError("badge is suspended (status list %s, index %d)"
                        % (result.ref.uri, result.ref.index))
    return result


def _check_validity_window(claims: Mapping[str, Any]) -> None:
    """Enforce the badge's own ``validFrom`` / ``validUntil`` on verified claims.

    The delegate reads them as a validity window only for a W3C VCDM payload
    (one with a VCDM ``@context``); this track's payload is a flat IETF SD-JWT
    VC, so on its own a badge past its ``validUntil`` verifies as long as its
    ``exp`` (which :func:`issue_badge_sd_jwt` derives from it) is absent or
    unexpired. Third-party badges, and badges issued before ``exp`` was
    derived, rely on this. Same window and the same leeway as the other OB 3.0
    verifiers (``CLOCK_SKEW_LEEWAY``); a value that is present but not a
    timestamp with an offset fails closed.
    """
    now = datetime.now(timezone.utc)
    for name in ("validFrom", "validUntil"):
        if name not in claims:
            continue
        try:
            when = _timestamp(claims[name], name)
        except ValueError as exc:
            raise EudiError("badge has a malformed %s: %s" % (name, exc)) from exc
        if name == "validUntil" and when < now - CLOCK_SKEW_LEEWAY:
            raise EudiError("badge has expired (validUntil %s)" % claims[name])
        if name == "validFrom" and when > now + CLOCK_SKEW_LEEWAY:
            raise EudiError("badge is not yet valid (validFrom %s)" % claims[name])


def verify_badge_sd_jwt(
    token: str,
    *,
    pubkey_pem: Any = None,
    audience: Optional[str] = None,
    nonce: Optional[str] = None,
    require_key_binding: bool = False,
    expected_vct: Optional[str] = OB3_SD_JWT_VCT,
    x5c_trust_anchors: Any = None,
    require_status: bool = False,
    resolve_status_list_token: Any = None,
    allow_pq: bool = False,
) -> Any:
    """Verify a badge SD-JWT VC (issuer form or a holder presentation).

    Returns openvc-core's ``VerifiedSdJwt`` (``.claims``, ``.issuer``, ``.vct``,
    ``.key_bound``, ``.confirmation``). Raises :class:`EudiError` on any failure.
    Pass *audience*/*nonce* (and ``require_key_binding=True``) to check a Key
    Binding JWT from a holder presentation. *audience* also gates the issuer
    JWT's own ``aud`` when it has one (openvc-core >=1.35.0, RFC 7519 §4.1.3): a
    badge its issuer restricted to a relying party is refused by every other
    verifier, and by this one when *audience* is unset or different.

    The badge's validity window is enforced on both trust paths: a ``validUntil``
    in the past (beyond the usual clock-skew leeway) or a ``validFrom`` in the
    future raises :class:`EudiError`, as does a value that is not an ISO 8601
    timestamp with an offset (as ``datetime.fromisoformat`` reads it, which is
    stricter before Python 3.11), alongside the issuer JWT's ``exp``/``nbf`` that
    the delegate checks. A holder can still hide a ``validUntil`` that a *third-party*
    issuer made selectively disclosable and the holder withheld; that cannot be
    detected, so badges from issuers that do so must be treated accordingly
    (this library never issues one: see :func:`issue_badge_sd_jwt`).

    Revocation (IETF Token Status List) is checked when you supply
    *resolve_status_list_token* — the callable
    :func:`status_list_token_resolver` builds, or your own ``uri -> claims``
    fetch-and-verify. A badge whose bit says revoked or suspended raises
    :class:`EudiError`, on both trust paths. Without a resolver the status is not
    checked and a badge that declares one still verifies, unless you also pass
    ``require_status=True``, which turns an uncheckable status into a failure
    (fail-closed, and the same knob name and meaning as the delegate's
    ``VerificationPolicy.require_status``). A badge that declares no status is
    unaffected by either flag: it verifies, and it is simply not revocable
    (:func:`issue_badge_sd_jwt` without ``status=``).

    Trust comes from exactly one of two sources:

    * *pubkey_pem* — pin the issuer's public key (the default; right for a known
      issuer whose key you already hold).
    * *x5c_trust_anchors* — a sequence of trusted X.509 root ``Certificate``
      objects (e.g. an EU Trusted List's ``TrustAnchorSet.certificates`` from
      ``openvc.trustlist``). Opts into eIDAS **X.509 issuer trust**: a received
      third-party badge whose issuer JWT carries an ``x5c`` chain is
      path-validated to those anchors and bound to ``iss`` before its leaf key
      is used — routed through openvc-core's ``verify_credential`` pipeline (the
      JWK-pin suite path cannot do X.509 trust). A token that carries no ``x5c``
      chain is rejected in this mode: the anchors are never bypassed by falling
      back to DID / issuer-URL key resolution. Credential status is checked the
      same way as on the pinned path — here by the delegate itself, which is
      handed the same *require_status* / *resolve_status_list_token*.

    X.509 / eIDAS trust boundary — division of responsibility
    ---------------------------------------------------------
    In the *x5c_trust_anchors* mode the X.509 trust decision is **delegated to
    openvc-core** (which builds on ``cryptography``'s ``PolicyBuilder``). This
    library only guarantees the *envelope*; the chain verdict is not re-asserted
    here. Concretely:

    * **openbadgeslib guarantees**: the issuer JWT actually carries an ``x5c``
      header before delegating (:func:`_issuer_jwt_has_x5c`), so the anchors can
      never be silently bypassed by a DID / issuer-URL fallback (fail-closed);
      and it surfaces any openvc-core failure as :class:`EudiError`.
    * **openvc-core guarantees** (asserted by the boundary tests in
      ``tests/test_ob3_eudi_x5c.py`` against both the pinned and latest release):
      chain path-validation — signatures, the leaf/intermediate **temporal
      validity windows** (an expired or not-yet-valid leaf is rejected), name
      chaining, ``basicConstraints`` — the leaf ``SAN`` ↔ ``iss`` binding, and a
      P-256 leaf key.
    * **NOT checked by either** — certificate **revocation (CRL / OCSP)**.
      ``cryptography``'s path validation does not consult CRL Distribution Points
      or OCSP, so a leaf that is revoked but still inside its validity window,
      with an otherwise-valid chain, **will verify**. A deployment that must
      honour revocation has to obtain it out of band (e.g. the EU Trusted List's
      own revocation signalling) — do not assume this call applies it. This gap
      is pinned by a regression test so a future openvc-core that adds revocation
      is caught by the floor/latest drift job (#236).

    Post-quantum (ML-DSA, RFC 9964) — EXPERIMENTAL, opt-in
    -----------------------------------------------------
    A pinned *pubkey_pem* that is an ML-DSA-44/65/87 key raises
    :class:`EudiError` unless *allow_pq* is ``True`` (exactly ``True`` or
    ``False``; anything else raises), before openvc-core does any crypto. With
    the opt-in, the issuer JWT's ``alg`` must be that key's own parameter set
    (an ``ML-DSA-44`` token pinned to an ``ML-DSA-65`` key is refused before any
    crypto).

    Holder binding to an ML-DSA key is under the same flag: a Key Binding JWT
    whose ``alg`` is an ML-DSA one is refused before any crypto without it,
    whatever the issuer key is. With it, the KB-JWT must verify against an
    ``AKP`` ``cnf.jwk`` whose ``alg`` is the KB-JWT's own (and a classical
    KB-JWT against a classical ``cnf.jwk``).

    A classical pinned key still refuses, before any crypto, an issuer JWT
    signed with an ML-DSA alg — *allow_pq* never widens what the pinned key
    itself may verify. ML-DSA alone is outside the EUDI/HAIP profile (see the
    module header).

    On the *x5c_trust_anchors* path the flag is handed to openvc-core
    (``VerificationPolicy.allow_pq``): without it an ML-DSA certificate
    anywhere in the chain is refused before path validation; with it an
    ML-DSA chain (RFC 9881) is validated and the leaf key verifies the badge.
    """
    if type(allow_pq) is not bool:
        # type(), not isinstance() or truthiness: a config string "false" is
        # truthy, and the opt-in must be an explicit True.
        raise EudiError("allow_pq must be True or False, got %s"
                        % type(allow_pq).__name__)
    if x5c_trust_anchors is not None:
        return _verify_sd_jwt_x5c(
            token, x5c_trust_anchors, expected_vct=expected_vct,
            audience=audience, nonce=nonce,
            require_key_binding=require_key_binding,
            require_status=require_status,
            resolve_status_list_token=resolve_status_list_token,
            allow_pq=allow_pq)
    if pubkey_pem is None:
        raise EudiError(
            "verify_badge_sd_jwt needs either pubkey_pem (pin the issuer's key) "
            "or x5c_trust_anchors (eIDAS X.509 / EU Trusted List trust)")
    _, _, _, SdJwtVcProofSuite = _require_openvc()
    pq_alg = _pinned_mldsa_alg(pubkey_pem)
    if pq_alg is not None:
        if not allow_pq:
            raise EudiError(_PQ_OPT_IN_REQUIRED % pq_alg)
        _require_issuer_alg(token, pq_alg)
    else:
        _refuse_mldsa_issuer_alg(token)
    kb_alg = _key_binding_alg(token)
    pq_kb = kb_alg in MLDSA_ALGS
    if pq_kb and not allow_pq:
        raise EudiError(_PQ_KB_OPT_IN_REQUIRED % kb_alg)
    # The widened suite only when something ML-DSA is to be verified and the
    # caller opted in: otherwise the default allow-list has no ML-DSA in it.
    suite = (SdJwtVcProofSuite(allow_pq=True) if pq_alg is not None or pq_kb
             else SdJwtVcProofSuite())
    try:
        public_key_jwk = public_jwk_from_pem(pubkey_pem)
        verified = suite.verify(
            token, public_key_jwk=public_key_jwk, audience=audience, nonce=nonce,
            require_key_binding=require_key_binding, expected_vct=expected_vct)
    except EudiError:
        raise
    except Exception as exc:
        raise EudiError("SD-JWT VC badge verification failed: %s" % exc) from exc
    if verified.key_bound and (pq_alg is not None or pq_kb):
        # The widened suite allow-lists ML-DSA for the KB-JWT. openvc-core
        # >=1.39.0 binds an AKP key to the KB-JWT's alg; this holds the same
        # line here, so the family of the key the holder proof was checked
        # against is never left to the delegate alone.
        _check_key_binding_family(verified.confirmation, kb_alg)
    _check_validity_window(verified.claims)
    # The suite verifies the signature and the disclosures but has no status
    # stage (the delegate does status one layer up, in verify_credential — which
    # is the x5c path). Check it here so both paths honour the same seam.
    _check_sd_jwt_status(verified.claims, require_status=require_status,
                         resolve_status_list_token=resolve_status_list_token)
    return verified


def _pinned_mldsa_alg(pubkey_pem: Any) -> Optional[str]:
    """The ML-DSA alg of a pinned issuer key, or None for any other key.

    A PEM that cannot be read is not judged here: openvc-core's verify reports
    it, exactly as before ML-DSA existed."""
    try:
        key_type = detect_key_type(pubkey_pem)
    except Exception:
        return None
    return key_type.value if is_ml_dsa(key_type) else None


def _require_issuer_alg(token: Any, alg: str) -> None:
    """Refuse, before any crypto, an issuer JWT whose ``alg`` is not *alg*.

    An ML-DSA key verifies under exactly one parameter set (RFC 9964), and a
    token that names another one is not this key's signature whatever the
    bytes say — refusing here keeps the outcome from depending on how the
    backend reacts to a public key of the wrong size."""
    if not isinstance(token, str):
        raise EudiError("an SD-JWT VC must be a string, got %s" % type(token).__name__)
    found = _issuer_jwt_header(token).get("alg")
    if found != alg:
        shown = found if isinstance(found, str) and len(found) <= 32 else "(not a JOSE alg)"
        raise EudiError(
            "the issuer JWT is signed with alg %s but the pinned key is %s"
            % (shown, alg))


def _refuse_mldsa_issuer_alg(token: Any) -> None:
    """Refuse, before any crypto, an ML-DSA-signed issuer JWT when the pinned
    key is a classical one: it is not that key's signature, and the widened
    suite (in use when the holder key is ML-DSA) must not be asked."""
    if not isinstance(token, str):
        return      # the suite reports it, as it always has
    found = _issuer_jwt_header(token).get("alg")
    if isinstance(found, str) and found in MLDSA_ALGS:
        raise EudiError(
            "the issuer JWT is signed with alg %s but the pinned key is a "
            "classical one" % found)


def _key_binding_alg(token: Any) -> Optional[str]:
    """The ``alg`` of the token's Key Binding JWT, or None when it has none.

    Read before any crypto, to decide whether the ML-DSA opt-in is needed.
    The KB-JWT is the last ``~``-separated segment (RFC 9901 §4); an empty
    one means there is none. Its header is read with the strict decoders, and
    anything that is not a JSON object with a string ``alg`` is refused: an
    unreadable header cannot be shown to be classical."""
    if not isinstance(token, str):
        return None
    kb_jwt = token.rsplit("~", 1)[-1] if "~" in token else ""
    if not kb_jwt:
        return None
    try:
        header = from_json(base64url_decode(kb_jwt.split(".", 1)[0]))
    except (ValueError, TypeError) as exc:
        raise EudiError("could not parse the Key Binding JWT header: %s" % exc) from exc
    alg = header.get("alg") if isinstance(header, dict) else None
    if not isinstance(alg, str):
        raise EudiError("the Key Binding JWT header has no string alg")
    return alg


def _check_key_binding_family(cnf: Any, kb_alg: Optional[str]) -> None:
    """After verification: the ``cnf.jwk`` the Key Binding JWT was checked
    against is of the family its ``alg`` names.

    An ML-DSA KB-JWT needs an RFC 9964 ``AKP`` key whose REQUIRED ``alg`` is
    the KB-JWT's own; a classical KB-JWT needs a classical key that carries no
    AKP ``pub``."""
    cnf_jwk = cnf.get("jwk") if isinstance(cnf, Mapping) else None
    if not isinstance(cnf_jwk, Mapping):
        raise EudiError("the Key Binding JWT was verified but cnf.jwk is not a JWK")
    if kb_alg in MLDSA_ALGS:
        try:
            public_key_from_akp_jwk(cnf_jwk, expected_alg=kb_alg)
        except Exception as exc:
            raise EudiError(
                "the Key Binding JWT is signed with %s, but cnf.jwk is not an "
                "RFC 9964 AKP key for that algorithm: %s" % (kb_alg, exc)) from exc
    elif cnf_jwk.get("kty") not in _CLASSICAL_HOLDER_JWK_KTYS or "pub" in cnf_jwk:
        raise EudiError(
            "the Key Binding JWT is signed with a classical algorithm, but "
            "cnf.jwk is not a classical key (kty %s)"
            % ", ".join(_CLASSICAL_HOLDER_JWK_KTYS))


def _issuer_jwt_has_x5c(token: str) -> bool:
    """True if the SD-JWT's issuer JWT carries a non-empty ``x5c`` header.

    A parse failure fails closed (raises :class:`EudiError`), since we then
    cannot confirm an ``x5c``.
    """
    return bool(_issuer_jwt_header(token).get("x5c"))


def _issuer_jwt_header(token: str) -> dict[str, Any]:
    """The (unverified) JOSE header of the SD-JWT's issuer JWT, or {} when it
    is not a JSON object.

    The issuer JWT is the segment before the first ``~``; its JOSE header is the
    first ``.``-separated part, base64url-encoded JSON. A parse failure raises
    :class:`EudiError`.
    """
    header_b64 = token.split("~", 1)[0].split(".", 1)[0]
    try:
        header = json.loads(base64url_decode(header_b64))
    except (ValueError, TypeError, RecursionError) as exc:
        # RecursionError: a hostile header nested deep enough to blow the JSON
        # decoder's stack; it is not a ValueError and must not escape raw.
        raise EudiError(
            "could not parse the SD-JWT issuer JWT header: %s" % exc) from exc
    return header if isinstance(header, dict) else {}


def _verify_sd_jwt_x5c(token: str, x5c_trust_anchors: Any, *,
                       expected_vct: Optional[str], audience: Optional[str],
                       nonce: Optional[str], require_key_binding: bool,
                       require_status: bool = False,
                       resolve_status_list_token: Any = None,
                       allow_pq: bool = False) -> Any:
    """Verify a badge SD-JWT whose issuer JWT carries an ``x5c`` chain against
    *x5c_trust_anchors* (X.509 roots), via openvc-core's ``verify_credential``
    pipeline — which path-validates the chain and binds it to ``iss`` before
    using the leaf key. Returns the underlying ``VerifiedSdJwt``.

    See :func:`verify_badge_sd_jwt` for the trust-boundary contract: openvc-core
    owns the chain verdict (temporal validity, name chaining, SAN↔iss binding);
    certificate revocation (CRL/OCSP) is NOT checked by either layer (#236).

    *Credential* status (the badge's own IETF Token Status List reference, which
    is a different thing from certificate revocation) is checked by the delegate
    on this path: the policy carries *require_status* and the resolver is passed
    straight through, so a revoked badge raises ``CredentialRevoked`` inside
    openvc-core and surfaces here as :class:`EudiError`."""
    try:
        from openvc import VerificationPolicy, verify_credential
    except ImportError as exc:
        raise EudiError(_INSTALL_HINT) from exc
    # This is the SD-JWT VC verifier. openvc-core's verify_credential also takes
    # a plain VC-JWT (no "~") and then ignores expected_vct and
    # require_key_binding and hands back a different result type, so a JWT an
    # anchored issuer signed would pass here as a badge; the pinned-key path
    # refuses it for lacking the separator, and so must this one.
    if not isinstance(token, str) or "~" not in token:
        raise EudiError(
            "not an SD-JWT VC (no ~ separator): verify_badge_sd_jwt does not "
            "accept a plain JWT on the X.509 trust path either")
    # X.509 trust MUST anchor to the chain in the issuer JWT's x5c header.
    # openvc-core silently falls back to DID / issuer-URL key resolution when the
    # token carries no x5c, which would bypass x5c_trust_anchors entirely (a
    # did:jwk / did:key issuer is self-certifying: it merely asserts its own
    # key). Refuse that fallback here — fail closed.
    if not _issuer_jwt_has_x5c(token):
        raise EudiError(
            "x5c_trust_anchors was supplied but the badge's issuer JWT carries "
            "no x5c certificate chain; refusing to fall back to DID/issuer-URL "
            "key resolution, which would bypass the X.509 trust anchors")
    policy = VerificationPolicy(
        expected_vct=expected_vct, audience=audience, nonce=nonce,
        require_key_binding=require_key_binding, require_status=require_status,
        allow_pq=allow_pq)
    try:
        result = verify_credential(
            token, policy=policy, x5c_trust_anchors=x5c_trust_anchors,
            resolve_status_list_token=resolve_status_list_token)
    except EudiError:
        raise
    except Exception as exc:
        raise EudiError(
            "SD-JWT VC badge verification against the X.509 trust anchors "
            "failed: %s" % exc) from exc
    verified = result.raw
    if not isinstance(getattr(verified, "claims", None), Mapping):
        raise EudiError("the delegate returned something other than an SD-JWT VC")
    _check_validity_window(verified.claims)
    return verified
