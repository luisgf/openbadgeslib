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

# DID resolution for OB3 issuer identity. Turns an issuer's DID into a PEM
# public verification key, so a JWT-VC can be verified without the operator
# supplying the key out-of-band.
#
# Supported methods:
#   did:key  — self-certifying: the public key IS encoded in the identifier
#              (multibase base58btc of a multicodec-prefixed key). No network.
#   did:web  — trusts DNS + TLS for the host: fetches the DID document over
#              HTTPS. The bare-DID resolver reads the first verification method;
#              JWT verification instead selects the method the token's 'kid'
#              names (see OB3Verifier / pem_for_kid), for multi-key issuers.
#              The identifier is validated before it becomes a URL and the
#              document must carry the DID as its 'id' (see _did_web_url).
#              A publicKeyJwk may be OKP, EC, RSA or an RFC 9964 AKP (ML-DSA)
#              key. ML-DSA has no published did:key/Multikey encoding, so it
#              is reachable through publicKeyJwk only. An AKP JWK is carried
#              there as-is: JsonWebKey2020 predates AKP and its suite document
#              lists only OKP, EC and RSA key types, and no document
#              specifically defines AKP for that verification-method type.
#
# Trust note: did:key needs no external trust (the key is the identifier).
# did:web is only as trustworthy as the host's DNS and TLS. Neither is a
# ledger/anchored method; did:ion, did:ethr, etc. are out of scope.

import base64
import json
import re

from typing import Any, Optional, Sequence, Tuple, cast

from cryptography.exceptions import UnsupportedAlgorithm as _CryptoUnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as _serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jwt.algorithms import OKPAlgorithm, ECAlgorithm, RSAAlgorithm

from .verifier import OB3VerificationError
from .. import _mldsa
from ..errors import PublicKeyReadError
from .._safejson import loads as _loads_untrusted
from .._safejson import nested_deeper_than as _nested_deeper_than
from ..util import download_file

# multicodec codes (unsigned varint) for the public key types we accept.
_MULTICODEC_ED25519_PUB = 0xed    # followed by 32 raw bytes
_MULTICODEC_P256_PUB = 0x1200     # followed by a 33-byte compressed point

_B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
_B58_INDEX = {c: i for i, c in enumerate(_B58_ALPHABET)}


def resolve_did(did: str, download: Any = None) -> bytes:
    """Resolve a DID to a PEM-encoded public key.

    Supports did:key (offline) and did:web (one HTTPS fetch). Raises
    OB3VerificationError for an unsupported method or any resolution failure.
    ``download`` defaults to util.download_file; it is injectable for testing.

    A did:web identifier is validated before it becomes a URL (a DNS host
    with an optional ``%3A`` port, then path components that stay
    percent-encoded as written; nothing is fetched for one that is not), and
    the document fetched must carry the DID as its ``id``.
    """
    if not isinstance(did, str) or not did.startswith('did:'):
        raise OB3VerificationError("not a DID: %r" % (did,))
    fetch = download if download is not None else download_file
    if did.startswith('did:key:'):
        return _resolve_did_key(did)
    if did.startswith('did:web:'):
        return _resolve_did_web(did, fetch)
    raise OB3VerificationError("unsupported DID method: %r" % did)


# ── did:key ──────────────────────────────────────────────────────────────────

def _resolve_did_key(did: str) -> bytes:
    ident = did[len('did:key:'):]
    if not ident.startswith('z'):
        raise OB3VerificationError("did:key must use base58btc multibase (z…)")
    return _multicodec_pubkey_to_pem(_b58btc_decode(ident[1:]))


def _multicodec_pubkey_to_pem(data: bytes) -> bytes:
    """Decode a multicodec-prefixed public key (as used by did:key and
    publicKeyMultibase) into a SubjectPublicKeyInfo PEM."""
    code, rest = _read_varint(data)
    try:
        if code == _MULTICODEC_ED25519_PUB:
            return _public_key_to_pem(Ed25519PublicKey.from_public_bytes(rest))
        if code == _MULTICODEC_P256_PUB:
            return _public_key_to_pem(
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), rest))
    except ValueError as exc:
        raise OB3VerificationError("malformed did:key public key: %s" % exc) from exc
    raise OB3VerificationError("unsupported did:key multicodec 0x%x" % code)


#: Bound on base58btc input length. Decoding is O(n^2) in the length (big-int
#: accumulation), and a hostile did:key / publicKeyMultibase in a fetched
#: document could be hundreds of KB; no real multikey exceeds ~70 characters.
_MAX_B58_LEN = 128


def _b58btc_decode(value: str) -> bytes:
    if len(value) > _MAX_B58_LEN:
        raise OB3VerificationError(
            "base58btc value too long: %d characters (max %d)"
            % (len(value), _MAX_B58_LEN))
    num = 0
    for ch in value:
        idx = _B58_INDEX.get(ch)
        if idx is None:
            raise OB3VerificationError("invalid base58btc character %r" % ch)
        num = num * 58 + idx
    body = num.to_bytes((num.bit_length() + 7) // 8, 'big') if num else b''
    n_pad = len(value) - len(value.lstrip('1'))   # leading '1' => leading 0x00
    return b'\x00' * n_pad + body


def _read_varint(data: bytes) -> Any:
    result = shift = 0
    for i, byte in enumerate(data):
        result |= (byte & 0x7f) << shift
        if not byte & 0x80:
            return result, data[i + 1:]
        shift += 7
    raise OB3VerificationError("truncated multicodec varint")


def _b58btc_encode(data: bytes) -> str:
    num = int.from_bytes(data, 'big')
    out = ''
    while num > 0:
        num, rem = divmod(num, 58)
        out = _B58_ALPHABET[rem] + out
    n_pad = len(data) - len(data.lstrip(b'\x00'))   # leading 0x00 => leading '1'
    return '1' * n_pad + out


def _write_varint(code: int) -> bytes:
    if code < 0:
        raise ValueError('varint codes are unsigned, got %d' % code)
    out = bytearray()
    while True:
        byte = code & 0x7f
        code >>= 7
        out.append(byte | 0x80 if code else byte)
        if not code:
            return bytes(out)


def multikey_from_pem(pubkey_pem: Any) -> str:
    """Encode a public key PEM as a Multikey ``publicKeyMultibase`` string:
    'z' + base58btc(multicodec varint + raw key bytes) — the exact inverse of
    the did:key/publicKeyMultibase decoding above. Supports Ed25519 (0xed)
    and NIST P-256 (0x1200, compressed point); raises ValueError otherwise
    (this runs issuer-side, on the operator's own key material).
    """
    if isinstance(pubkey_pem, str):
        pubkey_pem = pubkey_pem.encode('utf-8')
    try:
        pub = _serialization.load_pem_public_key(pubkey_pem)
    except _CryptoUnsupportedAlgorithm as exc:
        # cryptography >= 47 raises this (not a ValueError) for a key type the
        # backend cannot load — e.g. ML-DSA without OpenSSL 3.5. It is an
        # unsupported key all the same, so the documented ValueError.
        raise ValueError('cannot load this public key for a multikey encoding: %s'
                         % exc) from exc
    if isinstance(pub, Ed25519PublicKey):
        prefixed = _write_varint(_MULTICODEC_ED25519_PUB) + pub.public_bytes(
            _serialization.Encoding.Raw, _serialization.PublicFormat.Raw)
    elif isinstance(pub, ec.EllipticCurvePublicKey) \
            and isinstance(pub.curve, ec.SECP256R1):
        prefixed = _write_varint(_MULTICODEC_P256_PUB) + pub.public_bytes(
            _serialization.Encoding.X962,
            _serialization.PublicFormat.CompressedPoint)
    elif isinstance(pub, _mldsa.PUBLIC_KEY_TYPES):
        # Named separately so the refusal says why: no published spec gives
        # ML-DSA a did:key / Multikey encoding (the did:key method lists no
        # post-quantum key type, and the ML-DSA multicodec entries are still
        # drafts). Publish an ML-DSA key as an RFC 9964 AKP publicKeyJwk in a
        # did:web document, or wrap it in a did:jwk, instead.
        raise ValueError('ML-DSA has no published did:key / Multikey '
                         'encoding; publish it as an RFC 9964 AKP JWK '
                         '(did:web publicKeyJwk or did:jwk) instead')
    else:
        raise ValueError('multikey encoding supports Ed25519 and NIST P-256 '
                         'public keys, got %s' % type(pub).__name__)
    return 'z' + _b58btc_encode(prefixed)


def did_key_from_pem(pubkey_pem: Any) -> str:
    """Derive the did:key identifier of a public key PEM (Ed25519 or P-256).

    Self-certifying: the key IS the identifier, so resolving the returned DID
    with :func:`resolve_did` yields the same key back. Raises ValueError for
    unsupported key types, ML-DSA included (see :func:`multikey_from_pem`).
    """
    return 'did:key:' + multikey_from_pem(pubkey_pem)


# ── did:jwk ──────────────────────────────────────────────────────────────────

#: JWK members that only ever appear in a PRIVATE key. A holder key arriving
#: from a wallet must never carry one; their presence means the wallet is
#: leaking its private key, or probing for an issuer that would embed it in a
#: published identifier. Rejected rather than stripped: silently accepting a
#: request that leaked a private key would hide the wallet's bug from both
#: sides. Mirrors openvc's own _PRIVATE_JWK_MEMBERS check on the proof header.
_PRIVATE_JWK_MEMBERS = frozenset({'d', 'k', 'p', 'q', 'dp', 'dq', 'qi', 'priv'})


def did_jwk_from_jwk(jwk: Any) -> str:
    """Derive the did:jwk identifier of a public JWK.

    Self-certifying like did:key — the key IS the identifier — but it carries a
    JWK rather than a multicodec key, so it expresses any key type JOSE can name
    instead of just Ed25519/P-256. That is what makes it the right subject
    identifier for a credential bound to a wallet key: the key arrives from the
    wallet as a JWK (an OID4VCI key proof header), and round-tripping it through
    a PEM to reach :func:`did_key_from_pem` would reject P-384 and RSA holders
    for no reason.

    The JWK is serialised canonically (sorted keys, no whitespace) and
    base64url-encoded without padding, so the same key always yields the same
    DID. Raises ValueError if *jwk* is not a JSON object, carries a private-key
    member (``priv``, the ML-DSA seed, included), has no ``kty``, is an RFC
    9964 AKP (ML-DSA) JWK that does not load as a public key, or is not
    JSON-serialisable.
    """
    if not isinstance(jwk, dict):
        raise ValueError('did:jwk needs a JWK object, got %s'
                         % type(jwk).__name__)
    leaked = sorted(_PRIVATE_JWK_MEMBERS.intersection(jwk))
    if leaked:
        raise ValueError(
            'refusing to build a did:jwk from a JWK carrying private key '
            'material (%s)' % ', '.join(leaked))
    if not jwk.get('kty'):
        raise ValueError('did:jwk needs a JWK with a kty member')
    if jwk.get('kty') == 'AKP':
        # An AKP JWK is only interpretable through its alg (RFC 9964 §3), and
        # the DID published from it is permanent: a key whose alg, pub length
        # or encoding is wrong would yield an identifier no verifier can ever
        # resolve to a key. Validate with the strict loader DID resolution
        # uses, so a did:jwk is only minted for a key that will load back.
        try:
            _mldsa.public_key_from_akp_jwk(jwk)
        except PublicKeyReadError as exc:
            raise ValueError('invalid AKP JWK for did:jwk: %s' % exc) from exc
    try:
        encoded = json.dumps(jwk, sort_keys=True, separators=(',', ':'),
                             ensure_ascii=False).encode('utf-8')
    except (TypeError, ValueError) as exc:
        raise ValueError('JWK is not JSON-serialisable: %s' % exc) from exc
    return 'did:jwk:' + base64.urlsafe_b64encode(encoded).decode(
        'ascii').rstrip('=')


# ── did:web ──────────────────────────────────────────────────────────────────

def _resolve_did_web(did: str, fetch: Any) -> bytes:
    return _pem_from_did_document(_fetch_did_web_document(did, fetch))


#: The first component of a did:web identifier: a DNS host name (LDH labels,
#: so an IDN arrives as punycode) and, optionally, a port behind a
#: percent-encoded colon. That ``%3A`` is the one thing the method decodes.
_DID_WEB_HOST_RE = re.compile(
    r'(?P<host>[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?'
    r'(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*)'
    r'(?:%3[Aa](?P<port>[0-9]{1,5}))?')

#: A path component as it may be spelled: the idchar set of the DID syntax
#: (did-core 3.1) and '~', which did_web_from_url leaves bare because RFC 3986
#: has it unreserved. A raw '/', '?', '#', '@', ';', a space, a byte outside
#: ASCII or a '%' that does not start an escape is not a did:web identifier.
_DID_WEB_SEGMENT_RE = re.compile(r'(?:[A-Za-z0-9._~-]|%[0-9A-Fa-f]{2})+')

#: What a path component may not MEAN either, once decoded: a server, a proxy
#: or a cache in front of it is free to decode before it routes, and these
#: are the characters that would then change which resource the URL names.
_DID_WEB_SEGMENT_FORBIDDEN = frozenset('/?#@:\\')


def _did_web_url(did: str) -> str:
    """The HTTPS URL the did:web method reads the DID document of *did* from.

    The identifier is validated, not decoded. The method's read algorithm
    replaces ':' with '/' and decodes the port's ``%3A`` and nothing else: a
    path component reaches the URL exactly as the DID spells it, which is also
    how :func:`did_web_from_url` wrote it. Decoding the whole identifier (as
    this did before 4.6.4) let it carry a path separator, a query, a fragment,
    a userinfo or a dot-segment in escaped form, and so name any URL of the
    host, or of another one: a fragment or a query even drops the mandatory
    ``/did.json`` suffix. Whoever could place a JSON file anywhere on a host
    then had a did:web of that host.

    Raises OB3VerificationError, before anything is fetched and without
    quoting the identifier back.
    """
    from urllib.parse import unquote
    # fetch_did_web_document is public and takes what it is given: without
    # this, the eight characters of any other prefix ('did:key:') were sliced
    # off and the rest was read as a host.
    if not isinstance(did, str) or not did.startswith('did:web:'):
        raise OB3VerificationError("not a did:web identifier")
    ident = did[len('did:web:'):]
    if not ident:
        raise OB3VerificationError("empty did:web identifier")
    authority, *segments = ident.split(':')
    # fullmatch, not match(...$): '$' also matches before a trailing newline.
    match = _DID_WEB_HOST_RE.fullmatch(authority)
    if match is None:
        raise OB3VerificationError(
            "invalid did:web identifier: the host is not a DNS name with an "
            "optional %3A-encoded port")
    host = match.group('host')
    port = match.group('port')
    if port is not None:
        if int(port) > 65535:
            raise OB3VerificationError(
                "invalid did:web identifier: the port is out of range")
        host = '%s:%s' % (host, port)
    if not segments:
        return 'https://%s/.well-known/did.json' % host
    for segment in segments:
        if not _DID_WEB_SEGMENT_RE.fullmatch(segment):
            raise OB3VerificationError(
                "invalid did:web identifier: a path component is empty or "
                "holds a character the DID syntax does not allow")
        decoded = unquote(segment)
        if decoded in ('.', '..') or any(
                ch in _DID_WEB_SEGMENT_FORBIDDEN
                or ord(ch) < 0x20 or 0x7f <= ord(ch) <= 0x9f
                for ch in decoded):
            raise OB3VerificationError(
                "invalid did:web identifier: a path component decodes to a "
                "dot-segment, a URL delimiter or a control character")
    return 'https://%s/%s/did.json' % (host, '/'.join(segments))


def _did_web_comparison_key(did: str) -> str:
    """*did* with its host (and the ``%3A`` of a port) in lower case: a DNS
    name is case-insensitive, the path components after it are not."""
    host, sep, path = did[len('did:web:'):].partition(':')
    return host.lower() + sep + path


def _fetch_did_web_document(did: str, fetch: Any) -> dict[str, Any]:
    """Fetch and parse the DID document a did:web identifier resolves to.

    The identifier is validated first (see :func:`_did_web_url`) and the
    document must carry the DID as its ``id``.
    """
    url = _did_web_url(did)

    try:
        raw = fetch(url)
    except Exception as exc:
        raise OB3VerificationError(
            "could not fetch DID document %s: %s" % (url, exc)) from exc
    try:
        doc = _loads_untrusted(raw)
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        # The host serves what it likes: a document nested deeper than the
        # parser recurses (or than _safejson allows), holding a lone surrogate
        # or a number that is not finite, is untrusted input like any other
        # malformed one.
        raise OB3VerificationError(
            "malformed DID document at %s: %s" % (url, exc)) from exc
    if not isinstance(doc, dict):
        raise OB3VerificationError("DID document is not a JSON object")
    if _nested_deeper_than(doc, MAX_DID_DOCUMENT_DEPTH):
        raise OB3VerificationError(
            "DID document at %s is nested more than %d levels deep"
            % (url, MAX_DID_DOCUMENT_DEPTH))
    # The did:web read algorithm (and did-core: a DID document's id is the DID
    # it describes): the document resolved for a DID is the one whose id is
    # that DID. Without this a host answers for every DID that maps to a URL
    # where it serves some DID document: another tenant's, a stale copy, one
    # a user uploaded. The served id is not quoted: it is as long, and as
    # hostile, as the host likes. A DID is ASCII, and str.lower() maps a few
    # characters outside it onto ASCII letters (the Kelvin sign onto 'k').
    doc_id = doc.get('id')
    if (not isinstance(doc_id, str) or not doc_id.isascii()
            or not doc_id.startswith('did:web:')
            or _did_web_comparison_key(doc_id) != _did_web_comparison_key(did)):
        raise OB3VerificationError(
            "the 'id' of the DID document at %s is not the id it was "
            "resolved for (%s)" % (url, did))
    return doc


#: A DID document is shallow (a handful of levels). json.loads accepts nesting
#: far past what anything that later walks, repr()s or re-serialises the document
#: survives (on CPython 3.14 and later its limit is a C stack budget, well beyond
#: the recursion limit), and the host serving it is the one party the verifier
#: does not control.
MAX_DID_DOCUMENT_DEPTH = 64


def fetch_did_web_document(did: str, download: Any = None) -> dict[str, Any]:
    """Fetch and parse the DID document a did:web identifier resolves to.

    Public wrapper over the internal fetch, used to read the document once and
    then select a key from it (by JWT ``kid``, see :func:`pem_for_kid`).
    ``download`` defaults to util.download_file; injectable for testing.

    Raises OB3VerificationError for an identifier that is not a did:web one
    (before any fetch) and for a document whose ``id`` is not *did* (the host
    compared without regard to case, the path exactly).
    """
    fetch = download if download is not None else download_file
    return _fetch_did_web_document(did, fetch)


def resolve_verification_method(vm_url: str, download: Any = None) -> bytes:
    """Resolve a proof ``verificationMethod`` URL to a PEM public key.

    Unlike :func:`resolve_did` — which takes a bare DID and (for did:web)
    reads the FIRST verification method — this resolves the specific method a
    Data Integrity proof names, typically ``did:...#fragment``:

    * ``did:key``: the key is the identifier itself; a fragment, when present,
      must equal the multibase identifier (per the did:key method spec) or
      resolution fails closed.
    * ``did:web``: the DID document is fetched and the verificationMethod
      entry whose ``id`` equals *vm_url* exactly is used — no match fails
      closed rather than silently trusting a different key. The DID in front
      of the fragment is validated and the document's ``id`` must be that DID,
      as in :func:`resolve_did`.

    Raises OB3VerificationError for unsupported methods or any failure.
    ``download`` defaults to util.download_file; injectable for testing.
    """
    if not isinstance(vm_url, str) or not vm_url.startswith('did:'):
        raise OB3VerificationError(
            "unsupported verificationMethod (expected a did: URL): %r" % (vm_url,))
    fetch = download if download is not None else download_file
    did, _, fragment = vm_url.partition('#')

    if did.startswith('did:key:'):
        ident = did[len('did:key:'):]
        if fragment and fragment != ident:
            raise OB3VerificationError(
                "did:key fragment %r does not name the key %r" % (fragment, ident))
        return _resolve_did_key(did)

    if did.startswith('did:web:'):
        doc = _fetch_did_web_document(did, fetch)
        methods = doc.get('verificationMethod')
        if not isinstance(methods, list) or not methods:
            raise OB3VerificationError("DID document has no verificationMethod")
        for method in methods:
            if isinstance(method, dict) and method.get('id') == vm_url:
                return _pem_from_vm(method)
        raise OB3VerificationError(
            "DID document has no verificationMethod with id %r" % (vm_url,))

    raise OB3VerificationError("unsupported DID method: %r" % did)


def did_web_from_url(url: str) -> str:
    """Derive the did:web identifier whose DID document lives under *url*.

    Inverse of the resolution above, for a base URL written unencoded (see
    the last paragraph): the host keeps any port percent-encoded, path
    segments join with ':', and a bare host resolves at
    ``/.well-known/did.json`` while a path resolves at ``<path>/did.json``.
    Raises ValueError for a non-HTTPS, hostless or bad-port URL — did:web
    trusts TLS, so there is nothing an http:// identifier could safely mean —
    and for any URL carrying an ``@`` (or ``%40``) *anywhere*, which would
    otherwise leak a ``user:password@`` credential into the DID embedded in
    every issued credential. No rejection quotes the URL back.

    The ``@`` rule is deliberately blunt: it also refuses an innocent
    ``https://host/@name/`` base, because once urlsplit has parsed the URL that
    shape is indistinguishable from one hiding a credential (see below).

    A path is read literally, ``%`` included: ``https://host/a b/`` gives
    ``did:web:host:a%20b``, which resolves at ``https://host/a%20b/did.json``,
    while an already percent-encoded ``https://host/a%20b/`` gives
    ``did:web:host:a%2520b``, which the resolver (it no longer decodes path
    components) reads at ``https://host/a%2520b/did.json``. Write such a base
    URL unencoded.
    """
    from urllib.parse import quote, urlsplit
    parts = urlsplit(url)
    # None of the messages below quotes the URL. The input is publish_url,
    # which may carry a credential, and a CLI prints these to stdout and into
    # the 'error' field of --json: a check that exists to keep a password out
    # of the DID must not publish it on the way out.
    #
    # The whole URL is searched, not the userinfo component, because urlsplit
    # only reports userinfo when the '@' sits inside the authority. A password
    # holding a '/', '?' or '#' pushes the marker into the path, query or
    # fragment, and the credential then resurfaces either through parts.port —
    # whose ValueError quotes the offending value verbatim — or, when what
    # precedes the ':' parses as a port, percent-encoded straight into the
    # returned DID ('https://user:12345/x@host/' used to yield
    # 'did:web:user%3A12345:x%40host'). A did:web base URL has no legitimate
    # use for an '@' anywhere, so the blunt rule costs nothing real.
    if '@' in url or '%40' in url.lower():
        raise ValueError('did:web URL must not contain "@" (userinfo)')
    if not parts.netloc:
        # No '//' at all, so urlsplit read everything before the first ':' as
        # the scheme — on a schemeless 'user:password@host/' that "scheme" IS
        # the username, which is the other reason nothing here is quoted.
        raise ValueError('did:web requires an https:// URL with a host')
    if parts.scheme != 'https':
        raise ValueError('did:web requires an https URL')
    try:
        port = parts.port
    except ValueError:
        # urllib's own message quotes the value it could not parse, which on a
        # 'https://user:secret/x@host/' is the password.
        raise ValueError('did:web URL has an invalid port') from None
    if not parts.hostname:
        raise ValueError('did:web URL has no host')
    authority = parts.hostname
    if port is not None:
        authority += ':%d' % port
    pieces = [quote(authority, safe='')]
    pieces += [quote(seg, safe='') for seg in parts.path.split('/') if seg]
    return 'did:web:' + ':'.join(pieces)


def build_did_document(did: str,
                       verification_methods: Sequence[Tuple[str, dict[str, Any]]]
                       ) -> dict[str, Any]:
    """Build a DID document publishing *verification_methods*, given as
    ``(fragment, public JWK)`` pairs (see keys.public_jwk_from_pem).

    Order still matters for tokens that name no key: the bare-DID resolver and
    a JWT with no ``kid`` both fall back to ``verificationMethod[0]``, so the
    key most verifications need should come first. A JWT that carries a ``kid``
    naming a specific method (``#fragment``) is verified against that method
    regardless of position (see :func:`pem_for_kid`).

    Every method is typed ``JsonWebKey2020`` with the JWK as given. For an
    RFC 9964 AKP (ML-DSA) JWK that is the JWK carried as-is in
    ``publicKeyJwk``: no document specifically defines AKP for this
    verification-method type, whose suite lists only OKP, EC and RSA.
    """
    if not verification_methods:
        raise ValueError('a DID document needs at least one verification '
                         'method')
    methods = []
    for fragment, jwk in verification_methods:
        methods.append({
            'id': '%s#%s' % (did, fragment),
            'type': 'JsonWebKey2020',
            'controller': did,
            'publicKeyJwk': jwk,
        })
    return {
        '@context': ['https://www.w3.org/ns/did/v1',
                     'https://w3id.org/security/suites/jws-2020/v1'],
        'id': did,
        'verificationMethod': methods,
        'assertionMethod': [m['id'] for m in methods],
    }


def _pem_from_did_document(doc: Any) -> bytes:
    if not isinstance(doc, dict):
        raise OB3VerificationError("DID document is not a JSON object")
    methods = doc.get('verificationMethod')
    if not isinstance(methods, list) or not methods:
        raise OB3VerificationError("DID document has no verificationMethod")
    return _pem_from_vm(methods[0])


def pem_for_kid(document: dict[str, Any], issuer_did: str,
                kid: Optional[str] = None) -> bytes:
    """Select a verificationMethod's public key (PEM) from a fetched did:web
    document, honouring a JWT ``kid`` header.

    With no *kid* the first method is returned — the historical default, for a
    token that names no key. With a *kid* the method whose ``id`` the kid names
    is returned: either an absolute ``did:...#fragment`` URL or a bare
    ``#fragment`` resolved against *issuer_did*.

    The kid MUST name a method OF *issuer_did*. A kid pointing at another DID
    fails closed — the token header is attacker-controlled, so without this it
    could redirect trust to a different issuer's key (whose document the
    attacker controls). A kid naming a method absent from the document also
    fails closed rather than silently falling back to a different key.
    """
    methods = document.get('verificationMethod')
    if not isinstance(methods, list) or not methods:
        raise OB3VerificationError("DID document has no verificationMethod")
    if kid is None:
        return _pem_from_vm(methods[0])
    if kid.startswith('#'):
        vm_id = issuer_did + kid
    else:
        kid_did = kid.split('#', 1)[0]
        if kid_did != issuer_did:
            raise OB3VerificationError(
                "JWT kid %r names a different DID than the anchored issuer %r"
                % (kid, issuer_did))
        vm_id = kid
    for method in methods:
        if isinstance(method, dict) and method.get('id') == vm_id:
            return _pem_from_vm(method)
    raise OB3VerificationError(
        "DID document has no verificationMethod with id %r (JWT kid %r)"
        % (vm_id, kid))


def _pem_from_vm(vm: Any) -> bytes:
    """Extract the public key of one verificationMethod entry as PEM."""
    if not isinstance(vm, dict):
        raise OB3VerificationError("verificationMethod entry is not an object")

    jwk = vm.get('publicKeyJwk')
    if isinstance(jwk, dict):
        return _jwk_to_pem(jwk)
    multibase = vm.get('publicKeyMultibase')
    if isinstance(multibase, str) and multibase.startswith('z'):
        return _multicodec_pubkey_to_pem(_b58btc_decode(multibase[1:]))
    raise OB3VerificationError(
        "verificationMethod has no supported public key encoding "
        "(publicKeyJwk or z-base58 publicKeyMultibase)")


def _jwk_to_pem(jwk: dict[str, Any]) -> bytes:
    kty = jwk.get('kty')
    key: Any
    try:
        jwk_json = json.dumps(jwk)
        if kty == 'OKP':
            key = OKPAlgorithm.from_jwk(jwk_json)
        elif kty == 'EC':
            key = ECAlgorithm.from_jwk(jwk_json)
        elif kty == 'RSA':
            key = RSAAlgorithm.from_jwk(jwk_json)
        elif kty == 'AKP':
            # RFC 9964 ML-DSA public key. Resolution only parses it: whether an
            # ML-DSA key may verify anything is the verifier's decision, made
            # from the key type before any signature check.
            key = _mldsa.public_key_from_akp_jwk(jwk)
        else:
            raise OB3VerificationError("unsupported JWK kty: %r" % (kty,))
    except OB3VerificationError:
        raise
    except Exception as exc:
        raise OB3VerificationError("malformed publicKeyJwk: %s" % exc) from exc
    # A public JWK yields a public key; guard against a private one just in case.
    if hasattr(key, 'public_bytes'):
        return _public_key_to_pem(key)
    return _public_key_to_pem(key.public_key())


def _public_key_to_pem(key: Any) -> bytes:
    return cast(bytes, key.public_bytes(
        _serialization.Encoding.PEM,
        _serialization.PublicFormat.SubjectPublicKeyInfo))
