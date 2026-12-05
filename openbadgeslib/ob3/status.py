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

# OpenBadges 3.0 credential status (revocation) checking.
#
# Implements the W3C Bitstring Status List v1.0 mechanism (and the older
# StatusList2021 shape) used to express revocation/suspension in the Verifiable
# Credentials data model. This is the OB3 counterpart of OB2's revocation-list
# check: without it, an issuer's revocation has no effect on the verdict.
#
# Trust note: by default this checks the *published* status bit and the list's
# validFrom/validUntil window (a lapsed list is rejected, so a replayed old
# copy cannot resurrect a revoked badge). It does NOT, by default, verify the
# status-list credential's own proof/signature — that is a separate trust
# chain. Pass verify_list=True (with the issuer's key or a DID issuer) to also
# verify the list's JWT-VC proof and bind its issuer to the badge's, closing
# the gap where a compromised status host could silently un-revoke.

import zlib

from datetime import datetime, timezone
from typing import Any, Callable, List, Optional, Union

from .credential import OpenBadgeCredential, _parse_iso
from .verifier import OB3VerificationError, _check_allow_pq
from .._jws.utils import base64url_decode
from .._safejson import loads as loads_untrusted
from ..util import CLOCK_SKEW_LEEWAY, download_file

_SUPPORTED_ENTRY_TYPES = {"BitstringStatusListEntry", "StatusList2021Entry"}
_STANDARD_TO_URLSAFE = str.maketrans('+/', '-_')

#: Upper bound on a decompressed status-list bitstring. A conformant list is at
#: least 131072 bits (16 KiB); real lists reach a few hundred KiB. Cap well
#: above that to stop a crafted gzip bomb from exhausting memory (the list is
#: attacker-influenced: it is fetched from a URL named in an untrusted VC).
MAX_STATUS_LIST_BYTES = 5 * 1024 * 1024  # 5 MiB

#: Upper bound on the credentialStatus entries of one credential. Whoever built
#: the credential chooses how many it carries (a did:key credential is the
#: presenter's own), and each distinct list they name costs a download with its
#: own time budget and size cap. A W3C credential carries one entry per status
#: purpose and this library issues at most two, so eight is ample; more are
#: refused before anything is fetched.
MAX_STATUS_ENTRIES = 8


def check_credential_status(
        credential: OpenBadgeCredential,
        download: Optional[Callable[[str], bytes]] = None,
        *,
        verify_list: bool = False,
        list_pubkey_pem: Optional[Union[str, bytes]] = None,
        allow_pq: bool = False) -> None:
    """Check every credentialStatus entry, raising OB3VerificationError if the
    credential is revoked/suspended or if its status cannot be determined.

    Fail-closed: a fetch or parse failure raises rather than silently passing.
    A credential with no credentialStatus is a no-op. ``download`` defaults to
    util.download_file (HTTPS-only, size-capped); it is injectable for testing.

    The list's ``validFrom``/``validUntil`` window is always enforced (a lapsed
    or not-yet-valid list is rejected). Pass ``verify_list=True`` to also verify
    the status-list credential's own JWT-VC proof and require its issuer to
    equal the badge's issuer — supply ``list_pubkey_pem`` (the issuer's public
    key, e.g. the one that verified the badge), or rely on DID resolution when
    the badge issuer is a ``did:web``/``did:key``. Off by default so a status
    check stays a single offline-friendly fetch.

    The work one credential can ask for is bounded: more than
    :data:`MAX_STATUS_ENTRIES` entries are refused before anything is
    fetched, and within one call each distinct ``statusListCredential`` URL is
    downloaded once, however many entries name it. Only the download is
    shared: every entry is still checked in full against the list it names
    (purpose, index, ``statusSize``, validity window and, with
    ``verify_list=True``, the list's issuer and proof). Nothing is remembered
    between calls; pass a :class:`~openbadgeslib.util.CachingDownloader` for
    that.

    ``allow_pq`` is the opt-in to an ML-DSA (RFC 9964) list key, as for
    :class:`~openbadgeslib.ob3.verifier.OB3Verifier`; without it a list whose
    key is ML-DSA fails closed. It only matters with ``verify_list=True``, and
    is validated up front (it must be exactly a bool) either way.
    """
    _check_allow_pq(allow_pq)
    entries = credential.credential_status
    if len(entries) > MAX_STATUS_ENTRIES:
        raise OB3VerificationError(
            "the credential has %d credentialStatus entries, more than the %d "
            "a status check accepts" % (len(entries), MAX_STATUS_ENTRIES))
    fetch = download if download is not None else download_file
    badge_issuer = credential.issuer.id if credential.issuer else None
    # Status lists already downloaded by this call, by the exact URL an entry
    # names. Local to the call on purpose: a later verification must see a
    # revocation published in between.
    fetched: dict[str, bytes] = {}
    for entry in entries:
        _check_entry(entry, fetch, badge_issuer=badge_issuer,
                     verify_list=verify_list, list_pubkey_pem=list_pubkey_pem,
                     fetched=fetched, allow_pq=allow_pq)


def _reject_multibit_status_size(raw_size: Any, where: str) -> None:
    """Fail closed unless statusSize is absent or exactly 1.

    Only single-bit status entries are supported; a larger statusSize would
    require multi-bit decoding, and silently treating it as one bit could
    misreport a revoked/suspended credential as valid.
    """
    if raw_size is None:
        return
    try:
        size = int(raw_size)
    except (TypeError, ValueError, OverflowError):
        # OverflowError: statusSize Infinity (1e999 parses to inf)
        raise OB3VerificationError(
            "invalid statusSize in %s: %r" % (where, raw_size))
    if size != 1:
        raise OB3VerificationError(
            "unsupported statusSize %d in %s: only single-bit status entries "
            "are supported" % (size, where))


def _check_entry(entry: dict[str, Any], download: Callable[[str], bytes],
                 *, badge_issuer: Optional[str] = None,
                 verify_list: bool = False,
                 list_pubkey_pem: Optional[Union[str, bytes]] = None,
                 fetched: Optional[dict[str, bytes]] = None,
                 allow_pq: bool = False) -> None:
    # *fetched* holds the lists check_credential_status has downloaded so far
    # for this credential, by URL; only the download is skipped on a hit. An
    # entry checked on its own starts with none.
    if fetched is None:
        fetched = {}
    # Only string members can name a type or a purpose. A holder may respell
    # a signed one as a one-element array (the same RDF dataset), and an
    # issuer may sign a language-tagged value: neither is hashable, so each
    # must fail closed here as a verification error, not as a TypeError.
    types = {t for t in _as_list(entry.get("type")) if isinstance(t, str)}
    if not (types & _SUPPORTED_ENTRY_TYPES):
        raise OB3VerificationError(
            "unsupported credentialStatus type: %r" % (entry.get("type"),))

    purpose = entry.get("statusPurpose", "revocation")
    if not isinstance(purpose, str):
        raise OB3VerificationError(
            "invalid statusPurpose in credentialStatus entry: %r" % (purpose,))
    list_url = entry.get("statusListCredential")
    if not isinstance(list_url, str) or not list_url:
        raise OB3VerificationError(
            "credentialStatus is missing a statusListCredential URL")
    index = _parse_index(entry.get("statusListIndex"))

    # statusSize (bits per entry) belongs on the BitstringStatusListEntry per
    # Bitstring Status List v1.0, so read it from the entry (the list subject is
    # also checked below as defence in depth). Fail closed on a multi-bit entry.
    _reject_multibit_status_size(entry.get("statusSize"), "credentialStatus entry")

    # One download per distinct list URL: several entries may name the same
    # list (one per purpose is the usual shape), and each fetch has its own
    # time budget. A failed fetch is not remembered; it raises, which ends the
    # whole check.
    if list_url not in fetched:
        try:
            fetched[list_url] = download(list_url)
        except Exception as exc:
            # HTTPS enforcement / size cap / network errors all fail closed.
            raise OB3VerificationError(
                "could not fetch status list %s: %s" % (list_url, exc)) from exc
    raw = fetched[list_url]

    try:
        doc = _status_list_document(raw)
        subject = _subject_of(doc)
        # _bit_set below assumes exactly one bit per entry; a multi-bit list
        # would read the wrong bits and could misreport a revoked credential as
        # valid. statusSize is authoritatively on the entry (checked above); a
        # list subject may also carry a default, so fail closed on that too.
        _reject_multibit_status_size(subject.get("statusSize"), "status list")
        encoded = subject.get("encodedList")
        if not isinstance(encoded, str) or not encoded:
            raise OB3VerificationError("status list credential has no encodedList")
        bitstring = decode_encoded_list(encoded)
        list_purposes = set(_as_list(subject.get("statusPurpose")))
    except OB3VerificationError:
        raise
    except Exception as exc:
        raise OB3VerificationError(
            "malformed status list %s: %s" % (list_url, exc)) from exc

    # Reject a stale (or not-yet-valid) list so a replayed old copy cannot
    # resurrect a revoked badge. A list with no validUntil is not expired.
    _check_list_window(doc, list_url)

    # Opt-in: verify the list credential's OWN proof and bind its issuer to the
    # badge's, so a compromised status host cannot silently un-revoke.
    if verify_list:
        _verify_list_proof(raw, doc, list_url, badge_issuer, download,
                           list_pubkey_pem, allow_pq)

    # The entry's statusPurpose MUST be one the fetched status list declares,
    # otherwise the entry points at the wrong list (fail closed).
    if purpose not in list_purposes:
        raise OB3VerificationError(
            "credentialStatus statusPurpose %r is not declared by the status list "
            "%s (declares %r)" % (purpose, list_url, subject.get("statusPurpose")))

    if not _bit_set(bitstring, index):
        return

    # A set bit only invalidates the credential for revocation/suspension.
    # Any other purpose (e.g. 'message') is informational and MUST NOT fail
    # verification — statusPurpose decides the meaning of the bit.
    if purpose in ("revocation", "suspension"):
        raise OB3VerificationError(
            "Credential status '%s' is set at index %d in %s"
            % (purpose, index, list_url))


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _parse_index(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError, OverflowError):
        raise OB3VerificationError("invalid statusListIndex: %r" % (value,)) from None


def _status_list_document(raw: bytes) -> dict[str, Any]:
    """Return the status-list credential document (its top-level claims) served
    either as a JSON-LD VC document or as a compact JWT-VC string."""
    text = raw.decode('utf-8').strip()

    if text.startswith('{'):
        doc = loads_untrusted(text)
        # A JWT payload wrapper ({"vc": {...}}) or a bare VC document.
        if isinstance(doc, dict) and "credentialSubject" not in doc \
                and isinstance(doc.get("vc"), dict):
            doc = doc["vc"]
    elif text.count('.') == 2:                       # compact JWS: h.p.s
        payload = loads_untrusted(base64url_decode(text.split('.')[1]))
        doc = payload.get("vc", payload)
    else:
        raise OB3VerificationError("status list is neither JSON nor a JWT")

    if not isinstance(doc, dict):
        raise OB3VerificationError("status list credential is not an object")
    return doc


def _subject_of(doc: dict[str, Any]) -> dict[str, Any]:
    subject = doc.get("credentialSubject")
    if isinstance(subject, list):
        subject = subject[0] if subject else None
    if not isinstance(subject, dict):
        raise OB3VerificationError(
            "status list credential has no credentialSubject object")
    return subject


def _issuer_id(issuer: Any) -> Optional[str]:
    """The issuer identifier of a VC, whether given as a bare IRI or an object
    with an ``id`` (matches OpenBadgeCredential's issuer handling)."""
    if isinstance(issuer, str):
        return issuer
    if isinstance(issuer, dict):
        value = issuer.get("id")
        return value if isinstance(value, str) else None
    return None


def _check_list_window(doc: dict[str, Any], list_url: str) -> None:
    """Enforce the status list's validFrom/validUntil against wall-clock time.

    A ``validUntil`` in the past means the served list is stale — an issuer that
    stopped republishing, or a replayed old copy — so it is rejected rather than
    trusted (an old revocation.jwt would otherwise silently un-revoke). A
    ``validFrom`` in the future is likewise rejected. Absent bounds are fine.
    """
    now = datetime.now(timezone.utc)
    valid_until = doc.get("validUntil")
    if isinstance(valid_until, str):
        try:
            expires = _parse_iso(valid_until)
        except Exception as exc:
            raise OB3VerificationError(
                "status list %s has an invalid validUntil %r: %s"
                % (list_url, valid_until, exc)) from exc
        if expires < now - CLOCK_SKEW_LEEWAY:
            raise OB3VerificationError(
                "status list %s expired (validUntil %s); the issuer must "
                "republish it" % (list_url, valid_until))
    valid_from = doc.get("validFrom")
    if isinstance(valid_from, str):
        try:
            starts = _parse_iso(valid_from)
        except Exception as exc:
            raise OB3VerificationError(
                "status list %s has an invalid validFrom %r: %s"
                % (list_url, valid_from, exc)) from exc
        if starts > now + CLOCK_SKEW_LEEWAY:
            raise OB3VerificationError(
                "status list %s is not yet valid (validFrom %s)"
                % (list_url, valid_from))


def _verify_list_proof(raw: bytes, doc: dict[str, Any], list_url: str,
                       badge_issuer: Optional[str],
                       download: Callable[[str], bytes],
                       list_pubkey_pem: Optional[Union[str, bytes]],
                       allow_pq: bool = False) -> None:
    """Verify a status list credential's own JWT-VC proof and bind its issuer.

    Two checks: (1) the list's ``issuer`` must equal the badge's issuer — a
    list published by anyone else is not authoritative for this badge; (2) the
    list's JWT signature must verify under the issuer's key (``list_pubkey_pem``
    if given, else resolved from a ``did:web``/``did:key`` issuer). Fails closed.
    """
    from .verifier import OB3Verifier

    list_issuer = _issuer_id(doc.get("issuer"))
    if badge_issuer is not None and list_issuer != badge_issuer:
        raise OB3VerificationError(
            "status list %s issuer %r does not match the badge issuer %r"
            % (list_url, list_issuer, badge_issuer))

    text = raw.decode('utf-8').strip()
    if text.count('.') != 2 or text.startswith('{'):
        raise OB3VerificationError(
            "status list %s is not a signed JWT-VC, so its proof cannot be "
            "verified (verify_list=True requires a signed list)" % list_url)

    # allow_pq reaches the verifier unchanged: without it an ML-DSA list key is
    # refused right here, when the verifier pins its algorithms, before any
    # signature work — the list then fails closed like any unusable key.
    if list_pubkey_pem is not None:
        verifier = OB3Verifier(pubkey_pem=list_pubkey_pem, allow_pq=allow_pq)
    elif isinstance(list_issuer, str) and list_issuer.startswith('did:'):
        verifier = OB3Verifier.for_issuer_did(list_issuer, download=download,
                                              allow_pq=allow_pq)
    else:
        raise OB3VerificationError(
            "cannot verify status list %s: its issuer %r is not a DID — pass "
            "list_pubkey_pem" % (list_url, list_issuer))

    # _decode_payload verifies the signature with the algorithm pinned to the
    # key type; it does not enforce OB3 credential *types* (this is a
    # BitstringStatusListCredential, not an OpenBadgeCredential), which is
    # exactly what we want here. The issuer binding above is the trust anchor.
    try:
        verifier._decode_payload(text)
    except OB3VerificationError as exc:
        raise OB3VerificationError(
            "status list %s proof is invalid: %s" % (list_url, exc)) from exc


def decode_encoded_list(encoded: str) -> bytes:
    """Decode a Bitstring Status List ``encodedList`` to the raw bitstring.

    Accepts the multibase base64url prefix ``u`` (Bitstring Status List v1.0)
    or a bare string (StatusList2021), then inflates the GZIP payload. The
    ``u`` form must be strict base64url; the bare form may also use the
    standard alphabet (``+``/``/``), as StatusList2021 only says "base-64
    encoded [RFC4648]". The decompressed bitstring is capped at
    :data:`MAX_STATUS_LIST_BYTES` (5 MiB) so a crafted gzip bomb cannot
    exhaust memory — the list is fetched from a URL named in an untrusted
    credential.

    Raises:
        ValueError: *encoded* is not a non-empty string, or is not valid
            base64url / gzip.
        OB3VerificationError: the inflated bitstring exceeds the 5 MiB cap.
    """
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("encodedList must be a non-empty string")
    if encoded.startswith('u'):
        payload = encoded[1:]
    else:
        payload = encoded.translate(_STANDARD_TO_URLSAFE)
    if not payload:
        raise ValueError("encodedList is missing base64url data")
    try:
        compressed = base64url_decode(payload)
        if not compressed:
            raise ValueError("encodedList is not valid base64url")
        inflator = zlib.decompressobj(wbits=31)   # 31 => gzip framing
        out = inflator.decompress(compressed, MAX_STATUS_LIST_BYTES)
    except OB3VerificationError:
        raise
    except Exception as exc:
        raise ValueError("invalid encodedList: %s" % exc) from exc
    if inflator.unconsumed_tail:
        raise OB3VerificationError(
            "status list bitstring exceeds the %d-byte limit" % MAX_STATUS_LIST_BYTES)
    if not inflator.eof:
        raise ValueError("invalid encodedList: truncated gzip")
    return out


def _decode_encoded_list(encoded: str) -> bytes:
    """Private alias of :func:`decode_encoded_list` (kept for existing tests)."""
    return decode_encoded_list(encoded)


def set_indices(bitstring: bytes) -> frozenset[int]:
    """Return the indices of bits that are set in an MSB-first bitstring.

    The bit order matches :func:`_bit_set` / Bitstring Status List v1.0:
    index 0 is the high bit of the first byte. Pair with
    :func:`decode_encoded_list` to recover the set of revoked/suspended
    indices from a published ``encodedList``.
    """
    if not isinstance(bitstring, (bytes, bytearray)):
        raise ValueError("bitstring must be bytes")
    total = len(bitstring) * 8
    rendered = format(int.from_bytes(bitstring, "big"), "0%db" % total)
    found: set[int] = set()
    index = rendered.find("1")
    while index != -1:
        found.add(index)
        index = rendered.find("1", index + 1)
    return frozenset(found)


def _bit_set(bitstring: bytes, index: int) -> bool:
    """Return the bit at *index* in a big-endian (MSB-first) bitstring, matching
    the Bitstring Status List / StatusList2021 bit ordering."""
    if index < 0:
        raise OB3VerificationError("negative statusListIndex %d" % index)
    byte_index = index // 8
    if byte_index >= len(bitstring):
        raise OB3VerificationError(
            "statusListIndex %d is out of range for the status list" % index)
    return bool(bitstring[byte_index] & (0x80 >> (index % 8)))
