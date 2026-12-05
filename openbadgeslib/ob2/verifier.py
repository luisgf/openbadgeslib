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

import logging
import re
from datetime import datetime, timezone
from typing import Any, Callable, List, Optional, Union
from urllib.parse import unquote_to_bytes, urlparse, urlsplit

from .models import Assertion, CryptographicKey, hash_identity, _parse_iso
from ..errors import ErrorParsingFile, UnknownKeyType, LibOpenBadgesException
from ..keys import detect_key_type, is_ml_dsa, key_to_pem
from ..util import CLOCK_SKEW_LEEWAY, download_file
from .._jws import utils as jws_utils
from .._jws import verify_block as jws_verify_block
from .._jws.exceptions import JWSException
from .. import baking

logger = logging.getLogger(__name__)


class OB2VerificationError(LibOpenBadgesException):
    """Raised when an OpenBadges 2.0 assertion fails verification.

    Inherits from LibOpenBadgesException so callers can catch every library
    error (OB1/OB2/OB3) with a single ``except``.
    """


class OB2Verifier:
    """Verifies strict OpenBadges 2.0 assertions (JWS compact serialization).

    Two verification models are supported, selected by the assertion's
    ``verification.type``:

    * **SignedBadge** — the baked JWS is verified. The verification key is
      either the operator-supplied trusted key (recommended), or, when none is
      given, resolved from ``verification.creator`` (a CryptographicKey
      document) whose ``owner``/``publicKey`` back-link to the issuer Profile is
      checked. A key resolved from the badge itself proves internal consistency
      only, not issuer identity.
    * **HostedBadge** — the assertion is fetched over HTTPS from its own ``id``;
      that retrieval (scoped to the issuer's origin) is the trust anchor, per
      the OB 2.0 hosted model. The baked JWS is verified as non-gating
      defence-in-depth only, so the fetched document — not the baked one — is
      what every check runs on and what ``verify()`` returns.

    Args:
        pubkey_pem: Optional PEM-encoded trusted public key. When supplied it is
                    used to verify SignedBadge assertions and skips resolving the
                    badge-declared key.
        download: Optional ``url -> bytes`` fetcher used by hosted verification
                  (assertion id, BadgeClass, issuer Profile, revocation list).
                  Defaults to :func:`download_file` (HTTPS-only, size-capped).
    """

    def __init__(self, pubkey_pem: Optional[Any] = None, *,
                 download: Optional[Callable[[str], bytes]] = None) -> None:
        self.trusted_pubkey_pem: Optional[Union[str, bytes]] = None
        self._download: Callable[[str], bytes] = (
            download if download is not None else download_file)
        if pubkey_pem is not None:
            pem = key_to_pem(pubkey_pem)
            try:
                key_type = detect_key_type(pem)
            except UnknownKeyType as exc:
                raise OB2VerificationError(
                    "Unsupported verification key type: %s" % exc) from exc
            if is_ml_dsa(key_type):
                # ML-DSA is not defined for OB 2.0 JWS; refuse at construction
                # rather than fail later inside verification.
                raise OB2VerificationError(
                    "Unsupported verification key type: ML-DSA is not defined "
                    "for OpenBadges 2.0 (RFC 9964 covers OB 3.0 JWT-VC only)")
            self.trusted_pubkey_pem = pem

    # ── verification ─────────────────────────────────────────────────────────────

    def verify(self, token: str, expected_recipient: Optional[str] = None,
               check_revocation: bool = False) -> Assertion:
        """Verify a compact-JWS OB 2.0 assertion token.

        Returns the decoded :class:`~openbadgeslib.ob2.models.Assertion` on
        success; raises :class:`OB2VerificationError` on any failure. For a
        HostedBadge the returned assertion is the one **fetched from its id**
        (the trust anchor), not the copy baked into the image — so a member the
        baked copy alone carried, such as ``evidence`` or ``narrative``, never
        reaches the caller.

        ``expected_recipient`` (an email) additionally binds the assertion to a
        recipient by re-hashing it with the embedded salt. ``check_revocation``
        (network) fetches the issuer's RevocationList and rejects a revoked
        assertion.
        """
        body = self._decode_body(token)
        try:
            assertion = Assertion.from_dict(body)
        except ValueError as exc:
            raise OB2VerificationError("Malformed OB 2.0 assertion: %s" % exc) from exc

        if assertion.verification.type == "HostedBadge":
            # The fetched copy is the trust anchor, so it replaces the local one:
            # every check below (and the returned object) must speak for the
            # document the issuer serves, not the one baked into the image.
            assertion = self._verify_hosted(assertion, token)
        else:
            self._verify_signed(assertion, token)

        self._check_expiration(assertion)

        if expected_recipient is not None:
            self._check_identity(assertion, expected_recipient)

        if check_revocation:
            self._check_revocation(assertion)

        return assertion

    def verify_hosted(self, document: Union[str, dict[str, Any]], *,
                      expected_recipient: Optional[str] = None,
                      check_revocation: bool = False) -> Assertion:
        """Verify a hosted OB 2.0 assertion JSON document (not a compact JWS).

        *document* is the assertion as a dict or a JSON string. The hosted
        model is fetch-from-id: the copy served at ``assertion.id`` is the
        trust anchor (scoped to the issuer Profile), so this does not
        synthesize a dummy JWS. Defence-in-depth JWS verification inside
        :meth:`_verify_hosted` is skipped when there is no token.

        ``expected_recipient`` and ``check_revocation`` behave as in
        :meth:`verify`. Raises :class:`OB2VerificationError` if the document
        is not a HostedBadge assertion or if any check fails.
        """
        parsed = self._hosted_document(document)
        try:
            assertion = Assertion.from_dict(parsed)
        except ValueError as exc:
            raise OB2VerificationError(
                "Malformed OB 2.0 assertion: %s" % exc) from exc
        if assertion.verification.type != "HostedBadge":
            raise OB2VerificationError(
                "verify_hosted() requires verification.type HostedBadge, got %r"
                % assertion.verification.type)

        assertion = self._verify_hosted(assertion, "")

        self._check_expiration(assertion)

        if expected_recipient is not None:
            self._check_identity(assertion, expected_recipient)

        if check_revocation:
            self._check_revocation(assertion)

        return assertion

    @staticmethod
    def _hosted_document(document: Union[str, dict[str, Any]]) -> dict[str, Any]:
        """Parse a hosted assertion from a dict or JSON string (never a JWS)."""
        if isinstance(document, str):
            text = document.strip()
            if text.count('.') == 2 and not text.startswith('{'):
                raise OB2VerificationError(
                    "verify_hosted() expects a hosted assertion JSON document, "
                    "not a compact JWS; use verify() for SignedBadge tokens")
            try:
                parsed = jws_utils.from_json(text)
            except Exception as exc:
                raise OB2VerificationError(
                    "hosted assertion is not valid JSON: %s" % exc) from exc
        elif isinstance(document, dict):
            parsed = document
        else:
            raise OB2VerificationError(
                "hosted assertion must be a dict or JSON string")
        if not isinstance(parsed, dict):
            raise OB2VerificationError("hosted assertion is not a JSON object")
        return parsed

    # ── signed path ──────────────────────────────────────────────────────────────

    def _verify_signed(self, assertion: Assertion, token: str) -> None:
        """Verify the baked JWS of a SignedBadge assertion."""
        if self.trusted_pubkey_pem is not None:
            # Operator vouches for this key; verify against it directly.
            self._verify_jws(token, self.trusted_pubkey_pem)
            return

        # No trusted key: resolve the key the badge itself points to. This only
        # proves internal consistency (the caller/CLI marks it untrusted).
        creator = assertion.verification.creator
        if not creator:
            raise OB2VerificationError(
                "SignedBadge assertion has no verification.creator and no trusted "
                "key was supplied; cannot resolve a verification key")
        key = self._resolve_creator(creator)
        self._verify_jws(token, key.public_key_pem.encode('utf-8'))
        self._check_key_ownership(assertion, key)

    def _resolve_creator(self, creator_url: str) -> CryptographicKey:
        """Fetch and parse the CryptographicKey document at ``creator_url``."""
        data = self._fetch_json(creator_url, "CryptographicKey")
        try:
            return CryptographicKey.from_dict(data)
        except ValueError as exc:
            raise OB2VerificationError(
                "Malformed CryptographicKey at %s: %s" % (creator_url, exc)) from exc

    def _check_key_ownership(self, assertion: Assertion, key: CryptographicKey) -> None:
        """Verify the CryptographicKey ↔ issuer Profile bidirectional link.

        The key's ``owner`` must be the issuer Profile, and that Profile's
        ``publicKey`` must list this key's ``id`` — otherwise an attacker could
        point ``creator`` at a self-hosted key unrelated to the issuer.
        """
        issuer = self._fetch_issuer(assertion)
        issuer_id = issuer.get("id")
        if not isinstance(issuer_id, str) or issuer_id != key.owner:
            raise OB2VerificationError(
                "CryptographicKey owner %r does not match the issuer Profile id %r"
                % (key.owner, issuer_id))
        public_keys = _public_key_ids(issuer.get("publicKey"))
        if key.id not in public_keys:
            raise OB2VerificationError(
                "Issuer Profile %r does not list the CryptographicKey %r in its "
                "publicKey" % (issuer_id, key.id))

    # ── hosted path ──────────────────────────────────────────────────────────────

    def _verify_hosted(self, assertion: Assertion, token: str) -> Assertion:
        """Verify a HostedBadge assertion by fetching its ``id`` over HTTPS and
        return the AUTHORITATIVE assertion parsed from that fetch.

        The fetched document is the authoritative copy; its origin must fall
        within the issuer's scope (default: same origin as the issuer Profile
        ``id``; or the issuer's ``verification.startsWith`` / ``allowedOrigins``
        when declared). The baked JWS is verified only as non-gating
        defence-in-depth.

        Returning the fetched assertion — rather than reconciling a fixed list
        of members and keeping the local one — is what makes "the hosted copy is
        the trust anchor" true for the *whole* document. Only id/recipient/badge/
        issuedOn/expires used to be compared, so ``image``, ``evidence`` and
        ``narrative`` stayed holder-controlled on a badge reported valid and
        trusted (the baked JWS is non-gating here, so a re-baked local copy costs
        the holder nothing). The equality checks below stay: they still catch a
        local copy claiming an ``id`` that legitimately hosts something else.
        Consequence: the served document must itself be a valid OB 2.0 Assertion.
        """
        assert assertion.id is not None
        fetched = self._fetch_json(assertion.id, "hosted assertion")

        # The fetched copy must match the local (baked) claims, so a tampered
        # local file cannot claim an id that legitimately hosts something else.
        local = assertion.to_dict()
        for field_name in ("id", "recipient", "badge"):
            if fetched.get(field_name) != local.get(field_name):
                raise OB2VerificationError(
                    "Hosted assertion at %s does not match the badge's local "
                    "claims (field %r differs)" % (assertion.id, field_name))

        # issuedOn is compared as a timestamp, not a raw string, so a
        # conformant host serving the semantically-identical form (a +00:00
        # offset instead of Z, or microseconds) is not falsely rejected.
        try:
            same_issued = (_parse_iso(fetched.get("issuedOn"), "hosted issuedOn")
                           == _parse_iso(local.get("issuedOn"), "assertion.issuedOn"))
        except ValueError:
            same_issued = False
        if not same_issued:
            raise OB2VerificationError(
                "Hosted assertion at %s does not match the badge's local "
                "claims (field 'issuedOn' differs)" % (assertion.id,))

        # expires governs validity, so the authoritative hosted copy must agree
        # with the local claim; otherwise a holder could strip or extend the
        # local expires (the baked JWS is non-gating for a hosted badge) to
        # defeat the expiration check. Compared as a timestamp like issuedOn;
        # present on only one side is a mismatch.
        fetched_expires = fetched.get("expires")
        local_expires = local.get("expires")
        expires_ok = (fetched_expires is None) == (local_expires is None)
        if expires_ok and fetched_expires is not None:
            try:
                expires_ok = (_parse_iso(fetched_expires, "hosted expires")
                              == _parse_iso(local_expires, "assertion.expires"))
            except ValueError:
                expires_ok = False
        if not expires_ok:
            raise OB2VerificationError(
                "Hosted assertion at %s does not match the badge's local "
                "claims (field 'expires' differs)" % (assertion.id,))

        # Everything reconciled: adopt the served document as the assertion this
        # verification speaks for. It must parse as a strict OB 2.0 Assertion —
        # it IS the assertion, not a copy of it.
        try:
            authoritative = Assertion.from_dict(fetched)
        except ValueError as exc:
            raise OB2VerificationError(
                "Hosted assertion at %s is not a valid OpenBadges 2.0 Assertion: %s"
                % (assertion.id, exc)) from exc

        issuer = self._fetch_issuer(authoritative)
        # assertion.id is the fetched id (proven equal above) and is known
        # non-None, which authoritative.id is only by from_dict's contract.
        self._check_hosted_scope(assertion.id, issuer)

        # Defence-in-depth: if the baked token also carries a resolvable key,
        # verify it, but never fail the hosted verdict on it (a hosted badge is
        # not required to be signed at all). The creator comes from the
        # authoritative copy, so this never dereferences a holder-chosen URL.
        # verify_hosted() passes an empty token (there is no JWS); skip then.
        if token:
            try:
                if self.trusted_pubkey_pem is not None:
                    self._verify_jws(token, self.trusted_pubkey_pem)
                elif authoritative.verification.creator:
                    key = self._resolve_creator(authoritative.verification.creator)
                    self._verify_jws(token, key.public_key_pem.encode('utf-8'))
            except OB2VerificationError as exc:
                logger.debug("Hosted assertion %s: baked JWS did not verify (%s); "
                             "hosted trust comes from the HTTPS fetch, not the signature.",
                             assertion.id, exc)
        return authoritative

    def _check_hosted_scope(self, assertion_id: str, issuer: dict[str, Any]) -> None:
        """Enforce the OB 2.0 hosted-verification scope for ``assertion_id``."""
        verification = issuer.get("verification")
        if isinstance(verification, dict):
            starts_with = _as_str_list(verification.get("startsWith"))
            allowed_origins = _as_str_list(verification.get("allowedOrigins"))
            if starts_with:
                if not any(_url_starts_with(assertion_id, prefix)
                           for prefix in starts_with):
                    raise OB2VerificationError(
                        "Hosted assertion id %s is outside the issuer's declared "
                        "startsWith scope" % assertion_id)
                return
            if allowed_origins:
                host = urlparse(assertion_id).hostname or ""
                if host not in allowed_origins:
                    raise OB2VerificationError(
                        "Hosted assertion id %s origin is not in the issuer's "
                        "allowedOrigins" % assertion_id)
                return

        # Default scope: same origin as the issuer Profile id.
        issuer_id = issuer.get("id")
        if not isinstance(issuer_id, str) or not _same_origin(assertion_id, issuer_id):
            raise OB2VerificationError(
                "Hosted assertion id %s is not same-origin with the issuer Profile "
                "id %r (no startsWith/allowedOrigins declared)" % (assertion_id, issuer_id))

    # ── shared checks ────────────────────────────────────────────────────────────

    def _check_expiration(self, assertion: Assertion) -> None:
        now = datetime.now(timezone.utc)
        if assertion.expires is not None \
                and assertion.expires < now - CLOCK_SKEW_LEEWAY:
            raise OB2VerificationError(
                "Assertion has expired (expires %s)" % assertion.expires.isoformat())
        if assertion.issued_on is not None \
                and assertion.issued_on > now + CLOCK_SKEW_LEEWAY:
            raise OB2VerificationError(
                "Assertion is not yet valid (issuedOn %s)" % assertion.issued_on.isoformat())

    def _check_identity(self, assertion: Assertion, expected_recipient: str) -> None:
        recipient = assertion.recipient
        if recipient.hashed:
            expected = hash_identity(expected_recipient, recipient.salt)
        else:
            expected = expected_recipient
        if expected != recipient.identity:
            raise OB2VerificationError(
                "Recipient mismatch: assertion is not for %s" % expected_recipient)

    def _check_revocation(self, assertion: Assertion) -> None:
        issuer = self._fetch_issuer(assertion)
        revocation_url = issuer.get("revocationList")
        if not revocation_url:
            return   # issuer publishes no revocations → not revoked
        if not isinstance(revocation_url, str):
            raise OB2VerificationError("issuer.revocationList must be a string URL")
        revocation = self._fetch_json(revocation_url, "RevocationList")
        revoked = revocation.get("revokedAssertions")
        if not isinstance(revoked, list):
            return   # empty/absent list → not revoked
        for entry in revoked:
            if isinstance(entry, str):
                if entry == assertion.id:
                    raise OB2VerificationError("Assertion %s has been revoked" % assertion.id)
            elif isinstance(entry, dict):
                if entry.get("id") == assertion.id:
                    reason = entry.get("revocationReason")
                    raise OB2VerificationError(
                        "Assertion %s has been revoked%s"
                        % (assertion.id, ": %s" % reason if reason else ""))

    # ── network / decode helpers ─────────────────────────────────────────────────

    def _fetch_issuer(self, assertion: Assertion) -> dict[str, Any]:
        """Resolve the issuer Profile via the assertion's BadgeClass ``badge`` URL.

        An embedded Profile object is not trusted: its ``id`` is fetched and
        that retrieved document is the trust anchor (scope, revocation). A
        holder-supplied BadgeClass could otherwise name a real issuer ``id``
        while writing its own ``startsWith`` / ``revocationList`` (#315).
        """
        badge = self._fetch_json(assertion.badge, "BadgeClass")
        issuer = badge.get("issuer")
        if isinstance(issuer, dict):
            issuer_url = issuer.get("id")
            if not isinstance(issuer_url, str) or not issuer_url:
                raise OB2VerificationError(
                    "BadgeClass at %s has an embedded issuer with no id"
                    % assertion.badge)
        elif isinstance(issuer, str) and issuer:
            issuer_url = issuer
        else:
            raise OB2VerificationError(
                "BadgeClass at %s has no valid 'issuer'" % assertion.badge)
        fetched = self._fetch_json(issuer_url, "issuer Profile")
        fetched_id = fetched.get("id")
        if isinstance(fetched_id, str) and fetched_id != issuer_url:
            raise OB2VerificationError(
                "Issuer Profile at %s has id %r, expected %r"
                % (issuer_url, fetched_id, issuer_url))
        return fetched

    def _fetch_json(self, url: str, where: str) -> dict[str, Any]:
        try:
            raw = self._download(url)
        except Exception as exc:
            raise OB2VerificationError(
                "Could not fetch %s at %s: %s" % (where, url, exc)) from exc
        if not raw:
            raise OB2VerificationError("Empty %s document at %s" % (where, url))
        try:
            data = jws_utils.from_json(raw)
        except Exception as exc:
            raise OB2VerificationError(
                "%s at %s is not valid JSON: %s" % (where, url, exc)) from exc
        if not isinstance(data, dict):
            raise OB2VerificationError("%s at %s is not a JSON object" % (where, url))
        return data

    def _decode_body(self, token: str) -> Any:
        """Split a compact JWS and return its decoded (JSON) payload."""
        try:
            _, payload_b64, _ = token.split(".")
        except ValueError as exc:
            raise OB2VerificationError(
                "Malformed JWS: expected header.payload.signature") from exc
        try:
            return jws_utils.decode(payload_b64.encode("ascii"))
        except Exception as exc:
            raise OB2VerificationError("Malformed JWS payload: %s" % exc) from exc

    def _verify_jws(self, token: str, key: Any) -> None:
        """Verify a compact JWS signature, raising OB2VerificationError on failure."""
        try:
            jws_verify_block(token.encode("utf-8"), key)
        except JWSException as exc:
            raise OB2VerificationError("Invalid signature: %s" % exc) from exc

    # ── token extraction ─────────────────────────────────────────────────────────

    @staticmethod
    def extract_token_from_svg(svg_bytes: bytes) -> str:
        """Extract the JWS token embedded in a baked OB 2.0 SVG badge."""
        try:
            token = baking.extract_svg(svg_bytes)
        except Exception as exc:
            raise ErrorParsingFile("Could not parse SVG: %s" % exc) from exc
        if token is None:
            raise OB2VerificationError("No openbadges:assertion element found in SVG")
        return token

    @staticmethod
    def extract_token_from_png(png_bytes: bytes) -> str:
        """Extract the JWS token embedded in a baked OB 2.0 PNG badge."""
        try:
            token = baking.extract_png(png_bytes)
        except baking.DecompressionLimitExceeded as exc:
            raise OB2VerificationError(str(exc)) from exc
        except Exception as exc:
            raise ErrorParsingFile("Could not parse PNG: %s" % exc) from exc
        if token is None:
            raise OB2VerificationError("No openbadges iTXt chunk found in PNG")
        return token


def _as_str_list(value: Any) -> List[str]:
    """Normalise a value that may be a single string or a list into a str list."""
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [v for v in value if isinstance(v, str)]
    return []


def _public_key_ids(value: Any) -> List[str]:
    """The CryptographicKey ids declared in a Profile's ``publicKey``.

    ``publicKey`` may be a single value or a list, and each entry may be a
    string IRI or an embedded ``CryptographicKey`` object (both conformant OB
    2.0). Returns the ids, taking an embedded object's ``id``.
    """
    ids: List[str] = []
    for item in (value if isinstance(value, list) else [value]):
        if isinstance(item, str):
            ids.append(item)
        elif isinstance(item, dict) and isinstance(item.get("id"), str):
            ids.append(item["id"])
    return ids


def _same_origin(a: str, b: str) -> bool:
    """Return True if two URLs share scheme + host + port (their origin)."""
    pa, pb = urlparse(a), urlparse(b)
    return (pa.scheme, pa.hostname, pa.port) == (pb.scheme, pb.hostname, pb.port)


# A percent-escape still there after one decoding: the path was encoded twice.
_RESIDUAL_ESCAPE = re.compile(r'%[0-9A-Fa-f]{2}')


def _scope_path(raw: str) -> Optional[str]:
    """The path every server resolves *raw* to, or None if they can disagree.

    *raw* is a URL path as written. The request goes out with it untouched and
    the server that answers normalises it, so a scope test on the written
    form says nothing about the file that is served: ``/assertions/../uploads/
    x.json`` starts with ``/assertions/`` and is ``/uploads/x.json`` (#339).
    Rather than guess which normalisation a given server applies, the path is
    decoded once and refused unless that form can only be read one way:

    * no ``.`` or ``..`` segment, bare or with path parameters (``..;x``,
      which a servlet container strips before it resolves the segment);
    * no empty segment (``//``) other than what a trailing slash leaves;
    * no backslash and no encoded slash (``%5c``, ``%2f``), which some servers
      take for a separator and some for part of a name;
    * no escape left after the one decoding (``%252e``), which a second
      decoder downstream would turn into any of the above;
    * no control character, which a URL parser may drop (``.%09.``) or stop at
      (``%00``), and no escape that is not UTF-8, which covers the overlong
      spellings of ``.`` and ``/`` (``%c0%ae``, ``%c0%af``).

    What is returned is the decoded path, so the two sides of the comparison
    agree on ``%41`` and ``A``.
    """
    raw = raw or '/'
    try:
        path = unquote_to_bytes(raw).decode('utf-8')
    except UnicodeError:
        return None
    if (path.count('/') != raw.count('/') or '\\' in path
            or _RESIDUAL_ESCAPE.search(path)
            or any(c < ' ' or c == '\x7f' for c in path)):
        return None
    segments = path.split('/')
    # The leading slash leaves an empty first item and a trailing one an empty
    # last item; an empty item anywhere else is a "//".
    if '' in segments[1:-1]:
        return None
    if any(s.partition(';')[0] in ('.', '..') for s in segments):
        return None
    return path


def _url_starts_with(url: str, prefix: str) -> bool:
    """True if *url* is in the hosted scope declared by *prefix*.

    A raw ``str.startswith`` treats ``https://issuer.example`` as a prefix of
    ``https://issuer.example.attacker.tld/…`` (and similar userinfo tricks).
    Require the same origin, then a path that equals the prefix path or is
    a strict path-segment descendant (#314). The paths compared are the ones
    a server resolves (:func:`_scope_path`); a URL or a prefix whose path
    servers can read in more than one way is in no scope (#339).
    """
    if not prefix:
        return False
    if not _same_origin(url, prefix):
        return False
    # urlsplit, not urlparse: the latter moves the ";parameters" of the last
    # segment out of the path, and they are part of what is compared here.
    upath = _scope_path(urlsplit(url).path)
    ppath = _scope_path(urlsplit(prefix).path)
    if upath is None or ppath is None:
        return False
    if upath == ppath:
        return True
    if not ppath.endswith('/'):
        ppath += '/'
    return upath.startswith(ppath)
