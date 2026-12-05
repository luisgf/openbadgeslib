"""
        OpenBadges Library

        Copyright (c) 2014-2026, Luis González Fernández, luisgf@luisgf.es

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

# The OID4VCI credential-format vocabulary, in one module on purpose.
#
# These identifiers appear in four places that MUST agree — the issuer
# metadata, the Credential Offer, the Credential Request the wallet sends back,
# and the badge section's `oid4vci_formats` opt-in — and a mismatch between any
# two of them is an interoperability failure that only shows up against a real
# wallet. Keeping them here means confparser (which validates the opt-in) and
# the protocol modules read the same constants rather than re-spelling string
# literals, the same reason ob3.status_list owns STATUS_PURPOSES.
#
# It also isolates a rename that is coming: OID4VCI 1.0 Final and the current
# SD-JWT VC draft moved the SD-JWT format identifier from `vc+sd-jwt` to
# `dc+sd-jwt`. When the wallets this library targets follow, that is an edit to
# one constant here plus a compatibility alias, not a grep across the package.

from typing import Dict, Tuple

from ..keys import KeyType

#: OB 3.0 as a compact JWT-VC. Revocable: the credential carries a
#: `credentialStatus` pointing at a Bitstring Status List.
FORMAT_JWT_VC_JSON = 'jwt_vc_json'

#: OB 3.0 as an SD-JWT VC (the EUDI track). Selectively disclosable and
#: key-bound via `cnf`, but IRREVOCABLE — see ob3.eudi.issue_badge_sd_jwt,
#: which refuses a credential carrying a credentialStatus (#226).
FORMAT_SD_JWT_VC = 'vc+sd-jwt'

#: Every format this library can issue over OID4VCI, in metadata order.
#: `ldp_vc` is deliberately absent: a document with an embedded proof is not a
#: token, so it does not fit the Credential Response shape without a separate
#: encoding decision.
OID4VCI_FORMATS = (FORMAT_JWT_VC_JSON, FORMAT_SD_JWT_VC)

#: Formats that cannot be signed with an RSA key. SD-JWT VC has no RSA
#: algorithm profile, so a badge section pairing `key_type = RSA` with
#: `vc+sd-jwt` is a configuration that can never issue — rejected at config
#: load rather than mid-request. The name predates ML-DSA: it means "not RSA",
#: not "EC keys only" — an ML-DSA key may sign these too, see
#: ML_DSA_FORMATS. FORMATS_BY_KEY_TYPE is the complete rule.
EC_ONLY_FORMATS = (FORMAT_SD_JWT_VC,)

#: Formats an ML-DSA (RFC 9964) badge key can sign — EXPERIMENTAL. Both are
#: JWS formats: for each, OpenID4VCI 1.0 says the
#: credential_signing_alg_values_supported values "SHOULD be one of those JWS
#: Algorithm Names defined in [IANA.JOSE]" (Appendix A.1.1.2 for jwt_vc_json,
#: A.3.2 for dc+sd-jwt), and RFC 9964 registers ML-DSA-44/65/87 there; RFC 9901
#: §9.1 leaves the choice of JWS algorithm to the application. ML-DSA alone
#: is outside the EUDI profile, though: HAIP 1.0 §7 says implementations
#: "MUST, at a minimum, support" ES256, and the ECCG Agreed Cryptographic
#: Mechanisms v2.0 that the EUDI ARF points to (Annex 2, OIA_03) note in §5.2
#: that ML-DSA "shouldn't be used in a standalone way" but combined with a
#: classically secure mechanism — for JOSE, composite signatures are still an
#: IETF draft.
ML_DSA_FORMATS = (FORMAT_JWT_VC_JSON, FORMAT_SD_JWT_VC)

#: The formats each badge key type can sign, for every KeyType: one explicit
#: entry each, so a key type added to KeyType is a test failure here rather
#: than a silent "allowed" or "refused" somewhere downstream.
FORMATS_BY_KEY_TYPE: Dict[KeyType, Tuple[str, ...]] = {
    KeyType.RSA: tuple(f for f in OID4VCI_FORMATS if f not in EC_ONLY_FORMATS),
    KeyType.ECC: OID4VCI_FORMATS,
    KeyType.ED25519: OID4VCI_FORMATS,
    KeyType.ML_DSA_44: ML_DSA_FORMATS,
    KeyType.ML_DSA_65: ML_DSA_FORMATS,
    KeyType.ML_DSA_87: ML_DSA_FORMATS,
}


def key_type_signs_format(key_type: KeyType, credential_format: str) -> bool:
    """True if a badge key of *key_type* can sign *credential_format*.

    False for a key type or format this table does not know: unknown is
    refused, never assumed."""
    return credential_format in FORMATS_BY_KEY_TYPE.get(key_type, ())


#: Formats that can carry revocation/suspension status. A badge that opts into
#: a format outside this set gets an irrevocable credential, which the offer
#: path refuses to combine with a configured status list.
REVOCABLE_FORMATS = (FORMAT_JWT_VC_JSON,)
