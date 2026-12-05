"""ML-DSA (RFC 9964) on the EUDI SD-JWT VC track — the EXPERIMENTAL opt-in.

An ML-DSA issuer key signs the issuer JWT under its own parameter set; a
verifier refuses such a badge unless it passes ``allow_pq=True``; the same flag
covers an ML-DSA holder key, an ML-DSA x5c chain and an ML-DSA status-list
token (openvc-core >=1.39.0); and a classical key behaves exactly as before,
flag or not.

Needs the [eudi] extra (openvc-core) and a cryptography backend with ML-DSA:
the ML-DSA key fixtures skip without the latter.
"""
import base64
import json

import pytest

from openbadgeslib.ob3.eudi import (
    OB3_SD_JWT_VCT,
    EudiError,
    badge_credential_configuration,
    badge_to_sd_jwt_claims,
    issue_badge_sd_jwt,
    status_list_token_resolver,
    verify_badge_sd_jwt,
)

pytest.importorskip("openvc.keys")

PARAMETER_SETS = ("44", "65", "87")


def _keypair(request, size):
    return (request.getfixturevalue("mldsa%s_priv_pem" % size),
            request.getfixturevalue("mldsa%s_pub_pem" % size))


def _header(token):
    segment = token.split("~", 1)[0].split(".", 1)[0]
    return json.loads(base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4)))


@pytest.fixture
def no_suite_verify(monkeypatch):
    """Record any call into openvc-core's SD-JWT verify (where the crypto is)."""
    from openvc.proof.sd_jwt import SdJwtVcProofSuite
    calls = []

    def spy(self, *args, **kwargs):
        calls.append((args, kwargs))
        raise AssertionError("openvc-core verify reached")

    monkeypatch.setattr(SdJwtVcProofSuite, "verify", spy)
    return calls


# ── issuance + verification round trip ──────────────────────────────────────

@pytest.mark.parametrize("size", PARAMETER_SETS)
def test_roundtrip_with_opt_in(request, ob3_credential, size):
    priv, pub = _keypair(request, size)
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=priv)
    assert _header(token)["alg"] == "ML-DSA-%s" % size
    result = verify_badge_sd_jwt(token, pubkey_pem=pub, allow_pq=True)
    assert result.issuer == ob3_credential.issuer.id
    assert result.vct == OB3_SD_JWT_VCT
    assert result.claims["achievement"]["name"] == ob3_credential.achievement.name
    assert result.claims["credentialSubject"]["id"] == ob3_credential.recipient_id


def test_selective_disclosure(ob3_credential, mldsa65_priv_pem, mldsa65_pub_pem):
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem)
    issuer_jwt_only = token.split("~", 1)[0] + "~"
    result = verify_badge_sd_jwt(issuer_jwt_only, pubkey_pem=mldsa65_pub_pem,
                                 allow_pq=True)
    assert result.claims["achievement"]["name"] == ob3_credential.achievement.name
    assert "credentialSubject" not in result.claims


def test_classical_holder_key_binding(ob3_credential, mldsa65_priv_pem,
                                      mldsa65_pub_pem):
    from openvc.keys import P256SigningKey
    from openvc.proof.sd_jwt import SdJwtVcProofSuite

    holder = P256SigningKey.generate(kid="did:example:holder#0")
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem,
                               holder_jwk=holder.public_jwk())
    presentation = SdJwtVcProofSuite().create_presentation(
        token, holder_key=holder, audience="https://verifier.example", nonce="n-1")
    result = verify_badge_sd_jwt(
        presentation, pubkey_pem=mldsa65_pub_pem, allow_pq=True,
        audience="https://verifier.example", nonce="n-1", require_key_binding=True)
    assert result.key_bound is True


def test_issued_with_a_status_reference(ob3_credential, mldsa65_priv_pem,
                                        mldsa65_pub_pem):
    from openvc.status.issue import build_token_status_reference
    status = build_token_status_reference(uri="https://example.com/sl/1", index=3)
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem,
                               status=status)
    result = verify_badge_sd_jwt(token, pubkey_pem=mldsa65_pub_pem, allow_pq=True)
    assert result.claims["status"]["status_list"]["idx"] == 3


# ── the verifier's opt-in ────────────────────────────────────────────────────

@pytest.mark.parametrize("size", PARAMETER_SETS)
def test_default_refuses_before_any_crypto(request, ob3_credential, size,
                                           no_suite_verify):
    priv, pub = _keypair(request, size)
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=priv)
    with pytest.raises(EudiError, match="EXPERIMENTAL.*allow_pq=True") as caught:
        verify_badge_sd_jwt(token, pubkey_pem=pub)
    assert "ML-DSA-%s" % size in str(caught.value)
    assert no_suite_verify == []


def test_explicit_false_refuses(ob3_credential, mldsa65_priv_pem, mldsa65_pub_pem):
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem)
    with pytest.raises(EudiError, match="allow_pq=True"):
        verify_badge_sd_jwt(token, pubkey_pem=mldsa65_pub_pem, allow_pq=False)


@pytest.mark.parametrize("value", ["true", "false", 1, 0, None, [True]])
def test_allow_pq_must_be_a_bool(ob3_credential, ed25519_priv_pem,
                                 ed25519_pub_pem, value):
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=ed25519_priv_pem)
    with pytest.raises(EudiError, match="allow_pq must be True or False"):
        verify_badge_sd_jwt(token, pubkey_pem=ed25519_pub_pem, allow_pq=value)


def test_parameter_set_mismatch_refused_before_crypto(
        ob3_credential, mldsa44_priv_pem, mldsa65_pub_pem, no_suite_verify):
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa44_priv_pem)
    with pytest.raises(EudiError, match="alg ML-DSA-44 but the pinned key is ML-DSA-65"):
        verify_badge_sd_jwt(token, pubkey_pem=mldsa65_pub_pem, allow_pq=True)
    assert no_suite_verify == []


def test_wrong_key_same_parameter_set_fails(ob3_credential, mldsa65_priv_pem):
    from openbadgeslib.keys import KeyMLDSA, KeyType
    _, other_pub = KeyMLDSA(KeyType.ML_DSA_65).generate_keypair()
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem)
    with pytest.raises(EudiError, match="verification failed"):
        verify_badge_sd_jwt(token, pubkey_pem=other_pub, allow_pq=True)


def test_classical_key_unchanged_by_the_flag(ob3_credential, ecc_priv_pem, ecc_pub_pem):
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=ecc_priv_pem)
    assert _header(token)["alg"] == "ES256"
    for flag in (False, True):
        result = verify_badge_sd_jwt(token, pubkey_pem=ecc_pub_pem, allow_pq=flag)
        assert result.issuer == ob3_credential.issuer.id


def test_flag_does_not_widen_a_classical_pin(ob3_credential, mldsa65_priv_pem,
                                             ecc_pub_pem, no_suite_verify):
    # An ML-DSA-signed token pinned to an ES256 key is refused before any
    # crypto, whatever the flag.
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem)
    for flag in (False, True):
        with pytest.raises(EudiError, match="pinned key is a classical one"):
            verify_badge_sd_jwt(token, pubkey_pem=ecc_pub_pem, allow_pq=flag)
    assert no_suite_verify == []


# ── holder binding to an ML-DSA key (AKP cnf.jwk) ────────────────────────────

AUD, NONCE = "https://verifier.example", "n-1"


def _pq_holder(alg="ML-DSA-65"):
    from openvc.keys import MLDSASigningKey
    return MLDSASigningKey.generate("did:example:holder#0", alg=alg)


def _present(token, holder):
    from openvc.proof.sd_jwt import SdJwtVcProofSuite
    return SdJwtVcProofSuite(allow_pq=True).create_presentation(
        token, holder_key=holder, audience=AUD, nonce=NONCE)


@pytest.mark.parametrize("issuer", ["mldsa65", "ecc"])
def test_akp_holder_key_binding_roundtrip(request, ob3_credential, issuer):
    priv = request.getfixturevalue(issuer + "_priv_pem")
    pub = request.getfixturevalue(issuer + "_pub_pem")
    holder = _pq_holder("ML-DSA-44")
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=priv,
                               holder_jwk=holder.public_jwk())
    result = verify_badge_sd_jwt(
        _present(token, holder), pubkey_pem=pub, allow_pq=True,
        audience=AUD, nonce=NONCE, require_key_binding=True)
    assert result.key_bound is True
    assert result.confirmation["jwk"]["kty"] == "AKP"


def test_akp_key_binding_needs_the_opt_in(ob3_credential, ecc_priv_pem, ecc_pub_pem,
                                          no_suite_verify):
    # A classical issuer key, an ML-DSA holder proof: refused before any crypto
    # unless the verifier opted in.
    holder = _pq_holder()
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=ecc_priv_pem,
                               holder_jwk=holder.public_jwk())
    with pytest.raises(EudiError, match="Key Binding JWT is signed with ML-DSA-65"):
        verify_badge_sd_jwt(_present(token, holder), pubkey_pem=ecc_pub_pem,
                            audience=AUD, nonce=NONCE, require_key_binding=True)
    assert no_suite_verify == []


def test_akp_cnf_without_a_presentation_needs_no_opt_in(ob3_credential, ecc_priv_pem,
                                                        ecc_pub_pem):
    # No Key Binding JWT, so nothing ML-DSA is verified.
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=ecc_priv_pem,
                               holder_jwk=_pq_holder().public_jwk())
    assert verify_badge_sd_jwt(token, pubkey_pem=ecc_pub_pem).key_bound is False


def test_wrong_akp_holder_key_fails(ob3_credential, mldsa65_priv_pem, mldsa65_pub_pem):
    holder, other = _pq_holder(), _pq_holder()
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem,
                               holder_jwk=holder.public_jwk())
    with pytest.raises(EudiError):
        verify_badge_sd_jwt(_present(token, other), pubkey_pem=mldsa65_pub_pem,
                            allow_pq=True, audience=AUD, nonce=NONCE,
                            require_key_binding=True)


def test_akp_holder_parameter_set_mismatch_fails(ob3_credential, mldsa65_priv_pem,
                                                 mldsa65_pub_pem):
    # cnf.jwk says ML-DSA-44; the holder proof is signed under ML-DSA-65.
    bound, signer = _pq_holder("ML-DSA-44"), _pq_holder("ML-DSA-65")
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem,
                               holder_jwk=bound.public_jwk())
    with pytest.raises(EudiError):
        verify_badge_sd_jwt(_present(token, signer), pubkey_pem=mldsa65_pub_pem,
                            allow_pq=True, audience=AUD, nonce=NONCE,
                            require_key_binding=True)


def test_malformed_akp_holder_jwk_refused_at_issuance(ob3_credential, mldsa65_priv_pem):
    holder = _pq_holder()
    good = holder.public_jwk()
    with pytest.raises(EudiError, match=r"private members \['priv'\]"):
        issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem,
                           holder_jwk=holder.private_jwk())
    no_alg = {k: v for k, v in good.items() if k != "alg"}
    wrong_set = dict(good, alg="ML-DSA-44")
    short = dict(good, pub=good["pub"][:40])
    for bad in (no_alg, wrong_set, short, dict(good, alg="ES256")):
        with pytest.raises(EudiError, match="not a valid RFC 9964 AKP public key"):
            issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem,
                               holder_jwk=bad)


def _ec_jwk_with_akp_pub():
    """An EC holder JWK that also carries an ML-DSA key's AKP ``pub``, and the
    ML-DSA key that ``pub`` belongs to."""
    from openvc.keys import P256SigningKey
    ec_holder = P256SigningKey.generate(kid="did:example:holder#0")
    pq_holder = _pq_holder()
    jwk = dict(ec_holder.public_jwk())
    jwk["pub"] = pq_holder.public_jwk()["pub"]
    return jwk, pq_holder


def test_classical_holder_jwk_with_akp_pub_refused_at_issuance(ob3_credential,
                                                               mldsa65_priv_pem):
    jwk, _ = _ec_jwk_with_akp_pub()
    with pytest.raises(EudiError, match="AKP member 'pub'"):
        issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem, holder_jwk=jwk)


def test_mldsa_key_binding_under_a_classical_cnf_refused(ob3_credential, mldsa65_priv_pem,
                                                         mldsa65_pub_pem):
    # Regression: up to openvc-core 1.38.1 the KB-JWT key class came from the
    # KB-JWT's alg and cnf.jwk "pub" was read without checking kty, so an EC
    # cnf.jwk carrying an AKP "pub" accepted an ML-DSA holder proof. Built with
    # the delegate: this library does not issue such a cnf.
    from openvc.proof.sd_jwt import SdJwtVcProofSuite

    from openbadgeslib.ob3.eudi import _signing_key
    jwk, pq_holder = _ec_jwk_with_akp_pub()
    issuer = _signing_key(mldsa65_priv_pem, "https://example.com/issuer#key-1")
    token = SdJwtVcProofSuite(allow_pq=True).issue(
        badge_to_sd_jwt_claims(ob3_credential), signing_key=issuer,
        vct=OB3_SD_JWT_VCT, holder_jwk=jwk)
    with pytest.raises(EudiError):
        verify_badge_sd_jwt(
            _present(token, pq_holder), pubkey_pem=mldsa65_pub_pem, allow_pq=True,
            audience=AUD, nonce=NONCE, require_key_binding=True)


def test_key_binding_family_check_is_our_own():
    # The post-verification check, apart from the delegate's.
    from openbadgeslib.ob3.eudi import _check_key_binding_family
    jwk, _ = _ec_jwk_with_akp_pub()
    akp = _pq_holder("ML-DSA-44").public_jwk()
    _check_key_binding_family({"jwk": akp}, "ML-DSA-44")
    for cnf, alg in (({"jwk": jwk}, "ML-DSA-65"), ({"jwk": jwk}, "ES256"),
                     ({"jwk": akp}, "ML-DSA-65"), ({"jwk": akp}, "ES256"),
                     ({}, "ES256"), (None, "ML-DSA-44")):
        with pytest.raises(EudiError):
            _check_key_binding_family(cnf, alg)


@pytest.mark.parametrize("header", [b'{"alg":5}', b'[]', b'not json'])
def test_unreadable_key_binding_header_refused(ob3_credential, mldsa65_priv_pem,
                                               mldsa65_pub_pem, no_suite_verify, header):
    token = issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_priv_pem)
    kb = base64.urlsafe_b64encode(header).rstrip(b"=").decode() + ".e30.c2ln"
    with pytest.raises(EudiError, match="Key Binding JWT"):
        verify_badge_sd_jwt(token + kb, pubkey_pem=mldsa65_pub_pem, allow_pq=True)
    assert no_suite_verify == []


# ── x5c with an ML-DSA chain (RFC 9881) ──────────────────────────────────────

X5C_ISS = "https://issuer.example"


def _mldsa_chain():
    """root -> leaf, both ML-DSA-65 (leaf SAN = X5C_ISS). Returns the x5c list
    (DER-base64), the root certificate and the leaf private PEM."""
    import datetime as dt

    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import mldsa
    from cryptography.x509.oid import NameOID

    def cert(subject, issuer, issuer_key, subject_key, *, ca):
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
                   .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
                   .public_key(subject_key.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(dt.datetime(2020, 1, 1, tzinfo=dt.timezone.utc))
                   .not_valid_after(dt.datetime(2035, 1, 1, tzinfo=dt.timezone.utc))
                   .add_extension(x509.BasicConstraints(ca=ca, path_length=None),
                                  critical=True))
        if ca:
            builder = builder.add_extension(x509.KeyUsage(
                digital_signature=False, content_commitment=False,
                key_encipherment=False, data_encipherment=False,
                key_agreement=False, key_cert_sign=True, crl_sign=True,
                encipher_only=False, decipher_only=False), critical=True)
        else:
            builder = builder.add_extension(x509.SubjectAlternativeName(
                [x509.UniformResourceIdentifier(X5C_ISS)]), critical=False)
        return builder.sign(issuer_key, None)

    root_key = mldsa.MLDSA65PrivateKey.generate()
    leaf_key = mldsa.MLDSA65PrivateKey.generate()
    root = cert("root", "root", root_key, root_key, ca=True)
    leaf = cert("leaf", "root", root_key, leaf_key, ca=False)
    x5c = [base64.b64encode(leaf.public_bytes(serialization.Encoding.DER)).decode()]
    leaf_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    return x5c, root, leaf_pem


def _x5c_badge():
    from openbadgeslib.ob3 import Achievement, Issuer, OpenBadgeCredential
    x5c, root, leaf_pem = _mldsa_chain()
    cred = OpenBadgeCredential(
        issuer=Issuer(id=X5C_ISS, name="Issuer"),
        recipient_id="mailto:r@example.com",
        achievement=Achievement(id="https://a.example/1", name="A",
                                description="d", criteria_narrative="c"))
    return issue_badge_sd_jwt(cred, privkey_pem=leaf_pem, x5c=x5c), root


def test_x5c_with_an_mldsa_chain_verifies_with_opt_in():
    token, root = _x5c_badge()
    assert _header(token)["alg"] == "ML-DSA-65"
    assert _header(token)["x5c"]
    result = verify_badge_sd_jwt(token, x5c_trust_anchors=[root], allow_pq=True)
    assert result.issuer == X5C_ISS


def test_x5c_with_an_mldsa_chain_refused_by_default():
    token, root = _x5c_badge()
    with pytest.raises(EudiError):
        verify_badge_sd_jwt(token, x5c_trust_anchors=[root])


def test_x5c_with_an_mldsa_chain_and_an_untrusted_anchor_fails():
    token, _ = _x5c_badge()
    _, other_root, _ = _mldsa_chain()
    with pytest.raises(EudiError):
        verify_badge_sd_jwt(token, x5c_trust_anchors=[other_root], allow_pq=True)


# ── IETF Token Status List signed with an ML-DSA key ─────────────────────────

SL_URI = "https://example.com/sl/1"


def _status_list_token(priv_pem, *revoked):
    from openvc.status.issue import build_status_list_token
    from openvc.status.token_status_list import new_status_list, set_status

    from openbadgeslib.ob3.eudi import _signing_key
    data = new_status_list(64)
    for idx in revoked:
        set_status(data, idx, 1)
    return build_status_list_token(
        signing_key=_signing_key(priv_pem, "https://example.com/issuer#key-1"),
        uri=SL_URI, status_list=data, allow_pq=True).encode()


def test_mldsa_status_list_revokes_a_badge(ob3_credential, mldsa65_priv_pem,
                                           mldsa65_pub_pem):
    from openvc.status.issue import build_token_status_reference
    token = issue_badge_sd_jwt(
        ob3_credential, privkey_pem=mldsa65_priv_pem,
        status=build_token_status_reference(uri=SL_URI, index=3))

    def resolver(*revoked):
        signed = _status_list_token(mldsa65_priv_pem, *revoked)
        return status_list_token_resolver(
            pubkey_pem=mldsa65_pub_pem, download=lambda _u: signed, allow_pq=True)

    ok = verify_badge_sd_jwt(token, pubkey_pem=mldsa65_pub_pem, allow_pq=True,
                             require_status=True, resolve_status_list_token=resolver())
    assert ok.issuer == ob3_credential.issuer.id
    with pytest.raises(EudiError, match="revoked"):
        verify_badge_sd_jwt(token, pubkey_pem=mldsa65_pub_pem, allow_pq=True,
                            require_status=True, resolve_status_list_token=resolver(3))


def test_status_list_resolver_needs_the_opt_in_for_an_mldsa_key(mldsa65_pub_pem):
    with pytest.raises(EudiError, match="pass allow_pq=True"):
        status_list_token_resolver(pubkey_pem=mldsa65_pub_pem)
    for bad in (1, "true", None):
        with pytest.raises(EudiError, match="allow_pq must be True or False"):
            status_list_token_resolver(pubkey_pem=mldsa65_pub_pem, allow_pq=bad)


def test_status_list_parameter_set_mismatch_refused(mldsa44_priv_pem, mldsa65_pub_pem):
    signed = _status_list_token(mldsa44_priv_pem)
    resolve = status_list_token_resolver(
        pubkey_pem=mldsa65_pub_pem, download=lambda _u: signed, allow_pq=True)
    with pytest.raises(EudiError, match="signed with alg ML-DSA-44"):
        resolve(SL_URI)


def test_status_list_wrong_mldsa_key_fails(mldsa65_priv_pem):
    from openbadgeslib.keys import KeyFactory, KeyType
    _, other_pub = KeyFactory(KeyType.ML_DSA_65).generate_keypair()
    signed = _status_list_token(mldsa65_priv_pem)
    resolve = status_list_token_resolver(
        pubkey_pem=other_pub, download=lambda _u: signed, allow_pq=True)
    with pytest.raises(Exception):
        resolve(SL_URI)


def test_status_list_flag_does_not_widen_a_classical_key(mldsa65_priv_pem, ecc_pub_pem):
    signed = _status_list_token(mldsa65_priv_pem)
    resolve = status_list_token_resolver(
        pubkey_pem=ecc_pub_pem, download=lambda _u: signed, allow_pq=True)
    with pytest.raises(Exception, match="not permitted"):
        resolve(SL_URI)


def test_seedless_or_public_pem_refused(ob3_credential, mldsa65_pub_pem):
    with pytest.raises(EudiError):
        issue_badge_sd_jwt(ob3_credential, privkey_pem=mldsa65_pub_pem)


def test_rsa_message_no_longer_misleading(ob3_credential, rsa_priv_pem):
    with pytest.raises(EudiError, match="ML-DSA-44/65/87 keys; got RSA"):
        issue_badge_sd_jwt(ob3_credential, privkey_pem=rsa_priv_pem)


# ── OpenID4VCI credential configuration ──────────────────────────────────────

def test_configuration_for_an_mldsa_issuer():
    entry = badge_credential_configuration(signing_alg_values=("ML-DSA-65",))
    assert entry["credential_signing_alg_values_supported"] == ["ML-DSA-65"]
    # Holder proofs stay classical: the issuer's alg is not copied over.
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == ["ES256"]


def test_configuration_mixed_algs_keep_classical_proofs():
    entry = badge_credential_configuration(signing_alg_values=("ES256", "ML-DSA-87"))
    assert entry["credential_signing_alg_values_supported"] == ["ES256", "ML-DSA-87"]
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == ["ES256"]


def test_configuration_refuses_mldsa_proof_algs():
    with pytest.raises(EudiError, match="wallet key proofs are verified against classical"):
        badge_credential_configuration(proof_signing_alg_values=("ES256", "ML-DSA-65"))


def test_configuration_classical_default_unchanged():
    entry = badge_credential_configuration()
    assert entry["credential_signing_alg_values_supported"] == ["ES256"]
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == ["ES256"]
    entry = badge_credential_configuration(signing_alg_values=("EdDSA", "ES384"))
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == ["EdDSA", "ES384"]


@pytest.mark.parametrize("signing, expected", [
    ((), []),                                  # master: empty stays empty
    (("RS256",), ["RS256"]),
    (("ML-DSA-65",), ["ES256"]),               # emptied by the ML-DSA filter
    (("ML-DSA-44", "ML-DSA-87"), ["ES256"]),
])
def test_configuration_es256_only_when_mldsa_filtered_out(signing, expected):
    entry = badge_credential_configuration(signing_alg_values=signing)
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == expected


def test_configuration_non_string_alg_passes_through_as_before():
    # Without an ML-DSA entry, unchecked element types pass through exactly as
    # before ML-DSA support (master raised nothing), never a raw TypeError.
    odd = {"not": "an alg"}
    entry = badge_credential_configuration(signing_alg_values=[odd])
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == [odd]
    entry = badge_credential_configuration(proof_signing_alg_values=[odd])
    assert entry["proof_types_supported"]["jwt"][
        "proof_signing_alg_values_supported"] == [odd]
    # With an ML-DSA entry to filter out (new behaviour), it is refused, typed.
    with pytest.raises(EudiError, match="must be JOSE alg names"):
        badge_credential_configuration(signing_alg_values=[odd, "ML-DSA-65"])
