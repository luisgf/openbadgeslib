"""OB 3.0 JWT-VC signing and verification with ML-DSA (RFC 9964).

Signing is opt-in by choosing an ML-DSA key and algorithm; verification is
opt-in with ``allow_pq=True`` and is refused, before any signature work,
without it. Everything here is RFC 9964 JOSE only: alg ML-DSA-44/65/87, the
AKP public JWK in the header, pure ML-DSA with an empty context.
"""
import base64
import json
from datetime import datetime, timedelta, timezone
from xml.dom.minidom import parseString

import jwt
import pytest

from openbadgeslib import _mldsa
from openbadgeslib.errors import ErrorSigningFile, UnsupportedAlgorithm
from openbadgeslib.ob3 import (
    Achievement, Issuer, OB3Signer, OB3Verifier, OB3VerificationError,
    OpenBadgeCredential,
)
from openbadgeslib.ob3.verifier import PQ_OPT_IN_REQUIRED, verify_endorsement_jwt

ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
FIXTURE = {'ML-DSA-44': 'mldsa44', 'ML-DSA-65': 'mldsa65', 'ML-DSA-87': 'mldsa87'}
OPT_IN = 'requires allow_pq=True'

ISSUER_DID = 'did:web:issuer.example'
LIST_URL = 'https://issuer.example/status/1'


def _keys(request, alg):
    name = FIXTURE[alg]
    return (request.getfixturevalue(name + '_priv_pem'),
            request.getfixturevalue(name + '_pub_pem'))


def _b64(data):
    return base64.urlsafe_b64encode(data).decode('ascii').rstrip('=')


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


def _credential(issuer_id='https://example.com/issuer', status=None):
    return OpenBadgeCredential(
        id='urn:uuid:00000000-0000-0000-0000-0000000000c1',
        issuer=Issuer(id=issuer_id, name='PQ Issuer', url='https://example.com'),
        recipient_id='mailto:recipient@example.com',
        achievement=Achievement(id='https://example.com/achievements/pq', name='PQ',
                                description='d', criteria_narrative='c'),
        issuance_date=datetime(2026, 1, 1, tzinfo=timezone.utc),
        credential_status=status or [],
    )


def _payload(**overrides):
    payload = _credential().to_jwt_payload()
    payload.update(overrides)
    return payload


def _boom(*args, **kwargs):
    raise AssertionError('signature verification must not be attempted')


@pytest.fixture
def no_mldsa_crypto(monkeypatch):
    """Make any ML-DSA signature check explode, to prove a refusal happened
    before one was attempted."""
    monkeypatch.setattr(_mldsa, 'jwt_decode', _boom)
    monkeypatch.setattr(_mldsa.MLDSAAlgorithm, 'verify', _boom)


# ── round trip ───────────────────────────────────────────────────────────────

class TestRoundTrip:
    @pytest.mark.parametrize('alg', ALGS)
    def test_sign_verify(self, request, alg):
        priv, pub = _keys(request, alg)
        cred = _credential()
        token = OB3Signer(priv, algorithm=alg).sign(cred)
        restored = OB3Verifier(pub, allow_pq=True).verify(token)
        assert restored.id == cred.id
        assert restored.recipient_id == cred.recipient_id
        header = jwt.get_unverified_header(token)
        assert header['alg'] == alg
        sig = _unb64(token.split('.')[2])
        assert len(sig) == _mldsa.SIGNATURE_LENGTHS[alg]   # raw, not DER

    @pytest.mark.parametrize('alg', ALGS)
    def test_key_objects_accepted(self, request, alg):
        from cryptography.hazmat.primitives import serialization
        priv, pub = _keys(request, alg)
        priv_obj = serialization.load_pem_private_key(priv, password=None)
        token = OB3Signer(priv_obj, algorithm=alg).sign(_credential())
        OB3Verifier(priv_obj.public_key(), allow_pq=True).verify(token)

    @pytest.mark.parametrize('alg', ALGS)
    def test_svg_bake_and_extract(self, request, alg, svg_image):
        priv, pub = _keys(request, alg)
        baked = OB3Signer(priv, algorithm=alg).sign_into_svg(_credential(), svg_image)
        parseString(baked).unlink()
        token = OB3Verifier.extract_token_from_svg(baked)
        assert len(token) > 6000            # the whole ~6-12 KB token survived
        assert OB3Verifier(pub, allow_pq=True).verify(token).id == _credential().id

    @pytest.mark.parametrize('alg', ALGS)
    def test_png_bake_and_extract(self, request, alg, png_image):
        priv, pub = _keys(request, alg)
        baked = OB3Signer(priv, algorithm=alg).sign_into_png(_credential(), png_image)
        token = OB3Verifier.extract_token_from_png(baked)
        assert len(token) > 6000
        assert OB3Verifier(pub, allow_pq=True).verify(token).id == _credential().id


# ── JOSE header ──────────────────────────────────────────────────────────────

class TestHeader:
    @pytest.mark.parametrize('alg', ALGS)
    def test_header_jwk_is_public_akp(self, request, alg):
        priv, pub = _keys(request, alg)
        header = jwt.get_unverified_header(OB3Signer(priv, algorithm=alg).sign(_credential()))
        jwk = header['jwk']
        assert set(jwk) == {'kty', 'alg', 'pub'}         # never 'priv'
        assert jwk['kty'] == 'AKP' and jwk['alg'] == alg
        assert '=' not in jwk['pub']
        assert len(_unb64(jwk['pub'])) == _mldsa.PUBLIC_KEY_LENGTHS[alg]
        # The embedded key is the signer's own public key.
        assert _mldsa.public_key_from_akp_jwk(jwk, expected_alg=alg).public_bytes_raw() == \
            _mldsa.public_key_from_akp_jwk(_mldsa.akp_public_jwk(
                _load_pub(pub)), expected_alg=alg).public_bytes_raw()

    def test_header_members_match_classical(self, mldsa65_priv_pem, ob3_rsa_signer):
        # OB 3.0 §8.2.3: no additional JOSE header — the same members as RS256.
        pq = jwt.get_unverified_header(OB3Signer(mldsa65_priv_pem, 'ML-DSA-65').sign(_credential()))
        rsa = jwt.get_unverified_header(ob3_rsa_signer.sign(_credential()))
        assert set(pq) == set(rsa) == {'alg', 'typ', 'jwk'}

    def test_header_jwk_not_used_for_verification(self, mldsa65_priv_pem, mldsa65_pub_pem):
        # Swap the header jwk for another key's: verification still uses the
        # verifier's key (and the header is signed, so it fails as tampered).
        from openbadgeslib.keys import KeyMLDSA, KeyType
        _, other_pub = KeyMLDSA(KeyType.ML_DSA_65).generate_keypair()
        token = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65').sign(_credential())
        h, p, s = token.split('.')
        header = json.loads(_unb64(h))
        header['jwk'] = _mldsa.akp_public_jwk(_load_pub(other_pub))
        forged = '.'.join([_b64(json.dumps(header).encode()), p, s])
        with pytest.raises(OB3VerificationError, match='Invalid signature'):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(forged)
        with pytest.raises(OB3VerificationError, match='Invalid signature'):
            OB3Verifier(other_pub, allow_pq=True).verify(token)


def _load_pub(pem):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_public_key(pem)


# ── opt-in ───────────────────────────────────────────────────────────────────

class TestOptIn:
    @pytest.mark.parametrize('alg', ALGS)
    def test_default_refuses_mldsa_key(self, request, alg, no_mldsa_crypto):
        _, pub = _keys(request, alg)
        with pytest.raises(OB3VerificationError) as exc:
            OB3Verifier(pub)
        assert str(exc.value) == PQ_OPT_IN_REQUIRED
        assert 'experimental' in str(exc.value) and OPT_IN in str(exc.value)

    def test_explicit_false_refuses(self, mldsa65_pub_pem):
        with pytest.raises(OB3VerificationError, match=OPT_IN):
            OB3Verifier(mldsa65_pub_pem, allow_pq=False)

    def test_refusal_is_not_a_raw_keyerror(self, mldsa44_pub_pem):
        # Regression: _pin_algorithms used to index a dict without ML-DSA.
        try:
            OB3Verifier(mldsa44_pub_pem)
        except KeyError:            # pragma: no cover - the regression
            pytest.fail('raw KeyError escaped')
        except OB3VerificationError:
            pass

    @pytest.mark.parametrize('flag', ['true', 'false', 1, 0, None, [], 'yes'])
    def test_allow_pq_must_be_bool(self, mldsa65_pub_pem, rsa_pub_pem, flag):
        for pub in (mldsa65_pub_pem, rsa_pub_pem):
            with pytest.raises(OB3VerificationError, match='allow_pq must be a bool'):
                OB3Verifier(pub, allow_pq=flag)

    def test_allow_pq_checked_before_did_fetch(self):
        def _no_fetch(url):
            raise AssertionError('must not fetch')
        with pytest.raises(OB3VerificationError, match='allow_pq must be a bool'):
            OB3Verifier.for_issuer_did(ISSUER_DID, download=_no_fetch, allow_pq='true')

    def test_allow_pq_must_be_bool_elsewhere(self):
        from openbadgeslib.ob3.status import check_credential_status
        with pytest.raises(OB3VerificationError, match='allow_pq must be a bool'):
            verify_endorsement_jwt('a.b.c', allow_pq='true')
        with pytest.raises(OB3VerificationError, match='allow_pq must be a bool'):
            check_credential_status(_credential(), allow_pq=1)

    @pytest.mark.parametrize('alg', ALGS)
    def test_mldsa_key_pins_exactly_its_own_alg(self, request, alg):
        _, pub = _keys(request, alg)
        assert OB3Verifier(pub, allow_pq=True)._allowed_algorithms == [alg]

    @pytest.mark.parametrize('fixture,expected', [
        ('rsa_pub_pem', ['RS256', 'RS384', 'RS512']),
        ('ecc_pub_pem', ['ES256', 'ES384', 'ES512']),
        ('ed25519_pub_pem', ['EdDSA']),
    ])
    def test_classical_keys_unchanged_by_flag(self, request, fixture, expected):
        pub = request.getfixturevalue(fixture)
        assert OB3Verifier(pub)._allowed_algorithms == expected
        assert OB3Verifier(pub, allow_pq=True)._allowed_algorithms == expected

    def test_classical_round_trip_with_flag(self, ob3_rsa_signer, rsa_pub_pem):
        token = ob3_rsa_signer.sign(_credential())
        OB3Verifier(rsa_pub_pem, allow_pq=True).verify(token)


# ── algorithm confusion ──────────────────────────────────────────────────────

def _resign_header(token, **header_changes):
    """Re-encode a token's header (signature left as is)."""
    h, p, s = token.split('.')
    header = json.loads(_unb64(h))
    header.update(header_changes)
    return '.'.join([_b64(json.dumps(header).encode()), p, s])


class TestAlgorithmPinning:
    def test_cross_parameter_set_header_refused(self, mldsa44_priv_pem, mldsa44_pub_pem,
                                                mldsa65_priv_pem, mldsa65_pub_pem):
        t44 = OB3Signer(mldsa44_priv_pem, 'ML-DSA-44').sign(_credential())
        t65 = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65').sign(_credential())
        with pytest.raises(OB3VerificationError, match='not allowed'):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(t44)
        with pytest.raises(OB3VerificationError, match='not allowed'):
            OB3Verifier(mldsa44_pub_pem, allow_pq=True).verify(t65)
        # A header relabelled to the key's own set does not help either.
        with pytest.raises(OB3VerificationError):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(
                _resign_header(t44, alg='ML-DSA-65'))

    @pytest.mark.parametrize('signer_fixture', [
        'ob3_rsa_signer', 'ob3_ecc_signer', 'ob3_ed25519_signer'])
    def test_classical_alg_with_mldsa_key_refused(self, request, signer_fixture,
                                                  mldsa65_pub_pem):
        token = request.getfixturevalue(signer_fixture).sign(_credential())
        with pytest.raises(OB3VerificationError, match='not allowed'):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(token)

    @pytest.mark.parametrize('allow_pq', [False, True])
    @pytest.mark.parametrize('pub_fixture', ['rsa_pub_pem', 'ecc_pub_pem', 'ed25519_pub_pem'])
    def test_mldsa_alg_with_classical_key_refused(self, request, pub_fixture, allow_pq,
                                                  mldsa65_priv_pem, no_mldsa_crypto):
        token = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65').sign(_credential())
        verifier = OB3Verifier(request.getfixturevalue(pub_fixture), allow_pq=allow_pq)
        with pytest.raises(OB3VerificationError, match='not allowed'):
            verifier.verify(token)

    def test_alg_none_refused(self, mldsa65_pub_pem):
        header = _b64(json.dumps({'alg': 'none', 'typ': 'JWT'}).encode())
        body = _b64(json.dumps(_payload()).encode())
        with pytest.raises(OB3VerificationError, match='not allowed'):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify('%s.%s.' % (header, body))

    def test_global_pyjwt_still_knows_no_mldsa(self, mldsa65_priv_pem, mldsa65_pub_pem):
        # After signing and verifying ML-DSA through the library, PyJWT's
        # process-global API must still refuse ML-DSA.
        token = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65').sign(_credential())
        OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(token)
        with pytest.raises(jwt.exceptions.InvalidAlgorithmError):
            jwt.decode(token, mldsa65_pub_pem, algorithms=['ML-DSA-65'])
        assert not set(jwt.api_jws._jws_global_obj.get_algorithms()) & _mldsa.MLDSA_ALGS


# ── tampering and claims ─────────────────────────────────────────────────────

class TestTamperingAndClaims:
    @pytest.fixture
    def signer(self, mldsa65_priv_pem):
        return OB3Signer(mldsa65_priv_pem, 'ML-DSA-65')

    @pytest.fixture
    def verifier(self, mldsa65_pub_pem):
        return OB3Verifier(mldsa65_pub_pem, allow_pq=True)

    def test_tampered_payload(self, signer, verifier):
        h, p, s = signer.sign(_credential()).split('.')
        body = json.loads(_unb64(p))
        body['credentialSubject']['id'] = 'mailto:attacker@example.com'
        with pytest.raises(OB3VerificationError, match='Invalid signature'):
            verifier.verify('.'.join([h, _b64(json.dumps(body).encode()), s]))

    def test_tampered_signature(self, signer, verifier):
        h, p, s = signer.sign(_credential()).split('.')
        raw = bytearray(_unb64(s))
        raw[100] ^= 0x01
        with pytest.raises(OB3VerificationError, match='Invalid signature'):
            verifier.verify('.'.join([h, p, _b64(bytes(raw))]))

    @pytest.mark.parametrize('cut', [1, 100, 3308])
    def test_truncated_signature(self, signer, verifier, cut):
        h, p, s = signer.sign(_credential()).split('.')
        raw = _unb64(s)[:-cut]
        with pytest.raises(OB3VerificationError, match='Invalid signature'):
            verifier.verify('.'.join([h, p, _b64(raw)]))

    def test_empty_signature(self, signer, verifier):
        h, p, _ = signer.sign(_credential()).split('.')
        with pytest.raises(OB3VerificationError):
            verifier.verify('%s.%s.' % (h, p))

    def test_expired_token(self, signer, verifier):
        past = int((datetime.now(timezone.utc) - timedelta(days=2)).timestamp())
        with pytest.raises(OB3VerificationError, match='expired'):
            verifier.verify(signer.sign_payload(_payload(exp=past)))

    def test_nbf_in_future(self, signer, verifier):
        future = int((datetime.now(timezone.utc) + timedelta(days=2)).timestamp())
        with pytest.raises(OB3VerificationError, match='not yet valid'):
            verifier.verify(signer.sign_payload(_payload(nbf=future)))

    @pytest.mark.parametrize('claim,value,message', [
        ('iss', 'https://evil.example', "'iss' does not match"),
        ('sub', 'mailto:other@example.com', "'sub' does not match"),
        ('jti', 'urn:uuid:other', "'jti' does not match"),
    ])
    def test_registered_claim_binding(self, signer, verifier, claim, value, message):
        with pytest.raises(OB3VerificationError, match=message):
            verifier.verify(signer.sign_payload(_payload(**{claim: value})))

    def test_crit_header_refused(self, mldsa65_priv_pem, verifier):
        token = _mldsa.jwt_encode(_payload(), mldsa65_priv_pem, 'ML-DSA-65',
                                  headers={'crit': ['urn:example:ext'], 'urn:example:ext': 1})
        with pytest.raises(OB3VerificationError, match='critical extension'):
            verifier.verify(token)
        # The private ML-DSA PyJWT instance enforces it on its own, too.
        with pytest.raises(jwt.exceptions.InvalidTokenError, match='critical extension'):
            _mldsa.jwt_decode(token, verifier.pubkey_pem, algorithms=['ML-DSA-65'])

    def test_malformed_crit_refused(self, mldsa65_priv_pem, verifier):
        token = _mldsa.jwt_encode(_payload(), mldsa65_priv_pem, 'ML-DSA-65',
                                  headers={'crit': []})
        with pytest.raises(OB3VerificationError, match='crit'):
            verifier.verify(token)

    def test_b64_false_refused(self, mldsa65_priv_pem, verifier):
        h, p, s = _mldsa.jwt_encode(_payload(), mldsa65_priv_pem, 'ML-DSA-65').split('.')
        header = json.loads(_unb64(h))
        header.update({'b64': False, 'crit': ['b64']})
        with pytest.raises(OB3VerificationError):
            verifier.verify('.'.join([_b64(json.dumps(header).encode()), p, s]))


# ── signer ───────────────────────────────────────────────────────────────────

class TestSignerMismatch:
    @pytest.mark.parametrize('alg,priv_fixture', [
        ('ML-DSA-65', 'mldsa44_priv_pem'),
        ('ML-DSA-44', 'mldsa87_priv_pem'),
        ('ML-DSA-87', 'mldsa65_priv_pem'),
        ('ML-DSA-65', 'rsa_priv_pem'),
        ('ML-DSA-65', 'ecc_priv_pem'),
        ('ML-DSA-65', 'ed25519_priv_pem'),
        ('RS256', 'mldsa65_priv_pem'),
        ('ES256', 'mldsa65_priv_pem'),
        ('EdDSA', 'mldsa65_priv_pem'),     # used to fall into the OKP branch
    ])
    def test_key_alg_mismatch(self, request, alg, priv_fixture):
        signer = OB3Signer(request.getfixturevalue(priv_fixture), algorithm=alg)
        with pytest.raises(ErrorSigningFile):
            signer.sign(_credential())
        with pytest.raises(ErrorSigningFile):
            signer.sign_payload(_payload())

    @pytest.mark.parametrize('alg', ['ML-DSA-99', 'ML-DSA', 'HashML-DSA-65', 'ml-dsa-65'])
    def test_unknown_alg_refused_at_construction(self, mldsa65_priv_pem, alg):
        with pytest.raises(UnsupportedAlgorithm):
            OB3Signer(mldsa65_priv_pem, algorithm=alg)

    def test_mldsa_key_with_default_alg_refused(self, mldsa65_priv_pem):
        # Opt-in is by choosing the algorithm: the RS256 default never
        # silently becomes ML-DSA.
        with pytest.raises(ErrorSigningFile):
            OB3Signer(mldsa65_priv_pem).sign(_credential())

    def test_classical_tokens_unchanged(self, rsa_priv_pem):
        # RS256 still goes through PyJWT's global encode, byte for byte.
        signer = OB3Signer(rsa_priv_pem, 'RS256')
        payload = _payload()
        expected = jwt.encode(payload, signer._load_privkey(), algorithm='RS256',
                              headers={'jwk': signer._public_jwk()})
        assert signer.sign_payload(payload) == expected


# ── status list ──────────────────────────────────────────────────────────────

def _status_entry(index):
    return {
        'id': '%s#%d' % (LIST_URL, index),
        'type': 'BitstringStatusListEntry',
        'statusPurpose': 'revocation',
        'statusListIndex': str(index),
        'statusListCredential': LIST_URL,
    }


def _signed_list(priv_pem, alg, indices):
    from openbadgeslib.ob3.status_list import (
        build_status_list_credential, sign_status_list_credential)
    vc = build_status_list_credential('https://issuer.example', LIST_URL,
                                      'revocation', indices)
    return sign_status_list_credential(vc, priv_pem, alg)


def _serve(token):
    def _dl(url):
        assert url == LIST_URL
        return token.encode('utf-8')
    return _dl


class TestStatusList:
    @pytest.mark.parametrize('alg', ALGS)
    def test_list_signed_with_mldsa(self, request, alg):
        priv, _ = _keys(request, alg)
        token = _signed_list(priv, alg, [])
        assert jwt.get_unverified_header(token)['alg'] == alg
        assert jwt.get_unverified_header(token)['jwk']['kty'] == 'AKP'

    def test_verify_with_status_opted_in(self, mldsa65_priv_pem, mldsa65_pub_pem, monkeypatch):
        import openbadgeslib.ob3.status as status_mod
        signer = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65')
        verifier = OB3Verifier(mldsa65_pub_pem, allow_pq=True)
        badge = signer.sign(_credential('https://issuer.example', [_status_entry(5)]))

        monkeypatch.setattr(status_mod, 'download_file',
                            _serve(_signed_list(mldsa65_priv_pem, 'ML-DSA-65', [])))
        verifier.verify(badge, check_status=True)

        monkeypatch.setattr(status_mod, 'download_file',
                            _serve(_signed_list(mldsa65_priv_pem, 'ML-DSA-65', [5])))
        with pytest.raises(OB3VerificationError, match='revocation'):
            verifier.verify(badge, check_status=True)

    def test_list_signed_with_other_parameter_set_rejected(
            self, mldsa65_priv_pem, mldsa65_pub_pem, mldsa44_priv_pem, monkeypatch):
        import openbadgeslib.ob3.status as status_mod
        badge = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65').sign(
            _credential('https://issuer.example', [_status_entry(5)]))
        monkeypatch.setattr(status_mod, 'download_file',
                            _serve(_signed_list(mldsa44_priv_pem, 'ML-DSA-44', [])))
        with pytest.raises(OB3VerificationError, match='proof is invalid'):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(badge, check_status=True)

    def test_list_key_refused_without_opt_in(self, mldsa65_priv_pem, mldsa65_pub_pem,
                                             no_mldsa_crypto):
        from openbadgeslib.ob3.status import check_credential_status
        token = _signed_list(mldsa65_priv_pem, 'ML-DSA-65', [])
        cred = _credential('https://issuer.example', [_status_entry(5)])
        with pytest.raises(OB3VerificationError, match=OPT_IN):
            check_credential_status(cred, download=_serve(token), verify_list=True,
                                    list_pubkey_pem=mldsa65_pub_pem)

    def test_list_key_accepted_with_opt_in(self, mldsa65_priv_pem, mldsa65_pub_pem):
        from openbadgeslib.ob3.status import check_credential_status
        token = _signed_list(mldsa65_priv_pem, 'ML-DSA-65', [])
        cred = _credential('https://issuer.example', [_status_entry(5)])
        check_credential_status(cred, download=_serve(token), verify_list=True,
                                list_pubkey_pem=mldsa65_pub_pem, allow_pq=True)

    def test_classical_verifier_rejects_mldsa_list(self, ob3_rsa_signer, rsa_pub_pem,
                                                   mldsa65_priv_pem, monkeypatch):
        # A badge verified with an RSA key whose status list is ML-DSA-signed:
        # the list is checked under the badge key, so it fails (even opted in).
        import openbadgeslib.ob3.status as status_mod
        badge = ob3_rsa_signer.sign(_credential('https://issuer.example', [_status_entry(5)]))
        monkeypatch.setattr(status_mod, 'download_file',
                            _serve(_signed_list(mldsa65_priv_pem, 'ML-DSA-65', [])))
        for flag in (False, True):
            with pytest.raises(OB3VerificationError, match='proof is invalid'):
                OB3Verifier(rsa_pub_pem, allow_pq=flag).verify(badge, check_status=True)


# ── did:web ──────────────────────────────────────────────────────────────────
# Needs the AKP branch of ob3.did._jwk_to_pem (a publicKeyJwk of kty AKP).

def _did_web_download(methods):
    from openbadgeslib.ob3.did import build_did_document
    doc = json.dumps(build_did_document(ISSUER_DID, methods)).encode()

    def _dl(url):
        assert url == 'https://issuer.example/.well-known/did.json'
        return doc
    return _dl


def _did_payload():
    return _credential(ISSUER_DID).to_jwt_payload()


class TestDidWeb:
    def test_kid_selected_mldsa_key_refused_without_opt_in(
            self, rsa_pub_pem, mldsa65_priv_pem, mldsa65_pub_pem, no_mldsa_crypto):
        from openbadgeslib.keys import public_jwk_from_pem
        dl = _did_web_download([('rsa', public_jwk_from_pem(rsa_pub_pem)),
                                ('pq', public_jwk_from_pem(mldsa65_pub_pem))])
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl)   # RSA default: fine
        token = _encode_with_kid(OB3Signer(mldsa65_priv_pem, 'ML-DSA-65'), _did_payload(), '#pq')
        with pytest.raises(OB3VerificationError) as exc:
            verifier.verify(token)
        assert str(exc.value) == PQ_OPT_IN_REQUIRED

    def test_kid_selected_mldsa_key_accepted_with_opt_in(
            self, rsa_priv_pem, rsa_pub_pem, mldsa65_priv_pem, mldsa65_pub_pem):
        from openbadgeslib.keys import public_jwk_from_pem
        dl = _did_web_download([('rsa', public_jwk_from_pem(rsa_pub_pem)),
                                ('pq', public_jwk_from_pem(mldsa65_pub_pem))])
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl, allow_pq=True)
        pq = _encode_with_kid(OB3Signer(mldsa65_priv_pem, 'ML-DSA-65'), _did_payload(), '#pq')
        assert verifier.verify(pq).issuer.id == ISSUER_DID
        # The classical key of the same document keeps working, kid or not.
        rsa_signer = OB3Signer(rsa_priv_pem, 'RS256')
        verifier.verify(rsa_signer.sign_payload(_did_payload()))
        verifier.verify(_encode_with_kid(rsa_signer, _did_payload(), '#rsa'))
        # A kid naming the RSA key cannot carry an ML-DSA token, and vice versa.
        with pytest.raises(OB3VerificationError, match='not allowed'):
            verifier.verify(_encode_with_kid(OB3Signer(mldsa65_priv_pem, 'ML-DSA-65'),
                                             _did_payload(), '#rsa'))
        with pytest.raises(OB3VerificationError, match='not allowed'):
            verifier.verify(_encode_with_kid(rsa_signer, _did_payload(), '#pq'))

    @staticmethod
    def _mldsa_first(mldsa65_pub_pem, ed25519_pub_pem):
        # A document whose first (default) method is ML-DSA, then Ed25519.
        from openbadgeslib.keys import public_jwk_from_pem
        return _did_web_download([('pq', public_jwk_from_pem(mldsa65_pub_pem)),
                                  ('ed', public_jwk_from_pem(ed25519_pub_pem))])

    def test_mldsa_first_classical_kid_verifies_without_opt_in(
            self, mldsa65_pub_pem, ed25519_pub_pem, ob3_ed25519_signer, no_mldsa_crypto):
        # Regression: the default key used to be pinned at construction, so
        # the opt-in refusal fired even for a token that never uses it.
        dl = self._mldsa_first(mldsa65_pub_pem, ed25519_pub_pem)
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl)
        token = _encode_with_kid(ob3_ed25519_signer, _did_payload(), '#ed')
        assert verifier.verify(token).issuer.id == ISSUER_DID

    @pytest.mark.parametrize('kid', ['#pq', None])
    def test_mldsa_first_mldsa_token_refused_without_opt_in(
            self, mldsa65_priv_pem, mldsa65_pub_pem, ed25519_pub_pem, no_mldsa_crypto, kid):
        dl = self._mldsa_first(mldsa65_pub_pem, ed25519_pub_pem)
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl)
        signer = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65')
        token = (_encode_with_kid(signer, _did_payload(), kid) if kid
                 else signer.sign_payload(_did_payload()))
        with pytest.raises(OB3VerificationError) as exc:
            verifier.verify(token)
        assert str(exc.value) == PQ_OPT_IN_REQUIRED

    def test_mldsa_first_classical_token_without_kid_refused(
            self, mldsa65_pub_pem, ed25519_pub_pem, ob3_ed25519_signer, no_mldsa_crypto):
        # No kid means the default key, which is ML-DSA: the opt-in refusal,
        # not an algorithm mismatch, and no signature work.
        dl = self._mldsa_first(mldsa65_pub_pem, ed25519_pub_pem)
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl)
        with pytest.raises(OB3VerificationError) as exc:
            verifier.verify(ob3_ed25519_signer.sign_payload(_did_payload()))
        assert str(exc.value) == PQ_OPT_IN_REQUIRED

    def test_mldsa_first_with_opt_in(self, mldsa65_priv_pem, mldsa65_pub_pem,
                                     ed25519_pub_pem, ob3_ed25519_signer):
        dl = self._mldsa_first(mldsa65_pub_pem, ed25519_pub_pem)
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl, allow_pq=True)
        signer = OB3Signer(mldsa65_priv_pem, 'ML-DSA-65')
        verifier.verify(signer.sign_payload(_did_payload()))
        verifier.verify(_encode_with_kid(signer, _did_payload(), '#pq'))
        verifier.verify(_encode_with_kid(ob3_ed25519_signer, _did_payload(), '#ed'))

    def test_mldsa_first_status_list_refused_before_fetch(
            self, monkeypatch, mldsa65_pub_pem, ed25519_pub_pem, no_mldsa_crypto):
        # The status list is verified with the default key, here ML-DSA: without
        # the opt-in it must never reach status-list verification, nor a fetch.
        import openbadgeslib.ob3.status as status_mod
        monkeypatch.setattr(status_mod, 'download_file', _boom)
        dl = self._mldsa_first(mldsa65_pub_pem, ed25519_pub_pem)
        verifier = OB3Verifier.for_issuer_did(ISSUER_DID, download=dl)
        credential = _credential(ISSUER_DID, [_status_entry(5)])
        with pytest.raises(OB3VerificationError) as exc:
            verifier.check_status(credential, verify_list=True)
        assert str(exc.value) == PQ_OPT_IN_REQUIRED

    def test_direct_mldsa_key_still_refused_at_construction(self, mldsa65_pub_pem):
        with pytest.raises(OB3VerificationError, match=OPT_IN):
            OB3Verifier(mldsa65_pub_pem)

    def test_did_key_unaffected(self, ob3_ed25519_signer, ed25519_pub_pem):
        from openbadgeslib.ob3.did import did_key_from_pem
        did = did_key_from_pem(ed25519_pub_pem)
        payload = _credential(did).to_jwt_payload()
        token = ob3_ed25519_signer.sign_payload(payload)
        for flag in (False, True):
            verifier = OB3Verifier.for_issuer_did(did, allow_pq=flag)
            assert verifier._allowed_algorithms == ['EdDSA']
            verifier.verify(token)


def _encode_with_kid(signer, payload, kid):
    """Sign like OB3Signer but with a kid header (what a multi-key did:web
    issuer's own tooling would emit), to exercise kid-based key selection."""
    headers = {'jwk': signer._public_jwk(), 'kid': kid}
    if signer.algorithm in _mldsa.MLDSA_ALGS:
        return _mldsa.jwt_encode(payload, signer._load_privkey(), signer.algorithm, headers=headers)
    return jwt.encode(payload, signer._load_privkey(), algorithm=signer.algorithm, headers=headers)


# ── endorsements ─────────────────────────────────────────────────────────────

class TestEndorsement:
    @staticmethod
    def _endorsement(priv_pem, alg):
        payload = {
            '@context': ['https://www.w3.org/ns/credentials/v2'],
            'id': 'urn:uuid:00000000-0000-0000-0000-0000000000e9',
            'type': ['VerifiableCredential', 'EndorsementCredential'],
            'issuer': 'https://endorser.example',
            'validFrom': '2020-01-01T00:00:00Z',
            'credentialSubject': {'id': 'https://example.com/achievements/pq',
                                  'type': ['EndorsementSubject'],
                                  'endorsementComment': 'ok'},
            'iss': 'https://endorser.example',
            'jti': 'urn:uuid:00000000-0000-0000-0000-0000000000e9',
            'nbf': 1577836800,
        }
        return OB3Signer(priv_pem, alg).sign_payload(payload)

    def test_endorsement_requires_opt_in(self, mldsa87_priv_pem, mldsa87_pub_pem):
        token = self._endorsement(mldsa87_priv_pem, 'ML-DSA-87')
        with pytest.raises(OB3VerificationError, match=OPT_IN):
            verify_endorsement_jwt(token, endorser_pubkey_pem=mldsa87_pub_pem)
        result = verify_endorsement_jwt(token, endorser_pubkey_pem=mldsa87_pub_pem,
                                        allow_pq=True)
        assert result['comment'] == 'ok'
