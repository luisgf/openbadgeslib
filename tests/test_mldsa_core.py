"""ML-DSA foundation (RFC 9964 for JOSE, RFC 9881 PEM): keys.py support for the
three parameter sets, the AKP JWK helpers, the PyJWT algorithm, the private
PyJWT registry, and the RFC 9964 Appendix A.1 JOSE vectors.

The vectors in tests/fixtures/rfc9964/ are Figures 3-5 of RFC 9964 copied from
the RFC text, with the RFC's 72-column line folding undone (the folds fall
inside JSON string values; nothing else was changed). Signing is randomized, so
the example signatures are verified, never reproduced.
"""
import base64
import calendar
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mldsa, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jwt.exceptions import (ExpiredSignatureError, ImmatureSignatureError,
                            InvalidAlgorithmError, InvalidKeyError,
                            InvalidSignatureError)

from openbadgeslib import _mldsa
from openbadgeslib.errors import (GenPrivateKeyError, PrivateKeyReadError,
                                  PublicKeyReadError, UnknownKeyType,
                                  UnsupportedAlgorithm)
from openbadgeslib.keys import (ML_DSA_KEY_TYPES, KeyFactory, KeyMLDSA, KeyType,
                                alg_for_key_type, detect_key_type, is_ml_dsa,
                                key_to_pem, public_jwk_from_pem)

pytestmark = pytest.mark.skipif(
    not _mldsa.mldsa_available(),
    reason='cryptography backend has no ML-DSA support')

VECTORS_DIR = Path(__file__).parent / 'fixtures' / 'rfc9964'

ALGS = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']
PUB_LEN = {'ML-DSA-44': 1312, 'ML-DSA-65': 1952, 'ML-DSA-87': 2592}
SIG_LEN = {'ML-DSA-44': 2420, 'ML-DSA-65': 3309, 'ML-DSA-87': 4627}
KEY_TYPE = {'ML-DSA-44': KeyType.ML_DSA_44, 'ML-DSA-65': KeyType.ML_DSA_65,
            'ML-DSA-87': KeyType.ML_DSA_87}
FIXTURE = {'ML-DSA-44': 'mldsa44', 'ML-DSA-65': 'mldsa65', 'ML-DSA-87': 'mldsa87'}


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode('ascii')


def _unb64(text):
    return base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))


@pytest.fixture(params=ALGS)
def alg_keys(request):
    """(alg, priv_pem, pub_pem) for each parameter set."""
    alg = request.param
    name = FIXTURE[alg]
    return (alg, request.getfixturevalue(name + '_priv_pem'),
            request.getfixturevalue(name + '_pub_pem'))


def _other_alg(alg):
    return ALGS[(ALGS.index(alg) + 1) % 3]


# ── keys.py ───────────────────────────────────────────────────────────────────

class TestKeyType:
    def test_members_are_the_jose_alg_names(self):
        assert [KeyType.ML_DSA_44.value, KeyType.ML_DSA_65.value,
                KeyType.ML_DSA_87.value] == ALGS
        assert ML_DSA_KEY_TYPES == frozenset(KEY_TYPE.values())

    def test_is_ml_dsa(self):
        assert all(is_ml_dsa(kt) for kt in ML_DSA_KEY_TYPES)
        assert not any(is_ml_dsa(kt) for kt in (KeyType.RSA, KeyType.ECC, KeyType.ED25519))
        assert not is_ml_dsa('ML-DSA-65')      # the string is not the enum member

    @pytest.mark.parametrize('alg', ALGS)
    def test_alg_for_key_type(self, alg):
        assert alg_for_key_type(KEY_TYPE[alg]) == alg

    def test_existing_algs_unchanged(self):
        assert alg_for_key_type(KeyType.RSA) == 'RS256'
        assert alg_for_key_type(KeyType.ECC) == 'ES256'
        assert alg_for_key_type(KeyType.ED25519) == 'EdDSA'


class TestKeyMLDSA:
    def test_pem_round_trip(self, alg_keys):
        alg, priv_pem, pub_pem = alg_keys
        assert priv_pem.startswith(b'-----BEGIN PRIVATE KEY-----\n')
        assert pub_pem.startswith(b'-----BEGIN PUBLIC KEY-----\n')
        priv = serialization.load_pem_private_key(priv_pem, password=None)
        assert isinstance(priv, _mldsa.PRIVATE_KEY_CLASSES[alg])
        # Seed-only PKCS#8 (RFC 9881 §6): the encoded private key is the
        # 32-byte seed, so the whole DER is tiny (no 2560..4896-byte expanded key).
        assert len(priv.private_bytes_raw()) == 32
        der = priv.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
                                 serialization.NoEncryption())
        assert len(der) == 54 and der.endswith(priv.private_bytes_raw())
        pub = serialization.load_pem_public_key(pub_pem)
        assert len(pub.public_bytes_raw()) == PUB_LEN[alg]
        assert priv.public_key() == pub

        k = KeyMLDSA(KEY_TYPE[alg])
        k.read_private_key(priv_pem)
        k.read_public_key(pub_pem.decode('ascii'))
        assert k.get_priv_key_pem() == priv_pem
        assert k.get_pub_key_pem() == pub_pem

    @pytest.mark.parametrize('alg', ALGS)
    def test_factory(self, alg):
        k = KeyFactory(KEY_TYPE[alg])
        assert isinstance(k, KeyMLDSA) and k.key_type is KEY_TYPE[alg]

    def test_rejects_non_ml_dsa_key_type(self):
        with pytest.raises(UnknownKeyType):
            KeyMLDSA(KeyType.ED25519)

    def test_read_refuses_other_parameter_set(self, mldsa44_priv_pem, mldsa44_pub_pem):
        k = KeyMLDSA(KeyType.ML_DSA_65)
        with pytest.raises(UnknownKeyType):
            k.read_private_key(mldsa44_priv_pem)
        with pytest.raises(UnknownKeyType):
            k.read_public_key(mldsa44_pub_pem)

    def test_read_refuses_other_family_and_garbage(self, ed25519_keypair):
        k = KeyMLDSA(KeyType.ML_DSA_65)
        with pytest.raises(UnknownKeyType):
            k.read_private_key(ed25519_keypair[0])
        with pytest.raises(UnknownKeyType):
            k.read_public_key(None)
        with pytest.raises(PrivateKeyReadError):
            k.read_private_key(b'not a pem')
        with pytest.raises(PublicKeyReadError):
            k.read_public_key(b'not a pem')

    @staticmethod
    def _expanded_form_pem(oid_last, expanded_len, version=b'\x02\x01\x00'):
        # An RFC 9881 §6 expandedKey-form PKCS#8 (zero bytes as the key: only
        # the form matters, cryptography refuses it before reading the key).
        def der_len(n):
            return bytes([n]) if n < 0x80 else b'\x82' + n.to_bytes(2, 'big')
        inner = b'\x04' + der_len(expanded_len) + bytes(expanded_len)
        body = (version + b'\x30\x0b\x06\x09\x60\x86\x48\x01\x65\x03\x04\x03'
                + bytes([oid_last]) + b'\x04' + der_len(len(inner)) + inner)
        der = b'\x30' + der_len(len(body)) + body
        b64 = base64.encodebytes(der).replace(b'\n', b'')
        lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
        return (b'-----BEGIN PRIVATE KEY-----\n' + b'\n'.join(lines)
                + b'\n-----END PRIVATE KEY-----\n')

    @pytest.mark.parametrize('alg, oid_last, size', [
        ('ML-DSA-44', 0x11, 2560), ('ML-DSA-65', 0x12, 4032), ('ML-DSA-87', 0x13, 4896)])
    def test_non_seed_private_form_says_so(self, alg, oid_last, size):
        # cryptography loads only the seed form; the expandedKey/both forms
        # stay refused, but with a message naming the supported form.
        for version in (b'\x02\x01\x00', b'\x02\x01\x01'):
            pem = self._expanded_form_pem(oid_last, size, version)
            assert _mldsa.pkcs8_mldsa_alg(pem) == alg
            with pytest.raises(UnknownKeyType, match='only the seed-form ML-DSA PKCS#8'):
                detect_key_type(pem)
            with pytest.raises(PrivateKeyReadError, match='RFC 9881 §6 recommends'):
                KeyMLDSA(KEY_TYPE[alg]).read_private_key(pem)

    def test_non_mldsa_unreadable_pem_message_unchanged(self, ed25519_keypair):
        pem = self._expanded_form_pem(0x14, 64)            # an OID outside ML-DSA
        assert _mldsa.pkcs8_mldsa_alg(pem) is None
        with pytest.raises(UnknownKeyType) as exc:
            detect_key_type(pem)
        assert str(exc.value) == 'Unable to guess Key type'
        for junk in (b'not a pem', b'-----BEGIN PRIVATE KEY-----\n!!\n', ed25519_keypair[0][:40]):
            assert _mldsa.pkcs8_mldsa_alg(junk) is None

    def test_backend_without_mldsa_is_gen_private_key_error(self, monkeypatch):
        from cryptography.exceptions import UnsupportedAlgorithm as CryptoUnsupported

        def refuse(cls):
            raise CryptoUnsupported('no ML-DSA in this backend')
        monkeypatch.setattr(mldsa.MLDSA65PrivateKey, 'generate', classmethod(refuse))
        with pytest.raises(GenPrivateKeyError):
            KeyMLDSA(KeyType.ML_DSA_65).generate_keypair()


class TestKeyHelpers:
    def test_detect_key_type(self, alg_keys):
        alg, priv_pem, pub_pem = alg_keys
        assert detect_key_type(priv_pem) is KEY_TYPE[alg]
        assert detect_key_type(pub_pem.decode('ascii')) is KEY_TYPE[alg]

    def test_key_to_pem(self, alg_keys):
        alg, priv_pem, pub_pem = alg_keys
        priv = serialization.load_pem_private_key(priv_pem, password=None)
        assert key_to_pem(priv) == priv_pem
        assert key_to_pem(priv.public_key()) == pub_pem

    def test_public_jwk_from_pem(self, alg_keys):
        alg, _, pub_pem = alg_keys
        jwk = public_jwk_from_pem(pub_pem)
        pub = serialization.load_pem_public_key(pub_pem)
        assert jwk == {'kty': 'AKP', 'alg': alg, 'pub': _b64(pub.public_bytes_raw())}
        assert '=' not in jwk['pub']

    def test_public_jwk_from_private_pem_refused(self, mldsa65_priv_pem):
        with pytest.raises(PublicKeyReadError):
            public_jwk_from_pem(mldsa65_priv_pem)


# ── AKP JWK ───────────────────────────────────────────────────────────────────

@pytest.fixture
def jwk65(mldsa65_pub_pem):
    return public_jwk_from_pem(mldsa65_pub_pem)


class TestAkpJwk:
    def test_round_trip(self, alg_keys):
        alg, _, pub_pem = alg_keys
        pub = serialization.load_pem_public_key(pub_pem)
        jwk = _mldsa.akp_public_jwk(pub)
        assert _mldsa.public_key_from_akp_jwk(jwk) == pub
        assert _mldsa.public_key_from_akp_jwk(jwk, expected_alg=alg) == pub

    def test_extra_members_allowed(self, jwk65):
        _mldsa.public_key_from_akp_jwk(dict(jwk65, kid='k1', use='sig'))

    def test_private_key_refused_by_akp_public_jwk(self, mldsa65_priv_pem):
        priv = serialization.load_pem_private_key(mldsa65_priv_pem, password=None)
        with pytest.raises(PublicKeyReadError):
            _mldsa.akp_public_jwk(priv)
        with pytest.raises(PublicKeyReadError):
            _mldsa.akp_public_jwk(Ed25519PrivateKey.generate().public_key())

    @pytest.mark.parametrize('mutate', [
        pytest.param(lambda j: j.pop('alg'), id='missing-alg'),
        pytest.param(lambda j: j.update(alg='ML-DSA-99'), id='unknown-alg'),
        pytest.param(lambda j: j.update(alg='EdDSA'), id='non-mldsa-alg'),
        pytest.param(lambda j: j.update(alg=['ML-DSA-65']), id='non-string-alg'),
        pytest.param(lambda j: j.update(alg='ML-DSA-44'), id='alg-length-mismatch'),
        pytest.param(lambda j: j.pop('kty'), id='missing-kty'),
        pytest.param(lambda j: j.update(kty='OKP'), id='wrong-kty'),
        pytest.param(lambda j: j.pop('pub'), id='missing-pub'),
        pytest.param(lambda j: j.update(pub=j['pub'][:-4]), id='short-pub'),
        pytest.param(lambda j: j.update(pub=j['pub'] + 'AAAA'), id='long-pub'),
        pytest.param(lambda j: j.update(pub=j['pub'].encode()), id='bytes-pub'),
        pytest.param(lambda j: j.update(pub=j['pub'] + '=='), id='padded-pub'),
        pytest.param(lambda j: j.update(pub='+/' + j['pub'][2:]), id='std-alphabet-pub'),
        pytest.param(lambda j: j.update(pub=j['pub'][:-1] + ' '), id='bad-char-pub'),
        pytest.param(lambda j: j.update(priv='A' * 43), id='priv-present'),
    ])
    def test_negatives(self, jwk65, mutate):
        jwk = dict(jwk65)
        mutate(jwk)
        with pytest.raises(PublicKeyReadError):
            _mldsa.public_key_from_akp_jwk(jwk)

    def test_non_canonical_trailing_bits(self, jwk65):
        # 1952 bytes = 650 groups of 3 + 2 bytes: the last char carries 2 unused
        # bits. Setting them yields the same bytes under a lenient decoder.
        pub = jwk65['pub']
        alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
        last = alphabet.index(pub[-1])
        assert last & 0b11 == 0
        tweaked = pub[:-1] + alphabet[last | 0b01]
        assert _unb64(tweaked) == _unb64(pub)
        with pytest.raises(PublicKeyReadError):
            _mldsa.public_key_from_akp_jwk(dict(jwk65, pub=tweaked))

    @pytest.mark.parametrize('value', [None, 'string', ['list'], 42])
    def test_non_dict(self, value):
        with pytest.raises(PublicKeyReadError):
            _mldsa.public_key_from_akp_jwk(value)

    def test_expected_alg_mismatch(self, jwk65):
        with pytest.raises(PublicKeyReadError):
            _mldsa.public_key_from_akp_jwk(jwk65, expected_alg='ML-DSA-87')

    def test_thumbprint(self, jwk65):
        import hashlib
        canonical = '{"alg":"ML-DSA-65","kty":"AKP","pub":"%s"}' % jwk65['pub']
        expected = _b64(hashlib.sha256(canonical.encode()).digest())
        assert _mldsa.akp_thumbprint(jwk65) == expected
        # Only the required members count: kid/use/priv do not change it.
        assert _mldsa.akp_thumbprint(dict(jwk65, kid='x', use='sig', priv='A' * 43)) == expected

    def test_thumbprint_validates(self, jwk65):
        with pytest.raises(PublicKeyReadError):
            _mldsa.akp_thumbprint(dict(jwk65, pub=jwk65['pub'][:-4]))


# ── MLDSAAlgorithm ────────────────────────────────────────────────────────────

class TestMLDSAAlgorithm:
    def test_round_trip(self, alg_keys):
        alg, priv_pem, pub_pem = alg_keys
        a = _mldsa.MLDSAAlgorithm(alg)
        sig = a.sign(b'msg', a.prepare_key(priv_pem))
        assert len(sig) == SIG_LEN[alg]
        pub = a.prepare_key(pub_pem.decode('ascii'))
        assert a.verify(b'msg', pub, sig)
        assert not a.verify(b'msg!', pub, sig)
        # A private key verifies through its public half, as PyJWT's OKP does.
        assert a.verify(b'msg', a.prepare_key(priv_pem), sig)

    def test_signature_is_pure_mldsa_with_empty_context(self, mldsa65_priv_pem):
        a = _mldsa.MLDSAAlgorithm('ML-DSA-65')
        priv = a.prepare_key(mldsa65_priv_pem)
        sig = a.sign(b'msg', priv)
        priv.public_key().verify(sig, b'msg', b'')         # empty ctx accepted
        from cryptography.exceptions import InvalidSignature
        with pytest.raises(InvalidSignature):
            priv.public_key().verify(sig, b'msg', b'ctx')

    def test_tampered_truncated_overlong(self, mldsa65_priv_pem, mldsa65_pub_pem):
        a = _mldsa.MLDSAAlgorithm('ML-DSA-65')
        sig = a.sign(b'msg', a.prepare_key(mldsa65_priv_pem))
        pub = a.prepare_key(mldsa65_pub_pem)
        tampered = bytes([sig[0] ^ 1]) + sig[1:]
        assert not a.verify(b'msg', pub, tampered)
        assert not a.verify(b'msg', pub, sig[:-1])
        assert not a.verify(b'msg', pub, sig + b'\x00')
        assert not a.verify(b'msg', pub, b'')

    def test_cross_parameter_set_refused(self, mldsa44_priv_pem, mldsa44_pub_pem):
        a = _mldsa.MLDSAAlgorithm('ML-DSA-65')
        for key in (mldsa44_priv_pem, mldsa44_pub_pem,
                    serialization.load_pem_private_key(mldsa44_priv_pem, password=None)):
            with pytest.raises(InvalidKeyError):
                a.prepare_key(key)

    def test_other_families_refused(self, rsa_priv_pem, rsa_pub_pem, ecc_priv_pem,
                                    ed25519_keypair):
        a = _mldsa.MLDSAAlgorithm('ML-DSA-65')
        for key in (rsa_priv_pem, rsa_pub_pem, ecc_priv_pem, ed25519_keypair[0],
                    ed25519_keypair[1], Ed25519PrivateKey.generate(),
                    ec.generate_private_key(ec.SECP256R1()),
                    rsa.generate_private_key(public_exponent=65537, key_size=2048),
                    b'not a pem', b'secret', 12345, None):
            with pytest.raises(InvalidKeyError):
                a.prepare_key(key)

    def test_sign_needs_private_and_verify_needs_matching_key(
            self, mldsa65_pub_pem, mldsa44_pub_pem):
        a = _mldsa.MLDSAAlgorithm('ML-DSA-65')
        with pytest.raises(InvalidKeyError):
            a.sign(b'msg', a.prepare_key(mldsa65_pub_pem))
        other = serialization.load_pem_public_key(mldsa44_pub_pem)
        with pytest.raises(InvalidKeyError):
            a.verify(b'msg', other, b'\x00' * SIG_LEN['ML-DSA-65'])

    def test_unknown_alg(self):
        with pytest.raises(UnsupportedAlgorithm):
            _mldsa.MLDSAAlgorithm('EdDSA')

    def test_jwk(self, mldsa65_priv_pem, mldsa65_pub_pem):
        pub = serialization.load_pem_public_key(mldsa65_pub_pem)
        a = _mldsa.MLDSAAlgorithm
        as_dict = a.to_jwk(pub, as_dict=True)
        assert as_dict == public_jwk_from_pem(mldsa65_pub_pem)
        assert json.loads(a.to_jwk(pub)) == as_dict
        assert a.from_jwk(as_dict) == pub
        assert a.from_jwk(json.dumps(as_dict)) == pub
        priv = serialization.load_pem_private_key(mldsa65_priv_pem, password=None)
        with pytest.raises(InvalidKeyError):
            a.to_jwk(priv)                    # never emits the seed
        with pytest.raises(InvalidKeyError):
            a.from_jwk(dict(as_dict, priv='A' * 43))
        with pytest.raises(InvalidKeyError):
            a.from_jwk('{not json')


# ── private PyJWT registry ────────────────────────────────────────────────────

def _now():
    return calendar.timegm(datetime.now(timezone.utc).utctimetuple())


class TestPrivateRegistry:
    def test_encode_decode(self, alg_keys):
        alg, priv_pem, pub_pem = alg_keys
        token = _mldsa.jwt_encode({'sub': 'x', 'exp': _now() + 60}, priv_pem, alg,
                                  headers={'kid': 'k'})
        header = jwt.get_unverified_header(token)
        assert header['alg'] == alg and header['kid'] == 'k'
        assert _mldsa.jwt_decode(token, pub_pem, [alg])['sub'] == 'x'

    def test_global_registry_untouched(self, mldsa65_priv_pem, mldsa65_pub_pem):
        token = _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')
        assert _mldsa.jwt_decode(token, mldsa65_pub_pem, ['ML-DSA-65'])
        with pytest.raises(InvalidAlgorithmError):
            jwt.decode(token, mldsa65_pub_pem, algorithms=['ML-DSA-65'])
        with pytest.raises(NotImplementedError):
            jwt.encode({'sub': 'x'}, mldsa65_priv_pem, algorithm='ML-DSA-65')
        assert not set(jwt.api_jws._jws_global_obj.get_algorithms()) & _mldsa.MLDSA_ALGS
        # The private instance's JWS is its own object, not PyJWT's global one.
        assert _mldsa._private_jwt()._jws is not jwt.api_jws._jws_global_obj

    def test_private_registry_has_only_mldsa(self, rsa_priv_pem, rsa_pub_pem):
        assert set(_mldsa._private_jwt()._jws.get_algorithms()) == _mldsa.MLDSA_ALGS
        rs = jwt.encode({'sub': 'x'}, rsa_priv_pem, algorithm='RS256')
        with pytest.raises(InvalidAlgorithmError):
            _mldsa.jwt_decode(rs, rsa_pub_pem, ['RS256'])
        with pytest.raises(InvalidAlgorithmError):
            _mldsa.jwt_decode(rs, rsa_pub_pem, ['ML-DSA-65'])
        none_token = jwt.encode({'sub': 'x'}, None, algorithm='none')
        with pytest.raises(InvalidAlgorithmError):
            _mldsa.jwt_decode(none_token, rsa_pub_pem, ['ML-DSA-65'])

    def test_encode_refusals(self, mldsa65_priv_pem, mldsa44_priv_pem, rsa_priv_pem):
        with pytest.raises(UnsupportedAlgorithm):
            _mldsa.jwt_encode({}, rsa_priv_pem, 'RS256')
        with pytest.raises(UnsupportedAlgorithm):
            _mldsa.jwt_encode({}, mldsa65_priv_pem, 'ML-DSA-65', headers={'alg': 'ML-DSA-44'})
        with pytest.raises(InvalidKeyError):
            _mldsa.jwt_encode({}, mldsa44_priv_pem, 'ML-DSA-65')
        with pytest.raises(InvalidKeyError):
            _mldsa.jwt_encode({}, rsa_priv_pem, 'ML-DSA-65')

    def test_decode_algorithms_argument(self, mldsa65_priv_pem, mldsa65_pub_pem):
        token = _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')
        for bad in ([], 'ML-DSA-65', ['ML-DSA-65', 'RS256']):
            with pytest.raises(InvalidAlgorithmError):
                _mldsa.jwt_decode(token, mldsa65_pub_pem, bad)
        # Header alg outside the caller's allow-list.
        with pytest.raises(InvalidAlgorithmError):
            _mldsa.jwt_decode(token, mldsa65_pub_pem, ['ML-DSA-44'])

    def test_decode_wrong_key(self, mldsa65_priv_pem, mldsa44_pub_pem, mldsa65_keypair):
        token = _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(InvalidKeyError):
            _mldsa.jwt_decode(token, mldsa44_pub_pem, ['ML-DSA-65'])
        other_pub = KeyMLDSA(KeyType.ML_DSA_65).generate_keypair()[1]
        with pytest.raises(InvalidSignatureError):
            _mldsa.jwt_decode(token, other_pub, ['ML-DSA-65'])

    def test_claim_validation_preserved(self, mldsa65_priv_pem, mldsa65_pub_pem):
        enc = _mldsa.jwt_encode
        now = _now()
        expired = enc({'exp': now - 3600}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(ExpiredSignatureError):
            _mldsa.jwt_decode(expired, mldsa65_pub_pem, ['ML-DSA-65'])
        assert _mldsa.jwt_decode(expired, mldsa65_pub_pem, ['ML-DSA-65'],
                                 leeway=timedelta(hours=2).total_seconds())
        immature = enc({'nbf': now + 3600}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(ImmatureSignatureError):
            _mldsa.jwt_decode(immature, mldsa65_pub_pem, ['ML-DSA-65'])
        future_iat = enc({'iat': now + 3600}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(ImmatureSignatureError):
            _mldsa.jwt_decode(future_iat, mldsa65_pub_pem, ['ML-DSA-65'])
        aud = enc({'aud': 'a'}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(jwt.exceptions.InvalidAudienceError):
            _mldsa.jwt_decode(aud, mldsa65_pub_pem, ['ML-DSA-65'], audience='b')
        assert _mldsa.jwt_decode(aud, mldsa65_pub_pem, ['ML-DSA-65'],
                                 options={'verify_aud': False})


class TestPrivateRegistryFailsClosed:
    """The private PyJWT instance touches PyJWT internals, so it is built on
    first use, checked, and any failure is a typed UnsupportedAlgorithm —
    never an import error, a raw exception, or the global registry."""

    @pytest.fixture
    def fresh(self, monkeypatch):
        # Drop the cached instance; monkeypatch restores it afterwards.
        monkeypatch.setattr(_mldsa, '_JWT', None)

    def _assert_unavailable(self, priv_pem, pub_pem, token):
        with pytest.raises(UnsupportedAlgorithm):
            _mldsa.jwt_encode({'sub': 'x'}, priv_pem, 'ML-DSA-65')
        with pytest.raises(UnsupportedAlgorithm):
            _mldsa.jwt_decode(token, pub_pem, ['ML-DSA-65'])

    def test_build_failure_is_typed(self, fresh, monkeypatch, mldsa65_priv_pem,
                                    mldsa65_pub_pem, ob3_credential):
        from openbadgeslib.errors import ErrorSigningFile
        from openbadgeslib.ob3 import OB3Signer, OB3VerificationError, OB3Verifier
        token = OB3Signer(mldsa65_priv_pem, algorithm='ML-DSA-65').sign(ob3_credential)
        monkeypatch.setattr(_mldsa, '_JWT', None)

        def gone(*args, **kwargs):
            raise AttributeError('PyJWS internals changed')
        monkeypatch.setattr(jwt.PyJWS, 'register_algorithm', gone)
        self._assert_unavailable(mldsa65_priv_pem, mldsa65_pub_pem, token)
        with pytest.raises(ErrorSigningFile, match='unavailable'):
            OB3Signer(mldsa65_priv_pem, algorithm='ML-DSA-65').sign(ob3_credential)
        with pytest.raises(OB3VerificationError, match='unavailable'):
            OB3Verifier(mldsa65_pub_pem, allow_pq=True).verify(token)
        assert _mldsa._JWT is None          # a failure is not cached
        monkeypatch.undo()
        monkeypatch.setattr(_mldsa, '_JWT', None)
        assert _mldsa.jwt_decode(token, mldsa65_pub_pem, ['ML-DSA-65'])

    def test_instance_not_honoured_is_refused(self, fresh, monkeypatch, mldsa65_priv_pem,
                                              mldsa65_pub_pem):
        # PyJWT keeps the _jws attribute but signs through the global registry:
        # the behavioural self-check (HS256 must be refused) catches it.
        token = _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')
        monkeypatch.setattr(_mldsa, '_JWT', None)
        original = jwt.PyJWT.encode

        def through_global(self, *args, **kwargs):
            return original(jwt.api_jwt._jwt_global_obj, *args, **kwargs)
        monkeypatch.setattr(jwt.PyJWT, 'encode', through_global)
        with pytest.raises(UnsupportedAlgorithm, match='not isolated'):
            _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(UnsupportedAlgorithm, match='not isolated'):
            _mldsa.jwt_decode(token, mldsa65_pub_pem, ['ML-DSA-65'])

    def test_registry_must_be_exactly_mldsa(self, fresh, monkeypatch, mldsa65_priv_pem):
        monkeypatch.setattr(jwt.PyJWS, 'get_algorithms',
                            lambda self: sorted(_mldsa.MLDSA_ALGS) + ['HS256'])
        with pytest.raises(UnsupportedAlgorithm, match='not exactly the ML-DSA'):
            _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')

    def test_global_jws_at_sign_time_is_typed(self, monkeypatch, mldsa65_priv_pem,
                                              ob3_credential):
        # After a successful build, PyJWT stops honouring the instance's JWS:
        # signing must raise the typed error, not a raw NotImplementedError.
        from openbadgeslib.errors import ErrorSigningFile
        from openbadgeslib.ob3 import OB3Signer
        monkeypatch.setattr(_mldsa._private_jwt(), '_jws', jwt.api_jws._jws_global_obj)
        with pytest.raises(UnsupportedAlgorithm, match='did not use the private'):
            _mldsa.jwt_encode({'sub': 'x'}, mldsa65_priv_pem, 'ML-DSA-65')
        with pytest.raises(ErrorSigningFile):
            OB3Signer(mldsa65_priv_pem, algorithm='ML-DSA-65').sign(ob3_credential)

    def test_library_imports_when_the_instance_cannot_be_built(self, tmp_path):
        # A fresh interpreter, so the import itself runs with PyJWT broken the
        # way the review found (the private method the old code called gone,
        # and PyJWS refusing registration): classical paths keep working.
        import subprocess
        import sys
        root = Path(__file__).resolve().parent.parent
        code = '\n'.join([
            'import sys; sys.path.insert(0, %r)' % str(root),
            'import jwt',
            'del jwt.PyJWT._get_sig_options',
            'def gone(*a, **k): raise AttributeError("PyJWS internals changed")',
            'jwt.PyJWS.register_algorithm = gone',
            'import openbadgeslib.keys',
            'import openbadgeslib.ob3',
            'from openbadgeslib import _mldsa',
            'from openbadgeslib.errors import UnsupportedAlgorithm',
            'from openbadgeslib.keys import KeyEd25519',
            'priv, pub = KeyEd25519().generate_keypair()',
            'assert jwt.decode(jwt.encode({"a": 1}, priv, algorithm="EdDSA"), pub,'
            ' algorithms=["EdDSA"]) == {"a": 1}',
            'try:',
            '    _mldsa.jwt_decode("x.y.z", pub, ["ML-DSA-65"])',
            'except UnsupportedAlgorithm:',
            '    print("typed")',
        ])
        result = subprocess.run([sys.executable, '-c', code], capture_output=True,
                                text=True, cwd=str(tmp_path), timeout=120)
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == 'typed'


# ── RFC 9964 Appendix A.1 ─────────────────────────────────────────────────────

def _vector(alg):
    return json.loads((VECTORS_DIR / ('%s.json' % alg.lower())).read_text('ascii'))


@pytest.mark.parametrize('alg', ALGS)
class TestRfc9964Vectors:
    def test_jwk_loads_and_kid_is_thumbprint(self, alg):
        v = _vector(alg)
        jwk = v['jwk']
        assert jwk['alg'] == alg and jwk['kty'] == 'AKP'
        public_jwk = {k: jwk[k] for k in ('kty', 'alg', 'pub')}
        pub = _mldsa.public_key_from_akp_jwk(public_jwk, expected_alg=alg)
        assert pub.public_bytes_raw().hex() == v['raw_public_key']
        assert _mldsa.akp_thumbprint(jwk) == jwk['kid']
        # The example JWK is a private one, so the public loader refuses it.
        with pytest.raises(PublicKeyReadError):
            _mldsa.public_key_from_akp_jwk(jwk)

    def test_all_zero_seed_derives_pub(self, alg):
        v = _vector(alg)
        seed = _unb64(v['jwk']['priv'])
        assert seed == bytes(32) == bytes.fromhex(v['priv'])
        priv = _mldsa.PRIVATE_KEY_CLASSES[alg].from_seed_bytes(seed)
        assert _b64(priv.public_key().public_bytes_raw()) == v['jwk']['pub']
        # Same key through the library's own PEM path.
        pem = key_to_pem(priv)
        assert detect_key_type(pem) is KEY_TYPE[alg]
        assert public_jwk_from_pem(key_to_pem(priv.public_key())) == {
            'kty': 'AKP', 'alg': alg, 'pub': v['jwk']['pub']}

    def test_example_jws_verifies(self, alg):
        v = _vector(alg)
        head, payload, sig = v['jws'].split('.')
        assert (head + '.' + payload).encode().hex() == v['raw_to_be_signed']
        assert _unb64(sig).hex() == v['raw_signature']
        assert json.loads(_unb64(head)) == {'alg': alg, 'kid': v['jwk']['kid']}
        a = _mldsa.MLDSAAlgorithm(alg)
        pub = _mldsa.public_key_from_akp_jwk(
            {k: v['jwk'][k] for k in ('kty', 'alg', 'pub')}, expected_alg=alg)
        assert a.verify((head + '.' + payload).encode(), pub, _unb64(sig))
        # Through the private PyJWS too (the payload is text, not JWT claims).
        assert _mldsa._private_jwt()._jws.decode(v['jws'], pub, algorithms=[alg]) == _unb64(payload)
        # And not under any other parameter set.
        with pytest.raises(InvalidKeyError):
            _mldsa.MLDSAAlgorithm(_other_alg(alg)).prepare_key(pub)
