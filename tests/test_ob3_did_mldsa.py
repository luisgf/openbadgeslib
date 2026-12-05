"""ML-DSA (RFC 9964) through the DID layer — ob3.did.

What a published spec defines, and nothing more: an RFC 9964 AKP JWK in a
did:web document's ``publicKeyJwk`` resolves to an ML-DSA public key, and a
did:jwk may wrap one. did:key / Multikey have no published ML-DSA encoding,
so both encoders refuse an ML-DSA key and the multibase decoder still
refuses one (by its length cap, there is no ML-DSA multicodec)."""
import base64
import json

import pytest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization as ser

from openbadgeslib.keys import public_jwk_from_pem
from openbadgeslib.ob3 import OB3VerificationError
from openbadgeslib.ob3.did import (
    build_did_document,
    did_jwk_from_jwk,
    did_key_from_pem,
    multikey_from_pem,
    pem_for_kid,
    resolve_did,
    resolve_verification_method,
)

DID = 'did:web:issuer.example'
_B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode('ascii').rstrip('=')


def _b58encode(data: bytes) -> str:
    n = int.from_bytes(data, 'big')
    out = ''
    while n > 0:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return '1' * (len(data) - len(data.lstrip(b'\x00'))) + out


def _serve(doc):
    body = json.dumps(doc).encode('utf-8')
    return lambda url: body


def _doc_with_jwk(jwk):
    return {'id': DID, 'verificationMethod': [{
        'id': DID + '#key-1', 'type': 'JsonWebKey2020', 'controller': DID,
        'publicKeyJwk': jwk}]}


@pytest.fixture(params=['44', '65', '87'])
def mldsa_pub_pem(request):
    return request.getfixturevalue('mldsa%s_pub_pem' % request.param)


@pytest.fixture
def ed25519_pub():
    return Ed25519PrivateKey.generate().public_key().public_bytes(
        ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo)


# ── did:web publicKeyJwk (AKP) → PEM ─────────────────────────────────────────

class TestAkpPublicKeyJwk:
    def test_resolves_to_the_same_key(self, mldsa_pub_pem):
        jwk = public_jwk_from_pem(mldsa_pub_pem)
        assert jwk['kty'] == 'AKP'
        pem = resolve_did(DID, download=_serve(_doc_with_jwk(jwk)))
        assert pem == mldsa_pub_pem

    def test_resolve_verification_method(self, mldsa_pub_pem):
        jwk = public_jwk_from_pem(mldsa_pub_pem)
        pem = resolve_verification_method(
            DID + '#key-1', download=_serve(_doc_with_jwk(jwk)))
        assert pem == mldsa_pub_pem


def _akp(pem):
    return dict(public_jwk_from_pem(pem))


@pytest.mark.parametrize('mutate', [
    pytest.param(lambda j: j.pop('alg'), id='missing-alg'),
    pytest.param(lambda j: j.update(alg='ML-DSA-65'), id='alg-length-mismatch'),
    pytest.param(lambda j: j.update(alg='ML-DSA-128'), id='unknown-alg'),
    pytest.param(lambda j: j.update(alg='EdDSA'), id='non-mldsa-alg'),
    pytest.param(lambda j: j.update(priv=_b64url(b'\x01' * 32)), id='priv-present'),
    # 1312 bytes is 1 mod 3: canonical padding is '=='.
    pytest.param(lambda j: j.update(pub=j['pub'] + '=='), id='padded-pub'),
    pytest.param(lambda j: j.update(pub=j['pub'][:-4]), id='truncated-pub'),
    pytest.param(lambda j: j.update(pub=j['pub'].replace('-', '+')
                                    .replace('_', '/') + '+'), id='std-b64'),
    pytest.param(lambda j: j.pop('pub'), id='missing-pub'),
    pytest.param(lambda j: j.update(pub=None), id='non-string-pub'),
    pytest.param(lambda j: j.update(kty='OKP'), id='kty-okp'),
    pytest.param(lambda j: j.update(kty='akp'), id='kty-lowercase'),
])
def test_malformed_akp_jwk_is_refused(mldsa44_pub_pem, mutate):
    jwk = _akp(mldsa44_pub_pem)
    mutate(jwk)
    with pytest.raises(OB3VerificationError):
        resolve_did(DID, download=_serve(_doc_with_jwk(jwk)))
    with pytest.raises(OB3VerificationError):
        resolve_verification_method(
            DID + '#key-1', download=_serve(_doc_with_jwk(jwk)))


def test_malformed_akp_error_shape(mldsa44_pub_pem):
    jwk = _akp(mldsa44_pub_pem)
    jwk['priv'] = _b64url(b'\x01' * 32)
    with pytest.raises(OB3VerificationError, match='malformed publicKeyJwk'):
        resolve_did(DID, download=_serve(_doc_with_jwk(jwk)))


class TestMultiKeyDocument:
    def _doc(self, ed25519_pub, mldsa_pem):
        return build_did_document(DID, [
            ('ed', public_jwk_from_pem(ed25519_pub)),
            ('pq', public_jwk_from_pem(mldsa_pem)),
        ])

    def test_kid_selects_each_method(self, ed25519_pub, mldsa65_pub_pem):
        doc = self._doc(ed25519_pub, mldsa65_pub_pem)
        assert pem_for_kid(doc, DID, '#pq') == mldsa65_pub_pem
        assert pem_for_kid(doc, DID, DID + '#pq') == mldsa65_pub_pem
        assert pem_for_kid(doc, DID, '#ed') == ed25519_pub
        assert pem_for_kid(doc, DID) == ed25519_pub     # no kid: first

    def test_vm_url_selects_the_mldsa_method(self, ed25519_pub,
                                             mldsa65_pub_pem):
        fetch = _serve(self._doc(ed25519_pub, mldsa65_pub_pem))
        assert resolve_verification_method(DID + '#pq', download=fetch) \
            == mldsa65_pub_pem
        assert resolve_did(DID, download=fetch) == ed25519_pub

    def test_kid_of_another_did_still_refused(self, ed25519_pub,
                                              mldsa65_pub_pem):
        doc = self._doc(ed25519_pub, mldsa65_pub_pem)
        with pytest.raises(OB3VerificationError):
            pem_for_kid(doc, DID, 'did:web:attacker.example#pq')


# ── build_did_document round trip ────────────────────────────────────────────

def test_build_did_document_round_trip(mldsa_pub_pem):
    jwk = public_jwk_from_pem(mldsa_pub_pem)
    doc = build_did_document(DID, [('badge_1', jwk)])
    vm = doc['verificationMethod'][0]
    assert vm['type'] == 'JsonWebKey2020'
    assert vm['publicKeyJwk'] == jwk                 # published unchanged
    assert set(vm['publicKeyJwk']) == {'kty', 'alg', 'pub'}
    served = json.loads(json.dumps(doc, sort_keys=True))
    assert pem_for_kid(served, DID, '#badge_1') == mldsa_pub_pem
    assert resolve_did(DID, download=_serve(served)) == mldsa_pub_pem


# ── did:jwk ──────────────────────────────────────────────────────────────────

class TestDidJwk:
    def test_wraps_an_akp_public_jwk(self, mldsa_pub_pem):
        jwk = public_jwk_from_pem(mldsa_pub_pem)
        did = did_jwk_from_jwk(jwk)
        assert did.startswith('did:jwk:')
        ident = did[len('did:jwk:'):]
        decoded = json.loads(base64.urlsafe_b64decode(
            ident + '=' * (-len(ident) % 4)))
        assert decoded == jwk
        assert did_jwk_from_jwk(dict(reversed(list(jwk.items())))) == did

    def test_refuses_the_seed(self, mldsa65_pub_pem):
        jwk = public_jwk_from_pem(mldsa65_pub_pem)
        jwk['priv'] = _b64url(b'\x02' * 32)
        with pytest.raises(ValueError, match='priv'):
            did_jwk_from_jwk(jwk)

    @pytest.mark.parametrize('mutate', [
        lambda j: j.pop('alg'),
        lambda j: j.update(alg='ML-DSA-87'),
        lambda j: j.update(pub=j['pub'] + '='),
    ])
    def test_refuses_an_akp_jwk_that_would_not_load(self, mldsa65_pub_pem,
                                                    mutate):
        jwk = public_jwk_from_pem(mldsa65_pub_pem)
        mutate(jwk)
        with pytest.raises(ValueError, match='AKP'):
            did_jwk_from_jwk(jwk)


# ── did:key / Multikey: no published ML-DSA encoding ─────────────────────────

class TestNoDidKeyForMlDsa:
    @pytest.mark.parametrize('encode', [did_key_from_pem, multikey_from_pem])
    def test_encoders_refuse(self, mldsa_pub_pem, encode):
        with pytest.raises(ValueError, match='ML-DSA has no published did:key'):
            encode(mldsa_pub_pem)

    @pytest.mark.parametrize('encode', [did_key_from_pem, multikey_from_pem])
    def test_backend_refusal_is_the_documented_valueerror(self, monkeypatch,
                                                          mldsa65_pub_pem, encode):
        # A backend without ML-DSA raises cryptography's UnsupportedAlgorithm
        # (not a ValueError) from the PEM load; it must not escape raw.
        from cryptography.exceptions import UnsupportedAlgorithm

        from openbadgeslib.ob3 import did as did_mod

        def refuse(data, *args, **kwargs):
            raise UnsupportedAlgorithm('ML-DSA not supported by this backend')
        monkeypatch.setattr(did_mod._serialization, 'load_pem_public_key', refuse)
        with pytest.raises(ValueError, match='not supported by this backend') as exc:
            encode(mldsa65_pub_pem)
        assert not isinstance(exc.value, UnsupportedAlgorithm)

    def test_multibase_publickey_is_refused(self, mldsa44_pub_pem):
        # z-base58btc of the draft ML-DSA-44 multicodec (0x1210, varint
        # 0x90 0x24) followed by the key: no spec defines it, and the decoder's
        # length cap refuses it before any multicodec lookup.
        raw = base64.urlsafe_b64decode(
            public_jwk_from_pem(mldsa44_pub_pem)['pub'] + '==')
        multibase = 'z' + _b58encode(b'\x90\x24' + raw)
        doc = {'id': DID, 'verificationMethod': [{
            'id': DID + '#key-1', 'type': 'Multikey', 'controller': DID,
            'publicKeyMultibase': multibase}]}
        with pytest.raises(OB3VerificationError, match='too long'):
            resolve_did(DID, download=_serve(doc))
        with pytest.raises(OB3VerificationError, match='too long'):
            resolve_did('did:key:' + multibase)
