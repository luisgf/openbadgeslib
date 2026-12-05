"""ML-DSA (RFC 9964) badge keys through publication — ob3.publish.

OB3 publishes an ML-DSA public key as an RFC 9964 AKP publicKeyJwk in the
did:web document and signs its status lists with the key's RFC 9964 alg.
OpenBadges 1.0/2.0 define no ML-DSA signature, so their publish paths keep
refusing one. Every #337 refusal (a private key in the public file, a public
key that is not the private key's half) holds for ML-DSA too."""
import configparser
import json

import pytest

from openbadgeslib import _mldsa
from openbadgeslib.keys import KeyMLDSA, KeyType, public_jwk_from_pem
from openbadgeslib.ob3.did import pem_for_kid
from openbadgeslib.ob3.publish import (
    PublicKeyRefused, load_publishable_public_key, publish_ob3)

PARAMS = ['44', '65', '87']


@pytest.fixture(params=PARAMS)
def mldsa_pair(request):
    p = request.param
    return ('ML-DSA-' + p,
            request.getfixturevalue('mldsa%s_priv_pem' % p),
            request.getfixturevalue('mldsa%s_pub_pem' % p))


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


# ── load_publishable_public_key ──────────────────────────────────────────────

class TestLoadPublishable:
    def test_accepts_the_matching_pair(self, tmp_path, mldsa_pair):
        _alg, priv, pub = mldsa_pair
        pem = load_publishable_public_key(
            _write(tmp_path, 'pub.pem', pub), _write(tmp_path, 'priv.pem', priv),
            allow_ml_dsa=True)
        assert pem == pub

    def test_accepts_without_a_private_key(self, tmp_path, mldsa65_pub_pem):
        pub = _write(tmp_path, 'pub.pem', mldsa65_pub_pem)
        assert load_publishable_public_key(pub, allow_ml_dsa=True) \
            == mldsa65_pub_pem
        assert load_publishable_public_key(
            pub, str(tmp_path / 'absent.pem'), allow_ml_dsa=True) \
            == mldsa65_pub_pem

    def test_refused_unless_allowed(self, tmp_path, mldsa65_pub_pem):
        # The OB1/OB2 default: neither defines an ML-DSA signature.
        with pytest.raises(PublicKeyRefused, match='ML-DSA'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', mldsa65_pub_pem))

    def test_refuses_the_private_key(self, tmp_path, mldsa_pair):
        _alg, priv, _pub = mldsa_pair
        with pytest.raises(PublicKeyRefused, match='private key'):
            load_publishable_public_key(_write(tmp_path, 'pub.pem', priv),
                                        allow_ml_dsa=True)

    def test_refuses_a_private_block_anywhere(self, tmp_path, mldsa_pair):
        _alg, priv, pub = mldsa_pair
        with pytest.raises(PublicKeyRefused, match='private key'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', pub + priv), allow_ml_dsa=True)

    def test_refuses_another_key_of_the_same_set(self, tmp_path,
                                                 mldsa65_priv_pem):
        _other_priv, other_pub = KeyMLDSA(KeyType.ML_DSA_65).generate_keypair()
        with pytest.raises(PublicKeyRefused, match='does not match'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', other_pub),
                _write(tmp_path, 'priv.pem', mldsa65_priv_pem),
                allow_ml_dsa=True)

    def test_refuses_a_key_of_another_set(self, tmp_path, mldsa44_pub_pem,
                                          mldsa65_priv_pem):
        with pytest.raises(PublicKeyRefused, match='does not match'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', mldsa44_pub_pem),
                _write(tmp_path, 'priv.pem', mldsa65_priv_pem),
                allow_ml_dsa=True)

    def test_refuses_mldsa_public_for_an_ed25519_private(
            self, tmp_path, mldsa65_pub_pem, ed25519_priv_pem):
        with pytest.raises(PublicKeyRefused, match='does not match'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', mldsa65_pub_pem),
                _write(tmp_path, 'priv.pem', ed25519_priv_pem),
                allow_ml_dsa=True)

    def test_refuses_ed25519_public_for_an_mldsa_private(
            self, tmp_path, ed25519_pub_pem, mldsa65_priv_pem):
        with pytest.raises(PublicKeyRefused, match='does not match'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', ed25519_pub_pem),
                _write(tmp_path, 'priv.pem', mldsa65_priv_pem),
                allow_ml_dsa=True)

    def test_refuses_garbage(self, tmp_path):
        with pytest.raises(PublicKeyRefused, match='not a public key'):
            load_publishable_public_key(
                _write(tmp_path, 'pub.pem', b'-----BEGIN PUBLIC KEY-----\nAAAA\n'
                                            b'-----END PUBLIC KEY-----\n'),
                allow_ml_dsa=True)


def test_ob1_ob2_publish_refuses_mldsa(tmp_path, mldsa65_priv_pem,
                                       mldsa65_pub_pem, capsys):
    from openbadgeslib.openbadges_publish import _load_badge_public_keys
    conf = configparser.ConfigParser()
    conf['badge_1'] = {
        'public_key': _write(tmp_path, 'pub.pem', mldsa65_pub_pem),
        'private_key': _write(tmp_path, 'priv.pem', mldsa65_priv_pem)}
    with pytest.raises(SystemExit) as exc:
        _load_badge_public_keys(conf, ['badge_1'])
    assert 'ML-DSA' in str(exc.value)


# ── publish_ob3 ──────────────────────────────────────────────────────────────

def _conf(tmp_path, priv, pub, status_lists='revocation'):
    conf = configparser.ConfigParser()
    conf['paths'] = {'base': str(tmp_path),
                     'base_status': str(tmp_path / 'status')}
    conf['issuer'] = {'name': 'I', 'url': 'https://example.com',
                      'publish_url': 'https://example.com/issuer/'}
    conf['badge_1'] = {
        'name': 'B', 'description': 'd',
        'public_key': _write(tmp_path, 'pub.pem', pub),
        'private_key': _write(tmp_path, 'priv.pem', priv)}
    if status_lists:
        conf['badge_1']['status_lists'] = status_lists
        conf['badge_1']['status_validity_days'] = '7'
    return conf


class TestPublishOb3:
    def test_did_document(self, tmp_path, mldsa_pair):
        alg, priv, pub = mldsa_pair
        out = tmp_path / 'out'
        result = publish_ob3(_conf(tmp_path, priv, pub, status_lists=None),
                             str(out))
        assert result.did_skipped == []
        doc = json.loads((out / 'did.json').read_text())
        jwk = doc['verificationMethod'][0]['publicKeyJwk']
        assert jwk == public_jwk_from_pem(pub)
        assert jwk['alg'] == alg
        assert pem_for_kid(doc, result.did, '#badge_1') == pub

    def test_status_list_is_signed_with_the_mldsa_key(self, tmp_path,
                                                      mldsa_pair):
        # Depends on OB3Signer accepting the RFC 9964 algs.
        alg, priv, pub = mldsa_pair
        out = tmp_path / 'out'
        result = publish_ob3(_conf(tmp_path, priv, pub), str(out))
        assert result.status_skipped == []
        token = (out / 'badge_1' / 'revocation.jwt').read_text()
        header = json.loads(_b64d(token.split('.')[0]))
        assert header['alg'] == alg
        payload = _mldsa.jwt_decode(token, pub, algorithms=[alg])
        assert payload['credentialSubject']['statusPurpose'] == 'revocation'
        assert (out / 'badge_1' / 'verify.pem').read_bytes() == pub

    def test_refused_mismatched_pair_skips_the_badge(self, tmp_path,
                                                     mldsa44_pub_pem,
                                                     mldsa65_priv_pem):
        from openbadgeslib.ob3.publish import PublishError
        with pytest.raises(PublishError, match='does not match'):
            publish_ob3(_conf(tmp_path, mldsa65_priv_pem, mldsa44_pub_pem),
                        str(tmp_path / 'out'))


def _b64d(part):
    import base64
    return base64.urlsafe_b64decode(part + '=' * (-len(part) % 4))
