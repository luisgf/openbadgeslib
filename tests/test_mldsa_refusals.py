"""ML-DSA (RFC 9964) is defined for OB 3.0 JWT-VC only: OpenBadges 1.0/2.0
refuse it with their own typed errors, and the did:web publisher keeps the
config order of badge keys (ML-DSA ones are not moved)."""
import configparser
import json

import pytest

from openbadgeslib._mldsa import mldsa_available

pytestmark = pytest.mark.skipif(not mldsa_available(),
                                reason='cryptography backend has no ML-DSA')


# ── _jws ─────────────────────────────────────────────────────────────────────

def test_jws_verify_block_says_why_for_an_mldsa_key(mldsa65_pub_pem):
    from openbadgeslib._jws import utils, verify_block
    from openbadgeslib._jws.exceptions import SignatureError
    token = (utils.encode({'alg': 'ML-DSA-65'}) + b'.' + utils.encode({'a': 1})
             + b'.' + utils.to_base64(b'sig'))
    with pytest.raises(SignatureError, match='ML-DSA keys are not supported'):
        verify_block(token, mldsa65_pub_pem)


def test_jws_unclassifiable_key_message_unchanged():
    from openbadgeslib._jws import utils, verify_block
    from openbadgeslib._jws.exceptions import SignatureError
    token = (utils.encode({'alg': 'RS256'}) + b'.' + utils.encode({'a': 1})
             + b'.' + utils.to_base64(b'sig'))
    with pytest.raises(SignatureError, match='Cannot determine'):
        verify_block(token, 'not a key')


# ── OB2 ──────────────────────────────────────────────────────────────────────

def test_ob2_verifier_refuses_an_mldsa_key_at_construction(mldsa65_pub_pem):
    from openbadgeslib.ob2 import OB2Verifier, OB2VerificationError
    with pytest.raises(OB2VerificationError, match='ML-DSA'):
        OB2Verifier(pubkey_pem=mldsa65_pub_pem)


@pytest.mark.parametrize('alg', ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'])
def test_ob2_signer_refuses_an_mldsa_algorithm(alg, mldsa65_priv_pem):
    from openbadgeslib.errors import UnsupportedAlgorithm
    from openbadgeslib.ob2 import OB2Signer
    with pytest.raises(UnsupportedAlgorithm):
        OB2Signer(privkey_pem=mldsa65_priv_pem, algorithm=alg)


def test_ob2_signer_with_an_mldsa_key_and_a_classical_alg_fails_typed(
        mldsa65_priv_pem):
    from openbadgeslib.errors import ErrorSigningFile
    from openbadgeslib.ob2 import Assertion, IdentityObject, OB2Signer, Verification
    assertion = Assertion(
        recipient=IdentityObject.create('a@example.com', salt='s'),
        badge='https://example.com/badge.json',
        verification=Verification(type='HostedBadge'),
        id='https://example.com/a.json')
    with pytest.raises(ErrorSigningFile):
        OB2Signer(privkey_pem=mldsa65_priv_pem, algorithm='RS256').sign(assertion)


# ── OB1 ──────────────────────────────────────────────────────────────────────

def test_ob1_verifier_refuses_an_mldsa_key_at_construction(mldsa65_pub_pem):
    from openbadgeslib.errors import VerifierExceptions
    from openbadgeslib.ob1.verifier import Verifier
    with pytest.raises(VerifierExceptions, match='ML-DSA'):
        Verifier(verify_key=mldsa65_pub_pem)


def test_ob1_badge_with_an_mldsa_verify_key_is_read_without_a_key(
        tmp_path, signed_svg_rsa, mldsa65_pub_pem):
    # The fetched key is unusable for OB 1.0: as before ML-DSA was a KeyType,
    # the badge still parses, with no key type and no key material, so a
    # trusted key can still be supplied.
    from unittest.mock import patch
    from openbadgeslib.ob1.badge import BadgeSigned
    path = tmp_path / 'badge.svg'
    path.write_bytes(signed_svg_rsa.signed)
    with patch('openbadgeslib.ob1.badge.download_file',
               return_value=mldsa65_pub_pem):
        badge = BadgeSigned.read_from_file(str(path))
    assert badge.source.key_type is None
    assert badge.source.pub_key is None


def test_ob1_signer_refuses_an_mldsa_badge(svg_rsa_badge, mldsa65_priv_pem,
                                           mldsa65_pub_pem):
    from openbadgeslib.errors import ErrorSigningFile
    from openbadgeslib.keys import KeyType
    from openbadgeslib.ob1.badge import Badge
    from openbadgeslib.ob1.signer import Signer
    badge = Badge(ini_name='b', name='n', description='d',
                  image_type=svg_rsa_badge.image_type,
                  image=svg_rsa_badge.image, image_url='https://e.com/i.svg',
                  criteria_url='https://e.com/c', json_url='https://e.com/b.json',
                  verify_key_url='https://e.com/v.pem',
                  key_type=KeyType.ML_DSA_65, privkey_pem=mldsa65_priv_pem,
                  pubkey_pem=mldsa65_pub_pem)
    with pytest.raises(ErrorSigningFile, match='ML-DSA'):
        Signer(identity='a@example.com').sign_badge(badge)


# ── publish: did.json keeps the config order ─────────────────────────────────

def test_did_json_keeps_the_config_order_of_badge_keys(
        tmp_path, mldsa65_priv_pem, mldsa65_pub_pem, mldsa44_priv_pem,
        mldsa44_pub_pem, ed25519_keypair, rsa_priv_pem, rsa_pub_pem):
    # Tokens carry no kid, so a DID-anchored verifier uses verificationMethod[0]:
    # reordering (e.g. classical keys first) would silently change which badge
    # verifies through DID resolution, so the document follows the config.
    from openbadgeslib.ob3.publish import publish_ob3

    pairs = [('badge_1', mldsa65_priv_pem, mldsa65_pub_pem),
             ('badge_2', rsa_priv_pem, rsa_pub_pem),
             ('badge_3', mldsa44_priv_pem, mldsa44_pub_pem),
             ('badge_4', ed25519_keypair[0], ed25519_keypair[1])]
    conf = configparser.ConfigParser()
    conf['paths'] = {'base': str(tmp_path)}
    conf['issuer'] = {'name': 'I', 'url': 'https://example.com',
                      'publish_url': 'https://example.com/issuer/'}
    for name, priv, pub in pairs:
        (tmp_path / (name + '.priv')).write_bytes(priv)
        (tmp_path / (name + '.pub')).write_bytes(pub)
        conf[name] = {'name': name, 'description': 'd',
                      'private_key': str(tmp_path / (name + '.priv')),
                      'public_key': str(tmp_path / (name + '.pub'))}
    out = tmp_path / 'out'
    publish_ob3(conf, str(out))

    doc = json.loads((out / 'did.json').read_bytes())
    order = [m['id'].rpartition('#')[2] for m in doc['verificationMethod']]
    assert order == ['badge_1', 'badge_2', 'badge_3', 'badge_4']
    assert [m['publicKeyJwk']['kty'] for m in doc['verificationMethod']] == [
        'AKP', 'RSA', 'AKP', 'OKP']
