"""ML-DSA (RFC 9964) in the OID4VCI issuer: what an ML-DSA badge key advertises,
which formats it may sign, and that holder key proofs stay classical.
"""
import time
from pathlib import Path

import pytest

from openbadgeslib.errors import ConfigError
from openbadgeslib.keys import ML_DSA_KEY_TYPES, KeyType
from openbadgeslib.oid4vci import (FORMAT_JWT_VC_JSON, FORMAT_SD_JWT_VC,
                                   InMemoryOID4VCIStore, NonceIssuer,
                                   OID4VCIError, build_credential_offer,
                                   build_issuer_metadata,
                                   handle_credential_request,
                                   handle_nonce_request, handle_token_request)
from openbadgeslib.oid4vci import metadata as metadata_module
from openbadgeslib.oid4vci.errors import INVALID_PROOF
from openbadgeslib.oid4vci.formats import (EC_ONLY_FORMATS, FORMATS_BY_KEY_TYPE,
                                           ML_DSA_FORMATS, OID4VCI_FORMATS,
                                           key_type_signs_format)
from openbadgeslib.oid4vci.metadata import (PROOF_SIGNING_ALGS,
                                            credential_signing_algs)

TESTS_DIR = Path(__file__).parent
ISSUER = 'https://issuer.example/issuer/'
MLDSA_ALGS = {'ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87'}


def _write_conf(tmp_path, *, formats='jwt_vc_json', key_type='RSA',
                priv='test_sign_rsa.pem', pub='test_verify_rsa.pem'):
    log = tmp_path / 'log'
    log.mkdir(exist_ok=True)
    lines = [
        '[paths]', 'base = %s' % tmp_path, 'base_log = %s' % log,
        'base_image = %s' % (TESTS_DIR / 'images'), '',
        '[logs]', 'general = general.log', 'signer = signer.log', '',
        '[issuer]', 'name = Test Issuer', 'url = https://example.com',
        'publish_url = %s' % ISSUER, '',
        '[oid4vci]', 'credential_issuer = %s' % ISSUER, '',
        '[badge_1]', 'name = Test Badge', 'description = A test badge',
        'local_image = sample1.svg',
        'image = https://example.com/badge.svg',
        'criteria = https://example.com/criteria.html',
        'verify_key = https://example.com/verify.pem',
        'badge = https://example.com/badge.json',
        'crypto_key = https://example.com/key.json',
        'private_key = %s/%s' % (TESTS_DIR, priv),
        'public_key = %s/%s' % (TESTS_DIR, pub),
        'key_type = %s' % key_type,
        'oid4vci_formats = %s' % formats,
    ]
    path = tmp_path / 'cfg.ini'
    path.write_text('\n'.join(lines) + '\n')
    from openbadgeslib.confparser import read_config_or_exit
    return read_config_or_exit(str(path))


# ── the key type x format table ──────────────────────────────────────────────

def test_every_key_type_has_an_explicit_format_rule():
    assert set(FORMATS_BY_KEY_TYPE) == set(KeyType)
    for formats in FORMATS_BY_KEY_TYPE.values():
        assert set(formats) <= set(OID4VCI_FORMATS)


def test_mldsa_formats_are_explicit():
    assert ML_DSA_FORMATS == (FORMAT_JWT_VC_JSON, FORMAT_SD_JWT_VC)
    for key_type in ML_DSA_KEY_TYPES:
        assert FORMATS_BY_KEY_TYPE[key_type] == ML_DSA_FORMATS


def test_rsa_rule_unchanged():
    assert EC_ONLY_FORMATS == (FORMAT_SD_JWT_VC,)
    assert key_type_signs_format(KeyType.RSA, FORMAT_JWT_VC_JSON)
    assert not key_type_signs_format(KeyType.RSA, FORMAT_SD_JWT_VC)
    for key_type in (KeyType.ECC, KeyType.ED25519):
        for fmt in OID4VCI_FORMATS:
            assert key_type_signs_format(key_type, fmt)


def test_unknown_format_or_key_type_is_refused():
    assert not key_type_signs_format(KeyType.ML_DSA_65, 'ldp_vc')
    assert not key_type_signs_format('ML-DSA-65', FORMAT_JWT_VC_JSON)


# ── credential_signing_alg_values_supported ──────────────────────────────────

@pytest.mark.parametrize('key_type', list(KeyType))
@pytest.mark.parametrize('fmt', OID4VCI_FORMATS)
def test_no_key_type_raises_a_raw_keyerror(key_type, fmt):
    try:
        algs = credential_signing_algs(key_type, fmt)
    except ConfigError:
        assert not key_type_signs_format(key_type, fmt)
    else:
        assert key_type_signs_format(key_type, fmt)
        assert len(algs) == 1


@pytest.mark.parametrize('key_type', sorted(ML_DSA_KEY_TYPES, key=lambda k: k.value))
@pytest.mark.parametrize('fmt', OID4VCI_FORMATS)
def test_mldsa_advertises_its_own_parameter_set(key_type, fmt):
    assert credential_signing_algs(key_type, fmt) == (key_type.value,)


def test_classical_algs_unchanged():
    assert credential_signing_algs(KeyType.RSA, FORMAT_JWT_VC_JSON) == ('RS256',)
    assert credential_signing_algs(KeyType.ECC, FORMAT_SD_JWT_VC) == ('ES256',)
    assert credential_signing_algs(KeyType.ED25519, FORMAT_SD_JWT_VC) == ('EdDSA',)
    with pytest.raises(ConfigError, match='cannot sign'):
        credential_signing_algs(KeyType.RSA, FORMAT_SD_JWT_VC)


def test_metadata_document_for_an_mldsa_badge(tmp_path, monkeypatch):
    # confparser's key_type names do not include ML-DSA yet; resolve the
    # badge's key type as ML-DSA-65 for the metadata builder only.
    conf = _write_conf(tmp_path, formats='jwt_vc_json, vc+sd-jwt', key_type='ECC',
                       priv='test_sign_ecc.pem', pub='test_verify_ecc.pem')
    monkeypatch.setattr(metadata_module, 'resolve_key_type',
                        lambda name: KeyType.ML_DSA_65)
    configurations = build_issuer_metadata(conf)['credential_configurations_supported']
    assert len(configurations) == 2
    for entry in configurations.values():
        assert entry['credential_signing_alg_values_supported'] == ['ML-DSA-65']
        assert entry['proof_types_supported']['jwt'][
            'proof_signing_alg_values_supported'] == list(PROOF_SIGNING_ALGS)


# ── holder key proofs stay classical ─────────────────────────────────────────

def test_proof_algs_are_pinned_and_classical():
    assert PROOF_SIGNING_ALGS == ('ES256', 'ES384', 'EdDSA')
    assert not MLDSA_ALGS & set(PROOF_SIGNING_ALGS)


def test_handler_refuses_an_mldsa_key_proof(tmp_path):
    pytest.importorskip('openvc.openid4vci')
    from openvc.keys import MLDSASigningKey, mldsa_available
    if not mldsa_available():
        pytest.skip('cryptography backend has no ML-DSA support')
    from openvc.proof._jws import sign_compact
    from openvc.proof.vc_jwt import ALLOWED_ALGS, ALLOWED_ALGS_PQ

    conf = _write_conf(tmp_path)
    store = InMemoryOID4VCIStore()
    try:
        nonces = NonceIssuer(store, ttl_s=120)
        holder = MLDSASigningKey.generate('wallet', alg='ML-DSA-65')
        nonce = handle_nonce_request(conf, nonces=nonces)['c_nonce']
        # Signed with a widened allow-list on the WALLET side only; the issuer
        # must still refuse it.
        proof = sign_compact(
            {'typ': 'openid4vci-proof+jwt', 'alg': holder.alg,
             'jwk': holder.public_jwk()},
            {'aud': ISSUER, 'iat': int(time.time()), 'nonce': nonce,
             'iss': 'wallet-client-id'},
            signing_key=holder, allowed_algs=ALLOWED_ALGS | ALLOWED_ALGS_PQ)
        offer = build_credential_offer(conf, 'badge_1', 'r@example.org', store=store)
        token = handle_token_request(conf, code=offer.pre_authorized_code, store=store)
        body = {'credential_configuration_id': offer.credential_configuration_ids[0],
                'proofs': {'jwt': [proof]}}
        with pytest.raises(OID4VCIError) as caught:
            handle_credential_request(conf, body, access_token=token.access_token,
                                      store=store, nonces=nonces)
        assert caught.value.error == INVALID_PROOF
        assert 'ML-DSA-65' in str(caught.value)
    finally:
        store.close()
