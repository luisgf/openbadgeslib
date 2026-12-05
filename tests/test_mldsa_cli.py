"""ML-DSA (RFC 9964) end to end through the CLIs and config: keygen -> sign an
OB 3.0 JWT-VC badge -> verify (refused without --allow-pq, accepted with it).

The refusals for OB 1.0/2.0, ldp and the key_type/key mismatch live here too
because they are CLI/config behaviours; the module-level OB1/OB2 refusals are
in test_mldsa_refusals.py."""
import base64
import json
import os
import re
import stat
import sys
from pathlib import Path
from unittest.mock import patch

import pytest

from openbadgeslib._mldsa import mldsa_available

pytestmark = pytest.mark.skipif(not mldsa_available(),
                                reason='cryptography backend has no ML-DSA')

TESTS_DIR = Path(__file__).parent
RECIPIENT = 'recipient@example.com'
ISSUER = 'https://issuer.example/issuer/'
TYPES = ['ML-DSA-44', 'ML-DSA-65', 'ML-DSA-87']


def _write_config(tmp_path, *, key_type='ML-DSA-65', image='sample1.svg',
                  proof_format=None, formats=None):
    logdir = tmp_path / 'log'
    logdir.mkdir(exist_ok=True)
    (tmp_path / 'keys').mkdir(exist_ok=True)
    lines = [
        '[paths]', 'base = %s' % tmp_path, 'base_key = %s/keys' % tmp_path,
        'base_log = %s' % logdir, 'base_image = %s' % (TESTS_DIR / 'images'),
        '', '[logs]', 'general = general.log', 'signer = signer.log', '',
        '[issuer]', 'name = Test Issuer', 'url = https://example.com',
        'publish_url = %s' % ISSUER, '',
        '[oid4vci]', 'credential_issuer = %s' % ISSUER, '',
        '[badge_1]', 'name = Test Badge', 'description = Test',
        'local_image = %s' % image,
        'image = https://example.com/badge.svg',
        'criteria = https://example.com/criteria.html',
        'verify_key = https://example.com/verify.pem',
        'badge = https://example.com/badge.json',
        'crypto_key = https://example.com/key.json',
        'private_key = ${paths:base_key}/sign.pem',
        'public_key = ${paths:base_key}/verify.pem',
        'key_type = %s' % key_type,
    ]
    if proof_format:
        lines.append('proof_format = %s' % proof_format)
    if formats:
        lines.append('oid4vci_formats = %s' % formats)
    cfg = tmp_path / 'cfg.ini'
    cfg.write_text('\n'.join(lines) + '\n')
    return cfg


def _run(module, argv):
    import importlib
    mod = importlib.import_module('openbadgeslib.' + module)
    with patch.object(sys, 'argv', argv):
        mod.main()


def _keygen(cfg):
    _run('openbadges_keygenerator',
         ['openbadges-keygenerator', '-c', str(cfg), '-g', '1'])


def _sign(cfg, tmp_path, *extra):
    _run('openbadges_signer',
         ['openbadges-signer', '-c', str(cfg), '-b', '1', '-r', RECIPIENT,
          '-o', str(tmp_path), '-E', *extra])


def _verify(badge, tmp_path, capsys, *extra):
    from openbadgeslib import openbadges_verifier
    argv = ['openbadges-verifier', '-i', str(badge), '-r', RECIPIENT,
            '-V', '3', '-k', str(tmp_path / 'keys' / 'verify.pem'),
            '--json', *extra]
    with patch.object(sys, 'argv', argv):
        with pytest.raises(SystemExit) as exc:
            openbadges_verifier.main()
    return exc.value.code, json.loads(capsys.readouterr().out)


@pytest.mark.parametrize('key_type', TYPES)
def test_keygen_writes_pkcs8_seed_and_spki(tmp_path, key_type, capsys):
    from openbadgeslib.keys import KeyType, detect_key_type
    cfg = _write_config(tmp_path, key_type=key_type)
    _keygen(cfg)
    priv = tmp_path / 'keys' / 'sign.pem'
    pub = tmp_path / 'keys' / 'verify.pem'
    assert priv.read_bytes().startswith(b'-----BEGIN PRIVATE KEY-----')
    assert pub.read_bytes().startswith(b'-----BEGIN PUBLIC KEY-----')
    assert detect_key_type(pub.read_bytes()) is KeyType(key_type)
    if os.name != 'nt':
        assert stat.S_IMODE(priv.stat().st_mode) == 0o600
    assert 'EXPERIMENTAL' in capsys.readouterr().out


def test_keygen_without_backend_support_exits_cleanly(tmp_path, capsys):
    from openbadgeslib.errors import GenPrivateKeyError
    from openbadgeslib.keys import KeyMLDSA
    cfg = _write_config(tmp_path)
    with patch.object(KeyMLDSA, 'generate_keypair',
                      side_effect=GenPrivateKeyError('no ML-DSA in OpenSSL')):
        with pytest.raises(SystemExit) as exc:
            _keygen(cfg)
    assert exc.value.code not in (0, None)
    assert 'ML-DSA-65' in str(exc.value.code)
    assert not (tmp_path / 'keys' / 'sign.pem').exists()


@pytest.mark.parametrize('image', ['sample1.svg', 'sample1.png'])
@pytest.mark.parametrize('key_type', TYPES)
def test_sign_then_verify_needs_allow_pq(tmp_path, capsys, key_type, image):
    cfg = _write_config(tmp_path, key_type=key_type, image=image)
    _keygen(cfg)
    _sign(cfg, tmp_path, '-V', '3')
    badge = tmp_path / ('badge_1_%s.%s' % (RECIPIENT, image[-3:]))
    assert badge.is_file()
    capsys.readouterr()

    code, result = _verify(badge, tmp_path, capsys)
    assert code not in (0, None)
    assert result['valid'] is False
    assert 'allow_pq=True' in result['reason']

    code, result = _verify(badge, tmp_path, capsys, '--allow-pq')
    assert code == 0 and result['valid'] is True
    assert result['proof_format'] == 'vc-jwt'


def test_human_mode_refusal_hints_at_the_flag(tmp_path, capsys):
    from openbadgeslib import openbadges_verifier
    cfg = _write_config(tmp_path)
    _keygen(cfg)
    _sign(cfg, tmp_path, '-V', '3')
    badge = tmp_path / ('badge_1_%s.svg' % RECIPIENT)
    capsys.readouterr()
    argv = ['openbadges-verifier', '-i', str(badge), '-r', RECIPIENT, '-V', '3',
            '-k', str(tmp_path / 'keys' / 'verify.pem')]
    with patch.object(sys, 'argv', argv):
        with pytest.raises(SystemExit) as exc:
            openbadges_verifier.main()
    assert exc.value.code not in (0, None)
    out = capsys.readouterr().out
    assert 'allow_pq=True' in out and '--allow-pq' in out


def test_allow_pq_flag_is_ob3_only(tmp_path, capsys):
    from openbadgeslib import openbadges_verifier
    badge = tmp_path / 'x.svg'
    badge.write_bytes(b'<svg/>')
    argv = ['openbadges-verifier', '-i', str(badge), '-r', RECIPIENT,
            '-V', '2', '--allow-pq', '--json']
    with patch.object(sys, 'argv', argv):
        with pytest.raises(SystemExit) as exc:
            openbadges_verifier.main()
    assert exc.value.code not in (0, None)
    assert '--allow-pq' in capsys.readouterr().out


@pytest.mark.parametrize('version', ['1', '2'])
def test_ob1_ob2_signing_is_refused(tmp_path, capsys, version):
    cfg = _write_config(tmp_path)
    _keygen(cfg)
    capsys.readouterr()
    with pytest.raises(SystemExit) as exc:
        _sign(cfg, tmp_path, '-V', version)
    assert exc.value.code not in (0, None)
    out = capsys.readouterr().out + str(exc.value.code)
    assert 'ML-DSA' in out
    assert not list(tmp_path.glob('badge_1_*'))


@pytest.mark.parametrize('how', ['flag', 'config'])
def test_ldp_signing_is_refused(tmp_path, capsys, how):
    cfg = _write_config(tmp_path, proof_format='ldp' if how == 'config' else None)
    _keygen(cfg)
    capsys.readouterr()
    extra = ['-V', '3'] + (['--proof-format', 'ldp'] if how == 'flag' else [])
    with pytest.raises(SystemExit) as exc:
        _sign(cfg, tmp_path, *extra)
    assert exc.value.code not in (0, None)
    out = capsys.readouterr().out
    assert 'ML-DSA' in out and 'ldp' in out
    assert not list(tmp_path.glob('badge_1_*'))


def test_config_key_type_must_match_the_key_file(tmp_path, capsys):
    cfg = _write_config(tmp_path, key_type='ML-DSA-44')
    _keygen(cfg)
    # Rewrite the config to claim another parameter set, and a classical name.
    for claimed in ('ML-DSA-65', 'RSA'):
        text = cfg.read_text().replace('key_type = ML-DSA-44',
                                       'key_type = %s' % claimed)
        cfg.write_text(text)
        capsys.readouterr()
        with pytest.raises(SystemExit) as exc:
            _sign(cfg, tmp_path, '-V', '3')
        assert 'key_type' in capsys.readouterr().out + str(exc.value.code)
        assert not list(tmp_path.glob('badge_1_*'))
        cfg.write_text(text.replace('key_type = %s' % claimed,
                                    'key_type = ML-DSA-44'))


def _keypairs():
    from openbadgeslib.keys import KeyEd25519, KeyMLDSA, KeyRSA, KeyType
    return {'44': KeyMLDSA(KeyType.ML_DSA_44).generate_keypair(),
            '65': KeyMLDSA(KeyType.ML_DSA_65).generate_keypair(),
            '65b': KeyMLDSA(KeyType.ML_DSA_65).generate_keypair(),
            'rsa': KeyRSA().generate_keypair(),
            'ed': KeyEd25519().generate_keypair()}


def _every_issuing_entry_point(conf):
    """Each issuing API, so the refusal is proved for all of them (the OB3
    signer takes its alg from the PRIVATE key, OB2 from the public one)."""
    from openbadgeslib.issue import (issue_batch_from_conf,
                                     issue_credential_from_conf,
                                     issue_from_conf)
    yield lambda: issue_from_conf(conf, 'badge_1', RECIPIENT, '3')
    yield lambda: issue_from_conf(conf, 'badge_1', RECIPIENT, '2')
    yield lambda: issue_batch_from_conf(conf, 'badge_1', [RECIPIENT], '3')
    yield lambda: issue_credential_from_conf(conf, 'badge_1', RECIPIENT)


# (declared key_type or None for an absent line, private, public): every case
# once signed under an algorithm other than the configured/published one.
@pytest.mark.parametrize('declared,priv,pub', [
    ('ML-DSA-65', '44', '65'),      # signed ML-DSA-44 under an ML-DSA-65 config
    ('ML-DSA-65', '44', '44'),
    ('RSA', '65', 'rsa'),           # signed ML-DSA-65 under an RSA config
    ('ED25519', '65', 'ed'),
    ('RSA', '65', '65'),
    ('ML-DSA-65', 'rsa', 'rsa'),
    ('bogus', '65', '65'),
    (None, '65', '65'),             # unset = the RSA default: must be explicit
    ('ML-DSA-65', '65', '65b'),     # same type, but not the private key's half
])
def test_signing_refuses_an_mldsa_key_choice_that_does_not_match(
        tmp_path, declared, priv, pub):
    from openbadgeslib.confparser import read_config_or_exit
    from openbadgeslib.errors import IssuanceError
    pairs = _keypairs()
    cfg = _write_config(tmp_path, key_type=declared or 'RSA')
    if declared is None:
        cfg.write_text(cfg.read_text().replace('key_type = RSA\n', ''))
    (tmp_path / 'keys' / 'sign.pem').write_bytes(pairs[priv][0])
    (tmp_path / 'keys' / 'verify.pem').write_bytes(pairs[pub][1])
    conf = read_config_or_exit(str(cfg))
    for issue in _every_issuing_entry_point(conf):
        with pytest.raises(IssuanceError, match=r'\[badge_1\]'):
            issue()
    assert not list(tmp_path.glob('badge_1_*'))


def test_unset_key_type_with_mldsa_files_names_the_fix(tmp_path):
    from openbadgeslib.confparser import read_config_or_exit
    from openbadgeslib.errors import IssuanceError
    from openbadgeslib.issue import issue_from_conf
    cfg = _write_config(tmp_path, key_type='ML-DSA-87')
    _keygen(cfg)
    cfg.write_text(cfg.read_text().replace('key_type = ML-DSA-87\n', ''))
    with pytest.raises(IssuanceError, match='set key_type = ML-DSA-87'):
        issue_from_conf(read_config_or_exit(str(cfg)), 'badge_1', RECIPIENT)


def test_classical_key_type_name_stays_lenient(tmp_path):
    # Unchanged from master: a classical name over another classical family's
    # keys signs with the key files' algorithm.
    from openbadgeslib.confparser import read_config_or_exit
    from openbadgeslib.issue import issue_from_conf
    pairs = _keypairs()
    cfg = _write_config(tmp_path, key_type='ED25519')
    (tmp_path / 'keys' / 'sign.pem').write_bytes(pairs['rsa'][0])
    (tmp_path / 'keys' / 'verify.pem').write_bytes(pairs['rsa'][1])
    res = issue_from_conf(read_config_or_exit(str(cfg)), 'badge_1', RECIPIENT)
    header = re.search(rb'eyJ[A-Za-z0-9_-]+', res.badge_bytes).group(0)
    header += b'=' * (-len(header) % 4)
    assert json.loads(base64.urlsafe_b64decode(header))['alg'] == 'RS256'


# ── config surface ───────────────────────────────────────────────────────────

@pytest.mark.parametrize('spelling,expected', [
    ('ML-DSA-44', 'ML_DSA_44'), ('ml-dsa-65', 'ML_DSA_65'),
    ('ML_DSA_87', 'ML_DSA_87'), ('MLDSA65', 'ML_DSA_65'),
    (' mldsa44 ', 'ML_DSA_44'),
])
def test_resolve_key_type_accepts_mldsa_spellings(spelling, expected):
    from openbadgeslib.confparser import resolve_key_type
    from openbadgeslib.keys import KeyType
    assert resolve_key_type(spelling) is KeyType[expected]


def test_resolve_key_type_unknown_and_default():
    from openbadgeslib.confparser import resolve_key_type
    from openbadgeslib.errors import ConfigError
    from openbadgeslib.keys import KeyType
    assert resolve_key_type(None) is KeyType.RSA
    with pytest.raises(ConfigError, match='ML-DSA-65'):
        resolve_key_type('ML-DSA-99')


def test_oid4vci_metadata_advertises_the_mldsa_alg(tmp_path):
    # No monkeypatching: confparser must resolve the badge's ML-DSA key_type
    # itself and the metadata builder must advertise its alg for both formats.
    from openbadgeslib.confparser import read_config_or_exit
    from openbadgeslib.oid4vci.metadata import build_issuer_metadata
    cfg = _write_config(tmp_path, key_type='ML-DSA-65',
                        formats='jwt_vc_json, vc+sd-jwt')
    conf = read_config_or_exit(str(cfg))
    configurations = build_issuer_metadata(conf)['credential_configurations_supported']
    assert len(configurations) == 2
    for entry in configurations.values():
        assert entry['credential_signing_alg_values_supported'] == ['ML-DSA-65']


def test_oid4vci_formats_follow_the_shared_table(tmp_path):
    from openbadgeslib.confparser import oid4vci_formats, read_config_or_exit
    cfg = _write_config(tmp_path, key_type='ML-DSA-87',
                        formats='jwt_vc_json, vc+sd-jwt')
    conf = read_config_or_exit(str(cfg))
    assert oid4vci_formats(conf, 'badge_1') == ('jwt_vc_json', 'vc+sd-jwt')


# ── library facade ───────────────────────────────────────────────────────────

def test_verify_badge_allow_pq_must_be_a_bool(tmp_path, capsys):
    from openbadgeslib.verify import verify_badge
    cfg = _write_config(tmp_path)
    _keygen(cfg)
    _sign(cfg, tmp_path, '-V', '3')
    badge = (tmp_path / ('badge_1_%s.svg' % RECIPIENT)).read_bytes()
    pub = (tmp_path / 'keys' / 'verify.pem').read_bytes()

    refused = verify_badge(badge, '3', pubkey_pem=pub)
    assert not refused.valid and 'allow_pq=True' in refused.reason
    for bad in ('yes', 1, None):
        res = verify_badge(badge, '3', pubkey_pem=pub, allow_pq=bad)
        assert not res.valid and 'allow_pq must be a bool' in res.reason
    ok = verify_badge(badge, '3', pubkey_pem=pub, allow_pq=True)
    assert ok.valid and ok.trusted

    with pytest.raises(TypeError):          # keyword-only
        verify_badge(badge, '3', pub, False, None, False, True, None, None, None, True)  # type: ignore


@pytest.mark.parametrize('image', ['sample1.svg', 'sample1.png'])
def test_ob2_verify_with_an_mldsa_trusted_key_fails_cleanly(
        tmp_path, capsys, image, mldsa65_pub_pem):
    # OB2Verifier refuses an ML-DSA key in its constructor; the facade used to
    # build it outside its try, so that refusal escaped as a raw exception (and
    # a traceback from openbadges-verifier -V 2 -k).
    from openbadgeslib import openbadges_verifier
    from openbadgeslib.verify import verify_badge
    cfg = _write_config(tmp_path, key_type='ED25519', image=image)
    _keygen(cfg)
    _sign(cfg, tmp_path, '-V', '2')
    badge = tmp_path / ('badge_1_%s.%s' % (RECIPIENT, image[-3:]))
    mldsa_key = tmp_path / 'mldsa.pem'
    mldsa_key.write_bytes(mldsa65_pub_pem)

    res = verify_badge(badge.read_bytes(), '2', pubkey_pem=mldsa65_pub_pem,
                       expected_recipient=RECIPIENT)
    assert not res.valid and not res.trusted
    assert res.reason.startswith('OB2 verification failed: ')
    assert 'ML-DSA' in res.reason

    for extra in ([], ['--json']):
        capsys.readouterr()
        argv = ['openbadges-verifier', '-i', str(badge), '-r', RECIPIENT,
                '-V', '2', '-k', str(mldsa_key), *extra]
        with patch.object(sys, 'argv', argv):
            with pytest.raises(SystemExit) as exc:
                openbadges_verifier.main()
        assert exc.value.code == 1
        out = capsys.readouterr().out
        if extra:
            assert json.loads(out)['valid'] is False
        else:
            assert '[-]' in out and 'ML-DSA' in out


def test_keygen_json_output_is_only_the_json_document(tmp_path, capsys):
    # The EXPERIMENTAL notice is human stdout, discarded under --json.
    cfg = _write_config(tmp_path, key_type='ML-DSA-44')
    capsys.readouterr()
    with patch.object(sys, 'argv', ['openbadges-keygenerator', '-c', str(cfg),
                                    '-g', '1', '--json']):
        from openbadgeslib import openbadges_keygenerator
        try:
            openbadges_keygenerator.main()
        except SystemExit as exc:
            assert exc.code in (0, None)
    captured = capsys.readouterr()
    assert json.loads(captured.out)['key_type'] == 'ML_DSA_44'
    assert 'EXPERIMENTAL' not in captured.out + captured.err
