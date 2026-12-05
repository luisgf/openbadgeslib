#!/usr/bin/env python3
"""Issue and verify an OpenBadges 3.0 JWT-VC signed with ML-DSA (EXPERIMENTAL).

Same flow as ob3_jwt_vc.py, with a post-quantum signature (ML-DSA-65, RFC 9964
JOSE alg "ML-DSA-65", FIPS 204). Self-contained (it generates its own key).
Run it with:

    python examples/ob3_jwt_vc_mldsa.py

Two things to notice: a verifier refuses an ML-DSA key unless it opts in with
allow_pq=True (checked before any signature work), and the token is several KB
larger than a classical one. An ML-DSA badge is permitted by OB 3.0 §8.2.3 but
limits interoperability, and it is outside the proof mechanisms the 1EdTech
conformance test suite covers; see the "Post-Quantum" wiki page.
"""
from openbadgeslib.keys import KeyFactory, KeyType
from openbadgeslib.ob3 import (Achievement, Issuer, OB3Signer, OB3Verifier,
                               OB3VerificationError, OpenBadgeCredential)


def main() -> None:
    # 1. An ML-DSA-65 key pair (PKCS#8 seed-form private PEM, SPKI public PEM).
    #    Needs a `cryptography` built with ML-DSA support.
    priv_pem, pub_pem = KeyFactory(KeyType.ML_DSA_65).generate_keypair()

    # 2. Build the credential, exactly as for a classical key.
    credential = OpenBadgeCredential(
        issuer=Issuer(id='https://issuer.example/organization.json',
                      name='Example University'),
        recipient_id='mailto:learner@example.com',
        achievement=Achievement(
            id='https://issuer.example/badges/python-101',
            name='Python 101',
            description='Completed the introductory Python course.',
            criteria_narrative='Passed all assignments and the final project.'))

    # 3. Sign. Choosing the ML-DSA algorithm is the issuer's opt-in; an ML-DSA
    #    key signs only under its own parameter set.
    token = OB3Signer(privkey_pem=priv_pem, algorithm='ML-DSA-65').sign(credential)
    print('Issued an ML-DSA-65 JWT-VC (%d chars).' % len(token))

    # 4. Default verification refuses the key before looking at any signature.
    try:
        OB3Verifier(pubkey_pem=pub_pem)
    except OB3VerificationError as exc:
        print('Default verifier refuses it: %s' % exc)

    # 5. The verifier opts in explicitly.
    verified = OB3Verifier(pubkey_pem=pub_pem, allow_pq=True).verify(
        token, expected_recipient='learner@example.com')
    print('Verified "%s" issued by "%s" to %s.'
          % (verified.achievement.name, verified.issuer.name,
             verified.recipient_id))

    assert verified.achievement.name == 'Python 101'


if __name__ == '__main__':
    main()
