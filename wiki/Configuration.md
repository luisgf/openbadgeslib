openbadgeslib is driven by a single `config.ini` file (created by `openbadges-init`, see [[Quick Start]]). It defines paths, logs, optional SMTP delivery, the issuer profile and one section per badge. Every console script accepts `-c/--config` to point at this file (default `config.ini`).

The parser uses Python's `configparser` with **ExtendedInterpolation**, so values can reference other values with `${...}` (see [[#extendedinterpolation]] below). A working template ships as `openbadgeslib/config.ini.example`.

Save the file (and any mail template it points to) as **UTF-8**: it is read as UTF-8 on every platform and Python version, whatever the system locale, and a leading byte-order mark is ignored. A config file that is not valid UTF-8 is rejected at load time with a `ConfigError`; a mail template that is not valid UTF-8 makes `-M` (OB1, `-V 1`) report a mail error naming the file (the badge is still signed and saved).

## File structure

A `config.ini` contains these sections:

- `[paths]` — base directories for keys, logs and images.
- `[logs]` — log file names.
- `[smtp]` — mail server settings, used only by `openbadges-signer -M`.
- `[issuer]` — the issuing organisation profile.
- `[oid4vci]` — optional OpenID for Verifiable Credential Issuance (wallet) settings.
- `[badge_<name>]` — one section per badge; the `<name>` suffix is what you pass as the badge id on the command line.

### `[paths]`

| Key | Example | Meaning |
| --- | --- | --- |
| `base` | `.` | Root directory; all other paths build on it. |
| `base_key` | `${base}/keys` | Where key pairs are read/written. |
| `base_log` | `${base}/log` | Where log files are written. |
| `base_image` | `${base}/images` | Where source badge images (`local_image`) are read from. |
| `base_status` | `${base}/status` | Where OB3 status registries (issued credential → status list index) are kept. Private issuer state. |

```ini
[paths]
base         = .
base_key     = ${base}/keys
base_log     = ${base}/log
base_image   = ${base}/images
```

`base_image` is joined with each badge's `local_image` to load the artwork that gets signed. `base_key` and `base_log` are used by `openbadges-keygenerator` and the signer respectively.

### `[logs]`

| Key | Example | Meaning |
| --- | --- | --- |
| `general` | `general.log` | General log file (key generation, etc.). |
| `signer` | `signer.log` | Signer audit log; one line per signed badge. The OB3 line includes the credential jti and status index — the identifiers `openbadges-publish --revoke` takes. The file is created and kept at mode `0600` because it names recipients. |

```ini
[logs]
general = general.log
signer  = signer.log
```

Both files live under `${paths:base_log}`. On each OB2 sign the signer appends a line of the form `<timestamp> <badge> OB2 SIGNED for <recipient>` to the `signer` log (the legacy OB1 path writes `<timestamp> <badge> SIGNED for <identity> UID <serial>`).

### `[smtp]`

Used **only** when you sign with `openbadges-signer -M/--mail-badge`. If you never mail badges, the section can stay at its defaults.

| Key | Example | Meaning |
| --- | --- | --- |
| `smtp_server` | `localhost` | SMTP host. |
| `smtp_port` | `25` | SMTP port. |
| `use_ssl` | `False` | Parsed as a boolean; `True` uses an SSL connection. Use `True`/`False` (a literal `False` string is not silently treated as truthy). |
| `mail_from` | `no-reply@issuer.badge` | Envelope/sender address. |
| `username` | *(commented)* | Optional SMTP auth user. Requires `use_ssl = True`; leave commented if the server needs no auth. |
| `password` | *(commented)* | Optional SMTP auth password. |

```ini
[smtp]
smtp_server = localhost
smtp_port = 25
use_ssl = False
mail_from = no-reply@issuer.badge
; Uncomment these and set use_ssl = True if your SMTP server needs authentication
;username =
;password =
```

`username` and `password` are read with `.get()`, so omitting (or commenting) them is fine for unauthenticated servers. If `username` is set, `use_ssl` must also be `True` so credentials are not sent over plain SMTP. Connections time out after 30 seconds. When `use_ssl` is `False` and `smtp_server` is not loopback (`localhost` / `127.0.0.1` / `::1`), the library upgrades the session with STARTTLS using a validating TLS context; a local MTA on `:25` is left on plaintext. The recipient address comes from the signer's `-r/--receptor` argument, and the message subject/body come from the badge's `mail` file (see below).

### `[oid4vci]`

Optional and entirely opt-in. This library does **not** run the HTTP endpoints; it builds offers, verifies the wallet's key proof (the `[oid4vci]` extra) and issues the credential. You mount the routes in your own web framework. See [[Issuing to Wallets with OID4VCI]].

| Key | Default | Meaning |
| --- | --- | --- |
| `credential_issuer` | `[issuer] publish_url` | HTTPS Credential Issuer Identifier. Every wallet key proof binds `aud` to this exact string. |
| `credential_endpoint` | `<issuer>/credential` | Absolute `https://` URL you mount for Credential Requests. |
| `nonce_endpoint` | `<issuer>/nonce` | Absolute `https://` URL you mount for `c_nonce`. |
| `token_endpoint` | `<issuer>/token` | Absolute `https://` URL you mount for the pre-authorized-code grant. |
| `store_path` | `${paths:base}/oid4vci.sqlite3` | SQLite state (codes, tokens, spent nonces). Single host; not NFS/SMB. Directory is `0700`. |
| `offer_ttl_s` | `600` | How long a pre-authorized code stays redeemable. |
| `nonce_ttl_s` | `120` | Lifetime of a `c_nonce`. |
| `token_ttl_s` | `300` | Lifetime of an access token. |
| `proof_max_age_s` | `300` | How stale a wallet key proof's `iat` may be. |
| `batch_size` | `1` | Credentials one Credential Request may claim. Must stay `1` if the badge has `status_lists`. |
| `tx_code_length` | `6` | Digits (or characters) in an out-of-band PIN. |
| `tx_code_input_mode` | `numeric` | `numeric` or `text`. |

```ini
;[oid4vci]
;credential_issuer   = https://openbadges.issuer.badge/issuer/
;store_path          = ${paths:base}/oid4vci.sqlite3
;offer_ttl_s         = 600
;batch_size          = 1
```

### `[issuer]`

The issuing organisation. These values feed both the published metadata (`openbadges-publish`, OB2) and the OB3 credential issuer object.

| Key | Example | Meaning |
| --- | --- | --- |
| `name` | `OpenBadge issuer` | Issuer display name. |
| `url` | `https://www.issuer.badge` | Issuer homepage URL. |
| `image` | `issuer_logo.png` | Issuer logo; for OB2 publishing it is resolved against `publish_url`. |
| `email` | `issuer_mail@issuer.badge` | Issuer contact email. |
| `publish_url` | `https://openbadges.issuer.badge/issuer/` | Public base URL where the published folder will be served. Also used as the OB3 issuer `id`. |
| `revocationList` | `revoked.json` | Revocation list file name; resolved against `publish_url` in the published `organization.json`. |
| `did` | `auto` *(commented)* | OB3 issuer identity. Unset: credentials name `publish_url` as issuer. `auto`: derive the did:web DID from `publish_url` (its `did.json` is generated by `openbadges-publish -V 3`). An explicit `did:web:...` is used as-is. |
| `sd_jwt_vct` | `${publish_url}vct/openbadge` *(commented)* | Optional (EUDI SD-JWT track). An issuer-hosted `vct` URL (must be under `publish_url`) whose **SD-JWT VC Type Metadata** `openbadges-publish -V 3` writes into the webroot so wallets can resolve and validate library-issued SD-JWT badges. Unset: no metadata is published and badges use the default imsglobal `vct`. |

```ini
[issuer]
name           = OpenBadge issuer
url            = https://www.issuer.badge
image          = issuer_logo.png
email          = issuer_mail@issuer.badge
publish_url    = https://openbadges.issuer.badge/issuer/
revocationList = revoked.json
```

For OB3 the issuer `id` is taken from `publish_url`, falling back to `url` if `publish_url` is absent — unless `did` is set (see the table above). For OB1/OB2, `openbadges-publish` writes an `organization.json` and joins `image` and `revocationList` onto `publish_url`; `-V 2` additionally writes a `CryptographicKey` `key.json` per badge and a conformant `RevocationList`.

> **No `@` in published URLs.** Every URL in `[issuer]` and `[badge_<name>]` is a *public* identifier: the tools print it, publish it inside `organization.json` / `badge.json` / `key.json`, derive the issuer's did:web from it and embed it (as `credentialStatus`) in the credentials delivered to recipients. A URL carrying userinfo — `https://user:password@host/` — would leak that password into all of them, so the config is **rejected at load time** with an error naming the key (never the value). The check refuses an `@` (or `%40`) **anywhere** in such a URL, not just in the userinfo slot: a password containing a `/`, `?` or `#` moves the `@` out of the authority, where the parser stops calling it a credential but every consumer still publishes it. The cost is a deliberate false positive — an innocent `https://host/@name/` base is refused too. Protect a staging host with an IP allow-list or a token the library never sees, not with credentials in `publish_url`. Values with no authority are untouched, so `[issuer] email` and local paths may hold an `@`; `[smtp] username` / `password` are unaffected too — they stay on the issuer's machine.

### `[badge_<name>]`

Define one section per badge. The part after `badge_` is the badge id you pass to the scripts (e.g. `[badge_1]` is used as `-b 1` / `-g 1`).

| Key | Example | Meaning |
| --- | --- | --- |
| `name` | `Badge 1` | Badge display name. |
| `description` | `Given to any user...` | Badge description. |
| `local_image` | `image_badge1.svg` | Source image file under `${paths:base_image}`; `.svg` or `.png` determines the output format. |
| `image` | `https://.../badge1.svg` | Public URL of the badge image. |
| `criteria` | `https://.../criteria.html` | URL of the badge criteria. |
| `criteria_narrative` | `Awarded to anyone who...` *(commented)* | OB3 achievement criteria **narrative** (free text), serialised as `criteria.narrative`. Falls back to `criteria` when unset — i.e. the credential then carries the criteria *URL* where a human-readable narrative belongs, which is rarely intended. |
| `verify_key` | `https://.../verify_rsa_key.pem` | Public URL where the verify (public) key is hosted (OB2). |
| `badge` | `https://.../badge.json` | Public URL of the badge JSON / OB3 achievement id. |
| `crypto_key` | `https://.../key.json` | OB 2.0 (`-V 2`): URL of the badge's `CryptographicKey` document (`verification.creator`); published by `openbadges-publish -V 2`. |
| `hosted_assertions_base` | `https://.../assertions/` | OB 2.0 hosted mode (`-V 2 -H`): base URL where per-recipient assertion JSON files are published. |
| `private_key` | `${paths:base_key}/sign_rsa_key_1.pem` | Path to the signing (private) key. |
| `public_key` | `${paths:base_key}/verify_rsa_key_1.pem` | Path to the verify (public) key. |
| `key_type` | `RSA` | Algorithm for `openbadges-keygenerator`: `RSA` (default), `ECC`, or `ED25519`; or, **experimental**, `ML-DSA-44` / `ML-DSA-65` / `ML-DSA-87` (RFC 9964; OB 3.0 JWT-VC and SD-JWT VC only, verifiers must opt in with `--allow-pq`). See [[Post-Quantum]]. |
| `proof_format` | `vc-jwt` *(commented)* | OB3 proof format: `vc-jwt` (compact JWT-VC, the default) or `ldp` (embedded W3C Data Integrity proof, `eddsa-rdfc-2022`). `ldp` requires `key_type = ED25519` and the `[ldp]` extra. Overridden by `openbadges-signer -P`. |
| `status_lists` | `revocation, suspension` *(commented)* | OB3 credential status **opt-in**: purposes to attach to newly signed credentials (subset of `revocation`, `suspension`). Unset: credentials carry no `credentialStatus` (the pre-3.1 behaviour). |
| `status_size_bits` | `131072` *(commented)* | Bitstring capacity (the W3C minimum by default). Can be grown later; shrinking is rejected. |
| `status_base` | `https://.../badge_1/` *(commented)* | Public base URL the status lists are served under (`<status_base><purpose>.jwt`). Default: `${issuer:publish_url}badge_N/`. |
| `status_validity_days` | *(unset)* | OB3, **opt-in**: when set (e.g. `7`–`30`), published status lists carry a `validUntil = now + N days`, and a verifier rejects a stale copy served past that instant (replay protection). Requires republishing (e.g. a cron `openbadges-publish -V 3`) within the window. Unset: lists never expire. |
| `oid4vci_formats` | `jwt_vc_json` *(commented)* | OID4VCI opt-in: comma-separated subset of `jwt_vc_json`, `vc+sd-jwt`. Unset: the badge is not offered to wallets. `vc+sd-jwt` cannot be combined with `status_lists` and needs `key_type = ED25519` or `ECC` (or, experimentally, an ML-DSA type). See [[Issuing to Wallets with OID4VCI]]. |
| `oid4vci_key_attestations_required` | `true` *(commented)* | Advertise `key_attestations_required` on this badge's OID4VCI configuration and refuse a wallet key proof that has no `key_attestation` **before** the nonce is spent. Unset (the default, and the spec default): the parameter is omitted and software wallets stay welcome. `true` / `yes` / `1` / `{}` / empty = required, unconstrained; a JSON object is the Appendix D.2 constraint set (`key_storage` / `user_authentication`). See [[Issuing to Wallets with OID4VCI]]. |
| `mail` | `${paths:base}/badge_1_mail.txt` | Path to the mail template used by `openbadges-signer -M`. |

```ini
[badge_1]
name        = Badge 1
description = Given to any user that install this library
local_image = image_badge1.svg
image       = https://www.issuer.badge/issuer/badge_1/badge1.svg
criteria    = https://www.issuer.badge/issuer/badge_1/criteria.html
verify_key  = https://www.issuer.badge/issuer/badge_1/verify_rsa_key.pem
badge       = https://www.issuer.badge/issuer/badge_1/badge.json
private_key = ${paths:base_key}/sign_rsa_key_1.pem
public_key  = ${paths:base_key}/verify_rsa_key_1.pem
key_type    = RSA
;mail        = ${paths:base}/badge_1_mail.txt
```

Notes on behaviour:

- `key_type` is read by `openbadges-keygenerator`; it is case-insensitive and accepts `RSA`, `ECC`, or `ED25519` (the alias `EDDSA` is also accepted) and the experimental `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (also spelled `ML_DSA_65` or `MLDSA65`); anything else aborts. At sign/verify time the actual algorithm is detected from the key material itself. One exception: when any of `key_type`, the private key or the public key is ML-DSA, all three must name the same parameter set and the public key must be the private key's own public half, or loading the badge fails with an error, because for ML-DSA the parameter set is the algorithm. An unset `key_type` counts as the default `RSA` here, so ML-DSA key files need an explicit `key_type = ML-DSA-…` line. An ML-DSA `key_type` is refused for OpenBadges 1.0/2.0 and for `proof_format = ldp`.
- The image format is decided by `local_image`'s extension (`.svg` or `.png`); any other extension is rejected.
- `mail` is only required when signing with `-M`. Uncomment it and point it at a template file to enable email delivery.
- `private_key` / `public_key` must already exist before signing; generate them with `openbadges-keygenerator -g <name>` (see [[Keys and Errors]]).

## ExtendedInterpolation `${...}`

Values may reference other values to avoid repetition:

- `${name}` references another key **in the same section** (e.g. `base_key = ${base}/keys` inside `[paths]`).
- `${section:name}` references a key **in another section** (e.g. `private_key = ${paths:base_key}/sign_rsa_key_1.pem` pulls `base_key` from `[paths]`).

```ini
[paths]
base     = /srv/badges
base_key = ${base}/keys          ; -> /srv/badges/keys

[badge_1]
private_key = ${paths:base_key}/sign_rsa_key_1.pem
; -> /srv/badges/keys/sign_rsa_key_1.pem
```

This lets you change `base` once and have every dependent path update automatically. Because interpolation uses the literal `$` character, escape a real dollar sign as `$$` if you ever need one in a value.

## Where each script reads config

| Script | Sections used |
| --- | --- |
| `openbadges-keygenerator` | `[paths]`, `[badge_<name>]` (`private_key`, `public_key`, `key_type`); `[issuer]` only for the `name` it logs. It does **not** read `[logs]` — a keygen-only config needs no log section. |
| `openbadges-signer` | `[paths]`, `[logs]`, `[smtp]` (with `-M`), `[issuer]` (OB3), `[badge_<name>]` |
| `openbadges-publish` | `[paths]` (`base_status`, OB3), `[issuer]` (incl. `did`, `sd_jwt_vct`), `[oid4vci]` (`store_path`, for `--reclaim-unclaimed`), `[badge_<name>]` (OB2: `crypto_key`/`hosted_assertions_base`; OB3: `status_lists`/`status_size_bits`/`status_base`) |
| `openbadges status` | `[paths]` (`base_status`), `[issuer]` (`publish_url`), `[badge_<name>]` (`status_lists` and the other status keys) — read-only |
| library OID4VCI | `[oid4vci]`, `[issuer]` (`publish_url`, `sd_jwt_vct`), `[badge_<name>]` (`oid4vci_formats`, `oid4vci_key_attestations_required`, `status_lists`, keys) |

For the full flag list of each command see [[CLI Reference]]. For end-to-end recipes (issuing, mailing, publishing) see [[Guides]].
