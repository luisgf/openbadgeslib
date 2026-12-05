#!/usr/bin/env python3

"""
    Copyright (c) 2014-2026, Luis González Fernández - luisgf@luisgf.es
    Copyright (c) 2014-2026, Jesús Cea Avión - jcea@jcea.es

    All rights reserved.

    Redistribution and use in source and binary forms, with or without
    modification, are permitted provided that the following conditions are met:

    1. Redistributions of source code must retain the above copyright notice,
    this list of conditions and the following disclaimer.

    2. Redistributions in binary form must reproduce the above copyright
    notice, this list of conditions and the following disclaimer in the
    documentation and/or other materials provided with the distribution.

    THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS"
    AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
    IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
    ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT OWNER OR CONTRIBUTORS BE
    LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR
    CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF
    SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS
    INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN
    CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE)
    ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE
    POSSIBILITY OF SUCH DAMAGE.
"""

import argparse
import configparser
import json
import os
import os.path
import sys

from typing import Any, List, Optional, TYPE_CHECKING, Tuple
from urllib.parse import urljoin
from .confparser import read_config_or_exit, resolve_badge_section
from .logs import enable_debug_logging
from .util import emit_cli_json
from .cli_common import (config_parser, debug_parser, json_parser,
                         version_parser)

if TYPE_CHECKING:
    from .ob3.status_registry import StatusEntry, StatusEvent, StatusRegistry


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description='Publisher Parameters',
        parents=[config_parser, debug_parser, json_parser, version_parser])
    parser.add_argument('-o', '--output',
                        help='Output directory for the published files '
                             '(required to publish; not needed for '
                             '--list/--status)')
    parser.add_argument('-V', '--ob-version', choices=['1', '2', '3'], default='3',
                        metavar='VERSION',
                        help='OpenBadges specification version: 1 (legacy hosted), '
                             '2 (strict OB 2.0), or 3 (default: did.json and the '
                             'Bitstring Status Lists of badges with status_lists set).')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--revoke', metavar='ID',
                       help='OB3 only: permanently revoke a credential; ID is its '
                            'jti (urn:uuid:...) or the recipient email')
    group.add_argument('--suspend', metavar='ID',
                       help='OB3 only: suspend a credential (reversible with --unsuspend)')
    group.add_argument('--unsuspend', metavar='ID',
                       help='OB3 only: lift a suspension')
    group.add_argument('--list', action='store_true',
                       help='OB3 only: tabulate issued credentials and their '
                            'state (scope to one badge with -b); read-only')
    group.add_argument('--status', metavar='ID',
                       help='OB3 only: show the full status record of a '
                            'credential by jti (urn:uuid:...) or recipient '
                            'email, including revocation/suspension reason')
    group.add_argument('--reclaim-unclaimed', action='store_true',
                       help='OB3 only: free the status list indices of OID4VCI '
                            'offers that lapsed without a wallet ever claiming '
                            'them, and mark the claimed ones delivered. Frees '
                            'an index only when the registry AND the OID4VCI '
                            'store agree nothing was issued against it. Add '
                            '--dry-run to see what it would do.')
    parser.add_argument('--dry-run', action='store_true',
                        help='With --reclaim-unclaimed: report only, change '
                             'nothing')
    parser.add_argument('--reason',
                        help='Free-text reason recorded with --revoke/--suspend')
    parser.add_argument('-b', '--badge',
                        help='Badge name; scopes the --revoke/--suspend/--unsuspend '
                             'lookup to that badge registry')
    parser.add_argument('--check-live', action='store_true',
                        help='OB3 only (-V 3): after publishing, download each '
                             'written artifact (did.json, status lists, '
                             'verify.pem) from publish_url and byte-compare it '
                             'against the local copy — verifying the web server '
                             'serves the freshly-regenerated versions, not a '
                             'stale cache. Exit 2 if any artifact is stale or '
                             'missing on the server.')
    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    enable_debug_logging(args.debug)

    # JSON output is defined for the OB3 artefacts/registries only (did.json,
    # status lists, the status registries); OB1/OB2 hosted metadata has no such
    # contract, so reject the combination rather than emit half of one.
    if args.json and args.ob_version != '3':
        sys.exit('[!] --json is supported for OpenBadges 3.0 (-V 3) only')

    # Read-only registry queries need no output directory and never touch the
    # published tree, so they route before the publish paths and the -o check.
    if args.list or args.status is not None:
        if args.ob_version != '3':
            sys.exit('[!] --list/--status query the OpenBadges 3.0 status '
                     'registries and need -V 3')
        # --reason records why a credential was revoked or suspended; on a
        # read-only query it can only be a mistake. (The publish paths run the
        # same check for their own flag combinations.)
        if args.reason:
            sys.exit('[!] --reason needs --revoke or --suspend')
        if args.json:
            emit_cli_json(
                lambda: query_ob3(args.config, args.badge, args.status))
        else:
            query_ob3(args.config, args.badge, args.status)
        return

    if args.reclaim_unclaimed:
        if args.ob_version != '3':
            sys.exit('[!] --reclaim-unclaimed works on the OpenBadges 3.0 '
                     'status registries and needs -V 3')
        if args.reason:
            sys.exit('[!] --reason needs --revoke or --suspend')
        if args.json:
            emit_cli_json(lambda: reclaim_ob3(args.config, args.badge,
                                              dry_run=args.dry_run))
        else:
            reclaim_ob3(args.config, args.badge, dry_run=args.dry_run)
        return

    if args.ob_version == '3':
        if args.output is None:
            parser.error('-o/--output is required to publish '
                         '(it is not needed for --list/--status)')
        if args.json:
            emit_cli_json(lambda: _publish_ob3(args, parser))
        else:
            result = _publish_ob3(args, parser)
            # A partial publish returns _exit=2; exit 2 to match --json under the
            # 0/1/2 contract (#233) instead of the historical human exit 1.
            if result.get('_exit') == 2:
                sys.exit(2)
        return

    if args.revoke or args.suspend or args.unsuspend or args.reason or args.badge:
        sys.exit('[!] --revoke/--suspend/--unsuspend manage OpenBadges 3.0 status '
                 'lists and need -V 3 (OB %s revocation is edited by hand in the '
                 'published revocation list)' % args.ob_version)

    if args.output is None:
        parser.error('-o/--output is required to publish')

    if args.ob_version == '2':
        _publish_ob2(args, parser)
        return

    _publish_ob1(args, parser)


def _dump(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True)


# The atomic-write helper lives in openbadgeslib.ob3.publish, which is the only
# path that writes regenerated artefacts over a served directory. This module
# kept a byte-identical second copy that nothing called once the OB3 publish
# logic moved out of the CLI; the OB1/OB2 paths below create a fresh output
# directory and write into it, so they have nothing to overwrite atomically.


def query_ob3(config: str, badge: Optional[str],
              credential_id: Optional[str]) -> dict[str, Any]:
    """Read-only inspection of the private OB3 status registries.

    Without a *credential_id* it tabulates every issued credential (jti,
    recipient, issue date, state) for one badge or all of them; with one — a
    jti or a recipient email — it prints the full record of the matching
    credential(s), including the revocation or suspension date and reason.
    Neither reads nor writes the published artefacts, so no output directory is
    needed — this closes the credential lifecycle from the CLI: issue ->
    revoke/suspend -> audit.

    Shared by ``openbadges status`` (which owns this as its whole job) and
    ``openbadges-publish --list/--status``; it takes plain arguments rather
    than a parsed Namespace so neither command's flag layout constrains the
    other's.
    """
    from .confparser import ob3_status_config
    from .errors import StatusError
    from .ob3.status_registry import StatusRegistry

    conf = read_config_or_exit(config)

    try:
        if 'issuer' not in conf:
            raise ValueError('config is missing the [issuer] section')
        if not conf['issuer'].get('publish_url'):
            raise ValueError("[issuer] is missing the 'publish_url' key")
        if badge:
            sections = [resolve_badge_section(conf, badge)]
        else:
            sections = [n for n in conf.sections() if n.startswith('badge_')]
        status_confs = {name: ob3_status_config(conf, name)
                        for name in sections}
    except ValueError as exc:
        print('[!] %s' % exc)
        sys.exit(1)

    configured = [(name, sc) for name, sc in status_confs.items()
                  if sc is not None]
    if not configured:
        if badge:
            sys.exit('[!] badge_%s has no status_lists configured' % badge)
        sys.exit('[!] No badge has status_lists configured in %s' % config)

    # Load each badge's registry once; isolate a per-badge failure (corrupt or
    # unreadable registry) so it does not mask the badges that read cleanly.
    registries: List[Tuple[str, 'StatusRegistry']] = []
    for name, status_conf in configured:
        assert status_conf is not None
        try:
            registries.append((name, StatusRegistry.load(
                status_conf.registry_path, status_conf.size_bits)))
        except StatusError as exc:
            print('[!] Skipping [%s] — %s' % (name, exc))

    if not registries:
        sys.exit(1)

    if credential_id is not None:
        return _print_status_detail(registries, credential_id)
    return _print_registry_table(registries)


def reclaim_ob3(config: str, badge: Optional[str], *,
                dry_run: bool = False) -> dict[str, Any]:
    """Reconcile OID4VCI status reservations, freeing the lapsed ones.

    An offer reserves a revocation slot before knowing whether a wallet will
    ever claim it. This is the operator's way to get the unclaimed ones back —
    deliberately manual and offline, never automatic and never from a request
    path, because freeing a slot whose credential IS in a wallet would tie two
    credentials to one revocation bit.

    A slot is freed only when the registry says the reservation is still
    pending, the OID4VCI store still holds a grant that never issued, and
    the offer has lapsed. A missing grant is left alone — it is not proof
    of "never claimed". Anything the two sources disagree about is left
    alone and reported.
    """
    from .confparser import ob3_status_config, oid4vci_config
    from .errors import ConfigError, StatusError
    from .oid4vci.reconcile import reconcile_reservations
    from .oid4vci.sqlite_store import SqliteOID4VCIStore

    conf = read_config_or_exit(config)
    try:
        if badge:
            sections = [resolve_badge_section(conf, badge)]
        else:
            sections = [n for n in conf.sections() if n.startswith('badge_')]
        sections = [name for name in sections
                    if ob3_status_config(conf, name) is not None]
        cfg = oid4vci_config(conf)
    except (ConfigError, ValueError) as exc:
        print('[!] %s' % exc)
        sys.exit(1)

    if not sections:
        sys.exit('[!] No badge has status_lists configured in %s' % config)
    if not os.path.exists(cfg.store_path):
        sys.exit('[!] No OID4VCI store at %s — nothing has been offered to a '
                 'wallet from this config' % cfg.store_path)

    store = SqliteOID4VCIStore(cfg.store_path)
    results = []
    freed = 0
    try:
        for name in sections:
            try:
                result = reconcile_reservations(conf, name, store=store,
                                                reclaim=not dry_run)
            except StatusError as exc:
                print('[!] Skipping [%s] — %s' % (name, exc))
                continue
            freed += len(result.reclaimed)
            results.append({'badge': name,
                            'pending': result.pending_total,
                            'delivered': result.delivered,
                            'reclaimed': result.reclaimed,
                            'undecided': result.undecided})
            if not result.pending_total:
                continue
            print('\n# %s — %d reservation%s'
                  % (name, result.pending_total,
                     '' if result.pending_total == 1 else 's'))
            print('  delivered (kept) : %d' % len(result.delivered))
            print('  still claimable  : %d' % len(result.undecided))
            print('  %s : %d'
                  % ('would reclaim   ' if dry_run else 'reclaimed       ',
                     len(result.reclaimed)))
    finally:
        store.close()

    print('\n%d index%s %s across %d badge%s'
          % (freed, '' if freed == 1 else 'es',
             'would be freed' if dry_run else 'freed',
             len(results), '' if len(results) == 1 else 's'))
    return {'badges': results, 'reclaimed': freed, 'dry_run': dry_run}


def _state_label(entry: 'StatusEntry') -> str:
    """One-word lifecycle state; revocation (permanent) dominates suspension."""
    if entry.revoked is not None:
        return 'REVOKED'
    if entry.suspended is not None:
        return 'SUSPENDED'
    if entry.pending:
        # An OID4VCI offer's reserved slot: the index is spoken for, but no
        # credential has been delivered against it yet.
        return 'reserved'
    return 'active'


def _event_detail(event: 'StatusEvent') -> str:
    if event.reason:
        return '%s  (reason: %s)' % (event.date, event.reason)
    return event.date


def _entry_to_dict(name: str, entry: 'StatusEntry') -> dict[str, Any]:
    """The machine-readable record of one credential, for --json output."""
    data: dict[str, Any] = {
        'badge': name, 'jti': entry.jti, 'index': entry.index,
        'recipient': entry.recipient, 'issued_on': entry.issued_on,
        'state': _state_label(entry),
    }
    if entry.revoked is not None:
        data['revoked'] = entry.revoked.to_dict()
    if entry.suspended is not None:
        data['suspended'] = entry.suspended.to_dict()
    return data


def _print_registry_table(
        registries: List[Tuple[str, 'StatusRegistry']]) -> dict[str, Any]:
    header = ('JTI', 'RECIPIENT', 'ISSUED', 'STATE')
    grand_total = 0
    badges = []
    for name, registry in registries:
        entries = sorted(registry.entries.values(),
                         key=lambda e: (e.issued_on, e.jti))
        grand_total += len(entries)
        badges.append({'badge': name,
                       'credentials': [_entry_to_dict(name, e)
                                       for e in entries]})
        print('\n# %s — %d credential%s'
              % (name, len(entries), '' if len(entries) == 1 else 's'))
        if not entries:
            continue
        rows = [(e.jti, e.recipient, e.issued_on, _state_label(e))
                for e in entries]
        widths = [max(len(header[i]), max(len(row[i]) for row in rows))
                  for i in range(len(header))]
        for cells in (header, *rows):
            print('  '.join(cells[i].ljust(widths[i])
                            for i in range(len(header))).rstrip())
    reserved = sum(len(registry.pending_entries())
                   for _, registry in registries)
    print('\n%d credential%s total across %d badge%s'
          % (grand_total, '' if grand_total == 1 else 's',
             len(registries), '' if len(registries) == 1 else 's'))
    if reserved:
        # Reservations occupy indices without a credential existing, so an
        # operator watching capacity needs them called out rather than folded
        # into the total.
        print('%d of those %s an unclaimed OID4VCI reservation; '
              'openbadges publish --reclaim-unclaimed frees the ones whose '
              'offer has lapsed'
              % (reserved, 'is' if reserved == 1 else 'are'))
    return {'badges': badges, 'total': grand_total, 'reserved': reserved}


def _print_status_detail(registries: List[Tuple[str, 'StatusRegistry']],
                         ident: str) -> dict[str, Any]:
    matches = [(name, entry)
               for name, registry in registries
               for entry in registry.find(ident)]
    if not matches:
        print('[!] No credential %r in the status registries (searched: %s)'
              % (ident, ', '.join(name for name, _ in registries)))
        sys.exit(1)
    for position, (name, entry) in enumerate(matches):
        if position:
            print()
        _print_field('badge', name)
        _print_field('jti', entry.jti)
        _print_field('index', str(entry.index))
        _print_field('recipient', entry.recipient)
        _print_field('issued', entry.issued_on)
        _print_field('state', _state_label(entry))
        if entry.revoked is not None:
            _print_field('revoked', _event_detail(entry.revoked))
        if entry.suspended is not None:
            _print_field('suspended', _event_detail(entry.suspended))
    return {'matches': [_entry_to_dict(name, entry)
                        for name, entry in matches]}


def _print_field(label: str, value: str) -> None:
    print('%-11s %s' % (label + ':', value))


def _publish_ob3(args: argparse.Namespace,
                 parser: argparse.ArgumentParser) -> dict[str, Any]:
    """Publish OpenBadges 3.0 issuer artefacts and manage credential status,
    then present the outcome.

    The lifecycle logic (the revoke/suspend/unsuspend registry transaction and
    the did:web/status-list/Type-Metadata regeneration) lives in
    :func:`openbadgeslib.ob3.publish.publish_ob3`; this presents its
    :class:`~openbadgeslib.ob3.publish.PublishResult` as the historical human
    lines and the --json dict, preserving the exit status.
    """
    from .ob3.publish import (AmbiguousCredential, PublishError, publish_ob3)

    conf = read_config_or_exit(args.config)
    try:
        result = publish_ob3(
            conf, args.output, revoke=args.revoke, suspend=args.suspend,
            unsuspend=args.unsuspend, reason=args.reason, badge=args.badge,
            check_live=args.check_live)
    except AmbiguousCredential as exc:
        print('[!] %s:' % exc)
        for name, jti, issued in exc.matches:
            print('    %s  %s  (issued %s)' % (name, jti, issued))
        sys.exit(1)
    except PublishError as exc:
        # Every publish failure is an error → exit 1 under the 0/1/2 contract
        # (#233). cli_exit now only selects the historical human presentation: a
        # config problem carries its message on sys.exit (stderr); an operation
        # or key problem keeps its stdout '[!]' line. Both exit 1.
        if exc.cli_exit == 1:
            sys.exit('[!] %s' % exc)
        print('[!] %s' % exc)
        sys.exit(1)

    # ── present the result, in the historical order ─────────────────────────
    op = result.status_operation
    if op is not None:
        print('[+] %s %s %s (index %d)' % (op.verb, op.badge, op.jti, op.index))

    for name, detail in result.did_skipped:
        print('[!] Skipping [%s] in did.json — could not read its public key: %s'
              % (name, detail))

    tm = result.type_metadata
    if tm is not None:
        if tm.rel_path is None:
            print('[!] [issuer] sd_jwt_vct %r is not under publish_url %r — not '
                  'publishing its Type Metadata (host it yourself).'
                  % (tm.vct, result.publish_url))
        else:
            print('[i] Wrote SD-JWT VC Type Metadata for %s' % tm.vct)
            print('    Pin it on issued badges: vct_integrity=%s' % tm.integrity)

    for name in result.no_status_config:
        print('[i] [%s] has no status_lists configured; publishing no '
              'status list for it' % name)
    for name in result.no_validity_bound:
        print('[!] [%s] status list(s) published WITHOUT a validUntil bound — '
              'no anti-replay freshness: a replayed older copy (with fewer '
              'revocations) would pass. Set status_validity_days in the badge '
              'section and republish before it lapses (see the wiki).' % name)
    for name, detail in result.status_skipped:
        print('[!] Skipping [%s] status lists — %s' % (name, detail))

    if result.status_skipped:
        skipped_names = [n for n, _ in result.status_skipped]
        print('[!] %d badge(s) skipped (see above): %s — their status lists '
              'were NOT regenerated'
              % (len(skipped_names), ', '.join(skipped_names)))
    print('Please configure your Web server to publish the folder %s as %s' %
          (args.output, result.publish_url))
    if not result.status_skipped:
        print('[i] Issuer DID: %s' % result.did)
        if result.bare_host_did:
            print('[i] A bare-host did:web resolves at '
                  'https://%s/.well-known/did.json — serve did.json there.'
                  % result.did[len('did:web:'):])
        if op is not None:
            print('[!] Re-upload %s so the change takes effect' % args.output)

    stale: List[str] = []
    if result.live_check is not None:
        print('[i] Verifying published artifacts against %s ...' % result.publish_url)
        for art in result.live_check:
            if art.ok:
                print('[+] %s matches the live copy' % art.rel)
            elif art.detail:
                print('[!] %s: no live copy at %s (%s)'
                      % (art.rel, art.url, art.detail))
                stale.append(art.rel)
            else:
                print('[!] %s is STALE at %s — re-upload needed'
                      % (art.rel, art.url))
                stale.append(art.rel)
        if stale:
            print('[!] %d of %d artifact(s) stale or missing on the server; '
                  're-upload %s'
                  % (len(stale), len(result.live_check), args.output))
        else:
            print('[+] All %d published artifact(s) are live and current.'
                  % len(result.live_check))

    operation_result = None
    if op is not None:
        operation_result = {'operation': op.operation, 'badge': op.badge,
                            'jti': op.jti, 'index': op.index, 'reason': op.reason}
    live_check_json = None
    if result.live_check is not None:
        live_check_json = {'checked': len(result.live_check), 'stale': stale}

    # A partial failure (a skipped badge, or a stale live artifact) reports exit
    # 2 in --json; the human path preserves its historical exit 1 (set in main).
    return {
        'did': result.did,
        'files_written': sorted(result.files_written),
        'status_operation': operation_result,
        'skipped': [n for n, _ in result.status_skipped],
        'no_validity_bound': sorted(result.no_validity_bound),
        'live_check': live_check_json,
        '_exit': 2 if result.partial else 0,
    }


def _require_issuer_publish_keys(conf: configparser.ConfigParser) -> None:
    """Validate the ``[issuer]`` keys the OB1/OB2 hosted-publish paths
    dereference directly (``publish_url`` and ``revocationList``), so a
    misconfigured config exits with a clean CLI error instead of a raw
    ``KeyError`` traceback thrown mid-publish — after the output directory
    was already created. Mirrors the ``publish_url`` check the OB3 path and
    ``query_ob3`` already perform."""
    if not conf.has_section('issuer'):
        sys.exit('[!] config is missing the [issuer] section')
    for key in ('publish_url', 'revocationList'):
        if not conf['issuer'].get(key):
            sys.exit("[!] [issuer] is missing the '%s' key, required to "
                     "publish hosted OpenBadges metadata" % key)


def _load_badge_public_keys(conf: configparser.ConfigParser,
                            badge_names: List[str]) -> dict[str, bytes]:
    """The PEM to publish for every badge of an OB1/OB2 hosted publish, or a
    clean exit before anything is written.

    Each ``public_key`` goes through
    :func:`openbadgeslib.ob3.publish.load_publishable_public_key`, the one
    check the three publish paths share: the file must be an RSA, EC or
    Ed25519 public key (an ML-DSA key is refused here: OpenBadges 1.0/2.0
    define no ML-DSA signature, only the OB3 path publishes one), must hold
    no private key material, and must be the
    public half of the badge's ``private_key`` when that one is readable. The
    configured file is never copied into the published tree (#337). The
    caller runs this before creating the output directory, so one bad badge
    publishes none."""
    from .errors import LibOpenBadgesException
    from .ob3.publish import load_publishable_public_key

    public_pems: dict[str, bytes] = {}
    for name in badge_names:
        try:
            public_pems[name] = load_publishable_public_key(
                conf[name]['public_key'], conf[name].get('private_key'))
        except KeyError as exc:
            sys.exit("[!] missing required config key %s to publish hosted "
                     "OpenBadges metadata" % exc)
        except (OSError, LibOpenBadgesException) as exc:
            sys.exit('[!] [%s] %s' % (name, exc))
    return public_pems


def _publish_ob2(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Publish strict OpenBadges 2.0 hosted metadata.

    Emits conformant JSON-LD Badge Objects: an issuer Profile (with a
    ``publicKey`` array back-linking every badge's CryptographicKey), a
    BadgeClass and a CryptographicKey (``key.json``) per badge, plus a
    RevocationList document.
    """
    from .ob2 import Profile, BadgeClass, CryptographicKey, RevocationList

    conf = read_config_or_exit(args.config)

    if not args.output:
        parser.print_help()
        return

    if os.path.lexists(args.output):
        sys.exit('[!] %s already exists' % args.output)

    _require_issuer_publish_keys(conf)

    publish_url = conf['issuer']['publish_url']
    issuer_id = urljoin(publish_url, 'organization.json')
    rev_relative = conf['issuer']['revocationList']
    rev_url = urljoin(publish_url, rev_relative)

    badge_names = [s for s in conf.sections() if s.startswith('badge_')]
    key_urls = {name: urljoin(publish_url, '%s/key.json' % name) for name in badge_names}
    public_pems = _load_badge_public_keys(conf, badge_names)

    umask = os.umask(0o077)  # rwx------
    try:
        os.mkdir(args.output)

        issuer_image = conf['issuer'].get('image')
        profile = Profile(
            id=issuer_id,
            name=conf['issuer']['name'],
            url=conf['issuer'].get('url'),
            email=conf['issuer'].get('email'),
            image_url=urljoin(publish_url, issuer_image) if issuer_image else None,
            public_key=[key_urls[name] for name in badge_names],
            revocation_list=rev_url,
        )
        with open(os.path.join(args.output, 'organization.json'), 'w', encoding='ascii') as f:
            f.write(_dump(profile.to_dict()))

        revocation = RevocationList(id=rev_url, issuer=issuer_id, revoked_assertions=[])
        with open(os.path.join(args.output, os.path.basename(rev_relative)),
                  'w', encoding='ascii') as f:
            f.write(_dump(revocation.to_dict()))

        for name in badge_names:
            badge_path = os.path.join(args.output, name)
            os.mkdir(badge_path)

            badge_class = BadgeClass(
                id=urljoin(publish_url, '%s/badge.json' % name),
                name=conf[name]['name'],
                description=conf[name]['description'],
                image=urljoin(publish_url, conf[name]['image']),
                criteria=conf[name]['criteria'],
                issuer=issuer_id,
            )
            with open(os.path.join(badge_path, 'badge.json'), 'w', encoding='ascii') as f:
                f.write(_dump(badge_class.to_dict()))

            crypto_key = CryptographicKey(
                id=key_urls[name], owner=issuer_id,
                public_key_pem=public_pems[name].decode('ascii'))
            with open(os.path.join(badge_path, 'key.json'), 'w', encoding='ascii') as f:
                f.write(_dump(crypto_key.to_dict()))

            # Keep the PEM alongside for tools that fetch it directly: the
            # validated key, re-serialised, not the configured file's bytes.
            with open(os.path.join(badge_path, 'verify.pem'), 'wb') as f:
                f.write(public_pems[name])
    except KeyError as exc:
        # Any issuer/badge config key this path dereferences but the config
        # omits: report it cleanly instead of a raw traceback mid-publish.
        sys.exit("[!] missing required config key %s to publish hosted "
                 "OpenBadges metadata" % exc)
    finally:
        os.umask(umask)

    print('Please configure your Web server to publish the folder %s as %s' %
          (args.output, publish_url))


def _publish_ob1(args: argparse.Namespace, parser: argparse.ArgumentParser) -> None:
    """Publish OpenBadges 1.0 (legacy) hosted issuer/badge/revocation metadata."""
    print('[!] OpenBadges 1.0 (-V 1) is a legacy version, still supported; '
          'prefer publishing OB 2.0 (-V 2) or OB 3.0 (-V 3).')
    conf = read_config_or_exit(args.config)

    if args.output:
        if os.path.lexists(args.output):
            sys.exit('[!] %s already exists' % args.output)

        _require_issuer_publish_keys(conf)

        badge_names = [s for s in conf.sections() if s.startswith('badge_')]
        public_pems = _load_badge_public_keys(conf, badge_names)

        umask = os.umask(0o077)  # rwx------
        try:
            os.mkdir(args.output)

            issuer = create_issuer_json(conf)
            issuer_file = os.path.join(args.output, 'organization.json')
            with open(issuer_file, "w", encoding='ascii') as f:
                f.write(issuer)

            revocation = create_revocation_json(conf)
            # Derive the on-disk name from the configured revocationList (as
            # _publish_ob2 does), so it matches the URL create_issuer_json
            # publishes in organization.json. A hardcoded 'revoked.json' left a
            # dangling reference whenever the operator set another name.
            rev_name = os.path.basename(conf['issuer']['revocationList'])
            revocation_file = os.path.join(args.output, rev_name)
            with open(revocation_file, "w", encoding='ascii') as f:
                f.write(revocation)

            for badge_name in badge_names:
                badge_path = os.path.join(args.output, badge_name)
                badge_file = os.path.join(badge_path, 'badge.json')

                os.mkdir(badge_path)
                with open(badge_file, "w", encoding='ascii') as f:
                    f.write(create_badge_json(conf, badge_name))

                # The verify key for this badge: the validated public key,
                # re-serialised, never a copy of the configured file.
                with open(os.path.join(badge_path, 'verify.pem'), 'wb') as f:
                    f.write(public_pems[badge_name])
        except KeyError as exc:
            sys.exit("[!] missing required config key %s to publish hosted "
                     "OpenBadges metadata" % exc)
        finally:
            os.umask(umask)

        print('Please configure your Web server to publish the folder %s as %s' %
              (args.output, conf['issuer']['publish_url']))

    else:
        parser.print_help()


def create_issuer_json(conf: configparser.ConfigParser) -> str:
    publish_url = conf['issuer']['publish_url']
    image_url = urljoin(publish_url, conf['issuer']['image'])
    rev_url = urljoin(publish_url, conf['issuer']['revocationList'])

    issuer = dict(url=conf['issuer']['url'],
                  email=conf['issuer']['email'],
                  name=conf['issuer']['name'],
                  revocationList=rev_url,
                  image=image_url)

    return json.dumps(issuer, sort_keys=True, ensure_ascii=True)


def create_revocation_json(conf: configparser.ConfigParser) -> str:
    return json.dumps(dict(), sort_keys=True, ensure_ascii=True)


def create_badge_json(conf: configparser.ConfigParser, badge_name: str) -> str:
    publish_url = conf['issuer']['publish_url']
    image_url = urljoin(publish_url, conf[badge_name]['image'])
    issuer_url = urljoin(publish_url, 'organization.json')

    badge = dict(image=image_url, criteria=conf[badge_name]['criteria'],
                 name=conf[badge_name]['name'],
                 description=conf[badge_name]['description'],
                 issuer=issuer_url)

    return json.dumps(badge, sort_keys=True, ensure_ascii=True)


if __name__ == '__main__':
    main()
