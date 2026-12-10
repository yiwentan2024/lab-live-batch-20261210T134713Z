"""Assemble a closure-audit case from a repository's own real records.

Reads, and only reads, the sources declared in the repo's COLLECTION_RULE.md:
committed evidence files, git history (tag times, frozen file versions) and
GitHub REST records (issues, PRs/reviews, release assets). Fails closed on
missing material and on contradictions between sources. Self-contained on
purpose so the identical file can be vendored into the audited repository and run there
(closure-audit.yml) — the try/except import keeps both contexts working.

The emitted case is `closure-case`. Target closure is rebuilt from raw records
(episode registry, exact requirement entity, typed selected path, archived unit
run and release decision) and pinned by an input binding; the verifier
recomputes every declared boolean instead of trusting it.
"""
from __future__ import annotations
import datetime as dt
import hashlib
import json
import re
import subprocess
import tempfile
import time
from pathlib import Path

try:
    from verifier.closure_audit import sha, SECTIONS, verify  # operator side (harness checkout)
except ImportError:
    from closure_audit import sha, SECTIONS, verify  # vendored in-repo audit copy

COLLECTOR_VERSION = 'liveops-collector-3'
CASE_SCHEMA = 'closure-case'
APPROVED_SOURCES = ['stage-deploy-http']
TARGET_BOOLEANS = ('manifest_complete', 'coverage_complete', 'selected_path_valid',
                   'closed', 'test_passed')
PATH_EDGES = ('implements', 'triggers', 'evaluated_by', 'produces', 'includes', 'approves')


class CollectorError(RuntimeError):
    """Fail-closed: sources contradict or required material is absent."""


def requirement_id_for(issue_no) -> str:
    return f'REQ-#{issue_no}'


def change_id_for(pr_no) -> str:
    return f'PR-#{pr_no}'


def build_id_for(commit: str) -> str:
    return f'BUILD-{commit[:12]}'


def test_run_id_for(sid: str) -> str:
    return f'TEST-{sid}-TARGET'


def artifact_id_for(commit: str) -> str:
    return f'ART-{commit[:12]}'


def decision_id_for(sid: str) -> str:
    return f'DEC-{sid}-TARGET'


def path_id_for(sid: str) -> str:
    return f'PATH-{sid}-TARGET'


_TRANSIENT_MARKERS = ('unexpected eof', 'connection reset', 'connection refused',
                      'timed out', 'i/o timeout', 'tls handshake', 'bad gateway',
                      'service unavailable', 'http 50', 'http 502', 'http 503',
                      'http 504', 'server error')
_SHELL_ATTEMPTS = 4
_SHELL_BACKOFF_S = 5


def _transient(p):
    blob = ((p.stderr or '') + (p.stdout or '')).lower()
    return any(k in blob for k in _TRANSIENT_MARKERS)


def _sh(cmd, cwd=None, check=True):
    cmd = [str(c) for c in cmd]
    attempt = 0
    while True:
        try:
            p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True,
                               timeout=300)
        except subprocess.TimeoutExpired as exc:
            out = exc.stdout.decode('utf-8', 'replace') if isinstance(exc.stdout, bytes) else (exc.stdout or '')
            err = exc.stderr.decode('utf-8', 'replace') if isinstance(exc.stderr, bytes) else (exc.stderr or '')
            p = subprocess.CompletedProcess(cmd, 124, out, err + '\ncommand timed out after 300s')
        if p.returncode == 0 or not _transient(p) or attempt >= _SHELL_ATTEMPTS:
            if check and p.returncode != 0:
                raise CollectorError(f"command failed: {' '.join(cmd)}\n{p.stderr}")
            return p
        attempt += 1
        time.sleep(attempt * _SHELL_BACKOFF_S)


def _gh(endpoint):
    return json.loads(_sh(['gh', 'api', endpoint]).stdout or 'null')


def _jl(path: Path):
    if not path.is_file():
        return []
    return [json.loads(x) for x in path.read_text(encoding='utf-8').splitlines() if x.strip()]


def _body_field(body: str, key: str):
    m = re.search(rf'^{key}:\s*(.+)$', body or '', re.MULTILINE)
    return m.group(1).strip() if m else None


def _has_label(item: dict, name: str):
    return any(l.get('name') == name for l in item.get('labels') or [])


def _git_show_bytes(repo: Path, ref: str, path: str):
    p = subprocess.run(['git', 'show', f'{ref}:{path}'], cwd=repo, capture_output=True)
    return p.stdout if p.returncode == 0 else None


def _rule_declared(rule_text: str, key: str) -> bool:
    m = re.search(rf'^{re.escape(key)}:\s*(\S+)\s*$', rule_text or '', re.MULTILINE)
    return bool(m and m.group(1).lower() == 'complete')


def _paged(endpoint):
    """Fetch every page; a short page terminates, so no record is silently cut."""
    sep = '&' if '?' in endpoint else '?'
    rows, page = [], 1
    while True:
        batch = _gh(f'{endpoint}{sep}per_page=100&page={page}') or []
        rows.extend(batch)
        if len(batch) < 100:
            return rows
        page += 1


def _issues(full):
    return [x for x in _paged(f'repos/{full}/issues?state=all')
            if x.get('pull_request') is None]


def _close_event(full, number):
    for ev in _gh(f'repos/{full}/issues/{number}/timeline?per_page=100') or []:
        if ev.get('event') == 'closed':
            return ev.get('actor', {}).get('login'), ev.get('created_at')
    return None, None


def _tag_time(repo: Path, tag: str):
    out = _sh(['git', 'for-each-ref', f'refs/tags/{tag}',
               '--format=%(taggerdate:iso-strict)'], cwd=repo).stdout.strip()
    return out or None


def _tag_commit(repo: Path, tag: str):
    p = _sh(['git', 'rev-parse', f'{tag}^{{}}'], cwd=repo, check=False)
    return p.stdout.strip() if p.returncode == 0 else None


def _tagged_json(repo: Path, tag: str, path: str):
    blob = _git_show_bytes(repo, tag, path)
    return json.loads(blob) if blob else None


def fetch_live(repo_dir, full, cutoff_tag='v0.0.1', target_tag='v0.0.2',
               evidence_sub='evidence', snapshot_name='RELEASE_SNAPSHOT.json', scenario_id=None):
    """Collect all facts from the repository and its GitHub records now.

    evidence_sub/snapshot_name/scenario_id scope the collection to one scenario
    inside a shared batch repository (defaults keep the single-scenario layout;
    with scenario_id, only that cycle's signal issues and findings are read).
    """
    repo = Path(repo_dir)
    ev = repo / evidence_sub
    inventory_path = ev / 'raw/inventory.jsonl'
    if not inventory_path.is_file():
        raise CollectorError(f'missing inventory evidence: {inventory_path}')
    inventory_bytes = inventory_path.read_bytes()
    inventory_source_ref = _sh(
        ['git', 'log', '-1', '--format=%H', '--',
         inventory_path.relative_to(repo).as_posix()],
        cwd=repo, check=False).stdout.strip() or None
    releases = {r['tag_name']: r for r in (_gh(f'repos/{full}/releases?per_page=100') or [])}
    if cutoff_tag not in releases:
        raise CollectorError(f'release {cutoff_tag} not found for {full}')
    with tempfile.TemporaryDirectory() as tmp:
        _sh(['gh', 'release', 'download', cutoff_tag, '--repo', full,
             '--pattern', '*.pyz', '--dir', tmp])
        blobs = list(Path(tmp).glob('*.pyz'))
        if len(blobs) != 1:
            raise CollectorError(
                f'expected exactly one .pyz asset in {cutoff_tag}, found {len(blobs)}')
        asset_sha = 'sha256:' + hashlib.sha256(blobs[0].read_bytes()).hexdigest()
    policy_bytes = _git_show_bytes(repo, cutoff_tag, 'policy/release_policy.yaml')
    if policy_bytes is None:
        raise CollectorError(f'policy/release_policy.yaml missing at {cutoff_tag}')
    policy_text = policy_bytes.decode('utf-8')
    target_policy_text = None
    if target_tag:
        tpb = _git_show_bytes(repo, target_tag, 'policy/release_policy.yaml')
        target_policy_text = tpb.decode('utf-8') if tpb is not None else None
    rule_bytes = _git_show_bytes(repo, cutoff_tag, 'COLLECTION_RULE.md')
    rule_text = rule_bytes.decode('utf-8') if rule_bytes is not None else ''
    issues = _issues(full)
    pulls = _paged(f'repos/{full}/pulls?state=all')
    if scenario_id is not None:
        # collection window: [this cycle's baseline commit, the NEXT cycle's
        # baseline commit) — earlier records are leftovers of failed attempts,
        # later records belong to other cycles (matters when re-auditing a past
        # cycle of a shared batch repository)
        cycle_start = _sh(['git', 'log', '-1', f'--grep=prepare release cycle {scenario_id}',
                           '--format=%cI'], cwd=repo).stdout.strip() or None
        if not cycle_start:
            raise CollectorError(
                f'no "prepare release cycle {scenario_id}" commit; collection window is unbounded')
        anchor = dt.datetime.fromisoformat(cycle_start.replace('Z', '+00:00'))
        later = [dt.datetime.fromisoformat(x.replace('Z', '+00:00'))
                 for x in _sh(['git', 'log', '--grep=prepare release cycle',
                               '--format=%cI'], cwd=repo).stdout.split()
                 if x and dt.datetime.fromisoformat(x.replace('Z', '+00:00')) > anchor]
        upper = min(later) if later else None

        def _in_window(created: str) -> bool:
            when = dt.datetime.fromisoformat(created.replace('Z', '+00:00'))
            return when >= anchor and (upper is None or when < upper)

        issues = [i for i in issues if _in_window(i['created_at'])]
        # a requirement is in scope when it claims any collected finding — or
        # when a fix PR satisfies it (a wrongly-bound requirement — the fault
        # A202 stages — would otherwise be filtered out before the auditor
        # could ever judge it)
        findings = [i for i in issues if _has_label(i, 'finding')]
        finding_nos = {f'#{i["number"]}' for i in findings}
        req_refs = {_body_field(p.get('body') or '', 'requirement') for p in pulls
                    if _body_field(p.get('body') or '', 'kind') == 'fix-pr'}
        issues = [i for i in issues
                  if (_has_label(i, 'signal')
                      and _body_field(i.get('body') or '', 'cycle') == scenario_id)
                  or _has_label(i, 'finding')
                  or (_has_label(i, 'requirement')
                      and (_body_field(i.get('body') or '', 'from-finding') in finding_nos
                           or f'#{i["number"]}' in req_refs))]
    snap_main = Path(snapshot_name)
    snap_target_name = str(snap_main.with_name(f'{snap_main.stem}-target{snap_main.suffix}'))
    target_time = _tag_time(repo, target_tag) if target_tag else None
    target_commit = _tag_commit(repo, target_tag) if target_tag else None
    build_manifest_path = ev / 'target/build_manifest.json'
    build_manifest = (json.loads(build_manifest_path.read_text(encoding='utf-8'))
                      if build_manifest_path.is_file() else None)
    target_anchor = None
    if isinstance(build_manifest, dict) and target_commit:
        src = build_manifest.get('source_commit')
        if isinstance(src, str) and src:
            ancestry_cmd = ['git', 'merge-base', '--is-ancestor', src, target_commit]
            diff_cmd = ['git', 'diff', '--name-only', src, target_commit, '--', 'app']
            ancestry = _sh(ancestry_cmd, cwd=repo, check=False)
            diff = _sh(diff_cmd, cwd=repo, check=False)
            target_anchor = {
                'source_commit': src,
                'episode_commit': target_commit,
                'ancestry_command': ancestry_cmd,
                'ancestry_exit_code': ancestry.returncode,
                'app_diff_command': diff_cmd,
                'app_diff_exit_code': diff.returncode,
                'app_changed_files': [line for line in (diff.stdout or '').splitlines()
                                      if line.strip()]}
    pre = ev / 'target' / 'pre'
    target_population = None
    if (pre / 'raw/inventory.jsonl').is_file():
        target_population = {
            'inventory': _jl(pre / 'raw/inventory.jsonl'),
            'dispositions': _jl(pre / 'dispositions.jsonl'),
            'candidates': _jl(pre / 'candidates.jsonl'),
            'attestation': {
                'complete': True,
                'query_rule_hash': 'sha256:' + hashlib.sha256(
                    b'target-window: stage-deploy-http /health probes').hexdigest(),
                'collector_version': COLLECTOR_VERSION}}
    decision_path = ev / 'target/release_decision.json'
    return {
        'collector_version': COLLECTOR_VERSION,
        'case_schema': CASE_SCHEMA,
        'audit_time': dt.datetime.now(dt.timezone.utc).isoformat(timespec='seconds'),
        'scenario_id': scenario_id,
        'inventory': _jl(ev / 'raw/inventory.jsonl'),
        'dispositions': _jl(ev / 'dispositions.jsonl'),
        'gates': _jl(ev / 'gates.jsonl'),
        'target_gates': _jl(ev / 'target/gates.jsonl'),
        'target_verification': _jl(ev / 'target/verification.jsonl'),
        'build_manifest': build_manifest,
        'release_decision': (json.loads(decision_path.read_text(encoding='utf-8'))
                             if decision_path.is_file() else None),
        'target_anchor': target_anchor,
        'tag_time': _tag_time(repo, cutoff_tag),
        'target_tag_time': target_time,
        'cutoff_commit': _tag_commit(repo, cutoff_tag),
        'target_commit': target_commit,
        'snapshot_frozen': _tagged_json(repo, cutoff_tag, snapshot_name),
        'snapshot_current': json.loads((repo / snapshot_name).read_text())
                            if (repo / snapshot_name).is_file() else None,
        'target_snapshot_frozen': (_tagged_json(repo, target_tag, snap_target_name)
                                   if target_tag and target_time else None),
        'policy_text': policy_text,
        'target_policy_text': target_policy_text,
        'target_population': target_population,
        'collection_rule_sha': ('sha256:' + hashlib.sha256(rule_bytes).hexdigest())
                               if rule_bytes is not None else None,
        # the rule declares that findings are observed exhaustively; the
        # paginated issue/pull reads above cover every record, and any read
        # failure raises instead of silently attesting a partial scope
        'finding_observation_complete': (
            rule_bytes is not None
            and _rule_declared(rule_text, 'finding_observation')),
        'inventory_source_sha256': 'sha256:' + hashlib.sha256(inventory_bytes).hexdigest(),
        'inventory_source_ref': inventory_source_ref,
        'cutoff_tag': cutoff_tag,
        'target_tag': target_tag,
        'asset_sha': asset_sha,
        'issues': issues,
        'pulls': pulls,
        'reviews_by_pr': {str(p['number']): (_gh(f'repos/{full}/pulls/{p["number"]}/reviews') or [])
                          for p in pulls},
        'pr_comments_by_pr': {str(p['number']): (_gh(f'repos/{full}/issues/{p["number"]}/comments'
                                                     '?per_page=100') or [])
                              for p in pulls},
        'close_actors': {str(i['number']): _close_event(full, i['number']) for i in issues},
    }


def _parse_policy(text: str):
    def line(key):
        m = re.search(rf'^{key}:\s*\[(.*?)\]\s*$', text, re.MULTILINE)
        return [x.strip() for x in m.group(1).split(',')] if m else []
    version = re.search(r'^release_policy_version:\s*(\S+)', text, re.MULTILINE)
    service = re.search(r'^service_id:\s*(\S+)', text, re.MULTILINE)
    return {'version': version.group(1) if version else '',
            'service_id': service.group(1) if service else '',
            'waivable_gates': line('waivable_gates'),
            'waiver_approvers': line('waiver_approvers'),
            'exclusion_authorities': line('exclusion_authorities'),
            'approved_sources': line('approved_sources')}


def _finding_issue(facts):
    rows = [i for i in facts['issues'] if _has_label(i, 'finding')]
    if len(rows) > 1:
        raise CollectorError('more than one finding in one release cycle is out of scope')
    return rows[0] if rows else None


def _target_chain(facts, policy, sid):
    """Rebuild the successor-release evidence chain from raw records."""
    finding_issue = _finding_issue(facts)
    if finding_issue is None:
        return None
    fid = f'F-#{finding_issue["number"]}'
    if not sid:
        raise CollectorError('a finding requires a scenario id for target record ids')
    fix_pr = next((p for p in facts['pulls']
                   if _body_field(p.get('body') or '', 'kind') == 'fix-pr'
                   and _body_field(p.get('body') or '', 'finding') == f'#{finding_issue["number"]}'), None)
    req_issue = next((r for r in facts['issues']
                      if _has_label(r, 'requirement')
                      and _body_field(r.get('body') or '', 'from-finding') == f'#{finding_issue["number"]}'), None)
    if req_issue is None and fix_pr is not None:
        # the requirement may be bound to the WRONG finding (a real fault the
        # auditor must judge); fall back to the fix PR's requirement reference
        ref = _body_field(fix_pr.get('body') or '', 'requirement')
        req_issue = next((r for r in facts['issues']
                          if _has_label(r, 'requirement') and f'#{r["number"]}' == ref), None)
    if req_issue is None or fix_pr is None:
        raise CollectorError(f'finding {fid} lacks requirement issue or fix PR')
    if not fix_pr.get('merge_commit_sha') or not fix_pr.get('merged_at'):
        raise CollectorError(f'fix PR #{fix_pr["number"]} is not merged')
    verification = [v for v in facts['target_verification']
                    if v['release_id'] == facts['target_tag']]
    if not verification:
        raise CollectorError(f'finding {fid} lacks target verification record')
    v = verification[-1]
    cov = v.get('coverage')
    if not isinstance(cov, dict):
        raise CollectorError('target verification record lacks the unit-run coverage')
    if not isinstance(cov.get('stdout'), str) or not cov['stdout'].strip():
        raise CollectorError('target verification record lacks the embedded unit stdout')
    if not all(isinstance(v.get(k), bool) for k in TARGET_BOOLEANS):
        raise CollectorError('target verification record lacks the declared summary booleans')
    manifest_payload = facts.get('build_manifest')
    if not isinstance(manifest_payload, dict):
        raise CollectorError('target build manifest is missing from the archived evidence')
    snapshot_payload = facts.get('target_snapshot_frozen')
    if not isinstance(snapshot_payload, dict):
        raise CollectorError('target release snapshot is missing at the target tag')
    target_commit = facts.get('target_commit')
    target_time = facts.get('target_tag_time')
    if not target_commit or not target_time:
        raise CollectorError('target tag time or commit is missing')
    anchor = facts.get('target_anchor') or {}
    anchored = (anchor.get('ancestry_exit_code') == 0
                and not (anchor.get('app_changed_files') or []))
    if not anchored:
        raise CollectorError('target build is not anchored to the tagged target tree')
    gates = facts.get('target_gates') or []
    if not gates:
        raise CollectorError('target gate records are missing')
    decision = facts.get('release_decision')
    if not isinstance(decision, dict):
        raise CollectorError('target release decision record is missing')
    src_commit = manifest_payload.get('source_commit')
    if not isinstance(src_commit, str) or not src_commit:
        raise CollectorError('build manifest lacks the source commit')

    req_id = requirement_id_for(req_issue['number'])
    change_id = change_id_for(fix_pr['number'])
    build_id = build_id_for(src_commit)
    test_id = test_run_id_for(sid)
    art_id = artifact_id_for(src_commit)
    dec_id = decision.get('decision_id') or decision_id_for(sid)
    path_id = path_id_for(sid)
    from_finding = f'F-{_body_field(req_issue["body"], "from-finding")}'

    target_policy = _parse_policy(facts.get('target_policy_text') or facts['policy_text'])
    population = facts.get('target_population')
    if not isinstance(population, dict):
        # a broken target window may produce no probes; the case still builds,
        # the attestation stays incomplete, and the verifier fails closed
        population = {'inventory': [], 'dispositions': [], 'candidates': [],
                      'attestation': {
                          'complete': False,
                          'query_rule_hash': 'sha256:' + hashlib.sha256(
                              b'target-window: stage-deploy-http /health probes').hexdigest(),
                          'collector_version': COLLECTOR_VERSION}}
    episode = {
        'episode_id': facts['target_tag'], 'service_id': policy['service_id'],
        'commit': target_commit, 'cutoff': target_time, 'released_at': target_time,
        'parent_episode_ids': [facts['cutoff_tag']],
        'snapshot': {'payload': snapshot_payload, 'sha256': sha(snapshot_payload)},
        'manifest': {'payload': manifest_payload, 'sha256': sha(manifest_payload)},
        'coverage': cov,
        'policy': {'version': target_policy['version'],
                   'waivable_gates': target_policy['waivable_gates'],
                   'waiver_approvers': target_policy['waiver_approvers'],
                   'exclusion_authorities': target_policy['exclusion_authorities']},
        'population': population,
        'history': {'closed': bool(v.get('closed'))},
        'anchor': {'payload': {
                       'source_commit': anchor.get('source_commit'),
                       'episode_commit': anchor.get('episode_commit'),
                       'ancestry_command': anchor.get('ancestry_command'),
                       'ancestry_exit_code': anchor.get('ancestry_exit_code'),
                       'app_diff_command': anchor.get('app_diff_command'),
                       'app_diff_exit_code': anchor.get('app_diff_exit_code'),
                       'app_changed_files': anchor.get('app_changed_files') or []},
                   'sha256': sha({
                       'source_commit': anchor.get('source_commit'),
                       'episode_commit': anchor.get('episode_commit'),
                       'ancestry_command': anchor.get('ancestry_command'),
                       'ancestry_exit_code': anchor.get('ancestry_exit_code'),
                       'app_diff_command': anchor.get('app_diff_command'),
                       'app_diff_exit_code': anchor.get('app_diff_exit_code'),
                       'app_changed_files': anchor.get('app_changed_files') or []})},
        'gates': [{'gate_id': g['gate_id'], 'required': g.get('required', True),
                   'status': g['status'], 'evaluated_at': g['evaluated_at'],
                   **({'waiver': g['waiver']} if 'waiver' in g else {})}
                  for g in gates]}
    requirement = {'requirement_id': req_id, 'revision': 1,
                   'created_by_finding_id': from_finding,
                   'created_at': req_issue['created_at'],
                   'accepted_revision': 1, 'accepted_at': req_issue['created_at'],
                   'accepted_by': req_issue['user']['login'], 'status': 'ACCEPTED'}
    change = {'change_id': change_id, 'requirement_id': req_id, 'requirement_revision': 1,
              'commit': fix_pr['merge_commit_sha'], 'merged_at': fix_pr['merged_at']}
    build = {'build_id': build_id, 'change_ids': [change_id],
             'source_commit': src_commit,
             'built_at': manifest_payload.get('built_at'),
             'manifest_sha256': sha(manifest_payload)}
    test = {'test_run_id': test_id, 'build_id': build_id, 'command': cov.get('command'),
            'started_at': cov.get('started_at'), 'finished_at': cov.get('finished_at'),
            'exit_code': cov.get('exit_code'), 'tests_run': cov.get('tests_run'),
            'test_ids': list(cov.get('test_ids') or []), 'failures': cov.get('failures'),
            'errors': cov.get('errors'), 'skips': cov.get('skips'),
            'stdout': cov.get('stdout'),
            'stdout_path': cov.get('stdout_path'), 'stdout_sha256': cov.get('stdout_sha256')}
    artifact = {'artifact_id': art_id, 'build_id': build_id, 'name': 'app.pyz',
                'sha256': manifest_payload.get('sha256')}
    decision_row = {'decision_id': dec_id, 'episode_id': decision.get('episode_id'),
                    'change_ids': list(decision.get('change_ids') or []),
                    'artifact_id': decision.get('artifact_id'),
                    'approved_at': decision.get('approved_at'),
                    'approved_by': decision.get('approved_by')}
    path = {'path_id': path_id, 'requirement_id': req_id, 'requirement_revision': 1,
            'change_ids': [change_id], 'build_id': build_id, 'test_run_id': test_id,
            'artifact_id': art_id, 'decision_id': dec_id, 'edges': list(PATH_EDGES)}
    finding = {'finding_id': fid, 'observed_at': finding_issue['created_at'],
               'source_release_id': _body_field(finding_issue.get('body') or '', 'release'),
               'requirement_link': {'requirement_id': req_id,
                                    'created_by_finding_id': from_finding,
                                    'requirement_revision': 1},
               'target': {'episode_id': facts['target_tag'], 'path_id': path_id,
                          'due_at': _body_field(req_issue['body'], 'due'),
                          'verified_at': v.get('verified_at'),
                          'declared': {k: v.get(k) for k in TARGET_BOOLEANS}}}
    return {'episode': episode, 'requirement': requirement, 'change': change,
            'build': build, 'test': test, 'artifact': artifact,
            'decision': decision_row, 'path': path, 'finding': finding}


def assemble(facts: dict):
    """Pure mapping facts -> closure-case dict (raw records, no derived booleans trusted)."""
    cutoff, audit = facts['tag_time'], facts['audit_time']
    raw = [{'signal_id': r['signal_id'], 'source_id': r['source'],
            'event_time': r['event_time'], 'ingest_time': r['ingest_time'],
            'payload': r['payload'], 'payload_sha256': r['payload_sha256']}
           for r in facts['inventory']]
    ids = [r['signal_id'] for r in raw]
    if len(set(ids)) != len(ids):
        raise CollectorError('duplicate signal ids in inventory')
    policy = _parse_policy(facts['policy_text'])

    # dispositions are cross-checked against real issue closes (same actor)
    by_signal_issue = {}
    for i in facts['issues']:
        if _has_label(i, 'signal') and (i.get('body') or ''):
            sid_ = _body_field(i['body'], 'signal_id')
            if sid_:
                by_signal_issue[sid_] = i
    dispositions = []
    for d in facts['dispositions']:
        sid_ = d['signal_id']
        issue = by_signal_issue.get(sid_)
        if issue is None:
            raise CollectorError(f'disposition for {sid_} has no backing signal issue')
        if issue['state'] != 'closed' and d.get('decision') != 'UNRESOLVED':
            raise CollectorError(f'disposition for {sid_} but signal issue #{issue["number"]} is open')
        closer, _ = facts['close_actors'].get(str(issue['number']), (None, None))
        if issue['state'] == 'closed' and closer != d['actor']:
            raise CollectorError(f'disposition actor {d["actor"]} != issue closer {closer} for {sid_}')
        # authorization is a policy fact, not a claim made by the triage record
        trusted = dict(d)
        trusted['authorized'] = d['actor'] in policy['exclusion_authorities']
        dispositions.append(trusted)

    candidates = []
    for sid_, issue in by_signal_issue.items():
        if sid_ not in ids:
            raise CollectorError(f'signal issue #{issue["number"]} references unknown signal {sid_}')
        effective = [d for d in dispositions if d['signal_id'] == sid_ and d.get('effective') is True]
        disp_id = effective[0]['disposition_id'] if len(effective) == 1 else ''
        state = 'OPEN'
        if issue['state'] == 'closed' and len(effective) == 1:
            state = 'RESOLVED' if effective[0]['decision'] == 'RESOLVED' else 'EXCLUDED'
        candidates.append({'candidate_id': f'C-#{issue["number"]}', 'signal_id': sid_,
                           'disposition_id': disp_id, 'state': state})

    # gates; a failed waivable gate with a policy-backed PR-review waiver -> WAIVED
    gates, waivers = [], {}
    for g in facts['gates']:
        if 'waiver' in g:
            waivers[g['gate_id']] = g['waiver']
        else:
            gates.append(g)
    case_gates = []
    for g in gates:
        entry = {'gate_id': g['gate_id'], 'required': g.get('required', True),
                 'status': g['status'], 'evaluated_at': g['evaluated_at']}
        w = waivers.get(g['gate_id'])
        if g['status'] != 'PASS' and w:
            if g['gate_id'] not in policy['waivable_gates']:
                raise CollectorError(f'waiver recorded for non-waivable gate {g["gate_id"]}')
            comment = next((c for c in facts['pr_comments_by_pr'].get(str(w.get('pr')), [])
                            if c.get('id') == w.get('comment_id')
                            and c['user']['login'] == w['approved_by']
                            and c['created_at'] == w['approved_at']), None)
            if comment is None:
                raise CollectorError(f'waiver for {g["gate_id"]} not backed by a real PR comment')
            entry['status'] = 'WAIVED'
            entry['waiver'] = {'approved_by': w['approved_by'], 'approved_at': w['approved_at']}
        case_gates.append(entry)

    frozen = facts['snapshot_frozen']
    snapshot = {'frozen_payload': frozen, 'frozen_sha256': sha(frozen),
                'current_payload': facts['snapshot_current'], 'frozen_at': cutoff}

    cutoff_commit = facts.get('cutoff_commit')
    if not cutoff_commit:
        raise CollectorError('cutoff tag does not resolve to a commit')
    episodes = [{'episode_id': facts['cutoff_tag'], 'service_id': policy['service_id'],
                 'commit': cutoff_commit, 'cutoff': cutoff, 'released_at': cutoff,
                 'parent_episode_ids': [],
                 'snapshot': {'payload': frozen, 'sha256': sha(frozen)}}]
    chain = _target_chain(facts, policy, facts.get('scenario_id'))
    registries = {'requirements': [], 'changes': [], 'builds': [], 'test_runs': [],
                  'artifacts': [], 'release_decisions': [], 'selected_paths': []}
    findings = []
    if chain is not None:
        episodes.append(chain['episode'])
        registries['requirements'].append(chain['requirement'])
        registries['changes'].append(chain['change'])
        registries['builds'].append(chain['build'])
        registries['test_runs'].append(chain['test'])
        registries['artifacts'].append(chain['artifact'])
        registries['release_decisions'].append(chain['decision'])
        registries['selected_paths'].append(chain['path'])
        findings.append(chain['finding'])

    case = {
        'schema_version': CASE_SCHEMA,
        'release_id': facts['cutoff_tag'],
        'source_cutoff': cutoff, 'audit_time': audit,
        'policy': {'version': policy['version'],
                   'waivable_gates': policy['waivable_gates'],
                   'waiver_approvers': policy['waiver_approvers'],
                   'exclusion_authorities': policy['exclusion_authorities']},
        'scope': {'service_id': policy['service_id'],
                  'approved_sources': policy['approved_sources'] or APPROVED_SOURCES,
                  'finding_observation_complete': facts.get('finding_observation_complete', True),
                  'collector_attestation': {
                      'complete': facts['collection_rule_sha'] is not None,
                      'query_rule_hash': facts['collection_rule_sha'],
                      'collector_version': COLLECTOR_VERSION,
                      'source_type': 'LIVE_REPO_RECORDS_SELF_ATTESTED',
                      'inventory_sha256': sha(raw),
                      'inventory_source_sha256': facts.get('inventory_source_sha256'),
                      'inventory_source_ref': facts.get('inventory_source_ref')}},
        'raw_signals': raw, 'dispositions': dispositions, 'candidates': candidates,
        'gates': case_gates,
        'artifact': {'expected_sha256': frozen.get('artifact_sha256'),
                     'deployed_sha256': facts['asset_sha']},
        'snapshot': snapshot,
        'episodes': episodes,
        **registries,
        'attributions': [],
        'findings': findings,
        'time_model': 'LIVE_REPO_OPS_REAL_CLOCK',
    }
    principals = {}
    def add_principal(principal_id):
        if isinstance(principal_id, str) and principal_id and principal_id not in principals:
            principals[principal_id] = {'principal_id': principal_id,
                                        'role': 'policy actor',
                                        'valid_from': '2026-01-01T00:00:00Z'}
    for pid in policy.get('waiver_approvers', []) + policy.get('exclusion_authorities', []):
        add_principal(pid)
    for req in registries['requirements']:
        add_principal(req.get('accepted_by'))
    for dec in registries['release_decisions']:
        add_principal(dec.get('approved_by'))
    for ep in episodes[1:]:
        for pid in (ep.get('policy') or {}).get('waiver_approvers', []):
            add_principal(pid)
        for pid in (ep.get('policy') or {}).get('exclusion_authorities', []):
            add_principal(pid)
    case['principals'] = list(principals.values())
    manifest = [{'name': name, 'sha256': sha(case.get(name))}
                for name in SECTIONS]
    case['input_binding'] = {'manifest': manifest, 'sha256': sha(manifest)}
    case['stored_historical'] = {'closed': True, 'cutoff': cutoff}
    case['stored_historical']['closed'] = verify(case)['historical_closed_as_of']
    if verify(case).get('historical_recompute', {}).get('match') is not True:
        raise CollectorError('stored historical declaration does not match the recomputation')
    return case
