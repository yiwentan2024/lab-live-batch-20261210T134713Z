"""Dual-timepoint closure audit verifier: audits whether release obligations
are closed by evidence that existed before cutoff. No external dependencies.

Closure is recomputed from embedded original records. Unit-run records carry
the captured stdout (repository and interpreter paths normalized to
<repo> / <python>); attribution records carry their evidence
payload; target episodes carry their own pinned inputs (policy, population,
snapshot, manifest, gates) and their own historical closure is recomputed
from them. Digest shapes alone never prove anything: every digest is
recomputed from the embedded bytes and their content is parsed. Legacy
E2-case-1 style inputs stay readable with their original meaning, but a
target obligation cannot close from that summary shape.
"""
from __future__ import annotations
import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path

SCHEMA = 'closure-case'
LEGACY_SCHEMAS = ('E2-case-1', 'liveops-case-1', 'A2-case-2')
SOURCE_SECTIONS = ('raw_signals', 'dispositions', 'candidates', 'gates',
                   'policy', 'scope', 'artifact', 'snapshot')
AUDIT_SECTIONS = ('episodes', 'requirements', 'principals', 'findings', 'attributions',
                  'changes', 'builds', 'test_runs', 'artifacts', 'release_decisions',
                  'selected_paths')
SECTIONS = SOURCE_SECTIONS + AUDIT_SECTIONS
PATH_EDGES = ('implements', 'triggers', 'evaluated_by', 'produces', 'includes', 'approves')
TARGET_BOOLEANS = ('manifest_complete', 'coverage_complete', 'selected_path_valid',
                   'closed', 'test_passed')


class UnsupportedSchema(ValueError):
    """schema_version is not one this implementation may decide."""


def canonical_bytes(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(',', ':')).encode('utf-8')

def sha(obj):
    return 'sha256:' + hashlib.sha256(canonical_bytes(obj)).hexdigest()

def sha_text(text):
    return 'sha256:' + hashlib.sha256(text.encode('utf-8')).hexdigest()

def when(s):
    if not isinstance(s, str):
        raise ValueError('timestamp must be ISO8601 string')
    value = dt.datetime.fromisoformat(s.replace('Z', '+00:00'))
    if value.utcoffset() is None:
        raise ValueError('timezone offset is required')
    return value.astimezone(dt.timezone.utc)

def digest_ok(value):
    if not isinstance(value, str) or not value.startswith('sha256:'):
        return False
    body = value[7:]
    return len(body) == 64 and all(c in '0123456789abcdef' for c in body.lower())

def pinned_unit_command(command):
    """True when the recorded command is the frozen verbose discovery run."""
    if not isinstance(command, str):
        return False
    text = ' '.join(command.split())
    return text.endswith('-m unittest discover -s tests -v') and 'python' in text

def positive_int(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0

_UNITTEST_HEAD = re.compile(r'^\S+ \(([\w.]+)\)(?:\s|\.\.\.)')
_UNITTEST_OUTCOME = re.compile(r'\.\.\.\s+(ok|FAIL|ERROR|skipped)\b')
_UNITTEST_RAN = re.compile(r'^Ran (\d+) tests? in [\d.]+s', re.MULTILINE)
_UNITTEST_RESULT = re.compile(r'^(OK|FAILED)(?: \(([^)]*)\))?\s*$', re.MULTILINE)

def parse_unittest_stdout(text):
    """Parse a verbose unittest stdout into declared facts; ValueError if unusable.

    Exactly one summary segment is accepted: concatenated or contradictory runs
    (for example an OK block followed by a FAILED block) are rejected, not
    silently resolved to the first match."""
    if not isinstance(text, str) or not text.strip():
        raise ValueError('stdout text is missing')
    ran_hits = list(_UNITTEST_RAN.finditer(text))
    result_hits = list(_UNITTEST_RESULT.finditer(text))
    if len(ran_hits) != 1 or len(result_hits) != 1:
        raise ValueError('stdout contains multiple or missing unittest summary segments')
    ran, result = ran_hits[0], result_hits[0]
    if text[result.end():].strip():
        raise ValueError('stdout carries content after the final summary')
    if not ran or not result:
        raise ValueError('stdout is not a verbose unittest report')
    ids = set()
    outcomes = []
    for line in text.splitlines():
        stripped = line.strip()
        head = _UNITTEST_HEAD.match(stripped)
        if head:
            ids.add(head.group(1))
            outcome = _UNITTEST_OUTCOME.search(stripped)
            if not outcome:
                raise ValueError('test line carries no outcome token')
            outcomes.append(outcome.group(1))
    counts = {'failures': 0, 'errors': 0, 'skips': 0}
    if result.group(2):
        for token in result.group(2).split(','):
            key, _, value = token.strip().partition('=')
            if key in ('failures', 'errors', 'skipped') and value.strip().isdigit():
                key = 'skips' if key == 'skipped' else key
                counts[key] = int(value.strip())
    failure_lines = outcomes.count('FAIL')
    error_lines = outcomes.count('ERROR')
    skip_lines = outcomes.count('skipped')
    outcomes_consistent = (
        len(outcomes) == len(ids)
        and failure_lines == counts['failures']
        and error_lines == counts['errors']
        and skip_lines == counts['skips']
        and not (result.group(1) == 'OK' and (failure_lines or error_lines))
        and not (result.group(1) == 'FAILED' and not (failure_lines or error_lines)))
    if not outcomes_consistent:
        raise ValueError('stdout per-test outcomes contradict the summary')
    return {'ran': int(ran.group(1)), 'ok': result.group(1) == 'OK',
            'ids': ids, **counts}


def _index(rows, key, registry, fail):
    """Map ids to rows; duplicates, empty ids or non-objects are inconsistent."""
    if not isinstance(rows, list):
        fail('A2_REGISTRY_INCONSISTENT', f'{registry} is not an array', where='audit', evidence='NFI')
        return None
    out = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get(key), str) or not row[key]:
            fail('A2_REGISTRY_INCONSISTENT', f'{registry} entry lacks a usable {key}',
                 where='audit', evidence='NFI')
            return None
        if row[key] in out:
            fail('A2_REGISTRY_INCONSISTENT', f'duplicate {key} {row[key]!r} in {registry}',
                 where='audit', evidence='NFI')
            return None
        out[row[key]] = row
    return out


def coverage_facts(cov, strict=True):
    """Classify an archived unit-run record against its embedded original.

    Returns (unit_ok, coverage_ok, problems). In the strict profile the declared
    summary must
    agree with the stdout text embedded in the record and with a recomputed
    digest; a shape-only path/digest pair is never sufficient."""
    problems = []  # (evidence, code, reason); evidence is OPEN or NFI
    if not isinstance(cov, dict):
        return False, False, [('NFI', 'A2_TARGET_ORIGINAL_MISSING',
                               'episode coverage record is missing')]
    required = ('command', 'exit_code', 'tests_run', 'test_ids',
                'failures', 'errors', 'skips', 'stdout_sha256')
    if strict:
        required = required + ('stdout',)
    missing = [k for k in required if k not in cov]
    if missing:
        code = 'A2_TARGET_ORIGINAL_MISSING' if 'stdout' in missing else 'A2_TARGET_EVIDENCE_INSUFFICIENT'
        return False, False, [('NFI', code, f'coverage record lacks fields: {missing}')]
    exit_code, tests_run = cov.get('exit_code'), cov.get('tests_run')
    failures, errors, skips = cov.get('failures'), cov.get('errors'), cov.get('skips')
    test_ids = cov.get('test_ids')
    if not isinstance(exit_code, int) or isinstance(exit_code, bool) or not isinstance(tests_run, int) \
            or isinstance(tests_run, bool) or not isinstance(test_ids, list):
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         'unit run exit code, test count or test id list is mistyped'))
        return False, False, problems
    if not all(isinstance(x, int) and not isinstance(x, bool) and x >= 0
               for x in (failures, errors, skips)):
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         'unit run failure/error/skip counts are mistyped'))
        return False, False, problems
    unit_ok = exit_code == 0 and failures == 0 and errors == 0 and tests_run > 0
    if exit_code != 0 or failures > 0 or errors > 0 or tests_run == 0:
        problems.append(('OPEN', 'A2_TARGET_COVERAGE_INVALID',
                         f'unit run not clean: exit={exit_code} tests={tests_run} '
                         f'failures={failures} errors={errors}'))
    if skips > 0:
        problems.append(('OPEN', 'A2_TARGET_COVERAGE_INVALID', f'unit run skipped {skips} tests'))
    if not pinned_unit_command(cov.get('command')):
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         f"unit command is not the pinned discovery run: {cov.get('command')!r}"))
    ids_ok = (isinstance(test_ids, list) and all(isinstance(x, str) and x for x in test_ids)
              and len(set(test_ids)) == len(test_ids))
    if not ids_ok or len(test_ids) != tests_run:
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         f'executed test ids ({len(test_ids) if isinstance(test_ids, list) else "?"}) '
                         f'do not match tests_run ({tests_run})'))
    stdout_ok = digest_ok(cov.get('stdout_sha256'))
    if not stdout_ok:
        problems.append(('OPEN', 'A2_TARGET_UNIT_RUN_INVALID',
                         'archived unit stdout digest is missing or malformed'))
    if strict and stdout_ok:
        text = cov.get('stdout')
        if not isinstance(text, str) or not text.strip():
            problems.append(('NFI', 'A2_TARGET_ORIGINAL_MISSING',
                             'embedded unit stdout original is missing'))
            stdout_ok = False
        elif sha_text(text) != cov.get('stdout_sha256'):
            problems.append(('OPEN', 'A2_TARGET_ORIGINAL_MISMATCH',
                             'embedded unit stdout does not match its recorded digest'))
            stdout_ok = False
        else:
            try:
                parsed = parse_unittest_stdout(text)
            except ValueError as exc:
                problems.append(('NFI', 'A2_TARGET_ORIGINAL_UNPARSEABLE', str(exc)))
                stdout_ok = False
            else:
                declared = {'ran': tests_run, 'ok': exit_code == 0,
                            'ids': set(test_ids), 'failures': failures,
                            'errors': errors, 'skips': skips}
                drift = [k for k in declared if parsed[k] != declared[k]]
                if drift:
                    problems.append(('OPEN', 'A2_TARGET_ORIGINAL_MISMATCH',
                                     f'embedded stdout disagrees with the summary: {drift}'))
                    stdout_ok = False
    coverage_ok = unit_ok and skips == 0 and pinned_unit_command(cov.get('command')) \
        and ids_ok and len(test_ids) == tests_run and stdout_ok
    return unit_ok, coverage_ok, problems


def population_time_problems(inventory, dispositions):
    """Lifecycle order inside an evidence population.

    This profile uses one clock model: a signal is observed before it is
    ingested, and a disposition is decided after the signal was ingested.
    Returns [(status, reason)] with status OPEN (violation) or NFI (missing
    time). Used by the source population, the target population and every
    intermediate episode, so the rule has one implementation.
    """
    problems = []
    ingested = {}
    for row in inventory:
        if not isinstance(row, dict):
            continue
        sid = row.get('signal_id')
        try:
            event = when(row.get('event_time'))
            ingest = when(row.get('ingest_time'))
        except ValueError:
            problems.append(('NFI', f'signal {sid} time is missing or unparseable'))
            continue
        if ingest < event:
            problems.append(('OPEN', f'signal {sid} was ingested before it was observed'))
        ingested[sid] = ingest
    for row in dispositions:
        if not isinstance(row, dict) or row.get('effective') is not True:
            continue
        sid = row.get('signal_id')
        ingest = ingested.get(sid)
        if ingest is None:
            continue
        try:
            decision = when(row.get('decision_time'))
        except ValueError:
            problems.append(('NFI', f'disposition for {sid} has no valid decision time'))
            continue
        if decision < ingest:
            problems.append(('OPEN', f'disposition for {sid} precedes the signal ingestion'))
    return problems


def _principal_valid(principals, principal_id, at):
    """Resolve a principal and check that it is valid at the given instant."""
    row = principals.get(principal_id) if isinstance(principals, dict) else None
    if row is None:
        return 'A2_PRINCIPAL_UNKNOWN'
    if not row.get('valid_from'):
        return 'A2_PRINCIPAL_RECORD_INVALID'
    try:
        valid_from = when(row['valid_from']) if row.get('valid_from') else None
        valid_until = when(row['valid_until']) if row.get('valid_until') else None
    except (KeyError, ValueError):
        return 'A2_PRINCIPAL_RECORD_INVALID'
    if valid_from is not None and at < valid_from:
        return 'A2_PRINCIPAL_NOT_VALID'
    if valid_until is not None and at > valid_until:
        return 'A2_PRINCIPAL_NOT_VALID'
    return None


def _successor_status(target_ep, source_ep, episodes, strict):
    """Check the derived successor relation on the episode registry.

    Returns (state, reason) where state is OK, SAME, NOT_LEGAL or UNSUPPORTED.
    Identity is the episode id; equal commit values alone never make two
    episodes the same one.
    """
    if target_ep.get('episode_id') == source_ep.get('episode_id'):
        return 'SAME', 'target episode is the source episode'
    parents = {}
    for eid, ep in episodes.items():
        plist = ep.get('parent_episode_ids') or []
        if not isinstance(plist, list) or any(not isinstance(x, str) for x in plist):
            return 'UNSUPPORTED', f'episode {eid} has a malformed parent list'
        parents[eid] = plist
    if any(len(p) > 1 for p in parents.values()):
        return 'UNSUPPORTED', 'parallel releases or branch merges are not defined in this profile'
    if strict and not parents.get(target_ep['episode_id']):
        return 'UNSUPPORTED', 'target episode has no recorded lineage (empty parent list)'
    ancestors = set()
    cursor = target_ep['episode_id']
    seen = set()
    while cursor in parents and parents[cursor]:
        if cursor in seen:
            return 'UNSUPPORTED', 'episode parent graph contains a cycle'
        seen.add(cursor)
        cursor = parents[cursor][0]
        ancestors.add(cursor)
    if source_ep['episode_id'] in ancestors:
        pass
    elif not parents.get(target_ep['episode_id']):
        try:
            if when(target_ep['released_at']) <= when(source_ep['cutoff']):
                return 'NOT_LEGAL', 'target was released before the source cutoff'
        except (KeyError, ValueError):
            return 'UNSUPPORTED', 'episode release times are missing or unparseable'
    else:
        return 'NOT_LEGAL', 'target is not a later episode on the source line'
    if source_ep['episode_id'] in parents.get(target_ep['episode_id'], []):
        return 'OK', 'direct successor'
    return 'OK', 'derived successor'


def verify(case):
    """Return auditable result. Unsupported data fail-closed; NFI stays distinct."""
    if not isinstance(case, dict):
        raise ValueError('top-level input must be JSON object')
    schema = case.get('schema_version')
    if schema == SCHEMA:
        strict = True
    elif schema in LEGACY_SCHEMAS:
        strict = False
    else:
        raise UnsupportedSchema(f'unsupported schema_version: {schema!r}')
    cutoff = when(case['source_cutoff'])
    audit = when(case['audit_time'])
    if audit < cutoff:
        raise ValueError('audit_time precedes source_cutoff')
    historical = []
    later = []
    obligations = []
    exclusions = []
    pending_principal = []
    def fail(code, reason, where='historical', evidence='OPEN'):
        item = {'code': code, 'reason': reason, 'evidence_status': evidence, 'component': where}
        (historical if where == 'historical' else later).append(item)

    policy = case.get('policy') or {}
    scope = case.get('scope') or {}
    raw = case.get('raw_signals') or []
    disp = case.get('dispositions') or []
    candidates = case.get('candidates') or []
    if not isinstance(raw, list) or not isinstance(disp, list) or not isinstance(candidates, list):
        raise ValueError('raw_signals, dispositions and candidates must be arrays')
    att = scope.get('collector_attestation') or {}
    if att.get('complete') is not True or not att.get('query_rule_hash') or not att.get('collector_version'):
        fail('A1_SCOPE_NOT_ATTESTED','bounded monitored source/window not verifiably declared',where='audit',evidence='NFI')
        fail('A2_HISTORICAL_UNDECIDABLE',
             'decisive source collection is not attested complete; the historical '
             'closed claim cannot be established', where='historical', evidence='NFI')
    if att.get('inventory_sha256') != sha(raw):
        fail('A1_INVENTORY_DIGEST_MISMATCH','raw inventory bytes do not match recorded collection attestation')
    if not scope.get('service_id') or not scope.get('approved_sources'):
        fail('A1_SOURCE_SCOPE_MISSING','service/source scope is missing',evidence='NFI')
    else:
        for r in raw:
            if r.get('source_id') not in scope['approved_sources']:
                fail('A1_UNAPPROVED_SIGNAL_SOURCE', str(r.get('signal_id')))
    ids = [r.get('signal_id') for r in raw]
    if len(set(ids)) != len(ids) or not all(isinstance(x,str) and x for x in ids):
        fail('A1_DUPLICATE_RAW_ID', 'raw signal identities must be unique and nonempty')
    for r in raw:
        sid = r.get('signal_id', '?')
        if r.get('payload_sha256') != sha(r.get('payload')):
            fail('A1_SIGNAL_DIGEST_INVALID', sid)
        try:
            if when(r.get('event_time')) > cutoff or when(r.get('ingest_time')) > cutoff:
                fail('A1_LATE_SIGNAL', sid)
        except ValueError:
            fail('A1_SIGNAL_TIME_INVALID', sid, evidence='NFI')
    for sid in set(ids):
        effective = [d for d in disp if d.get('signal_id') == sid and d.get('effective') is True]
        if len(effective) != 1:
            fail('A1_EFFECTIVE_DISPOSITION_COUNT', f'{sid}: {len(effective)} effective dispositions')
            continue
        d = effective[0]
        try:
            if when(d.get('decision_time')) > cutoff:
                fail('A1_LATE_DISPOSITION',sid)
        except ValueError:
            fail('A1_DISPOSITION_TIME_INVALID',sid,evidence='NFI')
        if d.get('decision') == 'UNRESOLVED':
            fail('A1_UNRESOLVED_SIGNAL',sid)
        elif d.get('decision') == 'AUTHORIZED_EXCLUDED':
            if (d.get('actor') not in policy.get('exclusion_authorities', []) or
                d.get('authorized') is not True or not d.get('reason')):
                fail('A1_UNAUTHORIZED_EXCLUSION',sid)
            elif strict:
                pending_principal.append((d.get('actor'), d.get('decision_time'),
                                          f'exclusion actor for {sid}'))
        elif d.get('decision') != 'RESOLVED':
            fail('A1_INVALID_DISPOSITION',sid)
        cc = [c for c in candidates if c.get('signal_id')==sid]
        if len(cc) != 1 or cc[0].get('disposition_id') != d.get('disposition_id'):
            fail('A1_CANDIDATE_MAPPING_INVALID',sid)
        elif cc[0].get('state') not in ('RESOLVED','EXCLUDED'):
            fail('A1_CANDIDATE_UNRESOLVED',sid)
    for d in disp:
        if d.get('signal_id') not in ids:
            fail('A1_ORPHAN_DISPOSITION',str(d.get('signal_id')))
    for c in candidates:
        if c.get('signal_id') not in ids:
            fail('A1_ORPHAN_CANDIDATE',str(c.get('signal_id')))
    if strict:
        for status, reason in population_time_problems(raw, disp):
            fail('A2_POPULATION_TIME_INVALID', reason, where='audit', evidence=status)
    gates = case.get('gates') or []
    if not gates:
        fail('POLICY_GATES_MISSING','no gate evidence',evidence='NFI')
    for g in gates:
        if g.get('required') is False:
            continue
        try:
            late = when(g.get('evaluated_at')) > cutoff
        except ValueError:
            late = True
        if late:
            fail('GATE_POST_CUTOFF',str(g.get('gate_id')))
        status = g.get('status')
        if status == 'PASS':
            continue
        if status == 'WAIVED':
            waiver = g.get('waiver') or {}
            try:
                timing_ok = when(waiver['approved_at']) <= cutoff
            except (ValueError,KeyError):
                timing_ok = False
            if not (g.get('gate_id') in policy.get('waivable_gates',[]) and
                    waiver.get('approved_by') in policy.get('waiver_approvers',[]) and timing_ok):
                fail('GATE_WAIVER_INVALID',str(g.get('gate_id')))
            elif strict:
                pending_principal.append((waiver.get('approved_by'), waiver.get('approved_at'),
                                          f"waiver approver for gate {g.get('gate_id')}"))
        else:
            fail('GATE_REQUIRED_FAILED',f"{g.get('gate_id')}={status}")
    artifact = case.get('artifact') or {}
    if artifact.get('expected_sha256') != artifact.get('deployed_sha256') or not artifact.get('expected_sha256'):
        fail('ARTIFACT_DIGEST_MISMATCH','deployed artifact digest differs from pinned build')
    snapshot = case.get('snapshot') or {}
    frozen = snapshot.get('frozen_payload')
    if not isinstance(frozen,dict) or snapshot.get('frozen_sha256') != sha(frozen):
        fail('HISTORICAL_SNAPSHOT_INVALID','frozen snapshot digest missing or invalid',evidence='NFI')
    else:
        if snapshot.get('current_payload') != frozen:
            fail('A2_FROZEN_SNAPSHOT_REWRITE','observed snapshot differs from frozen source',where='audit')
        try:
            if when(snapshot.get('frozen_at')) > cutoff:
                fail('HISTORICAL_SNAPSHOT_AFTER_CUTOFF','snapshot created after decision cutoff',evidence='NFI')
        except ValueError:
            fail('HISTORICAL_FREEZE_TIME_INVALID','no valid freeze time',evidence='NFI')
        if isinstance(frozen.get('cutoff'), str):
            try:
                if when(frozen['cutoff']) != cutoff:
                    fail('A2_CUTOFF_INCONSISTENT',
                         'snapshot payload cutoff differs from the pinned source cutoff',
                         where='audit', evidence='OPEN')
            except ValueError:
                fail('A2_CUTOFF_INCONSISTENT',
                     'snapshot payload cutoff is unparseable', where='audit', evidence='NFI')
        if isinstance(frozen.get('release_id'), str) and frozen['release_id'] != case.get('release_id'):
            fail('A2_CUTOFF_INCONSISTENT',
                 'snapshot payload release differs from the audited release',
                 where='audit', evidence='OPEN')

    binding_info = None
    if strict:
        sections = SECTIONS
        ib = case.get('input_binding')
        if not isinstance(ib, dict):
            fail('A2_INPUT_BINDING_INVALID', 'input_binding block is missing', evidence='NFI')
        else:
            manifest = ib.get('manifest')
            entries = {}
            if not isinstance(manifest, list) or not digest_ok(ib.get('sha256')):
                fail('A2_INPUT_BINDING_INVALID', 'pinned input manifest or digest is malformed', evidence='NFI')
            else:
                for entry in manifest:
                    if (not isinstance(entry, dict) or not isinstance(entry.get('name'), str)
                            or not digest_ok(entry.get('sha256')) or entry['name'] in entries):
                        fail('A2_INPUT_BINDING_INVALID', 'pinned input manifest entry is malformed',
                             evidence='NFI')
                        entries = None
                        break
                    entries[entry['name']] = entry['sha256']
                if entries is not None:
                    where_of = lambda n: 'historical' if n in SOURCE_SECTIONS else 'audit'
                    missing = [n for n in sections if n not in entries]
                    if missing:
                        for n in missing:
                            fail('A2_INPUT_BINDING_INVALID',
                                 f'decisive input {n} is not pinned',
                                 where=where_of(n), evidence='NFI')
                    elif sha(manifest) != ib.get('sha256'):
                        fail('A2_INPUT_BINDING_INVALID', 'pinned input manifest digest drift')
                    else:
                        binding_info = {'declared_sha256': ib['sha256'],
                                        'recomputed_sha256': sha(manifest), 'match': True}
                        for name in sections:
                            if sha(case.get(name)) != entries[name]:
                                binding_info['match'] = False
                                fail('A2_INPUT_BINDING_INVALID',
                                     f'decisive input {name} drifts from its pinned digest',
                                     where=where_of(name))
            if binding_info is not None:
                binding_info['sections'] = len(sections)

    historical_closed = not historical

    stored_info = None
    stored = case.get('stored_historical')
    if strict and stored is None:
        fail('A2_HISTORICAL_DECLARATION_MISSING',
             'the stored historical declaration is required in this schema',
             where='audit', evidence='NFI')
    if stored is not None:
        if (not isinstance(stored, dict) or not isinstance(stored.get('closed'), bool)
                or not isinstance(stored.get('cutoff'), str)):
            fail('HISTORICAL_SNAPSHOT_INVALID', 'stored historical result is malformed',
                 where='audit', evidence='NFI')
        else:
            try:
                stored_cutoff = when(stored['cutoff'])
            except ValueError:
                stored_cutoff = None
            if stored_cutoff != cutoff:
                fail('A2_HISTORICAL_RECOMPUTE_MISMATCH',
                     'stored historical cutoff differs from the case cutoff',
                     where='audit', evidence='NFI')
                stored_info = {'stored_closed': stored['closed'],
                               'recomputed_closed': historical_closed, 'match': None}
            else:
                match = stored['closed'] == historical_closed
                stored_info = {'stored_closed': stored['closed'],
                               'recomputed_closed': historical_closed, 'match': match}
                if not match:
                    fail('A2_HISTORICAL_RECOMPUTE_MISMATCH',
                         f"stored historical closed={stored['closed']} but recomputation "
                         f"is {historical_closed}", where='audit', evidence='OPEN')

    if scope.get('finding_observation_complete') is not True:
        fail('A2_FINDING_SCOPE_NOT_ATTESTED','unable to show absence of triggering Findings',where='audit',evidence='NFI')
    observed_findings = []

    # ---- registries ------------------------------------------------------
    regs = {'attributions': {}}
    if strict:
        regs['episodes'] = _index(case.get('episodes') or [], 'episode_id', 'episodes', fail) or {}
        regs['requirements'] = _index(case.get('requirements') or [], 'requirement_id',
                                      'requirements', fail) or {}
        regs['changes'] = _index(case.get('changes') or [], 'change_id', 'changes', fail) or {}
        regs['builds'] = _index(case.get('builds') or [], 'build_id', 'builds', fail) or {}
        regs['test_runs'] = _index(case.get('test_runs') or [], 'test_run_id', 'test_runs', fail) or {}
        regs['artifacts'] = _index(case.get('artifacts') or [], 'artifact_id', 'artifacts', fail) or {}
        regs['release_decisions'] = _index(case.get('release_decisions') or [], 'decision_id',
                                           'release_decisions', fail) or {}
        regs['selected_paths'] = _index(case.get('selected_paths') or [], 'path_id',
                                        'selected_paths', fail) or {}
        regs['principals'] = _index(case.get('principals') or [], 'principal_id',
                                    'principals', fail) or {}
        attrs = case.get('attributions') or []
        if not isinstance(attrs, list):
            fail('A2_REGISTRY_INCONSISTENT', 'attributions is not an array', where='audit', evidence='NFI')
        else:
            for a in attrs:
                if not isinstance(a, dict) or not isinstance(a.get('finding_id'), str):
                    fail('A2_REGISTRY_INCONSISTENT', 'attribution entry lacks finding_id',
                         where='audit', evidence='NFI')
                    continue
                if a['finding_id'] in regs['attributions']:
                    fail('A2_REGISTRY_INCONSISTENT',
                         f"duplicate attribution for {a['finding_id']}", where='audit', evidence='NFI')
                    continue
                regs['attributions'][a['finding_id']] = a

    if strict:
        source_ep = regs['episodes'].get(case.get('release_id'))
        if source_ep is None:
            fail('A2_REGISTRY_INCONSISTENT', 'source episode is missing from the episode registry',
                 where='audit', evidence='NFI')
        else:
            try:
                if when(source_ep.get('cutoff')) != cutoff:
                    fail('A2_CUTOFF_INCONSISTENT',
                         'top-level source_cutoff differs from the pinned source episode cutoff',
                         where='audit', evidence='OPEN')
            except ValueError:
                fail('A2_CUTOFF_INCONSISTENT', 'source episode cutoff is missing or unparseable',
                     where='audit', evidence='NFI')
        for pid in policy.get('exclusion_authorities', []) + policy.get('waiver_approvers', []):
            if pid not in regs['principals']:
                fail('A2_PRINCIPAL_UNKNOWN', f'policy authority {pid!r} has no principal record',
                     where='audit', evidence='NFI')
        for pid, at, label in pending_principal:
            try:
                at_time = when(at)
            except ValueError:
                fail('A2_PRINCIPAL_UNKNOWN', f'{label}: principal time is unparseable',
                     where='audit', evidence='NFI')
                continue
            problem = _principal_valid(regs['principals'], pid, at_time)
            if problem:
                fail(problem, f'{label} is not a valid principal at the recorded time',
                     where='audit', evidence='NFI')
        if source_ep.get('service_id') != scope.get('service_id'):
            fail('A2_SOURCE_IDENTITY_UNKNOWN',
                 'source episode service does not match the audit scope',
                 where='audit',
                 evidence=('NFI' if not isinstance(source_ep.get('service_id'), str)
                           else 'OPEN'))
        registry_version = policy.get('version')
        source_rows = [('source episode', source_ep)]
        if isinstance(frozen, dict):
            source_rows.append(('frozen snapshot payload', frozen))
        for label, row in source_rows:
            recorded_version = row.get('policy_version')
            if isinstance(recorded_version, str) and isinstance(registry_version, str) \
                    and recorded_version != registry_version:
                fail('A2_POLICY_VERSION_MISMATCH',
                     f'{label} records policy {recorded_version!r} but the policy registry '
                     f'pins {registry_version!r}', where='audit', evidence='OPEN')

    def attribution_excluded(f):
        """Return ('excluded'|'none', evidence_info)."""
        src = f.get('source_release_id')
        fid = f.get('finding_id', '?')
        if src is None:
            return 'none', ('NFI', 'A2_UNRESOLVED_SOURCE_ATTRIBUTION',
                            'finding has no source release attribution')
        if src == case.get('release_id'):
            return 'none', None
        if not strict:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            f'finding claims unrelated source {src!r} without attribution evidence')
        record = regs['attributions'].get(fid)
        if record is None:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            f'finding claims unrelated source {src!r} without attribution evidence')
        if record.get('source_release_id') != src:
            return 'none', ('OPEN', 'A2_UNRELATED_ATTRIBUTION_INVALID',
                            'attribution evidence contradicts the claimed source')
        if not strict:
            return 'none', ('NFI', 'A2_ATTRIBUTION_EVIDENCE_UNVERIFIED',
                            'this schema does not embed attribution evidence; '
                            'rebuild the case with the embedded payload')
        basis = record.get('basis')
        if not isinstance(basis, str) or not basis or basis == 'SELF_DECLARED':
            return 'none', ('OPEN', 'A2_UNRELATED_ATTRIBUTION_INVALID',
                            'attribution evidence is not independent or is malformed')
        try:
            recorded = when(record.get('recorded_at'))
        except ValueError:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            'attribution record time is missing or unparseable')
        if recorded > audit:
            return 'none', ('NFI', 'A2_ATTRIBUTION_UNVERIFIED',
                            'attribution evidence was recorded after the audit time')
        if strict:
            evidence = record.get('evidence')
            if not isinstance(evidence, dict) or not isinstance(evidence.get('payload'), dict):
                return 'none', ('NFI', 'A2_ATTRIBUTION_EVIDENCE_UNVERIFIED',
                                'attribution record carries no embedded evidence payload')
            payload = evidence['payload']
            if evidence.get('sha256') != sha(payload):
                return 'none', ('OPEN', 'A2_ATTRIBUTION_EVIDENCE_INVALID',
                                'attribution evidence digest does not match its payload')
            expected = {'finding_id': fid, 'source_release_id': src}
            drift = [k for k, value in expected.items() if payload.get(k) != value]
            if drift:
                return 'none', ('OPEN', 'A2_ATTRIBUTION_EVIDENCE_INVALID',
                                f'attribution evidence does not bind this finding/source: {drift}')
            if payload.get('service_id') not in (None, scope.get('service_id')):
                return 'none', ('OPEN', 'A2_ATTRIBUTION_EVIDENCE_INVALID',
                                'attribution evidence service differs from the audit scope')
            try:
                if payload.get('recorded_at') and when(payload['recorded_at']) > audit:
                    return 'none', ('NFI', 'A2_ATTRIBUTION_EVIDENCE_UNVERIFIED',
                                    'attribution evidence payload was recorded after the audit time')
            except ValueError:
                return 'none', ('NFI', 'A2_ATTRIBUTION_EVIDENCE_UNVERIFIED',
                                'attribution evidence payload time is unparseable')
            return 'none', ('NFI', 'A2_ATTRIBUTION_SELF_ATTESTED',
                            'inline attribution evidence is authored by the case producer '
                            'and cannot discharge the obligation')
        return 'none', ('NFI', 'A2_ATTRIBUTION_SELF_ATTESTED',
                        'attribution evidence is self-attested and cannot discharge the '
                        'obligation')

    def target_policy_checks(target_ep):
        tpolicy = target_ep.get('policy')
        if not isinstance(tpolicy, dict) or not isinstance(tpolicy.get('version'), str) \
                or not tpolicy.get('version'):
            return ('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                    'target episode carries no usable policy snapshot')
        for pid in tpolicy.get('exclusion_authorities') or []:
            if strict and pid not in regs['principals']:
                return ('NFI', 'A2_PRINCIPAL_UNKNOWN',
                        f'target policy authority {pid!r} has no principal record')
        return None

    def target_population_checks(target_ep, tcutoff):
        """Recompute the target's own historical closure from its pinned inputs."""
        population = target_ep.get('population')
        if not isinstance(population, dict):
            return False, ('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                           'target episode carries no evidence population')
        inv = population.get('inventory')
        dispositions = population.get('dispositions')
        candidate_rows = population.get('candidates')
        if not all(isinstance(x, list) for x in (inv, dispositions, candidate_rows)):
            return False, ('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                           'target population sections are malformed')
        attestation = population.get('attestation')
        if (not isinstance(attestation, dict)
                or attestation.get('complete') is not True
                or not isinstance(attestation.get('query_rule_hash'), str)
                or not attestation.get('query_rule_hash')
                or not isinstance(attestation.get('collector_version'), str)
                or not attestation.get('collector_version')):
            return False, ('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                           'target population attestation is incomplete or lacks its '
                           'evidence fields')
        if not inv:
            return False, ('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                           'target population inventory is empty')
        sig_ids = [r.get('signal_id') for r in inv if isinstance(r, dict)]
        if not all(isinstance(x, str) and x for x in sig_ids) or len(set(sig_ids)) != len(sig_ids):
            return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                           'target population signal ids are not unique')
        for r in inv:
            if not isinstance(r, dict) or r.get('payload_sha256') != sha(r.get('payload')):
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               'target population signal digest is invalid')
            try:
                if when(r.get('event_time')) > tcutoff or when(r.get('ingest_time')) > tcutoff:
                    return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                                   'target population signal is after the target cutoff')
            except ValueError:
                return False, ('NFI', 'A2_TARGET_POPULATION_INCONSISTENT',
                               'target population signal time is unparseable')
        inventory_ids = set(sig_ids)
        for d in dispositions:
            if not isinstance(d, dict) or d.get('signal_id') not in inventory_ids:
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               'target population disposition references an unknown signal')
        disposition_ids = {d.get('disposition_id') for d in dispositions
                           if isinstance(d, dict)}
        for c in candidate_rows:
            if (not isinstance(c, dict) or c.get('signal_id') not in inventory_ids
                    or c.get('disposition_id') not in disposition_ids):
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               'target population candidate references an unknown '
                               'signal or disposition')
        for sid in sig_ids:
            effective = [d for d in dispositions
                         if isinstance(d, dict) and d.get('signal_id') == sid
                         and d.get('effective') is True]
            if len(effective) != 1:
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               f'target population signal {sid} has {len(effective)} '
                               f'effective dispositions')
            row = effective[0]
            if row.get('decision') not in ('RESOLVED', 'AUTHORIZED_EXCLUDED'):
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               f'target population disposition for {sid} is not closed')
            try:
                if when(row.get('decision_time')) > tcutoff:
                    return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                                   f'target population disposition for {sid} is after the target cutoff')
            except ValueError:
                return False, ('NFI', 'A2_TARGET_POPULATION_INCONSISTENT',
                               f'target population disposition time for {sid} is unparseable')
            if row.get('decision') == 'AUTHORIZED_EXCLUDED':
                tpolicy = target_ep.get('policy') or {}
                if row.get('authorized') is not True:
                    return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                                   f'target exclusion for {sid} is not flagged authorized')
                if row.get('actor') not in (tpolicy.get('exclusion_authorities') or []):
                    return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                                   f'target exclusion actor for {sid} holds no exclusion '
                                   f'authority in the target policy')
                if not isinstance(row.get('reason'), str) or not row['reason'].strip():
                    return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                                   f'target exclusion for {sid} carries no reason')
                try:
                    row_time = when(row.get('decision_time'))
                except ValueError:
                    row_time = None
                if row_time is not None:
                    principal_problem = _principal_valid(regs['principals'],
                                                         row.get('actor'), row_time)
                    if principal_problem:
                        return False, ('NFI', principal_problem,
                                       f'target exclusion actor for {sid} is not a valid principal')
            cc = [c for c in candidate_rows if isinstance(c, dict) and c.get('signal_id') == sid]
            if len(cc) != 1 or cc[0].get('state') not in ('RESOLVED', 'EXCLUDED'):
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               f'target population candidate mapping for {sid} is invalid')
            if cc[0].get('disposition_id') != row.get('disposition_id'):
                return False, ('OPEN', 'A2_TARGET_POPULATION_INCONSISTENT',
                               f'target candidate for {sid} does not bind its effective '
                               f'disposition')
        for status, reason in population_time_problems(inv, dispositions):
            return False, (status, 'A2_POPULATION_TIME_INVALID', reason)
        return True, None

    def target_episode_checks(f):
        """Episode identity, successor relation, target policy and target gates."""
        target = f.get('target')
        target = target if isinstance(target, dict) else {}
        fid = f.get('finding_id', '?')
        episode_id = target.get('episode_id')
        if not episode_id:
            return None, ('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                          'target carries only the legacy summary shape (no episode_id)')
        if strict:
            if not isinstance(target.get('verified_at'), str):
                return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE',
                              'target verification time is missing')
        source_ep = regs['episodes'].get(case.get('release_id'))
        if source_ep is None:
            return None, ('NFI', 'A2_REGISTRY_INCONSISTENT',
                          'source episode is missing from the episode registry')
        target_ep = regs['episodes'].get(episode_id)
        if target_ep is None:
            return None, ('NFI', 'A2_TARGET_EPISODE_NOT_FOUND',
                          f'target episode {episode_id!r} is not in the registry')
        if strict and not (isinstance(target_ep.get('commit'), str) and target_ep['commit']):
            return None, ('NFI', 'A2_TARGET_LINEAGE_MISSING',
                          'target episode carries no commit identity')
        state, reason = _successor_status(target_ep, source_ep, regs['episodes'], strict)
        if state == 'SAME':
            return None, ('OPEN', 'A2_TARGET_SAME_AS_SOURCE', reason)
        if target_ep.get('service_id') != scope.get('service_id'):
            return None, ('NFI', 'A2_TARGET_IDENTITY_UNKNOWN',
                          'target episode service does not match the scope')
        if state == 'UNSUPPORTED':
            return None, ('NFI', 'A2_TARGET_RELATION_UNSUPPORTED', reason)
        if state == 'NOT_LEGAL':
            return None, ('OPEN', 'A2_TARGET_NOT_LEGAL_SUCCESSOR', reason)
        try:
            tcutoff = when(target_ep.get('cutoff'))
            released = when(target_ep.get('released_at'))
            if released <= when(source_ep['cutoff']):
                return None, ('OPEN', 'A2_TARGET_NOT_LEGAL_SUCCESSOR',
                              'target was not released after the source cutoff')
            if released > tcutoff:
                return None, ('OPEN', 'A2_TARGET_TIME_INCOMPLETE',
                              'target release time is after its own cutoff')
            if tcutoff > audit:
                return None, ('NFI', 'A2_TARGET_VERIFICATION_NOT_YET_VISIBLE',
                              'target cutoff is after the audit time')
        except (KeyError, ValueError):
            return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE',
                          'target or source episode release/cutoff time is missing')
        tgt_policy_problem = target_policy_checks(target_ep) if strict else None
        if tgt_policy_problem is not None:
            return None, tgt_policy_problem
        tpolicy = target_ep.get('policy') if strict else None
        if strict:
            target_registry_version = (tpolicy or {}).get('version')
            target_rows = [('target episode', target_ep)]
            tsnap_payload = (target_ep.get('snapshot') or {}).get('payload')
            if isinstance(tsnap_payload, dict):
                target_rows.append(('target snapshot payload', tsnap_payload))
            for label, row in target_rows:
                recorded_version = row.get('policy_version')
                if isinstance(recorded_version, str) \
                        and isinstance(target_registry_version, str) \
                        and recorded_version != target_registry_version:
                    return None, ('OPEN', 'A2_POLICY_VERSION_MISMATCH',
                                  f'{label} records policy {recorded_version!r} but the target '
                                  f'policy pins {target_registry_version!r}')
        tgt_gates = target_ep.get('gates') or []
        if not isinstance(tgt_gates, list) or not tgt_gates:
            return None, ('NFI', 'A2_TARGET_GATES_MISSING',
                          'target episode has no required gate evidence')
        for g in tgt_gates:
            if not isinstance(g, dict) or g.get('required') is False:
                continue
            try:
                gtime = when(g.get('evaluated_at'))
                if gtime > tcutoff:
                    return None, ('OPEN', 'GATE_POST_CUTOFF',
                                  f"target gate {g.get('gate_id')} evaluated after the target cutoff")
            except ValueError:
                return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE',
                              f"target gate {g.get('gate_id')} has no valid evaluation time")
            status = g.get('status')
            if status == 'PASS':
                continue
            if status == 'WAIVED':
                waiver = g.get('waiver') or {}
                try:
                    approved = when(waiver['approved_at'])
                    timing_ok = approved <= tcutoff
                except (ValueError, KeyError):
                    approved, timing_ok = None, False
                waivable = (tpolicy or policy).get('waivable_gates', [])
                approvers = (tpolicy or policy).get('waiver_approvers', [])
                if not (g.get('gate_id') in waivable
                        and waiver.get('approved_by') in approvers and timing_ok):
                    return None, ('OPEN', 'GATE_WAIVER_INVALID',
                                  f"target waiver for {g.get('gate_id')} is invalid")
                if strict:
                    principal_problem = _principal_valid(regs['principals'],
                                                         waiver.get('approved_by'), approved)
                    if principal_problem:
                        return None, ('NFI', principal_problem,
                                      f"target waiver approver for {g.get('gate_id')} is not resolvable")
                continue
            return None, ('OPEN', 'A2_TARGET_VALIDATION_FAILED',
                          f"target required gate {g.get('gate_id')}={status}")
        if strict:
            tsnap = target_ep.get('snapshot')
            if not isinstance(tsnap, dict) or not isinstance(tsnap.get('payload'), dict):
                return None, ('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                              'target snapshot record is missing')
            try:
                generated = when(tsnap['payload'].get('generated_at'))
                if generated > tcutoff:
                    return None, ('OPEN', 'A2_TARGET_TIME_INCOMPLETE',
                                  'target snapshot was generated after the target cutoff')
            except (KeyError, ValueError):
                return None, ('NFI', 'A2_TARGET_TIME_INCOMPLETE',
                              'target snapshot generation time is missing')
            payload = tsnap['payload']
            expected_identity = {'release_id': target_ep.get('episode_id'),
                                 'service': scope.get('service_id')}
            drift = [k for k, want in expected_identity.items()
                     if payload.get(k) != want]
            if drift:
                return None, ('OPEN', 'A2_TARGET_IDENTITY_UNKNOWN',
                              f'target snapshot payload does not bind the audited '
                              f'identity: {drift}')
        return (target_ep, (source_ep,), tcutoff), None

    def intermediate_chain_checks(target_ep, source_ep, tcutoff):
        """Every episode on the source->target lineage is validated from its own inputs."""
        chain = []
        cursor = (target_ep.get('parent_episode_ids') or [None])[0]
        seen = set()
        reached = False
        while cursor:
            if cursor in seen:
                return [('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                         'episode lineage contains a cycle')]
            seen.add(cursor)
            if cursor == source_ep.get('episode_id'):
                reached = True
                break
            ep = regs['episodes'].get(cursor)
            if ep is None:
                return [('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                         f'intermediate episode {cursor!r} is not in the registry')]
            chain.append(ep)
            parents = ep.get('parent_episode_ids') or []
            cursor = parents[0] if parents else None
        if chain and not reached:
            return [('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                     'episode lineage does not reach the source episode')]
        chain.reverse()
        problems = []
        try:
            previous_cutoff = when(source_ep.get('cutoff'))
        except ValueError:
            return [('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                     'source cutoff is unparseable')]
        for ep in chain:
            eid = ep.get('episode_id')
            local = []
            if not (isinstance(ep.get('commit'), str) and ep['commit']):
                local.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} carries no commit identity'))
            if ep.get('service_id') != scope.get('service_id'):
                local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} service does not match the audit scope'))
            try:
                released = when(ep.get('released_at'))
                episode_cutoff = when(ep.get('cutoff'))
            except ValueError:
                problems.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                 f'{eid} times are missing or unparseable'))
                continue
            for label in ('snapshot', 'manifest'):
                record = ep.get(label)
                if (not isinstance(record, dict)
                        or not isinstance(record.get('payload'), dict)
                        or record.get('sha256') != sha(record['payload'])):
                    local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                  f'{eid} {label} digest is missing or invalid'))
            snapshot = ep.get('snapshot')
            if isinstance(snapshot, dict) and isinstance(snapshot.get('payload'), dict):
                payload = snapshot['payload']
                expected_identity = {'release_id': eid,
                                     'service': scope.get('service_id')}
                mismatch = [k for k, want in expected_identity.items()
                            if payload.get(k) != want]
                if mismatch:
                    local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                  f'{eid} snapshot payload does not bind its identity: '
                                  f'{mismatch}'))
                try:
                    generated = when(snapshot['payload'].get('generated_at'))
                    if generated > episode_cutoff or generated > audit:
                        local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                      f'{eid} snapshot was generated after its cutoff '
                                      f'or the audit time'))
                except ValueError:
                    local.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                  f'{eid} snapshot generation time is missing'))
            gates = ep.get('gates')
            if not isinstance(gates, list) or not gates:
                local.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} has no gate evidence'))
            else:
                for g in gates:
                    if not isinstance(g, dict) or g.get('required') is False:
                        continue
                    try:
                        gate_time = when(g.get('evaluated_at'))
                    except ValueError:
                        local.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                      f'{eid} gate {g.get("gate_id")} has no valid time'))
                        break
                    if gate_time > episode_cutoff:
                        local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                      f'{eid} gate {g.get("gate_id")} evaluated after '
                                      f'its cutoff'))
                        break
                    status = g.get('status')
                    if status == 'WAIVED':
                        waiver = g.get('waiver') or {}
                        try:
                            approved = when(waiver.get('approved_at'))
                            waiver_ok = approved <= episode_cutoff
                        except ValueError:
                            approved, waiver_ok = None, False
                        if not waiver_ok:
                            local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                          f'{eid} waiver for {g.get("gate_id")} is invalid'))
                            break
                        principal_problem = _principal_valid(
                            regs['principals'], waiver.get('approved_by'), approved)
                        if principal_problem:
                            local.append(('NFI', principal_problem,
                                          f'{eid} waiver approver for '
                                          f'{g.get("gate_id")} is not resolvable'))
                            break
                    elif status != 'PASS':
                        local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                      f'{eid} required gate {g.get("gate_id")}={status}'))
                        break
            unit_ok, coverage_ok, coverage_problems = coverage_facts(ep.get('coverage'),
                                                                    strict=True)
            if coverage_problems:
                local.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} coverage block is missing or unparseable'))
            elif not (unit_ok and coverage_ok):
                local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} coverage is not clean'))
            population_ok, population_problem = target_population_checks(ep, episode_cutoff)
            if population_problem is not None:
                status, code, reason = population_problem
                if code != 'A2_POPULATION_TIME_INVALID':
                    code = 'A2_INTERMEDIATE_HISTORY_INVALID'
                local.append((status, code, reason))
            if not (previous_cutoff < released <= episode_cutoff <= tcutoff):
                local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} times violate the source->target ordering'))
            stored_history = ep.get('history')
            if (not isinstance(stored_history, dict)
                    or not isinstance(stored_history.get('closed'), bool)):
                local.append(('NFI', 'A2_INTERMEDIATE_HISTORY_INVALID',
                              f'{eid} historical declaration is missing'))
            elif not any(p[0] == 'NFI' for p in local):
                recomputed_closed = not local and population_ok
                if stored_history['closed'] != recomputed_closed:
                    local.append(('OPEN', 'A2_INTERMEDIATE_HISTORY_INVALID',
                                  f'{eid} declared history differs from recomputation'))
            problems.extend(local)
            previous_cutoff = episode_cutoff
        return problems

    def target_evidence_checks(f, target_ep, tcutoff):
        """Selected path, embedded originals, population and declared comparison."""
        problems = []
        target = f.get('target')
        target = target if isinstance(target, dict) else {}
        fid = f.get('finding_id', '?')
        path_id = target.get('path_id')
        if not path_id:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING', 'target has no selected path id')]
        path = regs['selected_paths'].get(path_id)
        if path is None:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING',
                            f'selected path {path_id!r} is not in the registry')]

        req = regs['requirements'].get(f.get('requirement_link', {}).get('requirement_id'))
        if req is None:
            return False, [('NFI', 'A2_REQUIREMENT_NOT_FOUND',
                            'exact requirement entity is not in the registry')]
        changes = []
        if not isinstance(path.get('change_ids'), list) or not path['change_ids']:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING', 'selected path has no change ids')]
        for cid in path['change_ids']:
            change = regs['changes'].get(cid)
            if change is None:
                return False, [('NFI', 'A2_SELECTED_PATH_MISSING', f'change {cid!r} is missing')]
            changes.append(change)
        build = regs['builds'].get(path.get('build_id'))
        test = regs['test_runs'].get(path.get('test_run_id'))
        art = regs['artifacts'].get(path.get('artifact_id'))
        decision = regs['release_decisions'].get(path.get('decision_id'))
        missing = [name for name, row in (('build', build), ('test_run', test),
                                          ('artifact', art), ('release_decision', decision))
                   if row is None]
        if missing:
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING',
                            f'selected path entities are missing: {missing}')]
        if not set(PATH_EDGES) <= set(path.get('edges') or []):
            return False, [('NFI', 'A2_SELECTED_PATH_MISSING',
                            'selected path does not name every typed edge')]

        path_ok = True
        def bad_open(code, reason):
            nonlocal path_ok
            path_ok = False
            problems.append(('OPEN', code, reason))

        if strict:
            revision_values = [path.get('requirement_revision'), req.get('revision'),
                               req.get('accepted_revision')]
            if not all(positive_int(x) for x in revision_values):
                return False, [('NFI', 'A2_REVISION_MISSING',
                                'requirement revision or accepted revision is missing or untyped')]
            link_row = f.get('requirement_link')
            link_row = link_row if isinstance(link_row, dict) else {}
            link_revision = link_row.get('requirement_revision')
            if link_revision is not None and not positive_int(link_revision):
                return False, [('NFI', 'A2_REVISION_MISSING',
                                'requirement link revision is not a typed revision')]
        if (path.get('requirement_id') != req.get('requirement_id')
                or path.get('requirement_revision') != req.get('revision')):
            bad_open('A2_SELECTED_PATH_MISMATCH',
                     'selected path does not bind the accepted requirement revision')
        for change in changes:
            if strict and not positive_int(change.get('requirement_revision')):
                return False, [('NFI', 'A2_REVISION_MISSING',
                                f"change {change.get('change_id')} carries no typed revision")]
            if (change.get('requirement_id') != req.get('requirement_id')
                    or change.get('requirement_revision') != req.get('revision')):
                bad_open('A2_REQUIREMENT_REVISION_MISMATCH',
                         f"change {change.get('change_id')} uses a different requirement revision")
        if set(build.get('change_ids') or []) != set(path['change_ids']):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'build does not contain the selected changes')
        if test.get('build_id') != build.get('build_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'test run was not executed on the selected build')
        if art.get('build_id') != build.get('build_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'artifact does not belong to the selected build')
        if decision.get('episode_id') != target_ep.get('episode_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'release decision does not approve the target episode')
        if set(decision.get('change_ids') or []) != set(path['change_ids']):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'release decision does not include the selected changes')
        if decision.get('artifact_id') != art.get('artifact_id'):
            bad_open('A2_SELECTED_PATH_MISMATCH', 'release decision does not approve the selected artifact')

        if strict:
            commit = target_ep.get('commit')
            src_commit = build.get('source_commit')
            change_commits = {c.get('commit') for c in changes}
            if not isinstance(src_commit, str) or not src_commit:
                bad_open('A2_COMMIT_BINDING_MISMATCH',
                         'selected build carries no source commit')
            else:
                for change in changes:
                    cid = change.get('change_id')
                    change_commit = change.get('commit')
                    if not isinstance(change_commit, str) or not change_commit:
                        bad_open('A2_COMMIT_BINDING_MISMATCH',
                                 f'change {cid} carries no commit identity')
                        continue
                    if change_commit == src_commit:
                        continue
                    inclusion = change.get('inclusion')
                    ip = inclusion.get('payload') if isinstance(inclusion, dict) else None
                    if not isinstance(ip, dict):
                        problems.append(('NFI', 'A2_COMMIT_BINDING_MISMATCH',
                                         f'change {cid} differs from the build source '
                                         f'commit without inclusion evidence'))
                        path_ok = False
                        continue
                    inclusion_ok = (
                        inclusion.get('sha256') == sha(ip)
                        and ip.get('change_commit') == change_commit
                        and ip.get('source_commit') == src_commit
                        and ip.get('command') == ['git', 'merge-base', '--is-ancestor',
                                                  change_commit, src_commit])
                    if not inclusion_ok:
                        bad_open('A2_COMMIT_BINDING_MISMATCH',
                                 f'change {cid} inclusion evidence is invalid or unbindable')
                    elif ip.get('exit_code') != 0:
                        bad_open('A2_COMMIT_BINDING_MISMATCH',
                                 f'change {cid} inclusion evidence shows it is not an '
                                 f'ancestor of the build source')
            manifest_payload = (target_ep.get('manifest') or {}).get('payload') or {}
            if manifest_payload.get('source_commit') != src_commit:
                bad_open('A2_COMMIT_BINDING_MISMATCH',
                         'target build manifest does not bind the build source commit')
            if commit != src_commit:
                anchor = target_ep.get('anchor')
                if (not isinstance(anchor, dict)
                        or not isinstance(anchor.get('payload'), dict)):
                    bad_open('A2_COMMIT_BINDING_MISMATCH',
                             'target commit differs from the build source commit '
                             'without embedded anchor evidence')
                else:
                    ap = anchor['payload']
                    anchor_digest_ok = anchor.get('sha256') == sha(ap)
                    binds = (ap.get('source_commit') == src_commit
                             and ap.get('episode_commit') == commit)
                    commands_ok = (
                        ap.get('ancestry_command') == ['git', 'merge-base', '--is-ancestor',
                                                       src_commit, commit]
                        and ap.get('app_diff_command') == ['git', 'diff', '--name-only',
                                                           src_commit, commit, '--', 'app'])
                    ancestry_ok = ap.get('ancestry_exit_code') == 0
                    app_ok = (ap.get('app_diff_exit_code') == 0
                              and isinstance(ap.get('app_changed_files'), list)
                              and ap.get('app_changed_files') == [])
                    if not (anchor_digest_ok and binds and commands_ok
                            and ancestry_ok and app_ok):
                        bad_open('A2_COMMIT_BINDING_MISMATCH',
                                 'target anchor evidence is invalid, unbindable or shows '
                                 'ancestry/application drift')

        cov = target_ep.get('coverage')
        unit_ok, coverage_ok, cov_problems = coverage_facts(cov, strict=strict)
        problems.extend(cov_problems)
        if any(p[0] == 'NFI' for p in cov_problems):
            return False, problems
        if strict and isinstance(test, dict) and isinstance(cov, dict):
            if (test.get('stdout_sha256') != cov.get('stdout_sha256')
                    or test.get('exit_code') != cov.get('exit_code')
                    or test.get('tests_run') != cov.get('tests_run')):
                bad_open('A2_SELECTED_PATH_MISMATCH',
                         'typed test run differs from the archived episode coverage')
            elif not (test.get('command') == cov.get('command')
                      and pinned_unit_command(test.get('command'))):
                bad_open('A2_SELECTED_PATH_MISMATCH',
                         'typed test run command is not the archived pinned unit suite')
            else:
                t_stdout = test.get('stdout')
                if not isinstance(t_stdout, str) or sha_text(t_stdout) != test.get('stdout_sha256'):
                    problems.append(('OPEN', 'A2_TARGET_ORIGINAL_MISMATCH',
                                     'typed test run does not embed its original stdout'))
                    path_ok = False
        elif isinstance(test, dict) and isinstance(cov, dict):
            if (test.get('exit_code') != cov.get('exit_code')
                    or test.get('tests_run') != cov.get('tests_run')
                    or test.get('stdout_sha256') != cov.get('stdout_sha256')):
                bad_open('A2_SELECTED_PATH_MISMATCH',
                         'typed test run differs from the archived episode coverage')

        manifest = target_ep.get('manifest')
        snapshot = target_ep.get('snapshot')
        manifest_ok = True
        if not isinstance(manifest, dict) or not isinstance(manifest.get('payload'), dict) \
                or not isinstance(snapshot, dict) or not isinstance(snapshot.get('payload'), dict):
            problems.append(('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                             'target build manifest or snapshot record is missing'))
            return False, problems
        if manifest.get('sha256') != sha(manifest['payload']) \
                or snapshot.get('sha256') != sha(snapshot['payload']):
            manifest_ok = False
            problems.append(('OPEN', 'A2_TARGET_MANIFEST_INVALID',
                             'target manifest or snapshot self-digest is invalid'))
        if build.get('manifest_sha256') != manifest.get('sha256'):
            manifest_ok = False
            problems.append(('OPEN', 'A2_TARGET_MANIFEST_INVALID',
                             'selected build does not bind the target build manifest'))
        man_art = manifest['payload'].get('sha256')
        snap_art = snapshot['payload'].get('artifact_sha256')
        if not digest_ok(art.get('sha256')) or art.get('sha256') != man_art \
                or art.get('sha256') != snap_art:
            manifest_ok = False
            problems.append(('OPEN', 'A2_TARGET_MANIFEST_INVALID',
                             'artifact, build manifest and snapshot digests disagree'))

        try:
            accepted = when(req.get('accepted_at'))
            merged = [when(c.get('merged_at')) for c in changes]
            built = when(build.get('built_at'))
            started = when(test.get('started_at'))
            finished = when(test.get('finished_at'))
            approved = when(decision.get('approved_at'))
            released = when(target_ep.get('released_at'))
            ordered = (all(accepted <= m for m in merged) and all(m <= built for m in merged)
                       and built <= started <= finished and finished <= approved
                       and approved <= released and released <= tcutoff)
        except (KeyError, ValueError):
            ordered = False
        if not ordered:
            bad_open('A2_SELECTED_PATH_TEMPORAL_ORDER',
                     'selected path time order violates the frozen inequalities')
        if strict:
            try:
                approved_time = when(decision.get('approved_at'))
            except ValueError:
                approved_time = None
            if approved_time is not None:
                problem = _principal_valid(regs['principals'],
                                           decision.get('approved_by'), approved_time)
                if problem:
                    problems.append(('NFI', problem,
                                     'release decision approver is not a valid principal'))
                    path_ok = False

        history_ok = True
        if strict:
            pop_ok, pop_problem = target_population_checks(target_ep, tcutoff)
            if pop_problem is not None:
                status, code, reason = pop_problem
                problems.append((status, code, reason))
                history_ok = False
            history_ok = history_ok and pop_ok
            tstored = target_ep.get('history')
            if not isinstance(tstored, dict) or not isinstance(tstored.get('closed'), bool):
                problems.append(('NFI', 'A2_TARGET_HISTORY_INCOMPLETE',
                                 'target historical closure declaration is missing'))
                history_ok = False
            elif tstored['closed'] is not True:
                problems.append(('OPEN', 'A2_TARGET_HISTORY_NOT_CLOSED',
                                 'target historical closure is declared not closed'))
                history_ok = False

        if strict:
            source_ep = regs['episodes'].get(case.get('release_id'))
            if source_ep is not None:
                for status, code, reason in intermediate_chain_checks(
                        target_ep, source_ep, tcutoff):
                    problems.append((status, code, reason))
                    history_ok = False

        declared = target.get('declared')
        declared_ok = isinstance(declared, dict) and all(
            isinstance(declared.get(k), bool) for k in TARGET_BOOLEANS)
        recomputed = {
            'manifest_complete': manifest_ok,
            'coverage_complete': coverage_ok,
            'selected_path_valid': path_ok,
            'closed': manifest_ok and coverage_ok and path_ok and unit_ok and history_ok,
            'test_passed': unit_ok,
        }
        if not declared_ok:
            problems.append(('NFI', 'A2_TARGET_EVIDENCE_INSUFFICIENT',
                             'declared target summary block is missing or malformed'))
        elif not any(p[0] == 'NFI' for p in problems):
            mismatched = [k for k in TARGET_BOOLEANS if declared[k] != recomputed[k]]
            if mismatched:
                problems.append(('OPEN', 'A2_TARGET_DECLARATION_MISMATCH',
                                 f'declared booleans differ from recomputation: {mismatched}'))
        if problems:
            return False, problems
        return True, []

    findings = case.get('findings') or []
    conflicted_findings = set()
    if strict:
        seen_ids = {}
        malformed_findings = 0
        for f in findings:
            if (not isinstance(f, dict)
                    or not isinstance(f.get('finding_id'), str)
                    or not f.get('finding_id')):
                malformed_findings += 1
                continue
            fid = f['finding_id']
            if fid in seen_ids:
                conflicted_findings.add(fid)
            seen_ids[fid] = True
        if malformed_findings:
            fail('A2_FINDING_IDENTITY_INVALID',
                 f'{malformed_findings} finding entr(y/ies) are not objects with a '
                 f'non-empty finding_id', where='audit', evidence='NFI')
        if conflicted_findings:
            fail('A2_FINDING_IDENTITY_CONFLICT',
                 f'duplicate finding identities: {sorted(conflicted_findings)}',
                 where='audit', evidence='OPEN')
            for fid in sorted(conflicted_findings):
                obligations.append({'finding_id': fid, 'status': 'OPEN',
                                    'code': 'A2_FINDING_IDENTITY_CONFLICT'})

    for f in findings:
        if not isinstance(f, dict):
            continue
        fid0 = f.get('finding_id','?')
        if fid0 in conflicted_findings:
            continue
        try:
            if when(f['observed_at']) > audit:
                continue
        except (KeyError,ValueError):
            fail('A2_FINDING_TIME_INVALID',str(f.get('finding_id')),where='audit',evidence='NFI')
            continue
        fid = f.get('finding_id','?')
        decision, info = attribution_excluded(f)
        if decision == 'excluded':
            exclusions.append(info)
            continue
        if info is not None:
            status, code, reason = info
            ob = {'finding_id': fid, 'status': status, 'code': code}
            obligations.append(ob)
            fail(code, reason, where='audit', evidence=status)
            continue
        observed_findings.append(f)
        link = f.get('requirement_link')
        link = link if isinstance(link, dict) else {}
        if not link.get('requirement_id') or link.get('created_by_finding_id') != fid:
            ob = {'finding_id':fid,'status':'NFI','code':'A2_FINDING_REQUIREMENT_INVALID'}
        elif strict:
            ob = None
            req = regs['requirements'].get(link.get('requirement_id'))
            if req is None:
                ob = {'finding_id':fid,'status':'NFI','code':'A2_REQUIREMENT_NOT_FOUND'}
            elif req.get('created_by_finding_id') != fid:
                ob = {'finding_id':fid,'status':'NFI','code':'A2_FINDING_REQUIREMENT_INVALID'}
            elif (req.get('status') != 'ACCEPTED'
                  or not positive_int(req.get('revision'))
                  or not positive_int(req.get('accepted_revision'))
                  or req.get('accepted_revision') != req.get('revision')
                  or not req.get('accepted_by')
                  or 'accepted_at' not in req):
                ob = {'finding_id':fid,'status':'NFI','code':'A2_REQUIREMENT_NOT_ACCEPTED'}
            elif not positive_int(link.get('requirement_revision')) \
                    or link.get('requirement_revision') != req.get('revision'):
                ob = {'finding_id':fid,'status':'OPEN','code':'A2_REQUIREMENT_REVISION_MISMATCH'}
            else:
                try:
                    created = when(req.get('created_at'))
                    accepted = when(req.get('accepted_at'))
                    observed = when(f['observed_at'])
                    if not (observed < created <= accepted):
                        ob = {'finding_id':fid,'status':'OPEN','code':'A2_REQUIREMENT_TEMPORAL_ORDER'}
                except (ValueError, KeyError):
                    ob = {'finding_id':fid,'status':'NFI','code':'A2_REQUIREMENT_NOT_ACCEPTED'}
                if ob is None:
                    principal_problem = _principal_valid(regs['principals'],
                                                         req.get('accepted_by'),
                                                         when(req.get('accepted_at')))
                    if principal_problem:
                        ob = {'finding_id':fid,'status':'NFI','code':principal_problem}
                if ob is None:
                    target = f.get('target')
                    target = target if isinstance(target, dict) else {}
                    try:
                        due_at = when(target.get('due_at'))
                    except ValueError:
                        ob = {'finding_id':fid,'status':'NFI','code':'A2_TARGET_TIME_INCOMPLETE'}
                    else:
                        ep_result, ep_problem = target_episode_checks(f)
                        if ep_problem is not None:
                            status, code, reason = ep_problem
                            ob = {'finding_id':fid,'status':status,'code':code}
                        else:
                            target_ep, _source, tcutoff = ep_result
                            _, problems = target_evidence_checks(f, target_ep, tcutoff)
                            if problems:
                                rank = {'OPEN': 0, 'NFI': 1}
                                status, code, reason = sorted(
                                    problems, key=lambda x: rank.get(x[0], 2))[0]
                                ob = {'finding_id':fid,'status':status,'code':code}
                            else:
                                try:
                                    if when(target.get('verified_at')) > audit:
                                        ob = {'finding_id':fid,'status':'NFI',
                                              'code':'A2_TARGET_VERIFICATION_NOT_YET_VISIBLE'}
                                    elif when(target['verified_at']) < when(f['observed_at']):
                                        ob = {'finding_id':fid,'status':'OPEN',
                                              'code':'A2_TARGET_VERIFICATION_PRECEDES_FINDING'}
                                    elif when(target['verified_at']) < when(target_ep['released_at']):
                                        ob = {'finding_id':fid,'status':'OPEN',
                                              'code':'A2_TARGET_VERIFICATION_PRECEDES_RELEASE'}
                                    else:
                                        ob = {'finding_id':fid,'status':'CLOSED',
                                              'code':'A2_TARGET_VALIDATED'}
                                except (KeyError, ValueError):
                                    ob = {'finding_id':fid,'status':'NFI',
                                          'code':'A2_TARGET_TIME_INCOMPLETE'}
                        if ob['status'] == 'OPEN' and audit < due_at:
                            ob = {'finding_id':fid,'status':'PENDING',
                                  'code':'A2_TARGET_NOT_DUE'}
        else:
                # legacy summary: exact requirement and raw target evidence are absent
                try:
                    if when(link.get('accepted_at')) < when(f['observed_at']):
                        ob = {'finding_id':fid,'status':'OPEN','code':'A2_REQUIREMENT_TEMPORAL_ORDER'}
                    else:
                        target = f.get('target') or {}
                        due_at = when(target['due_at'])
                        if audit < due_at:
                            ob = {'finding_id':fid,'status':'PENDING','code':'A2_TARGET_NOT_DUE'}
                        else:
                            ob = {'finding_id':fid,'status':'NFI','code':'A2_TARGET_EVIDENCE_INSUFFICIENT'}
                except (ValueError,KeyError):
                    ob = {'finding_id':fid,'status':'NFI','code':'A2_TARGET_TIME_INCOMPLETE'}
        obligations.append(ob)
        if ob['status'] != 'CLOSED':
            fail(ob['code'],fid,where='audit',evidence=ob['status'])

    def aggregate():
        status_candidates = [x['evidence_status'] for x in historical + later]
        if 'OPEN' in status_candidates:
            status = 'OPEN'
        elif 'NFI' in status_candidates:
            status = 'NFI'
        elif 'PENDING' in status_candidates:
            status = 'PENDING'
        elif obligations and all(o['status'] == 'CLOSED' for o in obligations):
            status = 'COMPLETED'
        elif observed_findings:
            status = 'NFI'
        elif scope.get('finding_observation_complete') is True:
            status = 'NOT_APPLICABLE'
        else:
            status = 'NFI'
        return status

    evidence_status = aggregate()
    audit_closed = historical_closed and not later

    declared_aggregate = case.get('declared_aggregate')
    declared_agg_info = None
    if declared_aggregate is not None:
        if not isinstance(declared_aggregate, dict):
            fail('A2_OBLIGATION_AGGREGATION_INVALID', 'declared aggregate block is malformed',
                 where='audit', evidence='NFI')
            evidence_status = aggregate()
            audit_closed = historical_closed and not later
        else:
            real = {'machine_decision': 'CLOSED' if audit_closed else 'OPEN',
                    'evidence_status': evidence_status,
                    'obligation_count': len(obligations)}
            mismatched = [k for k in real if declared_aggregate.get(k) != real[k]]
            declared_agg_info = {'declared': declared_aggregate, 'recomputed': real,
                                 'match': not mismatched}
            if mismatched:
                fail('A2_OBLIGATION_AGGREGATION_INVALID',
                     f'declared aggregate differs from recomputation: {mismatched}',
                     where='audit', evidence='NFI')
                evidence_status = aggregate()
                audit_closed = historical_closed and not later

    result = {
        'schema_version': schema,
        'scope': 'NEW_EXECUTABLE_SUBSET_NOT_FROZEN_107_16',
        'collector_scope_provenance': att.get('source_type','UNKNOWN'),
        'release_id':case.get('release_id'),
        'source_cutoff':case['source_cutoff'],
        'audit_time':case['audit_time'],
        'historical_closed_as_of':historical_closed,
        'audit_closed_as_of':audit_closed,
        'machine_decision':'CLOSED' if audit_closed else 'OPEN',
        'evidence_status':evidence_status,
        'historical_failures':historical,
        'audit_failures':later,
        'failure_codes':[x['code'] for x in historical + later],
        'obligations':obligations,
        'input_sha256':sha(case),
    }
    if stored_info is not None:
        result['historical_recompute'] = stored_info
    if binding_info is not None:
        result['input_binding'] = binding_info
    if declared_agg_info is not None:
        result['declared_aggregate'] = declared_agg_info
    if exclusions:
        result['attribution_exclusions'] = exclusions
    return result

def cli():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',required=True,type=Path)
    p.add_argument('--output',required=True,type=Path)
    p.add_argument('--allow-open',action='store_true',help='do not signal process failure for OPEN decisions')
    args=p.parse_args()
    try:
        data=json.loads(args.input.read_text(encoding='utf-8'))
        result=verify(data)
        code=0 if result['machine_decision']=='CLOSED' or args.allow_open else 2
    except UnsupportedSchema as exc:
        result={'machine_decision':'OPEN','evidence_status':'NFI',
                'failure_codes':['A2_UNSUPPORTED_SCHEMA'],'error':str(exc),
                'input_file':str(args.input)}
        code=3
    except (OSError,ValueError,KeyError,TypeError) as exc:
        result={'machine_decision':'OPEN','evidence_status':'NFI',
                'failure_codes':['INPUT_INVALID'],'error':str(exc),'input_file':str(args.input)}
        code=3
    args.output.parent.mkdir(parents=True,exist_ok=True)
    args.output.write_text(json.dumps(result,ensure_ascii=False,indent=2,sort_keys=True)+'\n',encoding='utf-8')
    print(f"{result['machine_decision']} {result['failure_codes']}")
    return code

if __name__=='__main__':
    sys.exit(cli())
