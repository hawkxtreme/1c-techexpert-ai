"""Scoped control of a saved observation from the current harness."""

from pathlib import Path

from .inputs import InputError


ACTIONS = ('preview', 'prepare_portal', 'start', 'status', 'result', 'cancel', 'latest', 'settings', 'save_settings', 'handoff')


def _settings_schema(cap):
    from .observation_settings import CHART_METRICS, MAX_CHART_THRESHOLDS

    positive = dict(type='integer', minimum=1, maximum=1000)
    budget = cap.obj(dict(max_runs=dict(type='integer', minimum=1, maximum=32),
                         max_seconds=dict(type='integer', minimum=1, maximum=604800),
                         min_gap_seconds=dict(type='integer', minimum=0, maximum=86400)),
                     ('max_runs', 'max_seconds', 'min_gap_seconds'))
    measurement = cap.obj(dict(start_condition=cap.string(512), end_condition=cap.string(512),
                              target_seconds=dict(type='number', minimum=0, maximum=31536000),
                              target_score=dict(type='number', minimum=0, maximum=1),
                              target_reason=cap.string(512), methodology_revision=cap.string(256)),
                          ('start_condition', 'end_condition'))
    fields = dict(operation=cap.string(512), window_start=cap.string(80), window_end=cap.string(80),
                  sources=dict(type='array', minItems=1, maxItems=100, items=cap.string(128)),
                  responsible=cap.string(512), verification=cap.string(512),
                  max_bytes=dict(type='integer', minimum=16384, maximum=64*1024**2),
                  collection_budget=budget, measurement=measurement)
    threshold = cap.obj(dict(source_id=cap.string(128), base_id=cap.string(128),
                              metric=cap.string(48, enum=list(CHART_METRICS)),
                              limit=dict(type='number', minimum=0, maximum=10**9), instance=cap.string(120)),
                        ('source_id', 'base_id', 'metric', 'limit'))
    form = cap.obj(dict(fields, retention_days=dict(type='integer', minimum=0, maximum=36500),
                        chart_thresholds=dict(type='array', maxItems=MAX_CHART_THRESHOLDS, items=threshold)), tuple(fields))
    return cap.obj(dict(investigation_id=cap.CASE, expected_revision=positive, expected_profile_revision=positive,
                        form=form), ('investigation_id', 'expected_revision', 'expected_profile_revision', 'form'))


def schema(cap):
    from . import observation_handoff, observation_signals

    scope = dict(source_id=cap.string(128), base_id=cap.string(128))
    file_selection = dict(member=cap.string(1500), follow_hourly=dict(type='boolean'), follow_parts=dict(type='boolean'))
    cadence = dict(rounds=dict(type='integer',minimum=1,maximum=16), step_seconds=dict(type='integer',minimum=1,maximum=3600),
                   approval_sha256=cap.SHA256, duration_seconds=dict(type='integer',minimum=1,maximum=45))
    trigger = cap.obj(dict(scope, **file_selection, event=cap.string(120),
        property=cap.obj(dict(name=cap.string(120), equals=cap.string(512)), ('name','equals')),
        kind=cap.string(20,enum=list(observation_signals.KINDS)),
        minimum_blockers=dict(type='integer',minimum=1,maximum=200), consecutive=dict(type='integer',minimum=2,maximum=16),
        minimum=dict(type='number',minimum=0,maximum=10**9),
        metric=cap.string(48,enum=list(observation_signals.METRICS)), instance=cap.string(120),
        capture=cap.obj(cadence, ('rounds','step_seconds'))), tuple(scope))
    companion = cap.obj(dict(scope, **cadence), ('source_id','base_id','rounds','step_seconds'))
    journals = cap.obj(dict(scope, **file_selection), tuple(scope))
    request = cap.obj(dict(investigation_id=cap.CASE, expected_revision=cap.integer(1, 1000, 1),
              trigger=trigger, before_seconds=dict(type='integer', minimum=0, maximum=604800),
              after_seconds=dict(type='integer', minimum=0, maximum=604800),
              step_seconds=cap.integer(1, 60, 1),
              companions=dict(type='array', maxItems=4, items=companion),
              journal_sources=dict(type='array', minItems=1, maxItems=3, items=journals)),
              ('investigation_id', 'expected_revision', 'trigger', 'before_seconds', 'after_seconds', 'step_seconds'))
    return cap.obj(dict(action=cap.string(16, enum=list(ACTIONS)), request=request, expected_sha256=cap.SHA256,
                        run_id=cap.SHA256, investigation_id=cap.CASE, settings=_settings_schema(cap),
                        handoff=observation_handoff.selection_schema(cap, request)), ('action',))


def normalize(value, cap):
    value = cap.validate(value, schema(cap))
    action = value['action']
    fields = {'preview': {'request'}, 'prepare_portal': {'request'}, 'start': {'request', 'expected_sha256'}, 'latest': {'investigation_id'},
              'settings': {'investigation_id'}, 'save_settings': {'settings'}, 'handoff': {'handoff'}}
    if set(value) - {'action'} != fields.get(action, {'run_id'}):
        raise InputError('Use the exact arguments for the selected observation action.')
    if action == 'handoff':
        from .observation_handoff import validate_fields

        validate_fields(value['handoff'])
    return value


def execute(state, arguments):
    from . import observation_monitor as plan, observation_runner as runs, observation_settings

    action = arguments['action']
    if action == 'handoff':
        from .observation_handoff import execute as exchange

        data = exchange(state, arguments['handoff'])
    elif action == 'settings':
        data = observation_settings.settings(state, arguments['investigation_id'])
    elif action == 'save_settings':
        data = observation_settings.save_request(state, arguments['settings'])
    elif action == 'prepare_portal':
        from .portal_observation import prepare

        data = prepare(state, arguments['request'])
    elif action == 'preview':
        reviewed = plan.preview(state, arguments['request'])
        internal = reviewed['plan']
        data = dict(status='preview', plan_sha256=reviewed['plan_sha256'], request=internal['request'],
                    profile_revision=internal['profile_revision'], window=internal['window'],
                    source_member=Path(internal['path']).name if 'path' in internal else None, executor=internal['executor'],
                    sources=reviewed['sources'], follow_hourly=internal.get('follow_hourly', False), max_bytes=internal['max_bytes'],
                    max_journal_bytes=runs.MAX_JOURNAL_BYTES, max_checkpoints=runs.MAX_PAGES,
                    companions=[{name: job[name] for name in ('source_id','base_id','kind','rounds','step_seconds')}
                                for job in internal.get('companions',[])])
        if internal.get('source_kind') == 'jr':
            data.update(source_kind='jr', follow_parts=internal['follow_parts'], precision_seconds=1)
        if 'signal' in internal:
            data.update(source_kind=internal['source_kind'], signal=internal['signal'])
        if 'journal_sources' in internal:
            data['journal_sources'] = [dict(source_id=row['source_id'], base_id=row['base_id'],
                source_kind=row['source_kind'], member=Path(row['path']).name) for row in internal['journal_sources']]
        if 'retention_days' in internal:
            data['retention_days'] = internal['retention_days']
    elif action == 'start':
        request, key = arguments['request'], arguments['expected_sha256']
        try:
            saved = runs._saved_plan(runs.folder(state, key))
        except FileNotFoundError:
            saved = plan.preview(state, request)['plan']
        exact = saved['request']
        # Older MCP schemas added an empty companion list to a missing selection.
        if exact != request and not ('companions' not in request and exact == dict(request, companions=[])):
            raise InputError('Use the exact request reviewed for this observation.')
        data = runs.start(state, saved, expected_sha256=key)
    elif action == 'latest':
        data = runs.latest(state, arguments['investigation_id'])
    else:
        methods = dict(status=runs.status, result=runs.result, cancel=runs.cancel)
        data = methods[action](state, arguments['run_id'])
    return dict(status='succeeded', operation='observation.monitor', data=data)
