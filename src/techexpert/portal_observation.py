"""A reviewed observation offered to the operator of one local setup window."""

import re
from pathlib import Path

from . import investigations, observation_monitor, observation_runner, observation_settings
from . import operation_state as fs
from .inputs import InputError
from .investigation_retention import writer as case_writer

_LIMIT = 256 * 1024
_SHA = re.compile(r'[a-f0-9]{64}')


def _path(state, identifier):
    if not isinstance(identifier, str) or not re.fullmatch(r'[a-f0-9]{32}', identifier):
        raise InputError('Выберите расследование для запуска наблюдения.')
    return fs.safe(Path(state) / 'observation-portal' / identifier / 'offer.json')


def prepare(state, request):
    identifier = request['investigation_id']
    destination = _path(state, identifier)
    with case_writer(state, identifier):
        reviewed = observation_monitor.preview(state, request)
        plan = reviewed['plan']
        if observation_settings._date(plan['window']['end']) <= observation_runner._now():
            raise InputError('Окно наблюдения уже истекло.')
        receipt = dict(plan=plan, sha256=reviewed['plan_sha256'])
        if len(fs.encode(receipt)) > _LIMIT:
            raise InputError('План наблюдения превышает допустимый размер.')
        folder = fs.private(destination.parent)
        with fs.writer(folder):
            fs.write(destination, receipt)
    return dict(status='prepared_for_portal', plan_sha256=receipt['sha256'], window=plan['window'])


def _load(state, doc):
    try:
        receipt = fs.read(_path(state, doc['investigation_id']), _LIMIT)
    except FileNotFoundError:
        return None
    if not isinstance(receipt, dict) or set(receipt) != {'plan', 'sha256'}:
        raise InputError('Квитанция подготовки наблюдения повреждена.')
    digest, plan = receipt['sha256'], receipt['plan']
    if not isinstance(digest, str) or not _SHA.fullmatch(digest) or not isinstance(plan, dict) or fs.digest(plan) != digest:
        raise InputError('Хэш сохранённого плана наблюдения не совпал.')
    request = plan['request']
    if (request['investigation_id'] != doc['investigation_id']
            or request['expected_revision'] != doc['revision']
            or plan['profile_sha256'] != doc['profile_sha256']
            or plan['observation_plan_sha256'] != fs.digest(doc['observation_plan'])):
        return None
    return receipt


def settings(state, doc):
    result = observation_settings.view(state, doc)
    receipt = _load(state, doc)
    result['launch'] = None
    result['execution_source_ids'] = None
    if receipt is None:
        return result
    plan, key = receipt['plan'], receipt['sha256']
    request = plan['request']
    streams = [request['trigger'], *request.get('journal_sources', ()), *request.get('companions', ())]
    result['execution_source_ids'] = list(dict.fromkeys(row['source_id'] for row in streams))
    run = result['run']
    if (run.get('run_id') == key and
            (run['status'] in observation_runner.TERMINAL or run.get('worker_lock')
             or run.get('process_state') in ('running', 'starting', 'unknown'))):
        return result
    if observation_settings._date(plan['window']['end']) <= observation_runner._now():
        return result
    trigger = request['trigger']
    result['launch'] = {
        'plan_sha256': key,
        'event': trigger.get('event'),
        'source_id': trigger['source_id'],
        'before_seconds': request['before_seconds'],
        'after_seconds': request['after_seconds'],
        'step_seconds': request['step_seconds'],
        'max_bytes': plan['max_bytes'],
    }
    return result


def start(state, identifier, expected_sha256):
    if not isinstance(expected_sha256, str) or not _SHA.fullmatch(expected_sha256):
        raise InputError('Сверьте хэш просмотренного плана наблюдения.')
    doc = investigations.read_for_display(state, identifier)
    receipt = _load(state, doc)
    if receipt is None or receipt['sha256'] != expected_sha256:
        raise InputError('План или профиль изменился. Откройте актуальный план.')
    run = observation_runner.latest(state, identifier)
    if run.get('run_id') != expected_sha256:
        if observation_settings._date(receipt['plan']['window']['end']) <= observation_runner._now():
            raise InputError('Окно наблюдения уже истекло.')
        if run.get('worker_lock') or run.get('process_state') in ('running', 'starting', 'unknown'):
            raise InputError('Сначала проверьте состояние уже запущенного наблюдения.')
    return observation_runner.start(state, receipt['plan'], expected_sha256=expected_sha256)
