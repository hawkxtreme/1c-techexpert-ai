"""Read-only status projection for a previously reported GitHub contribution."""

from datetime import datetime, timezone
import re

from .incident_drafts import reported_submission
from .inputs import InputError


REVIEW_LABELS = {
    'case:received': ('received', 'Получен'),
    'case:clarification': ('needs_clarification', 'Нужно уточнение'),
    'case:review': ('in_review', 'Проверяется'),
    'case:accepted': ('accepted', 'Принят'),
    'case:declined': ('declined', 'Отклонён'),
}
TERMINAL = {'accepted', 'declined'}
REVIEWER_ASSOCIATIONS = {'OWNER', 'MEMBER', 'COLLABORATOR'}
READBACK_FIELDS = {'url', 'state', 'labels', 'observed_at'}


def _readback(readback, issue_url):
    if (type(readback) is not dict
            or not READBACK_FIELDS <= set(readback) <= READBACK_FIELDS | {'decision'}):
        raise InputError('incident review requires only issue URL, state, labels, time and optional decision reference')
    if type(readback['url']) is not str or readback['url'].casefold() != issue_url.casefold():
        raise InputError('GitHub review readback does not match the recorded issue')
    state = readback['state']
    if state not in ('open', 'closed'):
        raise InputError('GitHub review state must be open or closed')
    labels = readback['labels']
    if (type(labels) is not list or len(labels) > 100
            or any(type(label) is not str or not 1 <= len(label) <= 100 for label in labels)):
        raise InputError('GitHub review labels must be a bounded list of names')
    observed_at = readback['observed_at']
    try:
        if type(observed_at) is not str or len(observed_at) > 64:
            raise ValueError()
        observed = datetime.fromisoformat(observed_at)
        if observed.utcoffset() is None:
            raise ValueError()
        observed_at = observed.astimezone(timezone.utc).isoformat()
    except (ValueError, OverflowError) as exc:
        raise InputError('GitHub review timestamp requires a time zone') from exc
    return state, labels, observed_at


def _decision(readback, issue_url):
    item = readback.get('decision')
    if item is None:
        return None
    if type(item) is not dict or set(item) != {'url', 'author_association', 'has_explanation'}:
        raise InputError('invalid GitHub decision reference')
    url = item['url']
    if (type(url) is not str or len(url) > 2100
            or not re.fullmatch(re.escape(issue_url) + r'#issuecomment-[1-9][0-9]*', url, re.IGNORECASE)):
        raise InputError('GitHub decision link does not point to a comment on the recorded issue')
    role = item['author_association']
    if (type(role) is not str or not re.fullmatch('[A-Z_]{1,40}', role)
            or type(item['has_explanation']) is not bool):
        raise InputError('invalid GitHub decision association or explanation flag')
    return url if role in REVIEWER_ASSOCIATIONS and item['has_explanation'] else None


def review(state, draft_id, repository, *, expected_sha256, draft_revision=None, readback=None):
    """Prepare a scoped read or interpret selected metadata supplied by the harness."""
    receipt = reported_submission(state, draft_id, repository,
                                  expected_sha256=expected_sha256, draft_revision=draft_revision)
    issue_url = receipt['url']
    target = dict(repository=receipt['repository'], issue_url=issue_url,
                  issue_number=int(issue_url.rsplit('/', 1)[1]), action_sha256=receipt['action_sha256'])
    if readback is None:
        return dict(action='read_github_review_via_current_harness', **target,
                    review_labels=list(REVIEW_LABELS), read_only=True, network_started=False)
    state, labels, observed_at = _readback(readback, issue_url)
    decision = _decision(readback, issue_url)
    relevant = sorted(label.casefold() for label in labels if label.casefold() in REVIEW_LABELS)
    result = dict(**target, observed_at=observed_at, issue_state=state, observed_review_labels=relevant,
                  basis='github_metadata_supplied_by_current_harness', network_started=False)
    if not relevant:
        return dict(result, status='awaiting_queue_label')
    if len(relevant) != 1:
        return dict(result, status='conflicting_queue_labels')
    status, title = REVIEW_LABELS[relevant[0]]
    if (status in TERMINAL) != (state == 'closed'):
        return dict(result, status='inconsistent_issue_state')
    if status == 'declined' and decision is None:
        return dict(result, status='decline_explanation_unverified')
    return dict(result, status=status, status_title=title, decision_url=decision)
