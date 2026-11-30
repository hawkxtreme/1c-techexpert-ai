"""Bounded local search of explicitly selected Telegram Desktop exports."""

import base64
import binascii
import hashlib
import re
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import investigations, operation_state as fs, telegram_account, telegram_html
from .input_files import read
from .inputs import InputError, json_value
from .investigation_retention import writer
from .profile_files import credential_address

PROFILE = 'telegram-desktop-single-chat-json-v1'
SOURCE_KIND = 'telegram_chat'
SNAPSHOT_DIRECTORY = 'snapshots-v2'
ACCOUNT_SNAPSHOT_DIRECTORY = 'snapshots-v3'
HTML_SNAPSHOT_DIRECTORY = 'snapshots-v4'
SNAPSHOT_DIRECTORIES = {2: SNAPSHOT_DIRECTORY, 3: ACCOUNT_SNAPSHOT_DIRECTORY, 4: HTML_SNAPSHOT_DIRECTORY}
MAX_BYTES = 8 * 1024**2
MAX_MESSAGES = 20_000
MAX_RECEIPT_BYTES = 12 * 1024**2
MAX_REVIEW_MESSAGES = 4
MAX_REVIEW_INPUT = 8192
SHA256 = re.compile('[a-f0-9]{64}')
PEER_ID = re.compile(r'(?:user|chat|channel)[1-9][0-9]{0,19}')
ATTACHMENT_FIELDS = ('file', 'photo', 'thumbnail')
ATTACHMENT_GAPS = ('(File not included.', '(File unavailable,', '(File exceeds maximum size.')
EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


@dataclass(frozen=True)
class Message:
    id: int
    position: int
    kind: str
    utc: str | None
    text: str
    sender_id: str | None
    reply_id: int | None
    reply_scope: str
    attachment: str
    html: telegram_html.Record | None = None


def _message_text(value):
    if isinstance(value, str):
        return value
    if not isinstance(value, list):
        raise InputError('Unsupported Telegram message text')
    parts = []
    for item in value:
        if isinstance(item, str):
            parts.append(item)
        elif isinstance(item, dict) and isinstance(item.get('text'), str):
            parts.append(item['text'])
        else:
            raise InputError('Unsupported Telegram formatted text part')
    return ''.join(parts)


def _utc(value):
    if isinstance(value, str) and re.fullmatch('[0-9]{1,12}', value) and int(value) <= 253402300799:
        return (EPOCH + timedelta(seconds=int(value))).isoformat()
    return None


def _peer(chat):
    kind = chat['type']
    if kind in ('personal_chat', 'bot_chat', 'saved_messages'):
        return f"user{chat['id']}"
    if kind == 'private_group':
        return f"chat{chat['id']}"
    if kind in ('private_supergroup', 'public_supergroup', 'private_channel', 'public_channel'):
        return f"channel{chat['id']}"
    return None


def _reply_locator(row, peer):
    if 'reply_to_message_id' not in row:
        return None, 'none'
    message_id = row['reply_to_message_id']
    if type(message_id) is not int or message_id <= 0 or message_id == row['id']:
        return None, 'invalid'
    if 'reply_to_peer_id' not in row:
        return message_id, 'selected_chat'
    target = row['reply_to_peer_id']
    if not isinstance(target, str) or not PEER_ID.fullmatch(target) or peer is None:
        return None, 'unresolved_chat'
    return (message_id, 'selected_chat') if target == peer else (None, 'outside_selected_chat')


def _attachment(row):
    paths = [row[key] for key in ATTACHMENT_FIELDS if isinstance(row.get(key), str) and row[key]]
    if any(marker in path for path in paths for marker in ATTACHMENT_GAPS):
        return 'reported_missing'
    return 'excluded' if paths else 'none_reported'


def _messages(raw):
    try:
        data = json_value(raw.decode('utf-8-sig'), reject_duplicates=True)
    except (ValueError, RecursionError) as error:
        raise InputError('Select a valid UTF-8 Telegram Desktop JSON export of one chat') from error
    if (not isinstance(data, dict) or type(data.get('id')) is not int
            or not isinstance(data.get('type'), str) or not isinstance(data.get('messages'), list)
            or 'chats' in data):
        raise InputError('Select a single-chat JSON export or choose a chat from the account catalogue')
    if len(data['messages']) > MAX_MESSAGES:
        raise InputError('Telegram export exceeds the message limit')
    messages = {}
    peer = _peer(data)
    for position, row in enumerate(data['messages']):
        if not isinstance(row, dict) or type(row.get('id')) is not int or row['id'] <= 0 or row['id'] in messages:
            raise InputError('Telegram message identities must be unique positive integers')
        kind = row.get('type')
        if kind not in ('message', 'service', 'unsupported'):
            raise InputError('Unsupported Telegram message type')
        text = _message_text(row.get('text', '')) if kind == 'message' else ''
        text = text if text.strip() else ''
        utc = _utc(row.get('date_unixtime'))
        if text and utc is None:
            raise InputError('Telegram text messages need a valid date_unixtime')
        sender = row.get('from_id')
        if not isinstance(sender, str) or not PEER_ID.fullmatch(sender):
            sender = None
        reply_id, reply_scope = _reply_locator(row, peer)
        messages[row['id']] = Message(row['id'], position, kind, utc, text, sender, reply_id, reply_scope,
                                      _attachment(row))
    return messages


def _html_messages(raw, pages):
    records, coverage = telegram_html.parse(raw, pages, MAX_MESSAGES)
    observed_pages = {page['name'] for page in pages}
    locations = {}
    for record in records:
        if record.native_id is not None:
            if record.native_id in locations:
                raise InputError('Duplicate native message ID in the selected Telegram HTML pages')
            locations[record.native_id] = record.page

    messages = {}
    for ordinal, record in enumerate(records):
        selector = record.native_id if record.native_id is not None else telegram_html.MAX_NATIVE_ID + 1 + ordinal
        reply_id, scope = None, record.reply_scope
        if record.reply:
            page, native_id = record.reply
            if page not in observed_pages:
                scope = 'missing_page'
            elif locations.get(native_id) != page:
                scope = 'missing_from_snapshot'
            else:
                reply_id = native_id
        messages[selector] = Message(selector, record.position, record.kind, None, record.text,
                                     None, reply_id, scope, record.attachment, record)
    return messages, coverage


def _read_export(path, maximum):
    path = Path(path).absolute()
    if credential_address(str(path)) or path.suffix.lower() != '.json':
        raise InputError('Select a Telegram Desktop .json export or standard messages*.html chat pages')
    raw, identity = read(path, maximum, keep=True)
    return path, raw, identity


def _read_selected(path, chat, expected_sha256=None):
    maximum = MAX_BYTES
    if chat is not None:
        telegram_account.parse_selector(chat)
        maximum = telegram_account.MAX_EXPORT_BYTES
    path, raw, identity = _read_export(path, maximum)
    if expected_sha256 is not None and identity['sha256'] != expected_sha256:
        raise InputError('Telegram export changed since inspection')
    if chat is None:
        return path, raw, None
    content, source = telegram_account.extract_chat(raw, chat, identity['sha256'], MAX_BYTES)
    return path, content, source


def _selection(path, chat, additional_pages, expected_sha256=None):
    if Path(path).suffix.lower() == '.html':
        if chat is not None:
            raise InputError('Choose one Telegram HTML chat directory with explicit page files')
        origin, raw, pages = telegram_html.read_selection(path, additional_pages, MAX_BYTES)
        if expected_sha256 is not None and telegram_html.selection_sha256(pages) != expected_sha256:
            raise InputError('Telegram HTML page selection changed since inspection')
        return origin, raw, None, pages
    if additional_pages:
        raise InputError('The --page option is supported for Telegram HTML chat pages')
    origin, raw, source = _read_selected(path, chat, expected_sha256)
    return origin, raw, source, None


def catalogue(path, *, query=None, offset=0, limit=20):
    _page(offset, limit)
    if query is not None and (not isinstance(query, str) or not 1 <= len(query) <= 160 or not query.strip()):
        raise InputError('Provide up to 160 characters for the Telegram chat filter')
    _, raw, identity = _read_export(path, telegram_account.MAX_EXPORT_BYTES)
    listing = telegram_account.list_chats(raw, query=(query or '').strip().casefold(), offset=offset, limit=limit)
    return dict(status='listed', profile=telegram_account.EXPORT_PROFILE, saved=False,
                contents_disclosed=False, **identity, **listing)


def _position(message):
    prefix = '' if message.html is None else f'/pages/{message.html.page}'
    return f'{prefix}/messages/{message.position}'


def _reply(message, messages):
    if message.reply_scope != 'selected_chat':
        result = dict(status=message.reply_scope)
        if message.html is not None and message.html.reply is not None:
            result['page'], result['native_message_id'] = message.html.reply
        return result
    parent = messages.get(message.reply_id)
    if parent is None:
        return dict(status='missing_from_snapshot', message_id=message.reply_id)
    result = dict(status='found', message_id=parent.id, position=_position(parent))
    if parent.html is not None:
        result.update(page=parent.html.page, native_message_id=parent.html.native_id)
    return result


def _reference(message, messages):
    result = dict(message_id=message.id, recorded_at_utc=message.utc, position=_position(message),
                  kind=message.kind, reply_to=_reply(message, messages), attachment=message.attachment,
                  text_available=bool(message.text))
    row = message.html
    if row is not None:
        result.update(page=row.page, byte_start=row.byte_start, byte_end=row.byte_end,
                      native_message_id=row.native_id,
                      identity_basis='native_message_id' if row.native_id is not None else 'snapshot_position',
                      recorded_at_local=row.local_time, reported_at=row.reported_at,
                      sender_basis='export_joined_group' if row.sender_group is not None else 'unknown')
    return result


def _summary(raw, source, pages):
    if pages is None:
        messages = _messages(raw)
        times = [message.utc for message in messages.values() if message.utc]
        scope = dict(profile=PROFILE) if source is None else dict(profile=telegram_account.SNAPSHOT_PROFILE, source_export=source)
        scope.update(sha256=hashlib.sha256(raw).hexdigest(), dated_messages=len(times),
                     observed_period_utc=dict(first=min(times), last=max(times)) if times else None)
    else:
        messages, coverage = _html_messages(raw, pages)
        scope = dict(profile=telegram_html.PROFILE, sha256=telegram_html.selection_sha256(pages),
                     source_pages=pages, observed_period_utc=None, **coverage)
    reply_counts = Counter(_reply(message, messages)['status'] for message in messages.values())
    attachments = Counter(message.attachment for message in messages.values())
    return dict(scope, bytes=len(raw), messages=len(messages),
                searchable_messages=sum(bool(message.text) for message in messages.values()),
                unsupported_messages=sum(m.kind == 'unsupported' for m in messages.values()),
                reply_status_counts=dict(sorted(reply_counts.items())),
                attachment_status_counts=dict(sorted(attachments.items())), history_complete=None,
                scope='local_hypotheses_only', contents_disclosed=False)


def inspect(path, *, chat=None, pages=()):
    _, raw, source, page_inventory = _selection(path, chat, pages)
    return dict(status='recognized', saved=False, **_summary(raw, source, page_inventory))


def _identity(metadata):
    keys = ('profile', 'sha256', 'investigation_id', 'revision')
    keys += ('origin',) if metadata['schema_version'] == 1 else ('schema_version',)
    if metadata['schema_version'] == 3:
        keys += ('source_export',)
    return fs.digest({key: metadata[key] for key in keys})


def _location(state, identifier, source_id, version):
    investigations.revision_folder(state, identifier, 1)
    if not isinstance(source_id, str) or not SHA256.fullmatch(source_id):
        raise InputError('Invalid Telegram hypothesis source ID')
    folder = Path(state) / 'hypothesis-sources' / identifier
    if version > 1:
        folder /= SNAPSHOT_DIRECTORIES[version]
    return fs.safe(folder / (source_id + '.json'))


def _load(state, identifier, revision, source_id):
    for schema_version in (4, 3, 2, 1):
        try:
            saved = fs.read(_location(state, identifier, source_id, schema_version), MAX_RECEIPT_BYTES)
            break
        except FileNotFoundError:
            if schema_version == 1:
                raise
    expected_profile = {3: telegram_account.SNAPSHOT_PROFILE, 4: telegram_html.PROFILE}.get(schema_version, PROFILE)
    try:
        metadata = saved['metadata']
        raw = base64.b64decode(saved['content'], validate=True)
        if (type(metadata['schema_version']) is not int or metadata['schema_version'] != schema_version
                or metadata['profile'] != expected_profile or metadata['investigation_id'] != identifier
                or metadata['revision'] != revision or _identity(metadata) != source_id
                or len(raw) != metadata['bytes'] or len(raw) > MAX_BYTES):
            raise InputError('Telegram snapshot identity or integrity mismatch')
        if schema_version == 4:
            pages = metadata['source_pages']
            telegram_html.verify_selection(raw, pages)
            content_sha256 = telegram_html.selection_sha256(pages)
        else:
            content_sha256 = hashlib.sha256(raw).hexdigest()
        if content_sha256 != metadata['sha256']:
            raise InputError('Telegram snapshot content hash mismatch')
        if schema_version == 3:
            telegram_account.verify_source(metadata['source_export'], len(raw))
    except (KeyError, TypeError, binascii.Error) as error:
        raise InputError('Invalid Telegram snapshot receipt') from error
    return raw, metadata


def import_export(state, identifier, revision, path, *, expected_sha256=None, chat=None, pages=()):
    if expected_sha256 is not None and (not isinstance(expected_sha256, str) or not SHA256.fullmatch(expected_sha256)):
        raise InputError('Provide the SHA-256 of the inspected Telegram export')
    if chat is not None and expected_sha256 is None:
        raise InputError('Provide the account export SHA-256 from the chat catalogue')
    if Path(path).suffix.lower() == '.html' and expected_sha256 is None:
        raise InputError('Provide the page selection SHA-256 from Telegram HTML inspection')
    state = fs.safe(state)
    origin, raw, source, page_inventory = _selection(path, chat, pages, expected_sha256)
    summary = _summary(raw, source, page_inventory)
    version = 2
    if source is not None:
        version = 3
    if page_inventory is not None:
        version = 4
    metadata = dict(schema_version=version, origin=str(origin), investigation_id=identifier, revision=revision,
                    captured_at=fs.stamp(), **summary)
    source_id = _identity(metadata)
    location = _location(state, identifier, source_id, version)
    with writer(state, identifier):
        case = investigations.read_for_display(state, identifier)
        if type(revision) is not int or case['revision'] != revision:
            raise InputError('Investigation revision changed before Telegram import')
        if version == 2 and not location.exists():
            legacy_id = _identity(dict(metadata, schema_version=1))
            legacy = _location(state, identifier, legacy_id, 1)
            if legacy.exists():
                source_id, location = legacy_id, legacy
        replayed = location.exists()
        if replayed:
            _load(state, identifier, revision, source_id)
        else:
            fs.private(location.parent)
            fs.write(location, dict(metadata=metadata, content=base64.b64encode(raw).decode('ascii')))
    return dict(status='saved', source_id=source_id, investigation_id=identifier, revision=revision,
                replayed=replayed, **summary)


def _page(offset, limit):
    if type(offset) is not int or type(limit) is not int or not 0 <= offset <= MAX_MESSAGES or not 1 <= limit <= 50:
        raise InputError('Telegram results require a valid offset and limit of 1 to 50')
    return offset + limit


def _snapshot_messages(raw, metadata):
    if metadata['schema_version'] == 4:
        messages, _ = _html_messages(raw, metadata['source_pages'])
        return messages
    return _messages(raw)


def _provenance(metadata, references=None):
    if metadata['schema_version'] == 3:
        return {'source_export': metadata['source_export']}
    if metadata['schema_version'] == 4:
        pages = metadata['source_pages']
        if references is not None:
            names = {reference['page'] for reference in references}
            names.update(reference['reply_to'].get('page') for reference in references)
            pages = [page for page in pages if page['name'] in names]
        return {'source_pages': pages}
    return {}


def search(state, identifier, revision, source_id, query, *, offset=0, limit=20):
    if not isinstance(query, str) or not 1 <= len(query) <= 160 or not query.strip():
        raise InputError('Provide up to 160 characters of local search terms')
    end = _page(offset, limit)
    investigations.read_for_display(state, identifier, revision=revision)
    raw, metadata = _load(state, identifier, revision, source_id)
    messages = _snapshot_messages(raw, metadata)
    terms = query.casefold().split()
    matches = []
    for message in messages.values():
        folded = message.text.casefold()
        if all(term in folded for term in terms):
            matches.append(message)
    return dict(status='searched', profile=metadata['profile'], source_id=source_id, investigation_id=identifier,
                revision=revision, snapshot_sha256=metadata['sha256'], matched_count=len(matches),
                messages=[_reference(message, messages) for message in matches[offset:end]],
                next_offset=end if end < len(matches) else None, scope='local_hypotheses_only',
                contents_disclosed=False, **_provenance(metadata))


def message_context(state, identifier, revision, source_id, message_id, *, offset=0, limit=20):
    if type(message_id) is not int or message_id <= 0:
        raise InputError('Select a positive Telegram message ID')
    end = _page(offset, limit)
    investigations.read_for_display(state, identifier, revision=revision)
    raw, metadata = _load(state, identifier, revision, source_id)
    messages = _snapshot_messages(raw, metadata)
    selected = messages.get(message_id)
    if selected is None:
        raise InputError('Telegram message is unavailable in the selected snapshot')
    replies = [entry for entry in messages.values() if entry.reply_scope == 'selected_chat' and entry.reply_id == message_id]
    parent = messages.get(selected.reply_id) if selected.reply_scope == 'selected_chat' else None
    return dict(status='found', profile=metadata['profile'], source_id=source_id, investigation_id=identifier, revision=revision,
                snapshot_sha256=metadata['sha256'], message=_reference(selected, messages),
                parent=_reference(parent, messages) if parent else None,
                replies=[_reference(entry, messages) for entry in replies[offset:end]], reply_count=len(replies),
                next_offset=end if end < len(replies) else None, scope='local_hypotheses_only',
                contents_disclosed=False, **_provenance(metadata))


def select_excerpt(state, identifier, revision, source_id, message_ids, aliases):
    if (not isinstance(message_ids, (list, tuple)) or not 1 <= len(message_ids) <= MAX_REVIEW_MESSAGES
            or any(type(number) is not int or number <= 0 for number in message_ids)
            or len(set(message_ids)) != len(message_ids)):
        raise InputError('Choose 1 to 4 distinct positive Telegram message IDs')
    raw, metadata = _load(state, identifier, revision, source_id)
    messages = _snapshot_messages(raw, metadata)
    parts, references = [], []
    for number in message_ids:
        message = messages.get(number)
        if message is None or not message.text:
            raise InputError('Choose messages containing available text in the selected snapshot')
        if message.html is None:
            alias = aliases('chat_sender', message.sender_id)
            recorded_at = message.utc
        else:
            group = message.html.sender_group
            alias = None if group is None else aliases('chat_html_sender',
                f"{metadata['sha256']}:{message.html.page}:{group}")
            recorded_at = message.html.reported_at
        references.append(dict(_reference(message, messages), sender_alias=alias))
        heading = f'[{message.id}]' + (f' {recorded_at}' if recorded_at else '') + (f' {alias}' if alias else '')
        parts.append(heading + '\n' + message.text.replace('\r\n', '\n').replace('\r', '\n'))
    text = '\n\n'.join(parts)
    try:
        size = len(text.encode('utf-8'))
    except UnicodeError as error:
        raise InputError('Choose Telegram messages with valid Unicode text') from error
    if size > MAX_REVIEW_INPUT:
        raise InputError('Select a smaller set of Telegram messages for review')
    return dict(kind=SOURCE_KIND, source_id=source_id, sha256=metadata['sha256'],
                source_revision=revision, messages=references, **_provenance(metadata, references)), text
