"""Read explicitly selected Telegram Desktop chat pages as inert UTF-8 data."""

from dataclasses import dataclass, field
from datetime import datetime
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
import re

from . import operation_state as fs
from .input_files import read
from .inputs import InputError
from .profile_files import credential_address


PROFILE = 'telegram-desktop-chat-html-v1'
MAX_PAGES = 32
MAX_NATIVE_ID = 2**31 - 1
_PAGE = re.compile(r'messages([1-9][0-9]{0,5})?\.html')
_NATIVE = re.compile(r'message([1-9][0-9]{0,9})')
_LOCATOR = re.compile(r'(messages[0-9]{0,6}\.html)?#go_to_message([1-9][0-9]{0,9})')
_TIMESTAMP = re.compile(
    r'([0-9]{2})\.([0-9]{2})\.([0-9]{4}) ([0-9]{2}):([0-9]{2}):([0-9]{2})'
    r'(?: UTC(?:[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])?)?'
)
_VOID = frozenset('area base br col embed hr img input link meta param source track wbr'.split())
_INERT = frozenset('embed iframe math noscript object script style svg template'.split())
_MISSING_MEDIA = frozenset((
    'Unavailable, please try again later.',
    'Exceeds maximum size, change data exporting settings to download.',
    'Not included, change data exporting settings to download.',
))


def page_number(name):
    match = _PAGE.fullmatch(name) if isinstance(name, str) else None
    if match is None or match[1] == '1':
        return None
    return int(match[1] or '1')


def selection_sha256(pages):
    return fs.digest(dict(profile=PROFILE, pages=pages))


def read_selection(path, additional, maximum):
    if len(additional) >= MAX_PAGES:
        raise InputError('Select up to 32 Telegram HTML pages from one chat directory')
    paths = [Path(item).absolute() for item in (path, *additional)]
    folder = paths[0].parent
    numbers = {}
    for item in paths:
        number = page_number(item.name)
        if (number is None or item.parent != folder or '..' in item.parts
                or credential_address(str(item)) or number in numbers):
            raise InputError('Select distinct, standard Telegram HTML page names from one chat directory')
        numbers[number] = item

    chunks, pages = [], []
    remaining = maximum
    for _, item in sorted(numbers.items()):
        raw, identity = read(item, remaining, keep=True)
        remaining -= len(raw)
        chunks.append(raw)
        pages.append(dict(name=item.name, **identity))
    return folder, b''.join(chunks), pages


def verify_selection(raw, pages):
    if not isinstance(pages, list) or not 1 <= len(pages) <= MAX_PAGES:
        raise InputError('Invalid Telegram HTML page inventory')
    offset, previous = 0, 0
    for page in pages:
        if type(page) is not dict or page.keys() != {'name', 'bytes', 'sha256'}:
            raise InputError('Invalid Telegram HTML page inventory')
        number, size = page_number(page['name']), page['bytes']
        if number is None or number <= previous or type(size) is not int or not 0 < size <= len(raw) - offset:
            raise InputError('Invalid Telegram HTML page order or byte count')
        if sha256(memoryview(raw)[offset:offset+size]).hexdigest() != page['sha256']:
            raise InputError('Telegram HTML page hash mismatch')
        offset += size
        previous = number
    if offset != len(raw):
        raise InputError('Telegram HTML page inventory does not cover the snapshot')


@dataclass(frozen=True, slots=True)
class Record:
    page: str
    position: int
    byte_start: int
    byte_end: int
    native_id: int | None
    kind: str
    text: str
    reported_at: str | None
    local_time: str | None
    sender_group: int | None
    reply: tuple[str, int] | None
    reply_scope: str
    attachment: str


@dataclass(slots=True)
class _Frame:
    tag: str
    role: str
    capture: list[str] | None


@dataclass(slots=True)
class _Pending:
    byte_start: int
    native_id: int | None
    kind: str
    joined: bool
    date: str = ''
    fields: dict[str, list[str]] = field(default_factory=dict)
    reply_href: str | None = None
    reply_links: int = 0
    media: bool = False
    missing_media: bool = False


def _time(value):
    match = _TIMESTAMP.fullmatch(value)
    if match is None:
        return None, None
    day, month, year, hour, minute, second = map(int, match.groups())
    try:
        return value, datetime(year, month, day, hour, minute, second).isoformat()
    except ValueError:
        return None, None


def _reply(pending, filename):
    if 'reply' not in pending.fields:
        return None, 'none'
    if pending.reply_links == 0:
        label = ' '.join(''.join(pending.fields['reply']).split())
        return None, 'outside_selected_chat' if label == 'In reply to a message in another chat' else 'unresolved_chat'
    if pending.reply_links != 1 or pending.reply_href is None:
        return None, 'invalid'
    match = _LOCATOR.fullmatch(pending.reply_href)
    if match is None:
        return None, 'unresolved_chat'
    page = match[1] or filename
    message_id = int(match[2])
    if page_number(page) is None or message_id > MAX_NATIVE_ID or (page, message_id) == (filename, pending.native_id):
        return None, 'invalid'
    return (page, message_id), 'selected_chat'


class _PageParser(HTMLParser):
    def __init__(self, filename, raw, budget):
        super().__init__(convert_charrefs=True)
        self.filename = filename
        self.budget = budget
        self.source = raw.decode('utf-8-sig')
        self.byte_cursor = 3 if raw.startswith(b'\xef\xbb\xbf') else 0
        self.line = 1
        self.line_start = self.char_cursor = 0
        self.stack = []
        self.title = None
        self.history = False
        self.pending = None
        self.rows = []
        self.sender_group = None
        self.pagination = set()
        self.unresolved_pagination = 0
        self.separators = 0
        self.elements = 0

    def _coordinate(self, *, end=False):
        line, column = self.getpos()
        while self.line < line:
            self.line_start = self.source.index('\n', self.line_start) + 1
            self.line += 1
        index = self.line_start + column
        if end:
            index = self.source.index('>', index) + 1
        self.byte_cursor += len(self.source[self.char_cursor:index].encode('utf-8'))
        self.char_cursor = index
        return self.byte_cursor

    def _record(self, attrs, classes):
        identifier = attrs.get('id') or ''
        match = _NATIVE.fullmatch(identifier)
        native_id = int(match[1]) if match else None
        if native_id is not None and native_id > MAX_NATIVE_ID:
            native_id = None
        if 'service' in classes:
            kind = 'separator' if re.fullmatch(r'message-[1-9][0-9]{0,9}', identifier) else 'service'
        else:
            kind = 'message' if 'default' in classes else 'unsupported'
        if kind != 'separator' and len(self.rows) >= self.budget:
            raise InputError('Telegram export exceeds the message limit')
        self.pending = _Pending(self._coordinate(), native_id, kind, 'joined' in classes)

    def _pagination(self, attrs):
        number = page_number(attrs.get('href'))
        if number is not None and abs(number - page_number(self.filename)) == 1:
            self.pagination.add(number)
        else:
            self.unresolved_pagination += 1

    def _role(self, tag, classes, parent):
        if tag in _INERT or parent == 'inert':
            return 'inert'
        if tag == 'html' and not self.stack:
            return 'document'
        if tag == 'body' and parent == 'document':
            return 'document_body'
        if tag == 'a':
            if parent == 'history' and {'pagination', 'block_link'} <= classes:
                return 'pagination'
            if parent == 'header' and 'content' in classes:
                return 'header_content'
        if tag != 'div':
            return ''
        if parent == 'document_body' and 'page_wrap' in classes:
            return 'wrap'
        if parent == 'wrap' and 'page_header' in classes:
            return 'header'
        if parent == 'header' and 'content' in classes:
            return 'header_content'
        if parent == 'header_content' and {'text', 'bold'} <= classes:
            return 'title'
        if parent == 'wrap' and {'page_body', 'chat_page'} <= classes:
            return 'chat'
        if parent == 'chat' and 'history' in classes:
            return 'history'
        if parent == 'history' and 'message' in classes:
            return 'record'
        if parent == 'record' and 'body' in classes:
            return 'body'
        if parent == 'body' and {'forwarded', 'body'} <= classes:
            return 'forwarded'
        if parent == 'body' and self.pending.kind == 'message':
            if {'date', 'details'} <= classes:
                return 'date'
            if 'from_name' in classes:
                return 'author'
        if parent in ('body', 'forwarded') and self.pending.kind == 'message':
            if {'reply_to', 'details'} <= classes:
                return 'reply'
            if 'text' in classes:
                return 'rich' if 'rich_message' in classes else 'text'
            if 'media_wrap' in classes:
                return 'media'
        if 'description' in classes and any(frame.role == 'media' for frame in self.stack):
            return 'description'
        return ''

    def handle_starttag(self, tag, attributes):
        self.elements += 1
        if len(self.stack) >= 64 or self.elements > 200_000:
            raise InputError('Telegram HTML exceeds supported structure limits')
        attrs = dict(attributes)
        if len(attrs) != len(attributes):
            raise InputError('Ambiguous attribute in Telegram HTML')
        classes = frozenset((attrs.get('class') or '').split())
        parent = self.stack[-1] if self.stack else _Frame('', '', None)
        role = self._role(tag, classes, parent.role)
        capture = parent.capture

        if role == 'history':
            if self.history:
                raise InputError('Select exactly one Telegram history per HTML page')
            self.history = True
        elif role == 'title':
            if self.title is not None:
                raise InputError('Ambiguous Telegram chat title')
            self.title = capture = []
        elif role == 'pagination':
            self._pagination(attrs)
        elif role == 'record':
            self._record(attrs, classes)
        elif role in ('date', 'author', 'text', 'rich', 'reply'):
            key = 'text' if role == 'rich' else role
            pending = self.pending
            if key in pending.fields:
                raise InputError('Ambiguous message fields in Telegram HTML')
            pending.fields[key] = capture = []
            if role == 'date':
                pending.date = attrs.get('title') or ''
                capture = None
            elif role == 'rich':
                pending.kind = 'unsupported'
                role, capture = 'inert', None
        elif role == 'media':
            self.pending.media = True
        elif role == 'description':
            capture = []
        elif role == 'inert':
            capture = None

        if capture is not None and tag == 'br':
            capture.append('\n')
        if tag == 'a' and self.pending is not None and capture is not None and capture is self.pending.fields.get('reply'):
            self.pending.reply_links += 1
            self.pending.reply_href = attrs.get('href')
        if tag not in _VOID:
            self.stack.append(_Frame(tag, role, capture))

    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag not in _VOID:
            if self.stack[-1].role not in ('', 'inert'):
                raise InputError('Telegram HTML chat structure requires paired tags')
            self.handle_endtag(tag)

    def _end_record(self):
        pending = self.pending
        self.pending = None
        if pending.kind == 'separator':
            self.separators += 1
            self.sender_group = None
            return
        if pending.kind == 'service':
            self.sender_group = None
        else:
            author = ''.join(pending.fields.get('author', ())).strip()
            if author:
                self.sender_group = len(self.rows)
            elif not pending.joined:
                self.sender_group = None
        reported_at, local_time = _time(pending.date)
        reply, scope = _reply(pending, self.filename)
        attachment = 'reported_missing' if pending.missing_media else 'excluded' if pending.media else 'none_reported'
        text = ''.join(pending.fields.get('text', ())).strip()
        self.rows.append(Record(self.filename, len(self.rows), pending.byte_start, self._coordinate(end=True),
                                pending.native_id, pending.kind, text, reported_at, local_time, self.sender_group,
                                reply, scope, attachment))

    def handle_endtag(self, tag):
        if not self.stack or self.stack[-1].tag != tag:
            raise InputError('Telegram HTML contains unbalanced or incomplete markup')
        frame = self.stack.pop()
        if frame.role == 'record':
            self._end_record()
        elif frame.role == 'description':
            description = ' '.join(''.join(frame.capture).split())
            self.pending.missing_media |= description in _MISSING_MEDIA

    def handle_data(self, data):
        if self.stack and self.stack[-1].capture is not None:
            self.stack[-1].capture.append(data)

    def parse(self):
        self.feed(self.source)
        self.close()
        if self.stack or not self.history or self.title is None:
            raise InputError('Select a complete Telegram Desktop HTML chat page')
        return ''.join(self.title).strip()


def parse(raw, pages, maximum_messages):
    rows, selected, advertised = [], set(), set()
    offset = unresolved = separators = 0
    title = None
    for page in pages:
        filename, size = page['name'], page['bytes']
        try:
            parser = _PageParser(filename, raw[offset:offset+size], maximum_messages - len(rows))
            page_title = parser.parse()
        except (UnicodeError, RecursionError) as error:
            raise InputError('Select supported UTF-8 Telegram Desktop HTML pages') from error
        if title is not None and title != page_title:
            raise InputError('Selected Telegram HTML pages have different chat titles')
        title = page_title
        offset += size
        rows.extend(parser.rows)
        selected.add(page_number(filename))
        advertised.update(parser.pagination)
        unresolved += parser.unresolved_pagination
        separators += parser.separators

    last = max(selected | advertised | {page_number(row.reply[0]) for row in rows if row.reply})
    previous, gaps = 0, []
    for number in (*sorted(selected), last + 1):
        if number > previous + 1:
            gaps.append(dict(first=previous + 1, last=number - 1))
        previous = number
    times = [row.local_time for row in rows if row.local_time is not None]
    coverage = dict(selected_page_count=len(selected), unselected_page_ranges=gaps,
                    unresolved_pagination_links=unresolved, service_separators_omitted=separators,
                    clock_basis='exporter_wall_time_and_reported_standard_offset',
                    observed_period_local=dict(first=min(times), last=max(times)) if times else None,
                    dated_messages=len(times), chat_identity_basis='selected_directory_and_matching_export_title')
    return rows, coverage
