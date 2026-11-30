"""Bounded traversal of the Telegram Desktop account JSON export.

Only the selected chat object becomes a retained snapshot. The source file is
hashed by the caller. Catalogue entries never expose exported names or text.
"""
import codecs
from dataclasses import dataclass
import re

from .inputs import InputError, json_decoder

EXPORT_PROFILE = 'telegram-desktop-account-json-v1'
SNAPSHOT_PROFILE = 'telegram-desktop-account-chat-json-v1'
MAX_EXPORT_BYTES = 64 * 1024**2
MAX_CHATS = 20_000
SECTIONS = ('chats', 'left_chats')
CHAT_TYPES = frozenset(('saved_messages', 'replies', 'verification_codes', 'personal_chat',
                       'bot_chat', 'private_group', 'private_supergroup', 'public_supergroup',
                       'private_channel', 'public_channel'))
SELECTOR = re.compile(r'(chats|left_chats):([1-9][0-9]{0,4})')
SHA256 = re.compile(r'[a-f0-9]{64}')
SPACE = re.compile(r'[ \t\r\n]*')


@dataclass(frozen=True)
class ChatSpan:
    section: str
    ordinal: int
    title: str
    kind: str
    count: int
    start: int
    end: int


class _Cursor:
    def __init__(self, text):
        self.text = text
        self.position = 0
        self.decoder = json_decoder(reject_duplicates=True)

    def start(self):
        self.position = SPACE.match(self.text, self.position).end()
        return self.position

    def consume(self, symbol):
        if not self.text.startswith(symbol, self.start()):
            return False
        self.position += 1
        return True

    def require(self, symbol):
        if not self.consume(symbol):
            raise InputError('Invalid Telegram account export structure')

    def value(self):
        try:
            value, self.position = self.decoder.raw_decode(self.text, self.start())
        except (ValueError, RecursionError) as error:
            raise InputError('Invalid Telegram account export JSON') from error
        return value

    def items(self, opening, closing):
        self.require(opening)
        if self.consume(closing):
            return
        while True:
            yield
            if self.consume(closing):
                return
            self.require(',')

    def fields(self):
        seen = set()
        for _ in self.items('{', '}'):
            key = self.value()
            if type(key) is not str or key in seen:
                raise InputError('Invalid or repeated property in Telegram account export')
            seen.add(key)
            self.require(':')
            yield key


def parse_selector(value):
    match = SELECTOR.fullmatch(value) if isinstance(value, str) else None
    if match is None or int(match[2]) > MAX_CHATS:
        raise InputError('Choose a Telegram chat selector such as chats:1 or left_chats:1')
    return match[1], int(match[2])


def _decode(raw):
    try:
        return raw.decode('utf-8-sig')
    except UnicodeError as error:
        raise InputError('Select a UTF-8 Telegram Desktop account JSON export') from error


def _chat(cursor, section, ordinal):
    start = cursor.start()
    fields = {}
    count = None
    for key in cursor.fields():
        if key == 'messages':
            count = 0
            for _ in cursor.items('[', ']'):
                cursor.value()
                count += 1
        else:
            value = cursor.value()
            if key in ('id', 'name', 'type'):
                fields[key] = value
    if (type(fields.get('id')) is not int or type(fields.get('type')) is not str
            or fields.get('name') is not None and type(fields['name']) is not str or count is None):
        raise InputError('Telegram account chat entry needs an ID, type and messages array')
    kind = fields['type'] if fields['type'] in CHAT_TYPES else 'unknown'
    return ChatSpan(section, ordinal, fields.get('name') or '', kind, count, start, cursor.position)


def _spans(text):
    cursor = _Cursor(text)
    has_sections = False
    total = 0
    for key in cursor.fields():
        if key == 'messages':
            raise InputError('Select an account export for chat selection or open the single-chat export directly')
        if key not in SECTIONS:
            cursor.value()
            continue
        has_sections = True
        has_list = False
        for name in cursor.fields():
            if name != 'list':
                cursor.value()
                continue
            has_list = True
            for ordinal, _ in enumerate(cursor.items('[', ']'), 1):
                if total >= MAX_CHATS:
                    raise InputError('Telegram account export exceeds the chat limit')
                total += 1
                yield _chat(cursor, key, ordinal)
        if not has_list:
            raise InputError('Telegram account export section needs a list of chats')
    if not has_sections or cursor.start() != len(text):
        raise InputError('Select a complete Telegram Desktop account JSON export with a chats or left_chats section')


def list_chats(raw, *, query, offset, limit):
    matched = 0
    items = []
    total = 0
    for chat in _spans(_decode(raw)):
        total += 1
        if query and query not in chat.title.casefold() and query not in chat.kind:
            continue
        if offset <= matched < offset + limit:
            items.append(dict(selector=f'{chat.section}:{chat.ordinal}', chat_type=chat.kind, messages=chat.count))
        matched += 1
    return dict(chats=items, chat_count=total, matched_count=matched,
                next_offset=offset + limit if offset + limit < matched else None)


def extract_chat(raw, selector, digest, max_bytes):
    section, ordinal = parse_selector(selector)
    text = _decode(raw)
    selected = None
    for span in _spans(text):
        if (span.section, span.ordinal) == (section, ordinal):
            selected = span
    if selected is None:
        raise InputError('The selected Telegram chat is absent from the account export')
    if selected.end - selected.start > max_bytes:
        raise InputError('The selected Telegram chat exceeds the snapshot byte limit')
    content = text[selected.start:selected.end].encode('utf-8')
    if len(content) > max_bytes:
        raise InputError('The selected Telegram chat exceeds the snapshot byte limit')
    block = 1024**2
    byte_start = len(codecs.BOM_UTF8) if raw.startswith(codecs.BOM_UTF8) else 0
    for offset in range(0, selected.start, block):
        byte_start += len(text[offset:min(offset + block, selected.start)].encode('utf-8'))
    byte_end = byte_start + len(content)
    if raw[byte_start:byte_end] != content:
        raise InputError('The selected Telegram chat does not match its export byte range')
    source = dict(profile=EXPORT_PROFILE, selector=selector, json_pointer=f'/{section}/list/{ordinal - 1}',
                  sha256=digest, bytes=len(raw), byte_start=byte_start, byte_end=byte_end)
    return content, source


def verify_source(source, snapshot_bytes):
    if (type(source) is not dict or set(source) != {'profile', 'selector', 'json_pointer', 'sha256',
                                                      'bytes', 'byte_start', 'byte_end'}
            or source['profile'] != EXPORT_PROFILE or not isinstance(source['sha256'], str)
            or not SHA256.fullmatch(source['sha256'])
            or any(type(source[key]) is not int for key in ('bytes', 'byte_start', 'byte_end'))
            or not 0 <= source['byte_start'] < source['byte_end'] <= source['bytes'] <= MAX_EXPORT_BYTES
            or source['byte_end'] - source['byte_start'] != snapshot_bytes):
        raise InputError('Invalid Telegram account export provenance')
    section, ordinal = parse_selector(source['selector'])
    if source['json_pointer'] != f'/{section}/list/{ordinal - 1}':
        raise InputError('Telegram account selector differs from its saved JSON position')
