"""Bounded SQL shape and diagnostic projections for data returned by database tools."""

import json
import re


PROFILE = 'sql-shape-v2'
PROFILES = {'postgresql': 'sql-shape-v1', 'sqlserver': PROFILE}
TEXT_FIELDS = {'query', 'query_text', 'batch_text', 'query_sql_text', 'sql_text', 'statement', 'query_plan'}
_FIRST = set('ALTER BEGIN CALL COMMIT CREATE DECLARE DELETE DROP EXEC EXECUTE EXPLAIN INSERT MERGE ROLLBACK SELECT SET SHOW TRUNCATE UPDATE VACUUM WITH'.split())
_KEYWORDS = _FIRST | set('ALL AND AS ASC BETWEEN BY CASE CROSS DEFAULT DESC DISTINCT ELSE END EXISTS FALSE FETCH FOR FROM FULL GROUP HAVING IN INNER INTO IS JOIN LATERAL LEFT LIKE LIMIT NOT NULL OFFSET ON OR ORDER OUTER OVER PARTITION RETURNING RIGHT ROWS THEN TOP TRUE UNION USING VALUES WHEN WHERE'.split())
_CREDENTIAL = set('AUTHORIZATION CREDENTIAL IDENTIFIED LOGIN PASSWORD PWD SECRET TOKEN'.split())
_WORD = re.compile(r'[^\W\d][\w$]*', re.UNICODE)
_DOLLAR = re.compile(r'\$(?:[^\W\d]\w*)?\$', re.UNICODE)
_NUMBER = re.compile(r'0[xX][0-9A-Fa-f]+|(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?')
_PARAMETER = re.compile(r'\$\d+')
_PUNCTUATION = set('()[],.;:+-*/%=<>!&|^~?@#')


def _quoted(text, start, end, *, escapes=False, ambiguous=False):
    index = start + 1
    while index < len(text):
        char = text[index]
        if char == '\\' and ambiguous:
            return None
        if char == '\\' and escapes:
            index += 2
        elif char == end:
            if index + 1 == len(text) or text[index + 1] != end:
                return index + 1
            index += 2
        else:
            index += 1
    return len(text)


def _comment(text, index):
    depth = 1
    index += 2
    while depth and index < len(text):
        if text.startswith('/*', index):
            depth += 1
            index += 2
        elif text.startswith('*/', index):
            depth -= 1
            index += 2
        else:
            index += 1
    return index


def shape(text, dialect):
    """Keep SQL structure and ordinal placeholders without copying arbitrary tokens."""
    if type(text) is not str or len(text) > 4096 or '\0' in text:
        return None
    postgres = dialect == 'postgresql'
    tokens = []
    identifiers = {}
    index = 0
    while index < len(text):
        char = text[index]
        if char.isspace():
            index += 1
            continue
        if text.startswith('--', index):
            newline = text.find('\n', index)
            index = len(text) if newline < 0 else newline + 1
            continue
        if text.startswith('/*', index):
            index = _comment(text, index)
            continue
        if not tokens:
            word = _WORD.match(text, index)
            if word is None or word[0].upper() not in _FIRST:
                return None
        prefix = text[index:index + 2].lower()
        if prefix in ("n'", "b'", "x'") or (postgres and prefix == "e'"):
            end = _quoted(text, index + 1, "'", escapes=prefix == "e'",
                          ambiguous=postgres and prefix != "e'")
            if end is None:
                return None
            index = end
            tokens.append('?')
            continue
        if char == "'" or char == '"' or not postgres and char == '[':
            end = _quoted(text, index, ']' if char == '[' else char,
                          ambiguous=postgres and char == "'")
            if end is None:
                return None
            tokens.append('?')
            index = end
            continue
        if postgres and char == '$':
            dollar = _DOLLAR.match(text, index)
            if dollar:
                closing = text.find(dollar[0], dollar.end())
                index = len(text) if closing < 0 else closing + len(dollar[0])
                tokens.append('?')
                continue
            parameter = _PARAMETER.match(text, index)
            if parameter:
                index = parameter.end()
                tokens.append('?')
                continue
        numeral = _NUMBER.match(text, index)
        if numeral:
            tokens.append('?')
            index = numeral.end()
            continue
        word = _WORD.match(text, index)
        if word:
            value = word[0].upper()
            if value in _CREDENTIAL:
                return None
            tokens.append(value if value in _KEYWORDS else identifiers.setdefault(value, 'id' + str(len(identifiers) + 1)))
            index = word.end()
            continue
        if char not in _PUNCTUATION:
            return None
        tokens.append(char)
        index += 1
    return ' '.join(tokens) if tokens else None


def rows(items, dialect):
    return [{key: shape(value, dialect) if key in TEXT_FIELDS else value
             for key, value in item.items()} for item in items]


def safe_result(value, kind):
    if kind not in PROFILES or value.get('query_text_projection') == PROFILES[kind]:
        return value
    selected = value.get('rows')
    return dict(value, rows=rows(selected, kind) if selected is not None else None,
                query_text_projection=PROFILES[kind], legacy_sql_evidence_requires_review=True)


def reason(stderr):
    low = stderr.lower()
    if b'authentication failed' in low or b'login failed' in low:
        return 'authentication_refused'
    if b'permission denied' in low or b'permission was denied' in low:
        return 'permission_denied'
    if ((b'x509: certificate is valid for ' in low and b', not ' in low)
            or b'certificate verify failed:subject name does not match host name' in low):
        return 'tls_certificate_name_mismatch'
    if b'pg_stat_statements' in low and (b'does not exist' in low or b'must be loaded' in low):
        return 'statements_unavailable'
    if any(message in low for message in (b'connection refused', b'could not connect',
                                          b'connection timed out', b'target machine actively refused it')):
        return 'connection_unavailable'
    return 'connection_permission_or_capability_error'


def diagnostic(stdout, stderr, status):
    """Preserve a bounded receipt for incomplete or untyped driver output."""
    return json.dumps(dict(status=status, stdout_bytes=len(stdout), stderr_bytes=len(stderr)),
                      ensure_ascii=True, allow_nan=False).encode('ascii')
