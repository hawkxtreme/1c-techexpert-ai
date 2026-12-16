"""Bounded offline keyword and event retrieval over the versioned cards."""
from functools import lru_cache
from http import HTTPStatus
from pathlib import Path
import re
import unicodedata

from .inputs import InputError


WORD = re.compile(r'[^\W_]+(?:[-_.:][^\W_]+)*')
IDENTIFIER_TOKEN = re.compile(r'[\w-]+(?:[.:]+[\w-]+)*')
TECHNICAL_NAME = re.compile(r'[A-Za-z][A-Za-z0-9]*(?:[.:_][A-Za-z0-9]+)*')
RUSSIAN = re.compile('[а-я]{5,}')
VOWEL = re.compile('[аеиоуыэюя]')
EVENT = re.compile(r'[A-Za-z][A-Za-z0-9_.:-]{0,63}')
SHA256 = re.compile('[a-f0-9]{64}')
NUMERIC_CODE = r'(?:[0-9]{2}-[0-9]{8}|[a-zа-я]{2,8}[0-9]{3,8}|[0-9]{3,8}|[0-9][a-z0-9]{4})'
CODE_TOKEN = re.compile(NUMERIC_CODE + r'\Z', re.IGNORECASE)
LABELED_CODE = re.compile(r'(?<!\w)(?:http|smtp|sqlstate|sql server|error(?: code)?|event(?: id)?|'
                          r'ошибка|ошибки|код(?: ошибки)?|событие|статус)\s*[:=#№-]?\s*('
                          + NUMERIC_CODE + r')(?![\w.:-])', re.IGNORECASE)
HTTP_SIGNS = {f'{status.value} {status.phrase}'.casefold(): str(status.value) for status in HTTPStatus}
MEASUREMENT = re.compile(r'(?<!\w)([0-9]{3,8})\s*(?:%|(?:ms|мс|секунд\w*|минут\w*|час\w*|'
                         r'строк\w*|файл\w*|документ\w*|запис\w*|процент\w*)\b)', re.IGNORECASE)
SOURCE_URL = re.compile(r'https?://[^\s)]+', re.IGNORECASE)
STOP = frozenset(('в во на с со и а но или для по из от к за под над у о об до это его ее их он она они '
                  'есть был было быть как что где когда то ли не нет ни мне нам уже вместо '
                  'между почему какой каком котором который чтобы если бы же меня мой наши ваш так вот '
                  'a an the in on at is was be and or for to of how what when where').split())
# A conservative noun/adjective reduction, restricted to the region after
# the first vowel. It is a search heuristic, with no claim of lemmatization.
ENDINGS = tuple(sorted(set(('иями иях иям ием ией ия ие ию ии ями ям ях ами ам ах ов ев ей '
                         'ого его ому ему ыми ими ая яя ое ее ые ый ий ой ых их ым им ом ем ую юю ою ею '
                         'а я ы и у ю е о й ь').split()), key=lambda value: (-len(value), value)))
# Keep longest suffix first, skipping suffixes with a different final letter.
_ENDINGS_BY_LAST = {last: tuple(e for e in ENDINGS if e[-1] == last)
                    for last in {e[-1] for e in ENDINGS}}
FIELDS = (('id', 10), ('title', 6), ('signs', 4), ('event_types', 4), ('body', 1), ('steps', 1), ('claims', 1),
          ('recorded_environment', 1), ('configuration_name', 1))
CORROBORATION_BONUS = 14
REVIEWED_BONUS = 3  # One exact body-term match at the field weights above.
MAX_TERMS = 30
MAX_EVENTS = 8
MAX_SIGNALS = 12
MAX_EXCERPT = 6000
_DEFAULT_EXCERPT = object()
BRIEF_SIGNALS = 2
DASHES = str.maketrans('‐‑–—', '----')


def schema(cap):
    from .knowledge import ENVIRONMENT, MAX_CARDS

    return dict(environment=cap.obj({key: cap.string(128) for key in ENVIRONMENT}),
                events=dict(type='array', items=cap.string(64, pattern=EVENT.pattern), maxItems=MAX_EVENTS),
                card_type=cap.string(128),
                offset=dict(type='integer', minimum=0, maximum=MAX_CARDS),
                brief=dict(type='boolean', description='Shortlist without paths, sources, links or excerpts. Open a selected ID with knowledge.card and the returned digest.'),
                excerpt_chars=dict(type='integer', minimum=0, maximum=MAX_EXCERPT),
                expected_knowledge_digest=cap.SHA256)


def _normalized(text):
    return unicodedata.normalize('NFKC', text).casefold().replace('ё', 'е')


def _tokens(text):
    normalized = _normalized(text).translate(DASHES)
    for match in WORD.finditer(normalized):
        token = match[0]
        if len(token) <= 128:
            yield '1с' if token == '1c' else token


def _words(text):
    return (token for token in _tokens(text) if token not in STOP)


def _key(word):
    if RUSSIAN.fullmatch(word) is not None:
        vowel = VOWEL.search(word)
        if vowel is not None:
            minimum = max(vowel.end(), 3)
            for ending in _ENDINGS_BY_LAST.get(word[-1], ()):
                if len(word) - len(ending) >= minimum and word.endswith(ending):
                    return word[:-len(ending)]
    return word


# These words still contribute to ranking once a concrete observation is found.
# On their own they describe a complaint, not a way to distinguish incidents.
NONSPECIFIC = frozenset(map(_key, (
    'пожалуйста подскажите помогите помощь здравствуйте добрый день понять почему нужно нужен '
    'требуется уточнить делать сделать можно плохо работает работают работало работать '
    'тормозит тормозить медленно долго зависает зависло зависла висит ошибка ошибки '
    'сбой сломалось проблема нет ничего все иногда сейчас сегодня вчера ситуация просто '
    'программа система база базы 1с сотрудник пользователь случай возник внезапно').split()))


def _reported_event_terms(query):
    """Literal mentions for retrieval, never evidence of an observed event."""
    words = tuple(_tokens(query))
    capital_call = 'CALL' in WORD.findall(query)
    for pos, word in enumerate(words):
        if pos and words[pos-1] in ('без', 'не', 'нет', 'кроме', 'исключая'):
            continue
        if words[pos+1:pos+2] == ('нет',):
            continue
        # Avoid treating the English verb "call" as a named log event.
        if word == 'call' and not capital_call:
            continue
        yield word


def _clue_spans(alternatives, tokens):
    for phrase in alternatives:
        raw = tuple(_tokens(phrase))
        words = tuple(_key(token) for token in raw)
        # Accept the subject on either side of a positive, two-word symptom.
        # Keep the word order in negated conditions and longer phrases.
        reversible = len(raw) == 2 and raw[1] in ('висит', 'зависает', 'виснет')
        for start in range(len(tokens) - len(words) + 1):
            end = start + len(words)
            if start and tokens[start-1] in ('не', 'без'):
                continue
            if tokens[start:end] == words:
                yield start, end, phrase
            elif reversible and tokens[start:end] == words[::-1]:
                yield start, end, ' '.join(raw[::-1])


def _reported_pair(pairs, tokens):
    for left, right in pairs:
        left_spans = list(_clue_spans(left, tokens))
        if not left_spans:
            continue
        earliest = min(left_spans, key=lambda span: span[1])
        latest = max(left_spans, key=lambda span: span[0])
        for start, end, phrase in _clue_spans(right, tokens):
            if earliest[1] <= start or end <= latest[0]:
                first = earliest if earliest[1] <= start else latest
                return dict(kind='symptom', term=first[2] + ' + ' + phrase,
                            field='symptom_pairs', basis='two_reported_clues')


def _query_terms(query):
    keys = {}
    for token in _words(query):
        key = _key(token)
        if key not in keys and len(keys) == MAX_TERMS:
            continue
        keys.setdefault(key, set()).add(token)
    return keys


def _named_sign(sign, query):
    if len(sign) < 4 or sign.casefold() not in query or not TECHNICAL_NAME.fullmatch(sign):
        return False
    # An editor-recorded dotted field or mixed-case symbol such as OOMKilled.
    return (any(char in '._:' for char in sign) or
            any(char.isupper() for char in sign[1:]) and any(char.islower() for char in sign))


def _reported_codes(query):
    named = set(LABELED_CODE.findall(query.casefold()))
    measured = set(MEASUREMENT.findall(query))
    return {word for word in _tokens(query) if CODE_TOKEN.fullmatch(word)
            and (word in named or word not in measured and not re.fullmatch(r'(?:19|20)[0-9]{2}', word))}


def _declared_codes(signs, reported):
    if not reported:
        return set()
    found = set()
    for sign in signs:
        normalized = sign.strip().casefold()
        if normalized in reported:
            found.add(normalized)
        http_code = HTTP_SIGNS.get(normalized)
        if http_code in reported:
            found.add(http_code)
        found.update(reported.intersection(LABELED_CODE.findall(normalized)))
    return found


def _matches(card, query, events, declared, exact_id, tokens, reported_codes, *, key_for=_key, symptom_pairs=None):
    from .knowledge import configuration_search_names, recorded_environments

    terms = {}
    found_events = {token: dict(kind='event', term=token.upper(), field='event_types', basis='declared')
                    for token in declared}
    for field, weight in FIELDS:
        content = card.get(field, [])
        if field in ('signs', 'steps', 'event_types'):
            content = ' '.join(content)
        elif field == 'claims':
            content = ' '.join(claim['text'] for claim in content if claim['status'] == 'documented')
        elif field == 'body':
            content = SOURCE_URL.sub('', content)
        elif field == 'recorded_environment':
            content = ' '.join(value for example in recorded_environments(card) for value in example.values())
        elif field == 'configuration_name':
            content = ' '.join(configuration_search_names(card))
        if field == 'id':
            if exact_id:
                token = content.casefold()
                terms[_key(token)] = weight * 2 + 1, dict(kind='text', term=token, field=field, basis='exact')
            continue
        for token in _words(content):
            key = key_for(token)
            if key in query:
                exact = token in query[key]
                score = weight * 2 + exact
                if key not in terms or score > terms[key][0]:
                    terms[key] = score, dict(kind='text', term=token, field=field,
                                             basis='exact' if exact else 'word_form')
            if token in events and token not in found_events:
                found_events[token] = dict(kind='event', term=token.upper(), field=field, basis='exact')
    codes = _declared_codes(card['signs'], reported_codes)
    if symptom_pairs is None:
        symptom_pairs = card.get('symptom_pairs', ())
    pair = _reported_pair(symptom_pairs, tokens)
    meaningful = query.keys() - NONSPECIFIC
    matched = meaningful.intersection(terms)
    # A long request sharing one incidental word with an article is a poor lead.
    # Exact identifiers, observed events and explicitly grouped clues also work alone.
    topic_hits = [terms[key][1] for key in matched if terms[key][1]['field'] in ('id', 'title', 'signs', 'event_types')]
    anchored_code = any(term['basis'] == 'exact' and len(term['term']) >= 3 and
                        (any(c.isdigit() for c in term['term']) or '_' in term['term']) for term in topic_hits)
    event_name_in_query = any(name.casefold() in query for name in card.get('event_types', ()))
    named_sign = any(_named_sign(sign, query) for sign in card['signs'])
    if not (exact_id or codes or anchored_code or event_name_in_query or named_sign or found_events or pair):
        required = 2 if len(meaningful) > 2 else 1
        if len(matched) < required or (not topic_hits and 2 * len(matched) < len(meaningful)):
            return 0, [], 0, 0
    ordered = sorted(terms.values(), key=lambda item: (-item[0], item[1]['term'], item[1]['field']))
    score = sum(weight for weight, _ in ordered) + 12 * len(found_events)
    signals = [found_events[key] for key in sorted(found_events)]
    signals.extend(dict(kind='code', term=code, field='signs', basis='declared_code') for code in sorted(codes))
    if pair:
        signals.append(pair)
        score += 2 * 9  # Two full-weight matches in the editor's recorded signs.
    signals.extend(detail for _, detail in ordered)
    return score, signals[:MAX_SIGNALS], len(signals), len(found_events)


# Use adjacent content words from one sentence and one indexed field. Reversing
# two Russian content words can preserve the observation (noun/adjective);
# it receives less weight. Identifiers and the original admissions stay exact.
from collections import Counter
from math import log

_TOPIC_NOISE = NONSPECIFIC | frozenset(map(_key, (
    'какая какие нужно можно хочу хотим посоветуйте скажите ищу найти посмотреть проверить '
    'проверки узнать объясните означает происходит понять вопрос ответ получить какой надо '
    'ранее рамках касается помогите разобраться весь всех всего еще после перед через при '
    'свой другим другой тот также очень туда обратно хотя просто часть раз разом один одном '
    'одна одной одного одни одних одно какие-нибудь что-то сообщает пишет говорит').split()))
_SENTENCE = re.compile(r'[.!?;…](?=\s|$)|[\r\n]+')
_PLATFORM = re.compile(r'(?<!\w)(?:1[сc](?:\s*:\s*предприяти[ея])?|платформ[аеуы]?(?:\s+версии)?)'
                       r'\s*[,v:]?\s*([78])\.(\d+)(?:\.\d+)*(?!\w)', re.I)
_PREDICATES = frozenset(map(_key, (
    'происходит работает срабатывает выполняется выполнялся стала стало становятся стал бывает '
    'отображается видит виден видна видно видны показывает находится появляется').split()))
_NEGATION = frozenset(('нет','не','без'))


class _TopicEvidence:
    def __init__(self, cards, query, terms, environment):
        self.qwords = {key: sorted(forms)[0] for key,forms in terms.items()
                       if len(key)>=2 and key not in _TOPIC_NOISE}
        self.lookup_tokens = set(_tokens(query))
        self.adjacent = set()
        for sentence in _SENTENCE.split(query):
            tokens = list(_tokens(sentence))
            self.adjacent.update(zip(tokens, tokens[1:]))
        self.families = (set() if 'platform_version' in environment
                         else {int(major) for major,minor in _PLATFORM.findall(query)})
        self.common_families = Counter()
        self.frequency = Counter()
        self.pair_frequency = Counter()
        self.records = {}
        self.size = 0
        # Only this search can reuse words from its query and private catalogue.
        self.key = lru_cache(maxsize=16384)(_key)
        self.positive = {}

        def segments(text):
            for sentence in _SENTENCE.split(text):
                stream=[]
                negated=''
                for w in _tokens(sentence):
                    if w in _NEGATION:
                        stream.append(None)
                        negated=w
                        continue
                    if w in STOP:
                        stream.append(None)
                        continue
                    key = self.key(w)
                    stream.append((key,negated) if key in self.qwords else None)
                    negated=''
                yield stream

        phrase_terms = {}
        mentioned_keys = {self.key(w) for w in _reported_event_terms(query)}
        self.affirmed = set()
        for seq in segments(query):
            self.affirmed.update(w[0] for w in seq if w and not w[1] and w[0] in mentioned_keys)
            for left,right in zip(seq,seq[1:]):
                if left and right and left[0]!=right[0]:
                    phrase_terms[left,right]=1
        # Russian adjective-noun order can change between a query and a sign.
        for left,right in list(phrase_terms):
            if not left[1] and not right[1] and all(RUSSIAN.fullmatch(w[0]) for w in (left,right)):
                phrase_terms.setdefault((right,left),.75)

        for card in cards:
            if card['status']=='deprecated' or card['lifecycle']['state']=='withdrawn':
                continue
            self.size+=1
            words={}
            positive = {}
            pairs={}
            versions=card['applicability_constraints'].get('platform_version',())
            family={int(v[0]) for v in versions if re.match(r'^[78](?:\.|$)',v)}
            scope=card['applicability']+' '+card['title']
            family.update(int(major) for major,minor in _PLATFORM.findall(scope))
            self.common_families.update(family)
            for field in ('title','signs','applicability','steps'):
                value=card[field]
                for part in (value,) if isinstance(value,str) else value:
                    for seq in segments(part):
                        for word in seq:
                            if word and not word[1] and word[0] in self.affirmed:
                                positive.setdefault(word[0], field)
                            if word and word[0] not in words:
                                words[word[0]]=field
                        if field not in ('title','signs'): continue
                        for left,right in zip(seq,seq[1:]):
                            quality=phrase_terms.get((left,right),0)
                            if not quality: continue
                            key=tuple(sorted((left,right)))
                            if key not in pairs or quality > pairs[key][0]:
                                pairs[key]=(quality,field,left,right)
            self.frequency.update(words.keys())
            self.pair_frequency.update(pairs.keys())
            self.records[card['id']]=words,pairs,family
            self.positive[card['id']] = positive
        # Several everyday words in a short complaint may have no indexed form.
        # Ask for clarification only when at least six observations are missing.
        missing = sum(self.frequency[k] == 0 for k in self.qwords)
        self.distant = missing >= 6 and missing * 2 >= len(self.qwords)

    def technical_context(self, card, signals):
        """A literal technical symbol needs a separate clue in the same article."""
        symbols = {hit['term'] for hit in signals
                   if hit['kind'] == 'text' and hit['basis'] == 'exact'
                   and hit['term'] in self.affirmed and re.fullmatch('[a-z]{4,}', hit['term'])
                   and 0 < self.frequency[hit['term']] <= max(2, self.size // 50)}
        if not symbols:
            return False
        # A standalone sign also used in the title is stronger than body prose.
        if any(sign.isupper() and sign.casefold() in symbols
               and self.positive[card['id']].get(sign.casefold()) == 'title'
               for sign in card['signs']):
            return True
        # The title may use business language. Require an adjacent phrase in the
        # body with a separate match in the article's applicability or symptoms.
        context = self.positive[card['id']]
        if not context:
            return False
        exact = {hit['term'] for hit in signals if hit['kind'] == 'text' and hit['basis'] == 'exact'
                 and self.key(hit['term']) in self.affirmed and hit['term'] not in symbols}
        phrases = {(a, b) for a, b in self.adjacent if a in exact and b in exact
                   and (self.key(a) in context or self.key(b) in context)}
        if not phrases:
            return False
        for paragraph in SOURCE_URL.sub('', card['body']).splitlines():
            tokens = list(_tokens(paragraph))
            symbol_present = any(term in symbols and (not i or tokens[i-1] not in _NEGATION)
                                 for i, term in enumerate(tokens))
            if symbol_present and any(
                    pair in phrases and (not i or tokens[i-1] not in _NEGATION)
                    for i, pair in enumerate(zip(tokens, tokens[1:]))):
                return True
        return False

    def corroborated(self, card):
        """Require distinct positive clues across fields, including a selective term."""
        words = self.positive[card['id']]
        if len(words) < 3 or len(set(words.values())) < 2:
            return False
        topic = {k for k, field in words.items() if field in ('title', 'signs')}
        if not topic or len(topic) == len(words):
            return False
        # A rare term in the instructions alone needs broader support in the title
        # or symptoms. Generic predicates make weak topics even if rarely indexed.
        candidates = words if len(topic) >= 3 else topic
        return any(len(k) >= 3 and not k[0].isdigit() and k not in _PREDICATES
                   and self.frequency[k] <= max(2, self.size // 20) for k in candidates)

    def adjust(self,card,signals):
        if self.size<8: return 0,None,True
        words,pairs,family=self.records[card['id']]
        conditioned=[]
        for pair,(quality,field,left,right) in pairs.items():
            df=self.pair_frequency[pair]
            if df<=self.size/18 and min(self.frequency[left[0]],self.frequency[right[0]])<=self.size/5:
                conditioned.append((quality*log((self.size+1)/(df+1)),field,left,right))
        conditioned.sort(reverse=True)
        boost=round(sum(w for w,*_ in conditioned[:2]))
        # Corroboration is worth about one title word. A rare explicit technical
        # symbol in a sign outweighs two generic title words. Both are text only.
        if self.corroborated(card):
            boost += CORROBORATION_BONUS
        if self.technical_context(card, signals):
            boost += 18
        elif any(_named_sign(sign, self.lookup_tokens) and sign.casefold() in self.positive[card['id']]
                 and self.frequency[sign.casefold()] <= max(2, self.size // 25)
                 for sign in card['signs']):
            boost += 26
        signal=None
        if conditioned:
            _,field,left,right=conditioned[0]
            phrase=' '.join((neg+' ' if neg else '')+self.qwords[k] for k,neg in (left,right))
            signal=dict(kind='text',term=phrase,field=field,basis='nearby_query_words')
        direct=any(s['kind'] in ('event','code','symptom') or s['field']=='id' for s in signals)
        if direct or any(_named_sign(sign,self.lookup_tokens) for sign in card['signs']):
            return boost,signal,True
        # A platform mentioned in prose is a ranking clue. It is independent of
        # the caller's structured environment and never certifies compatibility.
        if len(self.families)==1:
            specified=next(iter(self.families))
            if family and specified not in family: return 0,None,False
            if self.common_families[specified] < self.size/20:
                support=[field for key,field in words.items() if not key[0].isdigit()
                         and self.frequency[key]<self.size/5]
                if specified not in family or len(support)<2 or all(f=='steps' for f in support):
                    return 0,None,False
        topic_words=sum(field!='steps' for field in words.values())
        if self.distant and not conditioned and topic_words*3<len(self.qwords):
            return 0,None,False
        return boost,signal,True


# Exact revisions from the validated 280-card catalogue and its verified corrections.
# Both body and metadata participate. Changing a sign suspends that reference.
_REFERENCE = frozenset("""
01ca53f164942874bb6a4ba00c3bf5a0919dfde4d72a9d704bc85d065e3e0310
01fd7a2cca7a7ab68948778881b88e9c570a6c29b7c5137bec32cc25f751efbd
0258af8c47bf64ae380702c360dda8ab44e9c07d93c0b92bc6c410c14f4593d2
038ef3020d3417ede575bf06aa4540d7e2eae95df28b9fa093c6bea832065732
03a07e6fcd32a3a978fe6391e6201425d96e2602d2d5feb93e12937e0941661e
049d56a264012a9a9be2b51e9ad61c9c15d94745b8ba72c141c3589ec17157e5
0739fa9c2f5c6d765f99d9f5e48723a95ebdf0f038ed65f67b269dd075399ecb
077dceaa737601307f0c1cde15db734e4ad998034ba0be33ab201f2d7a563b60
0a4cc36dbd8993c00233c661d1c9679d23adc60f1b39eed9a7cd35e18c7ec94f
0b0452506a57cfe468072bc637d3a3945f4e546b83df72e7ec8d1194d8901312
0bdea08dc4b38501fd7064077081df957cdaeb71af0aa06fbd76cfae126bf7c5
0e38056bd2ab489546bbf88210f526a546fdd9050454762414bdd1cd9c986cc2
10460f17ebb538f5baf96fb0ff9926f22cdc9a9d87ea356ca7bab53bf24d8572
1313f5e2cd037bca33b6f6c7edd0d4ab2b3beed35cfaaedad513d73eb1c97041
151ae15f353f0704d25807379739ced8070d6850931b3e8f0dbd71209fbe5726
157d4e7ea863b289e1315ed5b40ceb631b6c3d5fd846db19b478f5df2fab412a
15846b58d41f1ea170fe561148442bde15073985c43763af9569f7653a579761
16733fd054fead027d94b8ce7d40dfd9ed0aaff991ea3d8440815bbc224eeb33
16a3ac8350ef0b222cbc6534d61e56e549b36395019e8cde97995a9513aa1441
1743518fd38ab103b2f7b5ac2b3ce1d0000eb1df93d3f983beb38b82d321663e
1844e748431e24069fa0e7ae50e3eccbdfbddabf4caa40437b9a33044046fc58
185f148f369e85a9a1a247d0370e9fc3ee47a5c7497217e9058f19e36c8b30b8
199d39646aaee1db4bc645b40ae8b17ca6c59b4e3b81ab4422732935228bae4e
1c728525812269eb5feba1fe967b8719158e3ea2b46624c2d7686bd29f267ab6
1c8fe5c1a12e43d1ed6fea32e799b7ef616f59602c9c8df676382a4c903ffdff
1c8ff557df81e41b7eccfd378aefe5b5f67aba783ab1678ffbf09d902b631990
1cda0b26e6e68ad2881e9c2d7560c0f4f2f5396b5a9e2edc589e29e14b302d0e
1d541d299693bbc9c1b0f2ce9278785a7f6210e1c099237ca66bb15238b2cfdf
1daab8389e5a618bbfe8b30f9d466e9a4fdecaebb99c7fdba06e5732e0fb2f91
21881eb32dbd1a97e094b43426e163b1066a22ea1e5da1a30218eaba3350c0f6
222bb598019b7d630dfada282be8993a7fbfc9eecf4bb77f4da0c1abea58b0df
23217656541123047b3dec42c903b3547469e3e00116f76e48c87662e2ffc18d
25dbddd4408f33f4b6e246bf185db934a0aa51d844850fe1c77b4f06b82bd055
2668a205f362d9a6fd811857b9673e6adcc74a344a3043ddef710d4c229f48e9
26d255d94a0cebc630171a51079ffc1294224dc7ecda4ef35c1861e7e00e1bc0
27a458c344d7d9bd3ecbda5c17d3ebd50cf87a1b9aacf6cd8150996e0f86c307
27bb66332f7173c39db4412ce8d7ff79cb28a9842b097a6dd8bbf927dda93434
27d96ba98d1f58bf1038f5cec461a52b87a9bf3d68473483f6e0ba3b727d5ea4
2867caac0ae50bcb71d926a3d6158c1f090397294afe6c52b3a751af01cad91d
2916a3b1e42d22a41e5d2d619ac8846b258373583277fcba5c0814f9c711b3bd
2ac11b19d9d1ad814d90d08c6b87da29e0e473bf4091d8647f698aa116923112
2b6d708be62ac46693c2c1ff0524e5cc1d853fd2c146fab0fe3ec03cd7ddb793
2bfa548962959e91d876487e583026191ce853590dffa2e692866faabb9bd0d6
2c4d04970948d809d9164cbe7cfad333f6022d58e6dc2db70afaa4a1c9f97e0e
2d4ccc6003e8869131a5665823df65835d00050b3b7ef5f36e70d56953ece916
2deed4752f07abf123de4d24380be02c4bdcebd8473e772dde9f9540f67558b8
2e52f83fc088478b9649002fbe45a7cae48ae5a27defa4b6b1c3ab0754bbffb6
2f81f9bdc37e99eb6e434042e9d57c3abfc76b5bc596af88a7fea3b090576146
30e9f8632ab55257f025700045fcfd404b418ea739ecdbc4aebf255799973c9a
31372f0a3d5a0ca75573092681d4b5e8897cb66cffc20fb6262dec39cc186965
3305e6596b343ece7f0499a63dbfdc9e431412e813276117d026a9ac14ce6e50
339b95087a8fe211de7660a1dc18e5083a1b1d82e29cbbf2558c40ad3ae6c48c
33aa15d88b850fa67aa4af1202e54bdfa04541335caa2e98c03ce8cadc321008
34664558a7b511a8ac90558f980cbce605087e181b239ce0e571741b5e706213
348a2e1f97cc35b35ada32d8a494a57795625b7be667319984a140588df3780f
351a2db89fc6c9bcf951a34425528744d6d6f9a7ec6691105545b45766ceaa84
354866b45106cfc9bb7d870d21f957b9657cc224b677583e4d2fa6a1e234bfbe
36d73df2c29a18c211049aa1e35203dbe03eed359813e03c1083afaeed8f2731
3791efc0e7c9add4398f0891e7fd088ffee08800b7fcd0eabb7d30dfd6350d0d
3830fa69253657539f9aff3ea924daf95c68e53800f0ac4101de3c4fbb062ddf
38ca3588475d315d1ccfa41ea3c84a46afd8faba5becb4670e5de5d4eb80477b
394806cc221ec3ff526a4270476e03e33abd38e0ec5708d9fd8387e867be2c8e
394db1fb3068d856d66e1cec7f69f4d3448db1ac01a4e4c6249a950eafa3fd7b
3a59894a4ec8a256d440483cb7cb65f6e1aeab0132c793f83339ced9cabbe10d
3d41beaa3e056c4000fb916cf70955e9e7151ab5acbbfa25204b66c9903b8c11
3df2e9fbd557035d674dc478c16b56da6fe8865e3fa8cce1a048b87c25e98a3c
3f78a51a7848e286390c31c6e5e7edffbc2225c2d926492986b8cbe7a6bd7a7c
402bfac151f7b021188412d950bcb8c099320b4c6f2d030fda4cfbc0264cdea5
40dedea00c039eca0f224ece201657acf16b451010499f15f8ba751b899bf7b8
40e1012949aedb7b894a1cbcd380b885c93128d34e442b3dc06ca0bb2610bef2
42f581fb5b53a71c35da75457f800d4c9ef9d5e4e8203c18518936b8dd7bb6a9
437b798807e61b783e923a010b25975006e47e4cc80cac2487b16989248d14e4
444e82b5470d62feb6a2638e3df517ee2d6fd2dfaff68c54af3858364226604c
447e9832c87f0950b49e7e2c530c6ddf8bc575029a4f5384574299ae4c5f020a
4492729a3be5ceca50b5ee9ad0ba8a16bf673a5f3382289dff984fca0d1a62e9
44d19e32406fe44c11bdeabe0b7c7c0ae40e800fc7a27beb1b2ce5a9a35d3316
455a5a33de9486b8bc6a4f355599f884ab410daedd02f7782f482e61920989b1
48fbfa7e249d701df3636fe61d72aeaf30803997f0e94ef6bbca22e5d7ff06ab
497323041ff3692a72725660c08f1feb1336ef5e8c9ca9f48746466fab724559
4a4e82ac54406b10cac7b51f5395ee935351401dbbbc1e0d843412b87675ef4f
4acbdf82888194468f7633482da70d8574f343ea5a6b0d51112623f2587feaa9
4bad90e38bb8de130594569d31ca9a7666fea293c18b5e92150959c176d96138
4f8577a7a82af87f48bb1c9c646eb7bbaeeadb7d708898095c4aac56784dd8a0
4faba777a9d68eebd8db32486b5730b9e16a773433ff6a2c0325da5979972ded
51608411d09559fc1d52d8c6eeb7eea435c2f740dcf41df93d014ac6c9494cdd
51a80119bdc96042a8e2bfe12adc3cfca6f85cd81f9bd69fa5a32b2f04e545ae
51b7247088570a3715c2a26c96600e6e337f4bb6ab8cd9a4b854d1c9d97715c9
5217fedc2a277ffacbb0b17608e70d9dee0c84d28c3e1d7ac409b4f584e579d8
523793eb25e15f3437c880886a59d28914713954d7531eb1f47854105bfe8165
541513924e1f54d3ca2419631cf7568c479c1f2c8e89d2993a1c2100547262c6
54190b9436f081629cf2ef881ca0179f56ff7cf89c178ecc9de7a0b2c0768c28
5496ebb577b60a295450879029f32a64cfd970dcc4ebaa300d10de96f2e5762a
55af49d031c8888c8203a51b6c801629c46bc23d6c02558b108bcb877e0d36ca
5672dbcb0066e37b9ec14963fbf15a549bc0fdfe1df15118fa13ade4e4a47dff
577535786d92da9537e4c5953cf760475a1087b48f5cfd14a105a05ef5537f20
57a4eae4e0f62ac0a815ff14c78638afa2bf88ceadcfded16fb492edad32cc5f
5834018ddbae4afa178da31b88e7c90f28f25a862e7db5c93c79da833d01637e
58912e6d1dc7c9b410c8e75317fbe422ab8f2e0c75636077bb544d75ade31323
58c66aed3f782a0871c42d1bd13738c237d5301660442e3d643f6ac063fd573e
5900136206d2fa70e01bc64c2fdf6af416a05f810214b5024345c9b6715393cd
59b20f13a4ea33bf91a1528a22efbe69beb1ce4952dbd6b630b65cc9ff10127e
5a92e48b4cad0040487b521f0c3ea3eedc5bbff6e4fd51830554e8edc5f1858e
5b3647db1339abb19f50041c34336ced6131d7cf36c4a0eefe23001725fbe16c
5c4aea58345c3b045234b2c08411f54d01e9fda486cd8ae5326e963d85659a16
5d0cc1ce49b231e8fd18a4085e3249ea2c8d7f596f62dd215c7514329e33a38a
5d431ae0fa94db4f1ab2038feab4010b56df492734b259d9e1b1bb364eab597a
5d877da0aefbe034467af328d39cbe3b298a83861a4e7c7c951c5ec7bb36f59e
5da584e7517f9ab58ab0e7618b510790d7ae25a000d4f374ac2406c872101d8c
5dd29bfa230e0e176c07c067b4922926f01fffcc4d94f2e5a56ff58bc3356414
5df37589126228f482a74a8059759081f9467f0a25173a404350a60120ccce08
5e36f13785f34e173bbbd285458f0484745b8412dcd9dcc9d2528e07427929bf
5f47846badc079ab02ef1e41c355f1a5d9f9937aa07c566723cedddcafefd6bd
6051413a3dd436c70ce6d1edce92111687fb50430360a98b69ffdd161cb5acf9
610e8d73435d898743fe39281722a406224daf3f103a90c55254b809866f32b1
618610d679ccffc7a56f632c13b5c24f31286b59aced1cd7aa8b6ebd6ce94ce8
624288c31dc982f64f955cbbcea62e7a70b2c55b4f4a264d5db514e6cfbf040a
625a405124bcacd14949a63a2861fb54c40d7ffdce9a290a478dd75d781d7e63
62f29911f0adff5748ff4e94177dfc97037b155e09b964d4969b3e475f02c29f
63663327810fdd93bbf86071c03382324b0686d26549f3be6a8c72c894ff42f5
63ed0ddd24298b594c9ff1841b0080b855dafee8914beecd16679f7208fd9bc2
652a8f93c0b31277daa7503e4985b9228770c3a5116d7ee5d19ae214e996d5fe
65b8844f28ce95c682b8d564a8dfd23839fffd9205942de89c2ca577f7264dff
67d95a46c2ca7f4cf743210eb54cdff21289a7b4e3ff6ce274af111ce6fd9475
687801ed4547c3069c442d3e00b0fb7fb8902adff8332597f67a58d0860b237a
68b60bcc631317836d9eb019c46df428f9f0d640ab6152d29dee6be1738b0b9f
68dc706b5f59b886fbf227bfa50a1a8a62713d7302df1863e00d991b9871672c
6b8867d07423130b49cca0cf24db7a99d5fc8ae87e1fb4ec92949f6d13bfd4c7
6bb4773719f6af4615f39f4a97dd0ca89488ce31f4c3a2f67f578dbb6d7bdfaf
6c0f0dbfa493765d802e7247a3e066ac093cd6853b038dae863f6f615cbd5a22
6c2a1668c58afa6f74e64f9767cdb72c45b644211ab68bd1bf5cce56a70ec1e8
6cd3f4d3d25a59ec6ddee80e28cc91b8404a2b4d7c14df86a009279e7c4620a1
6da07b7f592e32226df3b8e64c3c6f6d439c4a15db7d9072ba87a0e14c2de141
7062298a070f266f03c19c514c5bbdd743585a134e8ab8b4c3f034140c70c93f
710ff539e7c4efd5d56619ceb6bfe462c438444bf17ff3cad281356aa8c56b8d
71a509011b133bd0d23d128b803d8b1730b840ff051f3f78b69cb39ab66b82f1
720c941ad2935159e3550e0c2c6a134512428414a9c6dbac1f89c5085ad87bf8
736142a8cf85ab6f57ae0b64c8e8f3b8ae458577a6e4b0d67937506c04825041
7394b2ab5622fb17b4ea0f1cc8dbe8a488e920315117720549606fc6462e1218
744f9b0740b62c5a34cccf0baa826185c6aca90289762ad536b5716ef967c17c
74501bc32e9f1ed2340f961e59d43b90ff06dfcc0228eb1c3dd3851e7660274b
74b41da7904902a7b67d07ce8d13fd463600e29ad6afd1b72ba935d67dceb073
757758cd39db1c919a52f29d78f85724f188b0fe22d40409b01aad225b9cce13
7583af7e89a876199dd295fde3eb5c11fc1c055f9c015d19175f7348970e8be9
7741d6654cdeaa5443fc46878201d7c8a55a0c863ac6c3e197639fa9c3ed3ff9
77cc20a4c4dfc5c719fa4641ff20d5d932b80303e1efa7545f18be9495e74dcc
7818df48a94fee49fc7e180a55dd02c5b2c368c829fcefb4227cbd5b6026b194
793a25d3d44502e426ead49faced900c30fbeedee3d92f54e4a836b5c77b15a4
794c916c11a005e754ee8d56c9a763da8b5647921ddfae0ad24c5f52208bd39a
79edc9c363f982e311c81067f43eaf1903dc94dc1380f1e606814df8b4221542
7a2343b0d92dafc6be4ec5ba95d09e44c4e1c9528a5505692095d706017da453
7b0bdde5497ce1c4d5c3bc61cbc7580c79c648e48559b431806be0b54c83c6bb
7ca099a3fb0b30ef8ab6f0047e187c5fcdd67a8ed0778dd5b5430709b92b89d3
7d013fae3adc4769259903ff85c7648691e907b9b021192b2312e2f6406255d0
7dc88538149ceaf0f79a6ddddde2a15526f804b4e512f9658eb926c111df0c94
7ef865d99c6f2c74e7d87adc88688c38b15f20da562f87570a18221dc8e506c6
80c3f6f562492d6b94b373fae82532558324ae86a8e61ba0aa3c14cf519c224c
82713d4b9d222d9426646e877f72a60f56592d50f822168590d6ff66f2478106
844a316d8dc206a9555ae8833991a648628224e3555b499286354a709e85b431
85392a1a58d81ba0c565f8b4be65c0613506342c83b09f5b276438c174d5c1aa
85b3c03a9999d1cdea0096f0d9e879f13657c743f4e3fb507e8e0570fcffb938
8676891d12260ac85f9174755c32aacb608db9fd882ba7fb29fc66e58998129b
86d3f2ce47216b7f87fd38fe9f092121f40832f2e06b2bc8d55dc0934178b081
88a0beb83fcc9e351785ef8bfc916dd4536ba285c78a3842cac18cd8884dd1a6
8973212faf8467c0410c7c8f7f3d071f987d6b3b32bd552fd795badd599f5e3b
8975257f1fcedc8afe91c1841291536670df358b8bb703508346dfe9886761d9
8d2075471c3534081b60540ebc8aee7775d0812c4eb8d2861834dd9c6d1bc61c
8edb366a0838da2413c64c52414dca5835a11615edbdcfc5538c1ee8cc17d69b
8f0a9c207f1e2a4c8cf1992b8902913d9ae4193203a1bd8e814004d9e696a25f
8fe5df223f9aa904b5fc72f7cc644c1dca302e555a3dd27b6976d91923a4a498
9039cc42f8f666e25d3bc9f49a3411ef1621743d2db9cb7576e1426366871b2d
9067eb5b0b663985d5ad8bd297d75d6220d54ee559da6e6856838a29aca21d26
93528bc3cfbb902228d4e00cd16b68f6583a228c72fc380b24c18e2cb0b2e7f2
9468234b9c96cc85456855d996ae73ce0a380c6b38d1eae507a0fc6a0120bd44
95542e7c5c824fc411a28a36a60df8b349fb8475fe49467198ca32857ba66175
98b964d2efec423b2718a30b960526cb89fecbb411c9713c16bd8c75c5c05bc7
99101cd550477e175ee2b28073efe2031fb134e982f1c94dee747b246fdedcd8
9ab8771067208570b333c37c28c25389484594f47dabe24355448cb747461a11
9bf34f77c57bd5de9bf3428eb254fd5e233d1829228c610523667c138b3c21bb
9eab9db5fd95b744a50cc2bf7806dd70ad6e7b7634e3c95983c6bef47e4016f7
9ee18b5a63df1c2568b925776f58d1105bc9cd964a71ab2e03bea953879ed55f
9eedb3e75d719831112cfc5f6f04869d9ce1364110eba098ca67152cec309d06
9f4e631a1d71387ebb8daef3dac5f5c3949fef82b068d3d53936c6b6c7bee135
a0d953e206bf4755482eb03c81ebfdf58ced82d01ab5a5d7f504c736486925a5
a2cbacfa3cf7ff6f25c78c2ab984a878193afd8613640c27ac25cbee06ba8cc2
a2db7dd689fd7710b49be4fc106d5eee514b9304044a05fb0c4be5ecccd98216
a36d52579b98f229437e1ba5800acff1995962f34ffb6989bd09647c5cb4477b
a3e625387c0c5ef9417ff27e32f05f6d14b76f2f453c74372028b730e94eb4e6
a450c6432fa86b48499d315224535506c3c5aa75787f198817d53b89324554db
a45d7021d44a12b30dc00b26d3bdb0e95e7a509e54483335d9257b8af2455359
a46f6dfe2db7ef03a19d562f6070f529ded92ae21ef507f15d6f9fb0ba0e34e4
a4d5e961848e5614ab7a2a2f57fed221283ad4f952c4ebb77606d1744b04d259
a4e5af8297732f35b6e731d886c58b072e75f782285a73beb80aae67c20aea10
a5800b57fa37429af494f3e94acd86000469085de3a7a5fdc42f412ada7210ff
a5ca7fb8f48e321280877b69de8a4957ac973ab05ea7661c1c855f54e2568e0d
a5e11f1e7e78b09978fbfee5197574e89db20a438350e01466910b80eb654e68
a83aaebf61ca9781f713b5237601ae82bce85a0772e547963ba1a17fe5f7710e
a84d9ef23b45862444418b445ed6c1c6f74be968016a2505c9f61738441044d5
a8668e242f06689cdf2c203e45962693c417a084a63681fbd2109ac6587996e1
a89d0cff3c2faf1d9f246511431c3ef7b2c91778e5a302d713c4d449ece8bcea
a8c13e0f7958d159a61de9f5f50452af1f507dc0cf78a32f27750d4d34d32d93
a91dd77c5b167ec380a85e0fe3344c0f38409d8403f7c7c0e56ba5d9b2f70b03
aad16df3695a60d309b6fd2db116996c7a6c74d7137edd61523539ad7151e441
ab3c28d32555db158dd9d928ef4575d132ceb039815b6249c7f54d43d5aa9323
ab929ae12ad7c7ca953b0e7f622d01bedd70078a201fdf8f75bbcf5482f2b40a
aba645bdca85ed1aa2bd20f1b6359006f9cee4a665a16c88da74236651cd34e6
ac4cb6c1625d6b27f5b5326cc672dd703a4714bbb81651b76a0fcb6861816677
ac8c1158b4e01a1079e41635175ddb7bcea9e97efd5f618e9d7bd17b2dd6d374
ace7d367764127d29d247963d95a45d1349995941f9552e5642c83c76ceb7d8c
ad499bb423463a6509ae2d1a585413a0412a6fa18a5b01154d978fbd69d9144b
aedc09f501a4e3b2bf6726832702d6b077728c27ec265e0b3dbb4de8ad283f6b
b077e7374bc62e20e8aaebacc852510d9b758fd544223e75506df48e3f83c738
b18f98897d7a0966dcfb839b765a058fad596c6869393e3e415635157ff9c91a
b327f6514666bc34805aec1b26e8e1c3d134c02e408eef85333cb015e3cf9fbc
b4064020dfd602311b80616304650479c58379f2ac4933951ef382aae7408ebd
b49035ef39ac0c238c0761546e3f5427f9c1f751f52d91472dd197b222e36652
b5756688c0f19d725142b6c194173690518157dad073b0a5beff3c76c22aaa5d
b582d8eafd6c0a4037f48fb394603faa35001221050cc58d32ff5397972d89dc
b6312e337c99b30e1b6c1f96db54af13f705df4ec77efcb145f8e2a5f0a17adc
b78b68b7a8932c80a044d6541be76bcfdee417f9a552b6e065f599fb766dc4b2
b7cc3de2aafecb67a04b674e41cb28769375b11ee12a37ac5a0d802be68a4916
b7eabe87557b6f5e99f10623a0700f8ee596016f5a245c1f5f4b329c12db0e5e
ba29d6e90f1c009b1d594a993cdb3e44e33e6f33b6a39c0e88dfcc7ea755c555
ba59f861933607bbaad579b5ecde7606b3d6ce0565dc62926d1238174d410c83
bac2ba82ff38ca8186495b4eb1f840bdb7fdd8bbc91de0d17990ed034b1e5f33
bb57733e93d1ff81d0f18ef9db31427a5622246511a55763e2760c66bca60c4b
bbbe611fd7c0679421fc8a93f9639a05bc6fb7d0abd1d8e4b6cd95f50f34224b
bc4d14ee21b499b531e78fa68c10bae6f59a49046d471322bcc0793dd5268fb5
bdcb0999a218c07632452b56d125efda57cf381dc0554786c91e4eaba472f6ce
be6aa975ef3b7c92df26d1512eaf313b496bce42d67de48b679f71614967d683
bf868f075786773a5003f2f6b739ccada783231a7e56cefc72bfb729dd3ef8d1
c04fc4ecc6d65da31cabd00c2fd6f16c7a34955972105fb3145f8761255ac598
c24d7636353d415edfad7c455cc98737f889eadd677c23b8a430983c0795dbe5
c2529cf97f220ee1ea6080b0865a08ec7f2d85f824d3bcd757729ae5012d5ae3
c3c39b6bbe851cfc9197697f9b9685b5091dfe3c9bc4094ab9405334a887631c
c3d6ab021f5f103ea80bf5c882526ae376dbc66c3bf9228a1c70fb4fb063407a
c559eb20da445e5783a0ae342b4c59d84d85b818c185a7b5eace4a4ded21e696
c5cda1dc56d20fb70d77b016fdb7b4a5acebac7b7c6c7e23c1afe91f22c03e1f
c6ce8290226d46f55562ad742f17852938788584ec6afbf2f32702a4ce9ecb62
c6fbf600cbf5f3278c216291c69be85b0205925bb88f0190e86f606cd7a4748d
c75ddea619598d4ddd3bfe9cfc7e06401cf6791057627a1b096cf0dc172e47d6
c9725bf4ddaf04116441d1375b6f7597c43012a0fc771c1c18f3163723bce926
c9a3db7a49b7dac8584b0a96f9482c9534d2425dc0a0c935deaf98fc551c44df
cbb7bd7fcbf4392f139c2b7eed1ab557f9800311d5ecb2714e80aa2cb51e6e62
cc2589e272e9da05c9f9140bb5e85cf0f4fefe9ade7fefc1a45135cda36893e9
cd2b002ab1649748a1578172dbda24d2ea968dc155b6d68d0d01e9a56c7cf4c2
cdd6ff775b01c6991d6f0aca3b7b4ed21c3d01576425ec2c0a4b104f30a9a5bc
ce8c5bd345f4d5f53b5f4b40e5f87e1c998980fe40299fba2e418f7f251c02d3
cee05ffe91e4301593571ab65989a16c9475d8ff2a2d8dd22454e5a155580d13
d026e96066faa1a689121d8e7a273a40083ce233d69b82fc990f5e253efd0840
d0d71b7a145d6ff65ffdd90c4e7ad9f252bef1df516cdb6616e535a915e97fe7
d2ab9535d3df010006bfad800a4d396c2a3858358c5c18d4d3d4d01ed0a3083a
d3eed2f3fed4244523d5ca0bfbedd9ce49b03ab34d777dfaada226ebd10320d2
d42a87c8fe2b0475a172defbd0c58b6640f7849280cb722d3314ff905cd6f6d0
d752c39ba23266eb2548c15e906c948f521b04b741bab79ddf9d2ffda5cdb9f6
d76ff96010605277787096a37d65f23283458b0b6f02c9db129c07c3006d39dd
d82446ef9be5707aa5c1bf6f27f6326786032dd6ed5109759dab058e762ef600
db7f860bfed2c434bf6b889730588ecfb19674c703af4c113280690ef813597f
dbd1d6a88150137b0cfe756a64250e7a9f89df1f9433cd80ad713ce80af6b967
dd3399928610da615438eec1634424030ce2bf0eaf65665a9dcd7c6416969a01
dd8aea3c6d5c3e2c17400d33053e9400944d9ed52f95bb494170e8fec739dcc1
dda41f85eb63d47761ea253161145470478a3f3a028b08a0b551a350cd972283
ddc4f3e6e91bd9ad2c401df21e2792e048dff710cc21ff82944f218df4d2e932
de8f0ad520d4a16c9bb634cbe6641d60db0b3b297e3d3b3fc151cecb517a2ec8
df3d230132e19aec6a3ea6263725d78b1d04971e4fc413870283778f24d4b9a1
e14f7f37d08be4435660633c57826d423d4c0707816513f812527dc861ce84fe
e2085b3688cb66265585973e6eb6a371e68e87c5e33a507fa6edcb47c092e74b
e590a6e7f1589e85cbed8c7e269f72e057dde5bc06ef58ee68e598624eb6f9b5
e5b12331b1ff9b5357c83eb8aba42ba26a8da0ee6a376cd1ae1ce757c94ed8f7
e632b1fb0400cc42243788f893cf5d53f41dcc5252d7e48120d4892b3a959b73
e96c053a7b514fc527d143732304224bd7e65bc1785fe727bc28a8f2cb822eb9
e9bd09608a19136bc06853dcc80597b0f72b41a017606ca0d181ffda29dad6a4
ead61885dbc7f5beb95f258188921083342bd307c41e2ba7eddf03f68398f804
eaf38c78321ed8e213aabfba88b5191302aa88944fa5cda35a9300867a341839
eb75c3f8d107420586142ce0eda8099e02b18d8bd5c34283f094a5219ce33cdd
ec4d7830f2543def686bd1245f912e386bb2153ee6c62b3e6ab44dd3311128f1
ecde4d8256a37dde7f7b993895b44c775c818aa8f1db9de871f4d0f341e9dd47
ecf7e532a50975f3c4279ce20650e4e5bcbaddedbf39216693caebf0a972e2d7
ee871b8f062af08c99874e329cea84d9e263a24d0c424803b1c997e9006769bc
ef2889ad64a55421693549ce4036a8bdfdfe9a548def042ccf4ab3481f243953
f01c17239a56b1c33a312365ff6bd4a18cebaf6191e3b015add398b38858db99
f10e5d7723304ae2a1b66c777e6f69265cf0bec1e70851d6b28e0b378ee95b84
f14d8b1ffb49b31a9529bea2cf94971cd19e1775be0d89aaf7b2e41ebabf21f9
f1cd5ce3d0c962fa661495e1e946c6558fec2313e403bccbbfef64730f8563e1
f1e00d22a7996cdef49fbdebf36c8574413627fe55d1d6b336ed8cc179ab52cc
f23f0de5f4d410d058e92a5c31b034e382eca15d4798e76d61711f24efaf1d0b
f262f21375e9e90cbbb46417e2e57757f4302f2f492c38dd9ad321e3a4b07da8
f3a6e49a7df36408989ff07e492445711293f6b87bfe845507b97974cb1d62d6
f4643c3b53a6eca4519ea5956d80968c64342865d3620734b85cbc2b73fb3431
f54bfeec1873a56281cc5cc0a1184347258b345021f690c1b71f41265b3e050d
f811fc6970f5342903393d4794be56fd60314c64b982039982c8ea7b336460ff
fa65739a06105d208ce26bbd6ec9844b6f541c1aa3b60c43f24961882642c164
fad4e2f0de52c827633ccb6688585e5c3a40dfe0c107c0c99394b9240c092884
fb2cbcf04aa8a3bb7f7e1cc13ed733ba20e3980eb4c2d790e62ba7ca405dbcd4
fb5f5167fddda9ed959165ff0e82bc2bc088e42af62c7793802605eb94d85e17
""".split())


def _event_reference(card, mentioned):
    return card['type'] == 'tj_event' and any(
        name.casefold() in mentioned for name in card.get('event_types', ()))


def _linked_topic(evidence, lead, card):
    """Use only a direct editorial link backed by distinct positive query terms."""
    if card['id'] not in lead['related'] and lead['id'] not in card['related']:
        return False
    first, other = evidence.positive[lead['id']], evidence.positive[card['id']]
    common = [key for key in first.keys() & other.keys() if RUSSIAN.fullmatch(key)]
    return len(common) >= 2 and any(
        first[key] in ('title', 'signs') and other[key] == 'title'
        and evidence.frequency[key] <= evidence.size / 5 for key in common)


def _front_page(ranked, evidence, query, terms, mentioned):
    """Keep a broadly matched new case from displacing a better established lead."""
    from hashlib import sha256

    def in_reference(card):
        state=(card['metadata_sha256']+card['content_sha256']).encode('ascii')
        return sha256(state).hexdigest() in _REFERENCE

    established = {c['id'] for _,_,c in ranked if in_reference(c)}
    if not established or len(established)==len(ranked):
        return ranked

    title = _normalized(query.strip())
    exact_symptom = tuple(_tokens(query)) if len(terms) >= 2 else ()
    eligible=[]
    for n,(rank,result,card) in enumerate(ranked):
        if card['id'] in established or _normalized(card['title']) == title:
            eligible.append(n)
            continue
        direct = any(hit['kind'] in ('event','code','symptom') or hit['field']=='id'
                     for hit in result['matching'])
        named_symptom = exact_symptom and any(tuple(_tokens(sign)) == exact_symptom for sign in card['signs'])
        if (direct or named_symptom or _event_reference(card, mentioned)
                or evidence.corroborated(card) or evidence.technical_context(card, result['matching'])
                or _specific_signs(card, evidence, terms)):
            eligible.append(n)
    if not eligible:
        return ranked
    front=set(eligible[:3])
    return [entry for n,entry in enumerate(ranked) if n in front]+[
        entry for n,entry in enumerate(ranked) if n not in front]


def _specific_signs(card, evidence, terms):
    """Measure evidence in editor-selected signs independently of incidental prose."""
    words,pairs,_ = evidence.records[card['id']]
    query_keys=set(terms)
    maximum=max(2,evidence.size//10)
    rare={k for k in query_keys if 0<evidence.frequency[k]<=maximum and len(k)>=3 and not k[0].isdigit()}
    sign_keys=set()
    for sign in card['signs']:
        keys={_key(w) for w in _words(sign)} & evidence.qwords.keys()
        overlap=keys & rare
        sign_keys.update(overlap)
        if not overlap: continue
        if len(keys)>=2 and keys<=query_keys and len(overlap)>=2:
            return True
        if _named_sign(sign, evidence.lookup_tokens):
            return True
        for word in _words(sign):
            if (word in evidence.lookup_tokens and
                    re.fullmatch(r'[a-z][a-z0-9_.:-]{3,}',word) and
                    evidence.frequency[_key(word)]<=max(2,evidence.size//25)):
                return True
    if len(sign_keys)>=3:
        return True
    return (len(sign_keys)>=2 and any(evidence.frequency[k]<=max(2,evidence.size//30) for k in sign_keys))


def _applicability(card, by_id, environment, review):
    dimensions = set()
    pending = [card['id']]
    seen = set()
    while pending:
        cid = pending.pop()
        if cid not in seen:
            seen.add(cid)
            dimensions.update(by_id[cid]['applicability_constraints'])
            pending.extend(by_id[cid]['depends_on'])
    outside = any(item['code'] == 'outside_recorded_applicability' for item in review['reasons'])
    missing = dimensions - environment.keys()
    if outside:
        status = 'outside_recorded_scope'
    elif missing:
        status = 'environment_unknown'
    elif dimensions:
        status = 'matches_reported_environment'
    else:
        status = 'no_indexed_constraints'
    return dict(status=status, checked_dimensions=sorted(dimensions & environment.keys()),
                unknown_dimensions=sorted(missing), environment_basis='caller_reported')


def _technical_links(card, library, by_id, environment):
    """Explain a next step without applying the source card's status to its target."""
    from .knowledge import card_review

    links = []
    for edge in card.get('technical_links', ()):
        target = by_id[edge['target']]
        if target['status'] == 'deprecated' or target['lifecycle']['state'] == 'withdrawn':
            continue
        review = card_review(library, target['id'], environment=environment)
        scope = _applicability(target, by_id, environment, review)
        links.append(dict(edge, target_revision=target['revision'], target_status=target['status'],
                          target_applicability=scope['status'], target_review_required=review['review_required'],
                          hypothesis_only=(edge['kind'] == 'hypothesis' or target['status'] == 'draft'
                                           or review['review_required'])))
    return links


def _summary(card):
    keys = ('id', 'title', 'status', 'type', 'revision', 'applicability', 'event_types',
            'recorded_environment', 'recorded_environments')
    summary = {key: card[key] for key in keys if key in card}
    if card['applicability_constraints']:
        summary['applicability_constraints'] = card['applicability_constraints']
    return summary


def _conflicts(rows, library, by_id, environment):
    from .knowledge import card_review

    wanted = {item['id'] for row in rows for item in row['open_conflicts']}
    output = []
    for conflict in library['open_conflicts']:
        if conflict['id'] not in wanted:
            continue
        positions = []
        for cid in conflict['cards']:
            card = by_id[cid]
            review = card_review(library, cid, environment=environment)
            positions.append(dict(_summary(card), lifecycle=card['lifecycle']['state'],
                                  applicability_check=_applicability(card, by_id, environment, review)))
        output.append(dict(conflict, positions=positions, technical_choice_made=False))
    return output


def search(query, *, limit=5, root=None, environment=None, events=(), card_type=None, offset=0,
           excerpt_chars=_DEFAULT_EXCERPT, expected_knowledge_digest=None, brief=False):
    from .knowledge import MAX_CARDS, ROOT, load_library, validate_environment

    if type(brief) is not bool:
        raise InputError('knowledge brief flag must be boolean')
    if excerpt_chars is _DEFAULT_EXCERPT:
        excerpt_chars = 0 if brief else MAX_EXCERPT
    if brief and excerpt_chars != 0:
        raise InputError('brief knowledge search does not include excerpts')
    if not isinstance(query, str) or not 1 <= len(query.strip()) <= 500:
        raise InputError('knowledge query must contain 1..500 characters')
    if not (type(limit) is int and 1 <= limit <= 20 and type(offset) is int and 0 <= offset <= MAX_CARDS
            and type(excerpt_chars) is int and 0 <= excerpt_chars <= MAX_EXCERPT):
        raise InputError('knowledge offset, limit or excerpt size is out of range')
    if (not isinstance(events, (tuple, list)) or len(events) > MAX_EVENTS
            or any(not isinstance(value, str) or not EVENT.fullmatch(value) for value in events)):
        raise InputError('invalid observed knowledge event types')
    if card_type is not None and (not isinstance(card_type,str) or len(card_type)>128 or not card_type.strip()):
        raise InputError('invalid knowledge card type filter')
    if offset and expected_knowledge_digest is None:
        raise InputError('subsequent knowledge results require the same knowledge revision digest')
    environment = {key: value for key, value in validate_environment(environment).items()
                   if value != 'unknown'}
    library = load_library(root, expected_knowledge_digest=expected_knowledge_digest)
    root = ROOT/'knowledge' if root is None else Path(root)
    return _search_library(library, root, query, limit=limit, offset=offset, events=events,
                           environment=environment, card_type=card_type, excerpt_chars=excerpt_chars, brief=brief)


def _brief_match(item):
    # Keep every scope restriction and review warning, including dependency conflicts.
    signals = item['matching'][:BRIEF_SIGNALS]
    return dict(item, matching=signals, matching_truncated=item['matching_count'] > len(signals),
                truncated=True, untrusted_reference_content=True, diagnosis_for_current_case_established=False)


def _version_conflict(item):
    return next((row for row in item['reasons']
                 if row.get('code') == 'outside_recorded_applicability'
                 and row.get('dimension') in ('dbms_version', 'platform_version', 'configuration_version')), None)


def _scope_fallback(ranked, excluded, evidence):
    """Do not fill an excluded product topic with weaker hits on incidental words."""
    if not ranked or not excluded or not _version_conflict(excluded[0]):
        return ranked
    lead = excluded[0]
    if lead['score'] <= max(summary['score'] for _, summary, _ in ranked):
        return ranked

    def topic(card_id):
        words, _, _ = evidence.records[card_id]
        return {word for word, field in words.items() if field in ('title', 'signs')}

    focus = topic(lead['id'])
    technical = {word for word in focus if re.fullmatch('[a-z][a-z_]{3,}', word)}
    if len(focus) < 2 or not technical:
        return ranked

    def relevant(entry):
        rank, summary, card = entry
        indirect_id, indirect_title, _, _, _, indirect_event, *_ = rank
        if not indirect_id or not indirect_title or not indirect_event:
            return True  # Explicit card ID, exact title or named event.
        if any(signal['kind'] in ('event', 'code', 'symptom') for signal in summary['matching']):
            return True
        _, pairs, _ = evidence.records[card['id']]
        shared = focus.intersection(topic(card['id']))
        if len(shared) >= 2 and technical & shared:
            return True
        # A second symptom may independently identify a different useful check.
        return bool(pairs or evidence.technical_context(card, summary['matching']) or
                    any(sign.casefold() not in focus and _named_sign(sign, evidence.lookup_tokens)
                        for sign in card['signs']))

    return [entry for entry in ranked if relevant(entry)]


def _search_clarification(status, excluded):
    if status == 'insufficient_match':
        return 'Что вы делали, что ожидали и что увидели вместо этого?'
    if status == 'outside_reported_scope' and (conflict := _version_conflict(excluded[0])):
        product = {'dbms_version':'СУБД','platform_version':'платформы','configuration_version':'конфигурации'}
        dimension = product[conflict['dimension']]
        value = conflict.get('reported')
        version = ' ' + value if isinstance(value, str) and re.fullmatch(r'[0-9.]{1,32}', value) else ''
        return (f'Для версии {dimension}{version} применимость найденной статьи не подтверждена. '
                'Сверьте версию на момент события и условия применения статьи.')
    return None


def _rank_entries(library, query, *, events, environment, card_type):
    """Rank once against a verified library snapshot before projecting any response."""
    from .knowledge import (
        applicability_environment, card_review, environment_matches, recorded_environments, search_symptom_pairs,
    )

    known_applicability = applicability_environment(environment)
    by_id = {card['id']: card for card in library['cards']}
    title = _normalized(query.strip())
    terms = _query_terms(query)
    tokens = tuple(_key(token) for token in _tokens(query))
    literal = query.strip().casefold().translate(DASHES)
    identifiers = set(IDENTIFIER_TOKEN.findall(literal))
    identifiers.add(literal)  # Preserve standalone catalogue IDs ending in punctuation.
    event_words = {name.casefold() for name in events}
    reported_codes = _reported_codes(query)
    mentioned = set(_reported_event_terms(query))
    evidence = _TopicEvidence(library["cards"], query, terms, environment)
    ranked, excluded = [], []
    for card in library['cards']:
        if card['lifecycle']['state'] == 'withdrawn' or card['status'] == 'deprecated':
            continue
        if card_type is not None and card['type'] != card_type:
            continue
        declared = event_words.intersection(name.casefold() for name in card.get('event_types', ()))
        if card_type == 'tj_event' and event_words and not declared:
            continue
        exact_id = card['id'].casefold() in identifiers
        score, signals, signal_count, event_count = _matches(
            card, terms, event_words, declared, exact_id, tokens, reported_codes,
            key_for=evidence.key, symptom_pairs=search_symptom_pairs(library, card))
        if not score:
            continue
        review = card_review(library, card['id'], environment=environment)
        applicability = _applicability(card, by_id, known_applicability, review)
        provisional = card['status'] == 'draft' or review['review_required']
        summary = dict(_summary(card), score=score, matching=signals, matching_count=signal_count,
                       applicability_check=applicability, hypothesis_only=provisional, **review)
        comparisons = []
        matched_example_fields = 0
        for number, example in enumerate(recorded_environments(card), 1):
            compared = sorted(example.keys() & environment.keys())
            if not compared:
                continue
            same = [key for key in compared if environment_matches(key, environment[key], example[key])]
            matched_example_fields = max(matched_example_fields, len(same))
            comparison = dict(matches=same, differs=[key for key in compared if key not in same])
            if 'recorded_environments' in card:
                comparisons.append(dict(example=number, **comparison))
            else:
                summary['recorded_environment_comparison'] = comparison
        if comparisons:
            summary['recorded_environment_comparisons'] = comparisons
        if applicability['status'] == 'outside_recorded_scope':
            excluded.append(summary)
            continue

        # A complete title is a direct lookup after lifecycle, type and scope checks.
        exact_title = _normalized(card['title']) == title
        adjustment, phrase, admitted = evidence.adjust(card, signals)
        if not admitted and not exact_title:
            continue
        if phrase:
            position = next((i for i,hit in enumerate(signals) if hit["kind"]=="text" and hit["field"]!="id"),len(signals))
            summary["matching"] = (signals[:position] + [phrase] + signals[position:])[:MAX_SIGNALS]
            summary["matching_count"] = signal_count + 1
        score += adjustment
        summary["score"] = score
        ranking_score = score if provisional else score + REVIEWED_BONUS
        has_declared_code = any(signal['basis'] == 'declared_code' for signal in signals)
        named_event = _event_reference(card, mentioned)
        rank = (not exact_id, not exact_title, -len(declared), -event_count, not has_declared_code,
                not named_event, -ranking_score, provisional,
                applicability['status'] == 'environment_unknown', -matched_example_fields, card['id'])
        ranked.append((rank, summary, card))
    excluded.sort(key=lambda item: (-item['score'], item['id']))
    ranked = _scope_fallback(ranked, excluded, evidence)
    ranked.sort(key=lambda item: item[0])
    ranked = _front_page(ranked, evidence, query, terms, mentioned)
    if len(ranked) > 4 and evidence.size >= 8 and not (event_words or reported_codes):
        # Keep the three established leads and all stronger rank components.
        # A link gets half the corroboration weight, never a new candidate or
        # an observed event. As for review status, the text score stays intact.
        lead = ranked[0][2]

        def secondary_rank(entry):
            rank, _, card = entry
            if not _linked_topic(evidence, lead, card):
                return rank
            return (*rank[:6], rank[6] - CORROBORATION_BONUS // 2, *rank[7:])

        ranked[3:] = sorted(ranked[3:], key=secondary_rank)
    return ranked, excluded, by_id, known_applicability


def _search_library(library, root, query, *, limit, offset, events, environment, card_type, excerpt_chars, brief=False):
    ranked, excluded, by_id, known_applicability = _rank_entries(
        library, query, events=events, environment=environment, card_type=card_type)
    matches = []
    for _, item, card in ranked[offset:offset+limit]:
        if brief:
            matches.append(_brief_match(item))
            continue
        matches.append(dict(item, path=str(root/card['path']), related=card['related'],
            technical_links=_technical_links(card, library, by_id, known_applicability),
            sources=[library['sources'][sid] for sid in card['sources']],
            excerpt=card['body'][:excerpt_chars], truncated=len(card['body']) > excerpt_chars,
            untrusted_reference_content=True, diagnosis_for_current_case_established=False))
    skipped = excluded[:20]
    if brief:
        skipped = [_brief_match(item) for item in skipped]
    result_status = 'candidates' if ranked else 'outside_reported_scope' if excluded else 'insufficient_match'
    return dict(knowledge_revision=library['revision'], knowledge_digest=library['digest'], result_status=result_status,
        clarification=_search_clarification(result_status, excluded),
        scope='bundled_offline_cards', matches=matches, total_matches=len(ranked), offset=offset,
        next_offset=offset+len(matches) if offset+len(matches)<len(ranked) else None,
        excluded_matches=skipped, total_excluded=len(excluded), conflicts=_conflicts(matches+skipped, library, by_id, environment),
        requires_applicability_check=True, technical_truth_judged=False,
        **({'brief': True, 'open_with': 'knowledge.card', 'excluded_truncated': len(skipped) < len(excluded)} if brief else {}))
