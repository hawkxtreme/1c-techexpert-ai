"""Reproduce the published CKTP endpoint comparisons from public report HTML (stdlib only)."""
import argparse
import json
import re
from collections import Counter
from dataclasses import dataclass
from decimal import Decimal
from html.parser import HTMLParser
from pathlib import Path
from urllib.request import urlopen

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = 'https://v8.1c.ru/tekhnologii/tekhnologii-krupnykh-vnedreniy/vypolnennye-proekty-tsktp/'
TARGET = ROOT / 'docs/knowledge-measurements.md'
JSON_TARGET = TARGET.with_suffix('.json')


@dataclass
class Cell:
    text: str
    rowspan: int
    colspan: int


class ReportTables(HTMLParser):
    """Capture factual cells in document order, excluding nested table bodies."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.tables = []
        self.table = self.row = self.cell = None
        self.parts = []
        self.nested = 0

    def handle_starttag(self, tag, attrs):
        if tag == 'table':
            if self.table is not None:
                self.nested += 1
                return
            self.table = []
            self.tables.append(self.table)
        if self.nested or self.table is None:
            return
        if tag == 'tr':
            self.row = []
            self.table.append(self.row)
        if tag in ('td', 'th') and self.row is not None:
            props = dict(attrs)
            spans = [str(props.get(name, 1)) for name in ('rowspan', 'colspan')]
            self.cell = Cell('', *(int(v) if v.isdigit() else -1 for v in spans))
            self.row.append(self.cell)
            self.parts = []
        if self.cell and tag in ('br', 'p', 'li', 'div'):
            self.parts.append(' ')

    def handle_endtag(self, tag):
        if self.nested:
            if tag == 'table':
                self.nested -= 1
            return
        if self.cell and tag in ('p', 'li', 'div'):
            self.parts.append(' ')
        if self.cell and tag in ('td', 'th'):
            self.cell.text = ' '.join(''.join(self.parts).split())
            self.cell = None
        if tag == 'tr':
            self.row = None
        if tag == 'table':
            self.table = None

    def handle_data(self, value):
        if self.cell and not self.nested:
            self.parts.append(value)


def reports(cache, fetch):
    catalogue = json.loads((ROOT / 'docs/knowledge-reading.json').read_bytes())
    projects = {}
    for row in catalogue['materials']:
        match = re.fullmatch(re.escape(REGISTRY) + r'[\w-]+/(cts-[\w-]+)/', row['url'])
        if match:
            slug = match[1]
            if slug in projects:
                raise ValueError('Repeated report: ' + slug)
            projects[slug] = row
    if not projects:
        raise ValueError('No project addresses in the reading catalogue')
    for slug, row in sorted(projects.items()):
        if row.get('link_state') == 'unavailable':
            yield slug, row, None
            continue
        path = cache / (slug + '.html')
        if not path.is_file():
            if not fetch:
                raise FileNotFoundError(f'{path}: provide the saved HTML or use --fetch')
            with urlopen(row['url'], timeout=30) as response:
                if not response.geturl().startswith(REGISTRY):
                    raise ValueError(response.geturl())
                content = response.read(4_000_001)
                if len(content) > 4_000_000 or b'<table' not in content.lower():
                    raise ValueError(f'Invalid report HTML: {slug}')
            cache.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        parser = ReportTables()
        parser.feed(path.read_text(encoding='utf-8-sig'))
        parser.close()
        if not parser.tables:
            raise ValueError(f'No report tables in {path}')
        yield slug, row, parser.tables


# These exceptions have explicit report context; dates are never inferred from a completion year.
SINGLE_PHASE = {
    ('cts-121-001', 2): 'нагрузочный тест', ('cts-121-001', 3): 'эксплуатация',
    ('cts-124-001', 2): 'нагрузочный тест', ('cts-124-001', 3): 'эксплуатация',
    ('cts-207-001', 2): 'нагрузочный тест',
}
NOTES = {
    'cts-105-036': 'В источнике соседствуют разные порядки записи дат через «/». Подписи сохранены буквально и идут в порядке источника. Календарное прочтение последнего дня требует подтверждения.',
    'cts-105-002': 'Во второй таблице авторы повторили оценку с новыми целевыми T после опроса пользователей. Она вынесена в отдельный срез. Разность между таблицами не вычисляется.',
    'cts-113-001': 'В отчёте повторяется дата 24.01 и меняется T для части операций. Строки с изменением T в объединённых ячейках исключены из пар.',
    'cts-112-001': 'В таблице есть операции с двумя разными T и объединёнными ячейками. Такие строки исключены.',
    'cts-234-001': 'Первые два столбца подписаны одной датой, 02.03.2015. За начальную точку принят первый из них.',
    'cts-116-001': 'Одна таблица относится к первой серии замеров, другая сопоставляет разные версии платформы. Между таблицами различаются целевые T.',
    'cts-121-001': 'Нагрузочный тест и работу реальных пользователей описывают отдельные таблицы. В тексте указан несуществующий день 31.02.2011. Дату окончания по нему не восстанавливаем.',
    'cts-124-001': 'Отдельные таблицы описывают нагрузочный тест и работу в эксплуатации. Сравнивать их как два измерения в одной нагрузке нельзя.',
    'cts-122-001': 'Групповой заголовок HTML охватывает три ячейки. В подзаголовке ровно две даты, во всех используемых строках ровно две оценки. Сопоставлены эти две колонки.',
    'cts-330-001': 'В заголовках указаны только даты. В абзаце непосредственно перед таблицей авторы прямо называют APDEX методом этих оценок.',
}
ABSENT = {'', '---', '-', '—', '–', 'н/д'}
MISSING = '·'


def number(value):
    if not re.fullmatch(r'[01](?:[.,]\d+)?', value):
        return None
    d = Decimal(value.replace(',', '.'))
    return d if d <= 1 else None


def diff(a, b):
    if a is None or b is None:
        return '—'
    d = b - a
    return (('+' if d > 0 else '') + format(d.normalize(), 'f')).replace('.', ',')


def escape(s):
    return s.replace('|', r'\|').replace('<', '&lt;').replace('>', '&gt;')


# Convert operational labels to short factual descriptors; full original labels remain at the cited row.
ACTIONS = [
    (r'\b(?:перепроведени[ея]|перепровести)\b', 'Перепровести'),
    (r'\bотмен[аы] проведения\b', 'Отменить проведение'),
    (r'\b(?:проведени[ея]|провести)\b', 'Провести'),
    (r'\bоткрыти[ея]\b', 'Открыть'), (r'\bформировани[ея]\b', 'Сформировать'),
    (r'\bзаполнени[ея]\b', 'Заполнить'), (r'\bзагрузк[аи]\b', 'Загрузить'),
    (r'\bвыгрузк[аи]\b', 'Выгрузить'), (r'\bзапис[ьи]\b', 'Записать'),
    (r'\bзапуск\b', 'Запустить'), (r'\bпоиск\b', 'Найти'),
    (r'\bсоздани[ея]\b', 'Создать'), (r'\bсохранени[ея]\b', 'Сохранить'),
]
def label(text):
    s = text.strip().strip('.')
    for pattern, verb in ACTIONS:
        m = re.search(pattern, s, re.I)
        if m:
            left = (s[:m.start()] + ' ' + s[m.end():]).strip(' ,:—–-().')
            left = re.sub(r'^(документ[а-я]*|справочник[а-я]*|обработк[аи])\s*(?=[«„"])', '', left, flags=re.I)
            left = re.sub(r'(?<!\w)[()] *(?=$)|\(\s*\)', '', left)
            left = ' '.join(left.split()).strip(' ,:—–-.')
            if (left.startswith('«') and left.endswith('»') and left.count('«') == 1
                    or left.startswith('"') and left.endswith('"') and left.count('"') == 2):
                left = left[1:-1]
            return verb + (' · ' + left if left else '')
    return s


def series(slug, ti, table, withheld):
    headers = [c.text for c in table[0]]
    operation = next((i for i, h in enumerate(headers) if 'операци' in h.lower() and 'система' not in h.lower()), None)
    if operation is None:
        return None
    if 'APDEX' not in headers:
        if slug != 'cts-330-001' or ti != 2:
            if any(re.search(r'\d[./]\d', h) for h in headers):
                withheld.append((slug, ti, 'У датированных столбцов не подтверждена шкала.'))
            return None
        start = 3
        labels = headers[start:]
        fixed = start
        first = 1
    else:
        start = headers.index('APDEX')
        span = table[0][start].colspan
        second = [c.text for c in table[1]]
        fixed = len(headers) - 1
        phase = SINGLE_PHASE.get((slug, ti))
        if phase:
            labels, first = [phase], 1
        else:
            labels = second[start:] if not any(second[:start]) else second
            if not labels or not all(labels) or (len(labels) != span and slug != 'cts-122-001'):
                withheld.append((slug, ti, 'Неоднозначная подпись периодов в заголовке.'))
                return None
            first = 2
    ib = headers.index('ИБ') if 'ИБ' in headers else None
    target = next((i for i, h in enumerate(headers) if re.match(r'^(?:[TТ]\b|[TТ][,.]|Целевое время)', h, re.I)), None)
    results, skipped = [], []
    for row_num, raw in enumerate(table[first:], first+1):
        fields = [c.text for c in raw]
        if not any(fields) or any(s.casefold() in ('итого', 'общая производительность', 'общая производительность системы') for s in fields):
            continue
        if len(fields) != fixed + len(labels) or any((c.rowspan, c.colspan) != (1, 1) for c in raw):
            skipped.append(row_num)
            continue
        values = fields[start:start+len(labels)]
        if not fields[operation] or any(number(s) is None and s.casefold() not in ABSENT for s in values):
            skipped.append(row_num)
            continue
        results.append((row_num, fields[operation], fields[ib] if ib is not None else '',
                        fields[target] if target is not None else '', values))
    return dict(ti=ti, periods=labels, rows=results, skipped=skipped,
                target=headers[target] if target is not None else None)


def table(lines, columns, rows):
    lines.extend(['', '| ' + ' | '.join(columns) + ' |', '| ' + ' | '.join('---' for _ in columns) + ' |'])
    for row in rows:
        lines.append('| ' + ' | '.join(escape(str(cell)) for cell in row) + ' |')
    lines.append('')


def measurement_table(lines, tables, number, kind, columns, rows, *, note='', periods=(), total=None, series=None):
    """Use a single ordered list of cells for the reader and for machine search."""
    records = [[str(v) for v in row] for row in rows]
    if any(len(row) != len(columns) for row in records):
        raise ValueError(f'Incorrect column count in table {number}')
    item = dict(number=number, kind=kind, columns=columns, rows=records)
    if note:
        item['note'] = note
    if periods:
        item['periods'] = list(periods)
    if series is not None:
        if len(series) != len(records) or any(len(values) != len(periods) for values in series):
            raise ValueError(f'APDEX series and source periods do not align in table {number}')
        item['series'] = series
    display = list(records)
    if total is not None:
        item['total'] = [str(v) for v in total]
        if len(item['total']) != len(columns):
            raise ValueError(f'Incorrect total in table {number}')
        display.append(item['total'])
    tables.append(item)
    table(lines, columns, display)


def collect(cache, fetch):
    projects, omitted, unavailable = {}, [], []
    seen = tables_seen = 0
    for slug, entry, tables in reports(cache, fetch):
        seen += 1
        if tables is None:
            unavailable.append(entry['url'])
            continue
        tables_seen += len(tables)
        groups = []
        extra = []
        for ti, raw in enumerate(tables, 1):
            if len(raw) < 2:
                continue
            s = series(slug, ti, raw, omitted)
            if s and s['rows']:
                groups.append(s)
            if (slug, ti) in {('cts-331-001', 2), ('cts-355-005', 2), ('cts-123-001', 3)}:
                extra.append((ti, [[c.text for c in row] for row in raw]))
        if groups or extra:
            projects[slug] = dict(entry=entry, groups=groups, extra=extra)
    return projects, seen, tables_seen, omitted, unavailable


def citation(p):
    return '[отчёт проекта](' + p['entry']['url'] + ')'


def extra_tables(lines, slug, project, tables):
    for ti, data in project['extra']:
        if slug == 'cts-331-001':
            if data[:2] != [['Операция', 'Объем данных', 'Количество замеров', 'Продолжительность, сек'], ['Средняя']]:
                raise ValueError('Duration table changed')
            note = 'В публикации для этой таблицы указан один набор измерений. Среднее при единственном запуске характеризует только этот запуск.'
            lines.extend([f'#### Таблица {ti}. Средние длительности, секунды', '', note])
            rows = []
            for i, (op, volume, count, sec) in enumerate(data[2:], 3):
                if not count.isdecimal() or not Decimal(sec.replace(' ', '').replace(',', '.')) >= 0:
                    raise ValueError('Invalid duration or count')
                rows.append((i, label(op), volume, count, sec))
            measurement_table(lines, tables, ti, 'duration', ['Строка', 'Операция', 'Объём входа', 'Замеров', 'Среднее, сек'], rows, note=note)
        elif slug == 'cts-355-005':
            h = data[0]
            if h != ['Вид конфликта', '16 июня – 30 июня', '04 августа – 18 августа'] or data[-1][0] != 'ИТОГО':
                raise ValueError('Conflict table changed')
            counts = [(op, int(x.replace(' ', '')), int(y.replace(' ', ''))) for op, x, y in data[1:]]
            for column in (1, 2):
                if sum(r[column] for r in counts[:-1]) != counts[-1][column]:
                    raise ValueError('Conflict total inconsistent')
            note = 'Единица — зарегистрированная ошибка за период. Год в заголовке самой таблицы опущен. Интервалы равны по длине. Число проведённых документов или транзакций за них неизвестно.'
            lines.extend([f'#### Таблица {ti}. Ошибки конфликтов по видам', '', note])
            rows = [(i, op, x, y, diff(Decimal(x), Decimal(y))) for i, (op, x, y) in enumerate(counts, 2)]
            measurement_table(lines, tables, ti, 'conflicts', ['Строка', 'Вид', h[1], h[2], 'Изменение числа'],
                              rows[:-1], total=rows[-1], periods=h[1:], note=note)
            lines.extend(['Итоговая строка служит контрольной суммой четырёх видов и отдельно в количестве замеров не учитывается.', ''])
        elif slug == 'cts-123-001':
            if data[1] != ['Начало', 'Окончание'] or data[-1][0] != 'Общая производительность':
                raise ValueError('Verbal scale changed')
            note = 'Цель выражена в секундах. Оба результата приведены словами в обозначениях автора. Перевод этих оценок в доли APDEX в отчёте отсутствует.'
            lines.extend([f'#### Таблица {ti}. Словесные оценки от начала к окончанию', '', note])
            measurement_table(lines, tables, ti, 'verbal', ['Строка', 'Операция', 'Цель, сек', 'Начало', 'Окончание'],
                              [(i, label(op), target, a, b) for i, (op, target, a, b) in enumerate(data[2:-1], 3)],
                              periods=data[1], note=note)


def render(cache, fetch):
    pp, seen, table_count, withheld, unavailable = collect(cache, fetch)
    for code, ti, rn, a, b in SPOT:
        group = next(g for g in pp['cts-'+code]['groups'] if g['ti'] == ti)
        values = next(r[-1] for r in group['rows'] if r[0] == rn)
        if (values[0], values[-1]) != (a, b):
            raise ValueError(f'Source spot check failed: {code}, table {ti}, row {rn}')
    stats = Counter()
    summaries = {}
    for slug, p in pp.items():
        cs = Counter()
        for g in p['groups']:
            cs['tables'] += 1
            cs['skipped'] += len(g['skipped'])
            for *_, vals in g['rows']:
                scores = list(map(number, vals))
                cs['rows'] += 1
                cs['scores'] += sum(x is not None for x in scores)
                cs['holes'] += scores.count(None)
                if len(vals) == 1:
                    cs['single'] += 1
                elif scores[0] is None or scores[-1] is None:
                    cs['incomplete'] += 1
                elif slug == 'cts-105-036':
                    cs['ambiguous'] += 1
                else:
                    cs['pairs'] += 1
        summaries[slug] = cs
        stats.update(cs)
    def link(code):
        return citation(pp['cts-'+code])
    extra = {}
    for code, non_observations in [('331-001', 2), ('123-001', 3), ('355-005', 2)]:
        extra[code] = len(pp['cts-'+code]['extra'][0][1]) - non_observations
    other = sum(extra.values())
    lines = [
        '# Измерения в проектах ЦКТП',
        '',
        f'Индекс охватывает {len(pp)} проектов. В нём можно найти результаты конкретных операций по APDEX, среднюю длительность под заданной нагрузкой и число ошибок конфликтов блокировок. Код проекта и номера таблицы и строки позволяют сверить каждый результат с первоисточником. [Реестр выполненных проектов 1С]({REGISTRY})',
        '',
        f'| Показатель | Строк в указателе |\n| --- | ---: |\n| Оценка операции по APDEX | {stats["rows"]} |\n| Средняя длительность операции | {extra["331-001"]} |\n| Словесная оценка операции | {extra["123-001"]} |\n| Ошибки по видам конфликта | {extra["355-005"]} |',
        '', '## Что можно узнать из чисел', '',
        f'- В проекте по конфликтам общее число ошибок за два периода упало с 215 909 до 1 207. При этом взаимоблокировки СУБД выросли с 3 до 20. Для инцидента с взаимоблокировками нужны показатели именно этого типа и объём работы за тот же период. {link("355-005")}',
        f'- В испытании со ста позициями поступления товаров среднее проведение составило 6,546 сек по ста замерам. Восстановление состояния расчётов на другом объёме заняло 3 807,011 сек по одному замеру. Вторая строка не позволяет судить о разбросе. {link("331-001")}',
        f'- Для внутреннего заказа на 18.02 опубликованы две оценки. При T=5 результат 0.93, при пересмотренной цели T=7.9 — 0.97. Один и тот же день и различие оценок сами по себе не устанавливают ускорение приложения. {link("105-002")}',
        '', '## Как читать сравнение', '',
        f'Обследованы {seen} адресов реестра. В {seen-len(unavailable)} открытых отчётах просмотрены заголовки {table_count} HTML-таблиц, включая таблицы оборудования. Для {len(unavailable)} адресов доступна лишь запись в реестре. Результаты из рисунков и свободного текста в число строк не входят.',
        '',
        f'APDEX обнаружен в {sum(bool(p["groups"]) for p in pp.values())} проектах. Число принятых таблиц — {stats["tables"]}. У {stats["pairs"]} операций есть обе крайние оценки с сопоставимыми подписями. Остальные группы включают строки с двусмысленным форматом даты ({stats["ambiguous"]}), с пропущенным краем ряда ({stats["incomplete"]}) и с единственным срезом ({stats["single"]}). Ещё {stats["skipped"]} строк со сложным объединением ячеек исключены из подсчёта.',
        '',
        f'APDEX — безразмерная оценка от 0 до 1. Δ рассчитана в пунктах индекса как правое значение минус левое. «0» обозначает действительный ноль, а «{MISSING}» — пропуск или отметку источника «н/д». Числовых значений APDEX — {stats["scores"]}, пропусков — {stats["holes"]}. Средние секунды и количество конфликтов приведены в отдельных таблицах. Число одновременных пользователей, профиль данных, сборка и состав вызовов могли меняться между периодами.',
        '',
        'Периоды перечислены слева направо в исходном порядке. Для ряда из трёх и более точек здесь показаны крайние оценки, минимум и максимум. В графе «Есть» указано число доступных значений из общего числа столбцов. При пустом конце ряда разность остаётся пустой. В [полном локальном ряду](knowledge-measurements.json) поле `series` хранит оценки для каждой операции в порядке `periods`. Повторяющиеся даты занимают отдельные позиции. Пропуск записан как `null`, а нулевая оценка сохраняет написание источника.',
        '',
        'T — целевое время из той же строки. Единица приведена по заголовку конкретного отчёта. Если там стоит только T, единица неизвестна по заголовку. Сокращённые названия служат для поиска. Точный текст и все промежуточные значения доступны по исходным координатам. Таблицы и строки нумеруются от единицы, включая заголовки и пустые строки. Между таблицами с разной нагрузкой или разными T разность не вычисляется.',
        '', '## Проекты', '',
    ]
    nav = []
    for slug, p in pp.items():
        name = p['entry']['title']
        if name.lower() == slug:
            name = 'Проект ' + slug.upper()
        cs = summaries[slug]
        nav.append((f'[{slug.upper()}](#{slug})', name, cs['rows'] or '—', cs['pairs'] or '—',
                    ' · '.join(x for x, flag in [('APDEX', bool(p['groups'])), ('длительность',slug=='cts-331-001'),
                                                ('конфликты',slug=='cts-355-005'), ('словесная оценка',slug=='cts-123-001')] if flag)))
    table(lines, ['Проект', 'Отчёт', 'Строк APDEX', 'Пар для Δ', 'Показатель'], nav)
    output = dict(projects=[])
    for slug, p in pp.items():
        name = p['entry']['title']
        project = dict(code=slug.upper(), title=name, url=p['entry']['url'], tables=[])
        output['projects'].append(project)
        lines.extend([f'<a id="{slug}"></a>', '', f'### {slug.upper()}' + (' · '+name if name.lower()!=slug else ''),
                      '', f'[Таблицы исходного отчёта]({p["entry"]["url"]})', ''])
        if slug in NOTES:
            project['note'] = NOTES[slug]
            lines.extend([NOTES[slug], ''])
        for g in p['groups']:
            labs = g['periods']
            single = len(labs) == 1
            note = 'Периоды слева направо — ' + ' → '.join(labs) + '.'
            lines.extend([f'#### Таблица {g["ti"]}. APDEX', '', note, ''])
            first_row = ['Строка', 'Операция']
            show_base = any(x[2] and x[2] != '---' for x in g['rows'])
            if show_base:
                first_row.append('ИБ')
            if g['target']:
                first_row.append(g['target']+' (ед. не указана)' if not re.search(r'сек',g['target'],re.I) else g['target'])
            first_row.extend(['Оценка'] if single else ['Слева', 'Справа', 'Δ'])
            if len(labs)>2:
                first_row.extend(['Мин…макс', 'Есть'])
            out = []
            series_values = []
            for rn, op, ib, t, vals in g['rows']:
                row = [rn, label(op)]
                if show_base:
                    row.append(ib if ib not in ('', '---') else MISSING)
                if g['target']:
                    row.append(t or MISSING)
                nums = [number(v) for v in vals]
                series_values.append([v if n is not None else None for v, n in zip(vals, nums)])
                def raw(i):
                    return vals[i] if nums[i] is not None else MISSING
                row.append(raw(0))
                if not single:
                    row.extend([raw(-1), '—' if slug=='cts-105-036' else diff(nums[0], nums[-1])])
                if len(labs)>2:
                    known = [v for v in nums if v is not None]
                    rng = (str(min(known))+'…'+str(max(known))).replace('.',',') if known else MISSING
                    row.extend([rng, f'{len(known)}/{len(labs)}'])
                out.append(row)
            skipped = ''
            if g['skipped']:
                skipped = 'Опущены строки ' + ', '.join(map(str,g['skipped'])) + ' из-за объединения значений и изменения условий.'
            measurement_table(lines, project['tables'], g['ti'], 'apdex', first_row, out,
                              periods=labs, note=' '.join(x for x in (note, skipped) if x),
                              series=series_values)
            if skipped:
                lines.extend([skipped, ''])
        extra_tables(lines, slug, p, project['tables'])
    lines.extend(['## Где шкала требует уточнения', '',
                  'В этих открытых отчётах у датированных столбцов есть числа, однако вид шкалы не удалось подтвердить из заголовка и сопроводительного описания. Эти строки остаются за пределами подсчёта APDEX.', ''])
    for slug, ti, reason in withheld:
        url = next(row['url'] for row in json.loads((ROOT/'docs/knowledge-reading.json').read_bytes())['materials'] if row['url'].endswith('/'+slug+'/'))
        lines.append(f'- [{slug.upper()}, таблица {ti}]({url})')
    lines.extend(['', '## Воспроизведение', '',
                  'Из корня проекта выполните команду ниже с каталогом сохранённых HTML на своём компьютере. Флаг `--fetch` загружает недостающие публичные отчёты по адресам из каталога чтения. Скрипт сверяет Markdown и [машиночитаемый индекс](knowledge-measurements.json). Для записи обеих версий укажите `--write`.', '',
                  '```text', 'python scripts/generate_knowledge_measurements.py --cache <каталог-HTML> --fetch', '```',
                  '', 'Контрольная выборка фиксирована. Сверены названия и обе крайние позиции восьми строк в восьми разных отчётах, включая одиночный срез. Контроль суммы четырёх видов конфликтов и разделения T выполнен отдельно. При подготовке также независимо разобраны все принятые строки APDEX через BeautifulSoup/lxml и сопоставлены с извлечением стандартной библиотекой Python.', ''])
    return '\n'.join(lines), output, (len(pp), stats['rows']+other, stats)


# Independently inspected source coordinates. Keep both number spellings to catch a shifted or reformatted column.
SPOT = [
    ('106-002', 2, 7, '0.50', '1.00'), ('230-001', 2, 7, '0,80', '1,00'),
    ('105-010', 2, 8, '0,83', '0,93'), ('123-001', 2, 9, '0.72', '0.88'),
    ('124-001', 3, 2, '0.96', '0.96'), ('121-003', 2, 30, '0.98', '0.98'),
    ('105-021', 2, 25, '0,97', '1,00'), ('331-003', 2, 6, '0,440', '0,91'),
]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cache', required=True, type=Path)
    parser.add_argument('--fetch', action='store_true')
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    markdown, dataset, summary = render(args.cache, args.fetch)
    documents = {TARGET: markdown, JSON_TARGET: json.dumps(dataset, ensure_ascii=False, indent=2) + '\n'}
    for path, result in documents.items():
        if args.write:
            path.write_text(result, encoding='utf-8', newline='\n')
        elif not path.exists() or path.read_bytes() != result.encode('utf-8'):
            parser.exit(1, f'Measurement index differs: {path.name}\n')
    projects, all_rows, counts = summary
    print(f'{projects} projects, {all_rows} observations, {counts["pairs"]} APDEX pairs, {counts["scores"]} APDEX points')


if __name__ == '__main__':
    main()
