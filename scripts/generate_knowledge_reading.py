"""Render the offline bibliography and the separate release issue register."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / 'docs'


def label(value):
    return ' '.join(str(value).split()).replace('\\', '\\\\').replace('[', '\\[').replace(']', '\\]')


def link(title, url):
    address = urlsplit(url)
    if address.scheme not in ('https', 'http') or not address.hostname or any(c in url for c in '\r\n <>'):
        raise ValueError(f'Invalid public reference: {url!r}')
    return f'[{label(title)}](<{url}>)'


def render_reading(data):
    sections = defaultdict(list)
    for row in data['materials']:
        sections[row['topic']].append(row)
    groups = sorted(sections, key=str.casefold)
    lines = ['# Материалы для технического эксперта 1С', '',
             f'В указателе {len(data["materials"])} адресов. Для поиска по нескольким словам, коду, версии или тематике откройте [автономную библиотеку](knowledge-library.html). [Полный список статей эксперта](../knowledge/README.md) · [Исправления по номеру](knowledge-defects.md) · [Какие каталоги обследованы](knowledge-coverage.md)', '',
             'Пометка **Источник карточки** означает, что в нашей методике есть ссылка на этот материал. **Изучен** означает, что редактор проверил содержание для обозначенной темы. **В оглавлении** означает, что проверена запись опубликованного указателя. Последняя пометка оставляет технические выводы открытыми до чтения оригинала.', '', '## Темы', '']
    for n, topic in enumerate(groups, 1):
        lines.append(f'- [{label(topic)}](#group-{n}) · {len(sections[topic])}')
    for n, topic in enumerate(groups, 1):
        lines.extend(['', f'<a id="group-{n}"></a>', f'## {label(topic)}', ''])
        for row in sorted(sections[topic], key=lambda item: item['title'].casefold()):
            status = row['status']
            if row.get('link_state') == 'unavailable':
                status += ', при проверке ссылка была недоступна'
            lines.append(f'- {link(row["title"],row["url"])} — {label(status)}')
    return '\n'.join(lines)+'\n'


def render_issues(data):
    groups = defaultdict(list)
    for issue in data['issues']:
        groups[issue['product']].append(issue)
    lines = ['# Указатель опубликованных исправлений 1С', '',
             f'В реестре {len(data["issues"])} записей. Найдите номер в [автономной библиотеке](knowledge-library.html) или поиском по этой странице. Проверяйте продукт, точную операцию и сборку во время события. Версия в таблице обозначает указанное в источнике исправление. Прочерк означает, что конкретный релиз установить по этой записи не удалось.', '']
    for product in sorted(groups):
        lines.extend([f'## {label(product)}', '', '| Номер | Что проверить | Версия исправления |', '| --- | --- | --- |'])
        for row in sorted(groups[product], key=lambda item:item['code']):
            title = label(row['title']).replace('|','\\|')
            lines.append(f'| {link(row["code"],row["url"])} | {title} | {label(row.get("version") or "—")} |')
        lines.append('')
    return '\n'.join(lines)+'\n'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--write', action='store_true', help='replace generated Markdown')
    args = parser.parse_args()
    data = json.loads((DOCS/'knowledge-reading.json').read_bytes())
    for name, render in [('knowledge-reading.md',render_reading),('knowledge-defects.md',render_issues)]:
        path = DOCS/name
        expected = render(data)
        if args.write:
            path.write_text(expected, encoding='utf-8', newline='\n')
        elif not path.is_file() or path.read_text(encoding='utf-8') != expected:
            raise SystemExit(f'Stale {name}. Run {Path(__file__).name} --write.')


if __name__ == '__main__':
    main()
