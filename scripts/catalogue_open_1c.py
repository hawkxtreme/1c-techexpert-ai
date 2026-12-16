"""Collect bibliographic links from selected public 1C tables of contents.

Run python scripts/catalogue_open_1c.py OUTPUT.json. Only this explicit editorial
command accesses the network. No article bodies are saved or queued for download.
"""
import argparse
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
from html.parser import HTMLParser
import gzip
import json
from pathlib import Path
import re
import time
from urllib.parse import parse_qs, urlencode, urljoin, urlsplit, urlunsplit
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[1]
GLOSSARY = "https://v8.1c.ru/platforma/glossary/"
STANDARDS = "https://v8std.ru/"
BLOG = "https://wonderland.v8.1c.ru/blog/"
INFO = "https://infostart.ru/1c/articles/administrirovanie_bd/"
INFO_WIDE = "https://infostart.ru/1c/articles/"
METHOD = "https://1c-dn.com/library/methodology/"
CHANNELS = {
    GLOSSARY: ("Фирма 1С · толковый словарь платформы", "Термины и механизмы платформы"),
    STANDARDS: ("v8std.ru · каталог стандартов", "Стандарты разработки 1С"),
    BLOG: ("Фирма 1С · Заметки из Зазеркалья", "Развитие технологической платформы"),
    INFO: ("Инфостарт · База данных", "Базы данных и эксплуатация 1С"),
    METHOD: ("1C Developer Network · Best Practices", "Методики разработки 1С"),
    INFO_WIDE: ("Инфостарт · тематический отбор по всем статьям", "Технические темы 1С"),
}
INFO_SOURCES = (INFO, INFO_WIDE)
TECH_SECTIONS = {
    "administrirovanie_bd", "priemy_i_metody_razrabotki",
    "sistemnoe_administrirovanie", "integraciya_i_obmen_dannymi",
}
OTHER_TAG = re.compile("нейросети|карьера|о жизни|персонал|обзор мероприятия|продажи и маркетинг", re.I)
OTHER_TITLE = re.compile(r"\bваканси|\bвебинар состоится|приглашаем на|обзор вакансий|промокод|перепечатк|\bвзлом|эксплоит|обход лиценз|снять защиту|брутфорс", re.I)
VOID = set("area base br col embed hr img input link meta param source track wbr".split())
CAP = 4 * 1024**2
INCIDENT_TERMS = {
    "Блокировки и тайм-ауты": r"взаимоблокиров|управляем.{1,4} блокиров|ожидан.{1,4} блокиров|блокировк.{1,3} (?:данн|субд|транзакц|postgres|sql)|\bdeadlock|\btimeout|тайм.?аут|истекло время ожидания",
    "Отклик, нагрузка и ресурсы": r"медленн|тормоз|зависа|подвиса|узк.{1,3} мест|утечк.{1,3} памят|нехватк.{1,3} памят|потреблен.{1,4} памят|загрузк.{1,3} процессора|очеред.{1,3} диск|\bapdex|нагрузочн.{1,3} тест|длительн.{1,3} запрос|производительност",
    "Ошибки и сбои": r"\bошибк[аиуе]\b|\bошибок\b|аварийн.{1,3} заверш|\bсбо[йияев]+\b|падени.{0,1} сервер|обрыв.{0,2} соединен|разрыв.{0,2} соединен|потер.{1,3} соединен|\bнедоступ|поврежден|повреждён|нарушени.{0,1} целостност",
    "Журналы, трассировка и замеры": r"технологическ.{1,4} журнал|тех.?журнал|журнал.{0,2} регистрац|трассировк|замер.{0,2} (?:произв|времен)|план.{0,2} запрос|\bextended events|\bpg_stat_statements|\bwait stats",
    "Восстановление после потери данных": r"восстановлени.{0,1} (?:потерян|данных|баз[ыау]|поврежд|резервной копии)|восстановить (?:данные|базу|удален|удалён)|потер.{1,3} данн",
}


class IndexParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parents = []
        self.anchor = None
        self.rows = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag not in VOID:
            self.parents.append((tag, frozenset((attrs.get("class") or "").split())))
        if tag == "a":
            self.anchor = (attrs.get("href") or "", [], list(self.parents))

    def handle_endtag(self, tag):
        if tag == "a" and self.anchor:
            href, parts, ancestors = self.anchor
            self.rows.append((href, " ".join(" ".join(parts).split()), ancestors))
            self.anchor = None
        for index in range(len(self.parents) - 1, -1, -1):
            if self.parents[index][0] == tag:
                del self.parents[index:]
                break

    def handle_data(self, data):
        if self.anchor:
            self.anchor[1].append(data)


def fetch(url):
    headers = {"User-Agent": "TechExpertBibliography/1.0 (public tables of contents)"}
    with urlopen(Request(url, headers=headers), timeout=20) as response:
        data = response.read(CAP + 1)
        if len(data) > CAP:
            raise ValueError("HTML index is larger than the allowed size")
        if urlsplit(response.url).netloc != urlsplit(url).netloc:
            raise ValueError("The index redirected to a different site")
        encoding = response.headers.get_content_charset()
        if not encoding:
            match = re.search(br'charset=["\x27\s]*([a-z0-9_-]+)', data[:10000], re.I)
            encoding = match[1].decode("ascii") if match else "utf-8"
        parser = IndexParser()
        parser.feed(data.decode(encoding))
        return parser.rows, sha256(data).hexdigest()


def pagination(channel, url, href):
    target = urlsplit(urljoin(url, href))
    numbers = parse_qs(target.query).get("PAGEN_1", [])
    if target.netloc != urlsplit(channel).netloc or len(numbers) != 1 or not numbers[0].isdigit():
        raise ValueError(f"Unexpected next-page link in {url}")
    path = target.path
    if channel in INFO_SOURCES and path != urlsplit(channel).path:
        raise ValueError(f"Unexpected catalogue path in {url}")
    if channel == BLOG and not path.startswith("/blog/"):
        raise ValueError(f"Unexpected blog path in {url}")
    # The publisher sometimes prints the current article's slug or a stray
    # quotation mark in the archive pager. Fetch the index itself at that page.
    return urlunsplit(("https", target.netloc, urlsplit(channel).path,
                       urlencode({"PAGEN_1": numbers[0]}), ""))


def classify(channel, raw, url):
    records = {}
    children = []
    last_article = None
    for href, title, parents in raw:
        if not href or not title:
            continue
        target = urlsplit(urljoin(url, href))
        if target.netloc != urlsplit(channel).netloc or target.scheme not in ("http", "https"):
            continue
        path = target.path
        link = urlunsplit(("https", target.netloc, path, "", ""))
        classes = set().union(*(part[1] for part in parents))
        if (channel == BLOG and title == "Вперед") or (channel in INFO_SOURCES and title == "Следующая"):
            children.append(pagination(channel, url, href))
            continue
        if channel == METHOD and "preview-block" in classes and "title" in classes:
            if path.startswith("/library/"):
                children.append(link)
                records.setdefault(link, {"title": title, "tags": set()})
            continue
        if channel in INFO_SOURCES and "public-tag" in classes:
            parts = path.strip("/").split("/")
            if last_article and len(parts) == 4 and parts[:2] == ["1c", "articles"] and parts[2] in TECH_SECTIONS and not OTHER_TAG.search(title):
                records[last_article]["tags"].add(title)
            continue
        is_article = (
            channel == GLOSSARY and "dictionary-page" in classes and path.startswith("/platforma/")
            and any(tag == "li" for tag, _ in parents) and "/glossary/" not in path
            or channel == STANDARDS and re.fullmatch(r"/std/\d+/", path)
            and "md-nav__link" in classes
            or channel == BLOG and "blog-record" in classes and any(tag == "h3" for tag, _ in parents)
            and path.startswith("/blog/")
            or channel in INFO_SOURCES and "publication-name" in classes and re.fullmatch(r"/1c/articles/\d+/", path)
            or channel == METHOD and "preview-block" in classes and "text" in classes
            and path.startswith("/library/") and any(tag == "li" for tag, _ in parents)
        )
        if is_article:
            last_article = link
            records.setdefault(link, {"title": title, "tags": set()})
    return records, list(dict.fromkeys(children))


def collect(channel):
    label, topic = CHANNELS[channel]
    pending = deque([channel])
    seen = set()
    all_targets = set()
    rejected = Counter()
    items = {}
    pages = []
    errors = []
    while pending:
        url = pending.popleft()
        if url in seen:
            continue
        if len(seen) >= 300:
            errors.append({"url": url, "reason": "300 index pages reached"})
            break
        seen.add(url)
        try:
            rows, checksum = fetch(url)
            articles, children = classify(channel, rows, url)
            if not articles and not children and channel != METHOD:
                raise ValueError("No matching article links on the index page")
            if channel in (*INFO_SOURCES, BLOG) and all_targets and articles and not articles.keys() - all_targets:
                raise ValueError("Page repeated previously recorded articles")
        except (OSError, UnicodeError, ValueError) as error:
            errors.append({"url": url, "reason": str(error)})
            continue
        pages.append({"url": url, "sha256": checksum, "links": len(articles), "next_indexes": children})
        for address, record in articles.items():
            if address in all_targets:
                continue
            all_targets.add(address)
            tags = sorted(record["tags"])
            if channel in INFO_SOURCES and OTHER_TITLE.search(record["title"]):
                rejected["title_outside_scope"] += 1
                continue
            if channel == INFO_WIDE and not tags:
                rejected["no_selected_technical_subject_tag"] += 1
                continue
            items[address] = {
                "title": record["title"], "url": address, "topic": tags[0] if tags else topic,
                "via": url, "publisher_catalogue": label,
                "status": "listed_in_public_index",
                "why": "Найдено в открытом оглавлении. " + label + (". Рубрики издателя — " + ", ".join(tags) if tags else "") + ". Содержание и применимость статьи отдельно не оценивались.",
            }
        pending.extend(child for child in children if child not in seen)
        if pending:
            time.sleep(0.4)
    # An explicitly linked subcategory may also appear as an item in its parent.
    # Keep an article that was probed as a potential subindex and had no child links.
    directory_urls = {page["url"] for page in pages if page["next_indexes"] or page["links"]}
    for address in directory_urls:
        items.pop(address, None)
    return list(items.values()), {
        "channel": label, "url": channel,
        "scope": "Публичные ссылки из указателя" + (" и последовательной пагинации." if channel in (*INFO_SOURCES, BLOG) else " и его явных подрубрик." if channel == METHOD else " на одной странице."),
        "seen": len(items) + sum(rejected.values()), "accepted": len(items), "excluded_by_filter": dict(rejected),
        "remaining": errors if errors else "Указанные страницы оглавления исчерпаны; тексты статей отдельно не проверялись.",
        "pages": pages, "errors": errors,
    }


def read_json(path):
    data = path.read_bytes()
    return json.loads(gzip.decompress(data) if path.suffix == ".gz" else data)


def incident_index(paths):
    groups = {section: [] for section in INCIDENT_TERMS}
    patterns = {section: re.compile(regex, re.I) for section, regex in INCIDENT_TERMS.items()}
    matched = set()
    for path in paths:
        for row in read_json(path)["candidates"]:
            if row["url"] in matched or urlsplit(row["url"]).netloc != "infostart.ru":
                continue
            section = next((name for name, pattern in patterns.items() if pattern.search(row["title"])), None)
            if section:
                groups[section].append(row)
                matched.add(row["url"])
    lines = ["# Что читать по признакам инцидента 1С", "",
             f"В этой подборке {len(matched)} публикаций Infostart. В заголовке каждой прямо назван признак, диагностический метод или задача восстановления. "
             "Выберите раздел по жалобе пользователя и сверьте условия у автора. "
             "Здесь проверено присутствие публикации в оглавлении издателя. Отдельную оценку технических утверждений содержат [карточки эксперта](../knowledge/README.md).", ""]
    for number, (section, items) in enumerate(groups.items(), 1):
        lines.append(f"- [{section}](#selection-{number}) · {len(items)}")
    for number, (section, items) in enumerate(groups.items(), 1):
        lines.extend(["", f'<a id="selection-{number}"></a>', "", "## " + section, ""])
        for item in sorted(items, key=lambda row: row["title"].casefold()):
            title = re.sub(r"([\\\[\]])", r"\\\1", item["title"])
            lines.append(f"- [{title}](<{item['url']}>) · {item['topic']}")
    return "\n".join(lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--existing-index", type=Path, default=ROOT / "knowledge/index.json")
    parser.add_argument("--all-infostart", action="store_true", help="Scan the broad article index rather than the five focused catalogues.")
    parser.add_argument("--exclude-catalogue", type=Path, help="Also exclude URLs of a previously collected JSON listing.")
    parser.add_argument("--incident-titles", type=Path, nargs="+", metavar="CATALOGUE",
                        help="Create a local Markdown index of explicit incident terms in Infostart titles. No network requests.")
    args = parser.parse_args()
    if args.incident_titles:
        args.output.write_text(incident_index(args.incident_titles), encoding="utf-8", newline="\n")
        return
    existing = {source["url"].rstrip("/") for source in read_json(args.existing_index)["sources"]}
    if args.exclude_catalogue:
        prior = read_json(args.exclude_catalogue)
        existing.update(row["url"].rstrip("/") for row in prior["candidates"])
    candidates = []
    coverage = []
    known = set(existing)
    channels = [INFO_WIDE] if args.all_infostart else [url for url in CHANNELS if url != INFO_WIDE]
    with ThreadPoolExecutor(max_workers=len(channels)) as pool:
        for items, receipt in pool.map(collect, channels):
            counts = Counter()
            for item in items:
                key = item["url"].rstrip("/")
                if key in known:
                    counts["duplicates"] += 1
                    continue
                known.add(key)
                candidates.append(item)
                counts["accepted"] += 1
            receipt["accepted"] = counts["accepted"]
            receipt["duplicates"] = counts["duplicates"]
            coverage.append(receipt)
            print(receipt["channel"], receipt["seen"], receipt["accepted"], len(receipt["pages"]), receipt["errors"])
    args.output.parent.mkdir(exist_ok=True, parents=True)
    data = (json.dumps({"candidates": candidates, "coverage": coverage}, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    args.output.write_bytes(gzip.compress(data, mtime=0) if args.output.suffix == ".gz" else data)
    if any(receipt["errors"] for receipt in coverage):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
