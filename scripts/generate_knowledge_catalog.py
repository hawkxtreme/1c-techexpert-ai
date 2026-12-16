"""Maintain the complete, human-readable tables of contents in both READMEs."""
import argparse
from collections import defaultdict
from pathlib import Path
import sys
from urllib.parse import quote

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from src.techexpert.knowledge import load_library


START = "<!-- knowledge-catalog:start -->"
END = "<!-- knowledge-catalog:end -->"

# Stable navigation anchors, display order and the question each section answers.
SECTIONS = {
    "forms": ("Формы, отчёты и поиск", "Когда окно становится доступным, что видят сотрудники с разными правами и где теряется время."),
    "queries": ("Запросы и измерение производительности", "Как сравнить два запуска, проверить план и измерить эффект изменения."),
    "writes": ("Проведение, запись и блокировки 1С", "Почему работа по отдельности и одновременно даёт разный результат."),
    "data": ("Регистры, остатки и расчёт итогов", "Где расходятся значения документа, движения регистра, строк отчёта и его итога."),
    "jobs": ("Регламентные и фоновые задания", "Что известно о расписании, очереди, исполнении и готовности результата."),
    "cluster": ("Подключение и кластер 1С", "Почему при работающих службах база остаётся недоступной и как определить нужный узел."),
    "platform": ("Конфигурация и эксплуатация платформы", "Какие настройки, версии и особенности базы проверить при сбое."),
    "updates": ("Обновление, расширения и разработка", "Как выяснить, какой код действует в сеансе и завершились ли изменения конфигурации."),
    "exchange": ("Обмен и веб-сервисы", "Где проследить документ от регистрации изменения до записи у получателя."),
    "webclient": ("Веб-клиент и публикация базы", "Что различается в браузере и тонком клиенте при входе, загрузке файлов, печати и подписи."),
    "remote": ("Удалённые рабочие места и 1С:Линк", "Почему один сотрудник долго входит, теряет подключение, принтер или лицензию при удалённой работе."),
    "peripherals": ("Печать, файлы и торговое оборудование", "Как проверить путь от формы или устройства до нужного файла, штрихкода и печатного результата."),
    "journals": ("Технологический журнал и журнал регистрации", "Как прочитать конкретное событие и восстановить границы наблюдения."),
    "postgres": ("PostgreSQL и Postgres Pro", "Какие сеансы, ожидания, запросы и ресурсы относятся к выбранной операции."),
    "sqlserver": ("Microsoft SQL Server", "Как проверить блокировки, планы, состояние журналов и восстановление базы."),
    "dbops": ("Эксплуатация СУБД", "Какие наблюдения нужны для проверки надёжности, хранения и доступности данных."),
    "systems": ("Windows, Linux и хранилища", "Как связать жалобу с конкретным процессом, диском, сетью или перезапуском."),
    "bulletins": ("Исправления известных ошибок 1С", "Какие версии, операции и данные подпадают под условия опубликованного исправления."),
    "cktp": ("Практика ЦКТП", "Как центры корпоративной технологической поддержки 1С исследовали нагрузку и проверяли результат на крупных внедрениях."),
    "investigation": ("Оценка свидетельств", "Как отличить измеренный факт от гипотезы и определить границы вывода."),
}

SECTION_IDS = {
    "forms": ("PLAYBOOK-SLOW-FORM", "CASE-1C-HIDDEN-LIST", "KB-CLIENT-REFRESH",
              "KB-1C-RIGHTS-VISIBILITY", "KB-1C-FULLTEXT-MISSING", "KB-ENG-DCS-REPEAT",
              "KB-ENG-SORT-REF", "KB-ENG-HIER-EMPTY", "KB-ENG-LIST-DISTINCT", "KB-ENG-ROUND-TRIPS",
              "KB-PLATFORM-PERSONAL-SETTINGS", "KB-PLATFORM-FUNCTIONAL-OPTION"),
    "queries": ("PLAYBOOK-CHANGE-REGRESSION", "KB-APDEX", "KB-1C-QUERY-BATCH", "KB-1C-INDEX",
                "KB-ENG-PAYROLL-SCHEDULE", "KB-ENG-RLS-CACHE", "KB-ENG-JOIN-KEY", "KB-ENG-DCS-FILTER",
                "KB-ENG-SLICE-TOTALS", "KB-QUERY-FIRST-ROW", "CASE-BENCH-CLOSE-PERIOD", "CASE-BENCH-APDEX-SCOPE",
                "KB-INFRA-ERP-RUNTIME-MEMMOVE"),
    "writes": ("KB-1C-MANAGED-LOCK", "KB-1C-OBJECT-VERSION", "KB-1C-JR-ROLLBACK", "KB-ENG-DOC-NUMBER",
               "KB-ENG-SEQ-MULTIPLY", "KB-ENG-SEQ-BOUND", "KB-PLATFORM-NUMBER-PREFIX",
               "KB-WRITE-CANCEL", "KB-WRITE-COLLECTION-SKIP", "CASE-OBS-POSTING-PAUSE",
               "CASE-OBS-OBJECT-READ-VERSION", "CASE-OBS-CRM-LEADING-DIMS"),
    "data": ("KB-ENG-DCS-DRILL", "KB-ENG-TIME-BOUND", "KB-ENG-MARGIN-TOTAL", "KB-PLATFORM-INACTIVE-REGISTER",
             "KB-PLATFORM-DCS-BALANCE", "KB-PLATFORM-SESSION-TIME-ZONE",
             "KB-QUERY-SLICE-FILTER", "KB-QUERY-NULL"),
    "jobs": ("PLAYBOOK-SLOW-JOB", "KB-1C-JOB-SCHEDULE", "SC01-ORDER-LOAD", "SC01-TIME", "SC01-LIFECYCLE",
             "KB-ENG-JOB-FORM-CANCEL", "KB-JOB-EXTERNAL-WAIT", "KB-INFRA-EXCEL-UNATTENDED",
             "KB-INFRA-SERVICE-DRIVE", "KB-INFRA-FULLTEXT-JOBS-MANY-BASES"),
    "cluster": ("KB-RAS-IDENTITY", "KB-LICENSE-ENV", "KB-1C-RPHOST-MEMORY",
                "KB-1C-CLUSTER-PLACEMENT", "KB-1C-CLIENT-ENDPOINT", "KB-PLATFORM-REGISTER-EXISTING-DB",
                "KB-PLATFORM-SESSION-START-LOCK", "CASE-BENCH-IDLE-COPIES", "KB-INFRA-CRASH-DUMP-HISTORY",
                "KB-INFRA-MANAGER-SERVICE-GROWTH", "KB-INFRA-VM-LICENSE-CHANGE"),
    "platform": ("KB-FILE-IB-INTEGRITY", "KB-ENG-CACHE-RETURN", "KB-INFRA-NATIVE-ADDIN"),
    "updates": ("KB-SESSION-EXTENSION-STATE", "KB-PLATFORM-DYNAMIC-SESSION", "KB-PLATFORM-BACKGROUND-FINAL",
                "KB-PLATFORM-EXTENSION-APPLICABILITY", "KB-PLATFORM-REPOSITORY-OTHER-COPY",
                "KB-PLATFORM-EDT-DISCONNECT", "KB-PLATFORM-MIGRATION-FIELD", "KB-PLATFORM-RENAMED-ROLE"),
    "exchange": ("KB-PLATFORM-PREDEFINED-RIB", "KB-PLATFORM-RECORDER-REFERENCE", "KB-SSL-SERVICE-ATTACHMENT",
                 "KB-INFRA-EXCHANGE-MOUNT", "KB-INFRA-BUS-ACCEPTED-BACKLOG", "CASE-OBS-UNF-SERVICE-LINES",
                 "CASE-OBS-TEST-EXCHANGE-READY", "CASE-OBS-XML-EXPORT-STAGES"),
    "webclient": ("KB-WEB-PUBLICATION-AUTH", "KB-HTTP-PUBLICATION-ROUTE", "KB-WEBAPP-PUBLICATION-BUILD",
                  "KB-WEBAPP-FILE-WEB-QUEUE", "KB-WEBAPP-UPLOAD-RACE", "KB-WEBAPP-BROWSER-FILE-DIALOG",
                  "KB-WEBAPP-PRINT-LOGO", "KB-WEBAPP-CRYPTO-LOCAL"),
    "remote": ("KB-INFRA-RDP-PRINTER-LOGIN", "KB-INFRA-RDP-PRINT-QUEUE", "KB-INFRA-RDP-RECONNECT",
               "KB-INFRA-RDP-INPUT-DELAY", "KB-INFRA-LINK-TUNNEL", "KB-INFRA-LINK-LICENSE"),
    "peripherals": ("KB-PLATFORM-TEMP-ATTACHMENT", "KB-PLATFORM-PRINT-LAYOUT", "KB-ENG-REPORT-PRESENT",
                    "KB-INFRA-PDF-LINUX-FONT"),
    "systems": ("KB-ENG-ERP-RSS", "KB-PLATFORM-LINUX-FILE-CASE"),
    "journals": ("KB-JR-READINESS", "KB-SFTP-JOURNAL", "SC01-NATIVE-TJ"),
    "investigation": ("KB-EVIDENCE-CAUSE",),
}
INDEXED_SECTION = {cid: section for section, ids in SECTION_IDS.items() for cid in ids}


def section_for(card):
    """Use explicit editorial categories when provided, then stable IDs and scope."""
    if "catalog_topic" in card:
        section = card["catalog_topic"]
        if section not in SECTIONS:
            raise ValueError(f"Unknown catalog_topic {section!r} for {card['id']}")
        return section
    cid = card["id"]
    if cid in INDEXED_SECTION:
        return INDEXED_SECTION[cid]
    if cid.startswith("CASE-CKTP-"):
        return "cktp"
    if cid.startswith(("CASE-BUL-", "CASE-1C-")):
        return "bulletins"
    if cid.startswith(("KB-EXCHANGE-", "KB-HTTP-", "KB-WEB-", "KB-WEBAPP-")):
        return "exchange"
    if cid.startswith("KB-DEVICE-"):
        return "peripherals"
    if card["path"].startswith("events/"):
        return "journals"
    engines = card.get("applicability_constraints", {}).get("dbms_engine", [])
    if cid.startswith("KB-PG-") or engines == ["postgresql"]:
        return "postgres"
    if cid.startswith("KB-MSSQL-") or engines == ["sqlserver"]:
        return "sqlserver"
    if cid.startswith(("KB-WIN-", "KB-LINUX-", "KB-OS-", "KB-INFRA-")):
        return "systems"
    if Path(card["path"]).name.startswith("dbops-"):
        return "dbops"
    if Path(card["path"]).name.startswith("engineering-"):
        return "queries"
    return "platform"


def group_cards(cards):
    groups = defaultdict(list)
    for card in cards:
        if card.get("lifecycle", {}).get("state") == "withdrawn" or card["status"] == "deprecated":
            continue
        groups[section_for(card)].append(card)
    for section in groups:
        groups[section].sort(key=lambda card: (card["title"].casefold().replace("ё", "е"), card["id"]))
    return {section: groups[section] for section in SECTIONS if groups.get(section)}


def article_line(card, prefix):
    title = card["title"].replace("\\", "\\\\").replace("[", "\\[").replace("]", "\\]")
    path = quote(card["path"], safe="/-_.")
    suffix = " · на пересмотре" if card.get("lifecycle", {}).get("state") == "under_review" else ""
    return f"- [{title}]({prefix}{path}){suffix}"


def catalog_block(library, *, compact, prefix=None):
    groups = group_cards(library["cards"])
    total = sum(len(cards) for cards in groups.values())
    if prefix is None:
        prefix = "knowledge/" if compact else ""
    sections = []
    if compact:
        sections.append(f"**Статей в каталоге — {total}.** Разверните интересующую тему или откройте "
                        "[полное оглавление](knowledge/README.md).")
    else:
        sections.append(f"**Статей — {total}. Тематических разделов — {len(groups)}.** "
                        f"Редакция `{library['revision']}`.")
        topics = ["| Раздел | С чего начать | Статей |", "| --- | --- | ---: |"]
        for section, cards in groups.items():
            heading, description = SECTIONS[section]
            topics.append(f"| [{heading}](#kb-{section}) | {description} | {len(cards)} |")
        sections.append("\n".join(topics))
    for section, cards in groups.items():
        heading, _ = SECTIONS[section]
        entries = "\n".join(article_line(card, prefix) for card in cards)
        if compact:
            sections.append(f"<details>\n<summary>{heading} · {len(cards)}</summary>\n\n{entries}\n\n</details>")
        else:
            sections.append(f'<a name="kb-{section}"></a>\n\n### {heading}\n\n{entries}')
    return "\n\n".join([START, *sections, END])


def update_document(path, block, write):
    current = path.read_text(encoding="utf-8")
    if current.count(START) != 1 or current.count(END) != 1:
        raise ValueError(f"Expected one catalogue block in {path}")
    before, _, remainder = current.partition(START)
    _, marker, after = remainder.partition(END)
    if not marker:
        raise ValueError(f"Reversed catalogue markers in {path}")
    updated = before + block + after
    if updated == current:
        return True
    if write:
        path.write_text(updated, encoding="utf-8", newline="\n")
        return True
    print(f"Stale catalogue in {path}", file=sys.stderr)
    return False


def update_catalogues(root, library, *, write):
    full = update_document(root / "knowledge/README.md", catalog_block(library, compact=False), write)
    compact = update_document(root / "README.md", catalog_block(library, compact=True), write)
    return full and compact


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true", help="update only the marked catalogue blocks")
    args = parser.parse_args()
    library = load_library(ROOT / "knowledge")
    if not update_catalogues(ROOT, library, write=args.write):
        print("To refresh both READMEs run python scripts/generate_knowledge_catalog.py --write", file=sys.stderr)
        return 1
    print("Both tables of contents match the knowledge index.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
