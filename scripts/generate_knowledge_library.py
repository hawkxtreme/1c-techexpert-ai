"""Build or check the standalone, offline HTML reader for the 1C knowledge library."""
import argparse
from hashlib import sha256
from html import escape
import json
import posixpath
from pathlib import Path, PurePosixPath
import re
from stat import S_IMODE
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import quote, unquote, urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from scripts.generate_knowledge_catalog import SECTIONS, group_cards
from scripts.generate_knowledge_reading import check_bibliography
from src.techexpert.knowledge import canonical, configuration_search_names, load_library, search_symptom_pairs


TEMPLATE = ROOT / "scripts/templates/knowledge-library.html"
OUTPUT = ROOT / "docs/knowledge-library.html"
READER_MODULE = "src/techexpert/portal_library.py"
READER_PIN = re.compile(rb"(?m)^(READER_SHA256 = ')[a-f0-9]{64}(')(?=\r?$)")
INLINE = re.compile(r"(`[^`\n]+`|\*\*[^*\n]+?\*\*|\*[^*\n]+?\*|\[[^]\n]+\]\((?:[^()\s]|\([^()\s]*\))+\))")
LIST = re.compile(r"^\s*(?:(\d+)\.|([-*]))\s+(.*)")
HEADING = re.compile(r"^(#{1,6})\s+(.*)")
TABLE_RULE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$")


def web_url(value):
    parts = urlsplit(value)
    return value if parts.scheme in {"https", "http"} and parts.netloc else ""


def inline(text, path, cards_by_path):
    chunks = []
    for index, token in enumerate(INLINE.split(text)):
        if index % 2 == 0:
            chunks.append(escape(token))
        elif token.startswith("`"):
            chunks.append("<code>" + escape(token[1:-1]) + "</code>")
        elif token.startswith("**"):
            chunks.append("<strong>" + inline(token[2:-2], path, cards_by_path) + "</strong>")
        elif token.startswith("*"):
            chunks.append("<em>" + inline(token[1:-1], path, cards_by_path) + "</em>")
        else:
            label, target = token[1:-1].split("](", 1)
            label = inline(label, path, cards_by_path)
            external = web_url(target)
            if external:
                chunks.append(f'<a href="{escape(external, quote=True)}" target="_blank" rel="noreferrer">{label}</a>')
                continue
            relative = unquote(urlsplit(target).path)
            destination = posixpath.normpath(posixpath.join(str(PurePosixPath(path).parent), relative))
            if destination in cards_by_path:
                cid = quote(cards_by_path[destination], safe="")
                chunks.append(f'<a href="#card={cid}" data-card="{cid}">{label}</a>')
            else:
                # Source fixtures and other checkout-only files may not accompany a copied HTML file.
                chunks.append(f'<span class="project-ref" title="{escape(target, quote=True)}">{label}</span>')
    return "".join(chunks)


def markdown(body, path, cards_by_path):
    lines = body.splitlines()
    if lines and lines[0].startswith("# "):
        lines = lines[1:]

    def formatted(value):
        return inline(value, path, cards_by_path)

    def is_table(i):
        return i + 1 < len(lines) and "|" in lines[i] and bool(TABLE_RULE.match(lines[i + 1]))

    def cells(line, tag):
        values = re.split(r"(?<!\\)\|", line.strip().strip("|"))
        return "<tr>" + "".join(f"<{tag}>{formatted(v.strip().replace(chr(92) + '|', '|'))}</{tag}>" for v in values) + "</tr>"

    rendered = []
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip():
            continue
        if line.lstrip().startswith("```"):
            start = i
            while i < len(lines) and not lines[i].lstrip().startswith("```"):
                i += 1
            rendered.append("<pre><code>" + escape("\n".join(lines[start:i])) + "</code></pre>")
            i += 1
        elif heading := HEADING.match(line):
            level = max(2, len(heading[1]))
            rendered.append(f"<h{level}>{formatted(heading[2])}</h{level}>")
        elif is_table(i - 1):
            rows = [cells(line, "th")]
            i += 1
            while i < len(lines) and lines[i].strip().startswith("|"):
                rows.append(cells(lines[i], "td"))
                i += 1
            rendered.append('<div class="table-scroll" tabindex="0" aria-label="Таблица"><table><thead>' +
                            rows[0] + "</thead><tbody>" + "".join(rows[1:]) + "</tbody></table></div>")
        elif entry := LIST.match(line):
            tag = "ol" if entry[1] else "ul"
            items = [entry[3]]
            initial = f' start="{int(entry[1])}"' if entry[1] and entry[1] != "1" else ""
            while i < len(lines):
                next_entry = LIST.match(lines[i])
                if next_entry and bool(next_entry[1]) == bool(entry[1]):
                    items.append(next_entry[3])
                elif lines[i].startswith("  ") and lines[i].strip() and not next_entry:
                    items[-1] += " " + lines[i].strip()
                else:
                    break
                i += 1
            rendered.append(f"<{tag}{initial}>" + "".join("<li>" + formatted(x) + "</li>" for x in items) + f"</{tag}>")
        elif line.startswith("> "):
            rendered.append("<blockquote>" + formatted(line[2:]) + "</blockquote>")
        else:
            paragraph = [line.strip()]
            while (i < len(lines) and lines[i].strip() and not HEADING.match(lines[i]) and not LIST.match(lines[i])
                   and not lines[i].lstrip().startswith(("```", "> ")) and not is_table(i)):
                paragraph.append(lines[i].strip())
                i += 1
            rendered.append("<p>" + formatted(" ".join(paragraph)) + "</p>")
    return "\n".join(rendered)


def measurement_projects(dataset):
    projects = dataset["projects"]
    for project in projects:
        if not (project["code"] and project["title"] and web_url(project["url"])):
            raise ValueError("Expected a named measurement project with a public HTTP(S) URL")
        for table in project["tables"]:
            if table["kind"] not in {"apdex", "duration", "verbal", "conflicts"}:
                raise ValueError(f"Unknown measurement scale in {project['code']}")
            columns = table["columns"]
            if len(columns) < 3 or any(len(row) != len(columns) for row in table["rows"]):
                raise ValueError(f"Measurement row and column widths differ in {project['code']}")
            if table["kind"] == "apdex":
                series = table["series"]
                if (len(series) != len(table["rows"]) or
                        any(len(row) != len(table["periods"]) for row in series)):
                    raise ValueError(f"APDEX positions and period labels differ in {project['code']}")
    return projects


def build_data(library, reading, measurements=None):
    groups = group_cards(library["cards"])
    visible = [card for cards in groups.values() for card in cards]
    by_path = {card["path"]: card["id"] for card in visible}
    data = {
        "revision": library["revision"], "knowledge_digest": library["digest"],
        "articles": [], "materials": [], "issues": [],
    }
    data["projects"] = measurement_projects(measurements) if measurements is not None else []
    for section, cards in groups.items():
        for card in cards:
            article = {
                "id": card["id"], "title": card["title"], "topic": SECTIONS[section][0],
                "type": card["type"], "status": card["status"], "state": card["lifecycle"]["state"],
                "applies": card["applicability"], "environment": card["applicability_constraints"],
                "recorded_environment": card.get("recorded_environment", {}),
                "configuration_search_names": configuration_search_names(card),
                "signs": card["signs"], "symptom_pairs": search_symptom_pairs(library, card),
                "event_types": card.get("event_types", []),
                "basis": card["evidence_basis"],
                "technical_links": card.get("technical_links", []),
                "steps": card["steps"], "related": card["related"], "sources": card["sources"],
                "html": markdown(card["body"], card["path"], by_path),
            }
            if "recorded_environments" in card:
                article["recorded_environments"] = card["recorded_environments"]
            data["articles"].append(article)
    data["sources"] = {key: {field: source.get(field) or "" for field in ("title", "url", "publisher", "version")}
                       for key, source in library["sources"].items()}
    for mode, fields in (("materials", ("title", "topic", "why", "status", "via", "code", "version", "link_state")),
                         ("issues", ("code", "version", "archive_version", "title", "product"))):
        if not isinstance(reading.get(mode), list):
            raise ValueError(f"Expected list of {mode} in the reading index")
        for item in reading[mode]:
            url = web_url(item.get("url", ""))
            if not url or not item.get("title"):
                raise ValueError(f"Expected title and public HTTP(S) URL for {mode} record")
            row = {key: item[key] for key in fields if item.get(key)}
            data[mode].append(dict(row, url=url))
    return data


def render(library, reading, template, measurements=None):
    encoded = json.dumps(build_data(library, reading, measurements), ensure_ascii=False, separators=(",", ":"))
    # The source may contain HTML. Delimiters must stay inert even inside the non-executable JSON script.
    encoded = encoded.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")
    placeholder = "__EMBEDDED_KNOWLEDGE_JSON__"
    if template.count(placeholder) != 1:
        raise ValueError("The HTML template must contain one knowledge payload placeholder")
    return template.replace(placeholder, encoded)


def render_checkout(root, library):
    reading = json.loads((root / "docs/knowledge-reading.json").read_bytes())
    measurements = json.loads((root / "docs/knowledge-measurements.json").read_bytes())
    return render(library, reading, TEMPLATE.read_text(encoding="utf-8"), measurements)


def check_reader_pin(root, page, *, write=False):
    path = root / READER_MODULE
    source = path.read_bytes()
    expected = sha256(canonical(page.encode("utf-8"))).hexdigest().encode("ascii")
    pinned, count = READER_PIN.subn(lambda match: match[1] + expected + match[2], source)
    if count != 1:
        raise ValueError("The portal must declare one offline knowledge reader digest")
    if source == pinned:
        return True
    if not write:
        return False

    # If the two files drift apart, the portal can still search the installed catalogue.
    with NamedTemporaryFile(dir=path.parent, delete=False) as temporary:
        pending = Path(temporary.name)
    try:
        pending.write_bytes(pinned)
        pending.chmod(S_IMODE(path.stat().st_mode))
        if path.read_bytes() != source:
            raise ValueError("The portal module changed while updating the reader digest")
        pending.replace(path)
    finally:
        pending.unlink(missing_ok=True)
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--reading", type=Path, default=ROOT / "docs/knowledge-reading.json")
    parser.add_argument("--measurements", type=Path, default=ROOT / "docs/knowledge-measurements.json")
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    reading = json.loads(args.reading.read_bytes())
    if args.reading.resolve() == (ROOT / "docs/knowledge-reading.json").resolve():
        check_bibliography(reading)
    measurements = json.loads(args.measurements.read_bytes())
    result = render(load_library(ROOT / "knowledge"), reading, TEMPLATE.read_text(encoding="utf-8"), measurements)
    bundled = args.output.resolve() == OUTPUT.resolve()
    if args.write:
        args.output.write_text(result, encoding="utf-8", newline="\n")
        if bundled:
            check_reader_pin(ROOT, result, write=True)
    elif (not args.output.is_file() or args.output.read_text(encoding="utf-8") != result
          or bundled and not check_reader_pin(ROOT, result)):
        print("The offline library is stale. Run python scripts/generate_knowledge_library.py --write", file=sys.stderr)
        return 1
    print(f"Verified offline library: {args.output.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
