"""Pinned, read-only library pages for the local desktop portal."""

from hashlib import sha256
from html import escape
from io import BytesIO
import json
from pathlib import Path, PurePosixPath
import secrets
from threading import Lock
from urllib.parse import unquote

from . import input_files, input_zip
from .inputs import InputError
from .knowledge import canonical, get_card, load_library, search
from .storage import ROOT


PAGES = ('index.html', 'all-search.html', 'archives.html', 'registries.html')
READER = ROOT / 'docs/knowledge-library.html'
# Updated by scripts/generate_knowledge_library.py --write.
READER_SHA256 = '274b0bdd1f9207f423716c968005c18c97f1cc011bdc71059c6ed6c243b9dc49'
CATALOGUE_SCRIPT = b'<script id="library" type="application/json">'
TEXT_FILES = {'README.md', 'USAGE.md', 'REBUILD.md'}
TEXT_ROOTS = ('plugin/knowledge/', 'references/', 'evaluations/', 'build-info/')
LIMITS = dict(max_files=1024, max_depth=12, max_file_bytes=12 * 1024**2, max_total_bytes=64 * 1024**2)
# The archive's inline search remains in an opaque sandbox. Its relative links
# stay here, and a user can open a bibliographical source in a separate tab.
FRAME_POLICY = ("sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox; "
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
FRAME_HEAD = b"""<style>
body>header,.extra-nav,.tabs{display:none}
body:not(.portal-reading) #browse .hero-inner{display:flex;flex-wrap:wrap;align-items:center;gap:12px 24px;padding-block:18px}
body:not(.portal-reading) #browse .hero h1{font-size:clamp(23px,2.4vw,30px);letter-spacing:-.03em}
body:not(.portal-reading) #browse .search-field{flex:1 1 350px;margin:0}
body.portal-reading .layout{display:grid;grid-template-columns:minmax(230px,1fr) minmax(0,2.1fr);align-items:start;gap:14px}
body.portal-reading .layout>aside{display:none}
body.portal-reading .layout>section{min-width:0;max-height:calc(100vh - 38px);overflow:auto;padding-right:4px}
body.portal-reading .hero{display:none}
body.portal-reading #reader{width:auto;min-width:0;padding:0;margin:0}
body.portal-reading #sheet{padding:18px 22px}
body.portal-reading #sheet h1{font-size:clamp(23px,3vw,34px)}
body.portal-reading #results [aria-current=page]{box-shadow:inset 4px 0 #ffdd00;background:#f7f6ef}
body.single-article #browse .layout{display:none}
body.single-article #reader{width:100%;max-width:980px;margin:0 auto;padding:10px clamp(18px,3vw,40px) 28px}
body.measurement-guide #browse,body.measurement-guide #back{display:none}
body.measurement-guide #reader{max-width:980px;margin:0 auto;padding:18px 22px 30px}
body.measurement-guide #sheet{padding:22px clamp(18px,3vw,40px)}
body.measurement-guide #sheet h1{font-size:clamp(25px,3vw,37px)}
@media(max-width:750px){
  body.portal-reading .layout{grid-template-columns:minmax(0,1fr)}
  body.portal-reading .layout>section{display:none}
}
</style>
<script>
document.addEventListener('DOMContentLoaded', () => {
  const reader = document.getElementById('reader');
  const browse = document.getElementById('browse');
  const list = document.getElementById('results');
  const layout = browse?.querySelector('.layout');
  if (!reader || !list || !layout) return;
  const container = reader.parentElement;
  const first = new URLSearchParams(location.hash.slice(1));
  // A direct guide lives in a dedicated frame. A search from the same
  // connections page must retain its search field and results instead.
  const fromGuide = Boolean(first.get('card')) && ['measurement', 'connections'].includes(first.get('from'));
  const update = () => {
    const guided = fromGuide && !reader.hidden;
    const selected = new URLSearchParams(location.hash.slice(1)).get('card');
    const links = list.querySelectorAll('a[data-card]');
    const reading = !guided && !reader.hidden && links.length > 0;
    const single = reading && links.length === 1 && links[0].dataset.card === selected;
    const split = reading && !single;
    document.body.classList.toggle('measurement-guide', guided);
    document.body.classList.toggle('portal-reading', reading);
    document.body.classList.toggle('single-article', single);
    if (split) {
      browse.hidden = false;
      if (reader.parentElement !== layout) layout.append(reader);
      for (const link of links) {
        if (link.dataset.card === selected) link.setAttribute('aria-current', 'page');
        else link.removeAttribute('aria-current');
      }
    } else if (reader.parentElement !== container) {
      container.append(reader);
    }
  };
  new MutationObserver(update).observe(reader, {attributes:true, attributeFilter:['hidden']});
  new MutationObserver(update).observe(list, {childList:true});
  new MutationObserver(update).observe(document.getElementById('sheet'), {childList:true});
  // Only an explicit lookup from the base list may open the sole full match.
  // Remove its marker before opening so browser Back stays on the results.
  function receiveLookup(initial) {
    const params = new URLSearchParams(location.hash.slice(1));
    const input = document.getElementById('search');
    if (!input || !reader.hidden || fromGuide || params.has('card')) return;
    if (params.get('from') === 'connections' && params.get('mode') === 'articles' &&
        input.value && input.value === params.get('q') && !params.has('topic')) {
      params.delete('from');
      history.replaceState(null, '', '#' + params.toString());
      const links = list.querySelectorAll('a[data-card]');
      if (links.length === 1 && document.getElementById('basisNote')?.hidden &&
          document.getElementById('more')?.hidden) {
        links[0].click();
        return;
      }
    } else if (!initial) return;
    input.focus({preventScroll:true});
  }
  window.addEventListener('hashchange', () => { update(); receiveLookup(false); });
  update();
  receiveLookup(true);
});

document.addEventListener('click', event => {
  const link = event.target.closest?.('a[href]');
  if (!link) return;
  if (new URL(link.href).origin === location.origin) {
    link.target = '_self';
  } else {
    link.target = '_blank';
    link.rel = 'noopener noreferrer';
  }
}, true);
</script>"""


def _visible(name):
    return name in PAGES or name in TEXT_FILES or (
        name.startswith(TEXT_ROOTS) and PurePosixPath(name).suffix in ('.md', '.json')
    )


def bundled_summary(library):
    return dict(mode='bundled', revision=library['revision'], cards=len(library['cards']), digest=library['digest'])


def bundled_search(data):
    if set(data) != {'query'}:
        raise InputError('Укажите симптом или код для поиска.')
    result = search(data['query'], limit=20, excerpt_chars=0)
    return dict(digest=result['knowledge_digest'], total=result['total_matches'],
                cards=[{key: hit[key] for key in ('id', 'title', 'status', 'hypothesis_only')}
                       for hit in result['matches']])


def bundled_card(data):
    if (set(data) != {'id', 'digest'} or not isinstance(data['digest'], str)
            or not isinstance(data['id'], str) or not 1 <= len(data['id']) <= 128):
        raise InputError('Выберите карточку из текущей выдачи.')
    card = get_card(data['id'], expected_knowledge_digest=data['digest'])
    result = dict(title=card['title'], status=card['status'], body=card['body'][:16000],
                  review_required=card['review_required'], applicability=card['applicability'],
                  applicability_constraints=card['applicability_constraints'], signs=card['signs'], steps=card['steps'],
                  recorded_environment=card.get('recorded_environment', {}),
                  sources=[{key: row.get(key) for key in ('url', 'title', 'publisher')}
                           for row in card['sources_metadata']])
    if 'recorded_environments' in card:
        result['recorded_environments'] = card['recorded_environments']
    return result


def _bundled_html():
    if not READER.is_file():
        return None
    content, _ = input_files.read(READER, LIMITS['max_file_bytes'], keep=True)
    return content if sha256(canonical(content)).hexdigest() == READER_SHA256 else None


def _reader_parts(page):
    before, marker, tail = page.partition(CATALOGUE_SCRIPT)
    content, end, after = tail.partition(b'</script>')
    if not (marker and end):
        return None
    return before + marker, content, end + after


def _reader_payload(parts):
    payload = json.loads(parts[1])
    if not isinstance(payload, dict) or not isinstance(payload.get('articles'), list):
        raise InputError('Повреждён каталог статей.')
    return payload


def _bound_reader(library):
    try:
        page = _bundled_html()
        parts = _reader_parts(page) if page is not None else None
        if parts is None:
            return None
        payload = _reader_payload(parts)
    except (OSError, ValueError):
        return None
    if payload.get('revision') != library['revision'] or payload.get('knowledge_digest') != library['digest']:
        return None
    return parts, payload


def _employee_reader(parts, payload):
    payload = dict(payload, employee_portal=True, materials=[], issues=[], projects=[])
    encoded = json.dumps(payload, ensure_ascii=False, separators=(',', ':'))
    encoded = encoded.replace('&', '\\u0026').replace('<', '\\u003c').replace('>', '\\u003e')
    return parts[0] + encoded.encode('utf-8') + parts[2]


class ArchiveRevisionMismatch(InputError):
    """The selected archive and the installed library have different indexes."""


class ArchiveContentMismatch(InputError):
    """The selected archive contains articles from a different snapshot."""


class Library:
    def __init__(self, path):
        self.path = Path(path) if path else None
        self.prefix = '/library/' + secrets.token_urlsafe(24) + '/'
        self.lock = Lock()
        self.snapshot = None
        self.bundled_digest = None
        self.bundled_html = None

    def bundled_view(self):
        with self.lock:
            library = load_library()
            summary = bundled_summary(library)
            if self.bundled_digest != library['digest']:
                reader = _bound_reader(library)
                self.bundled_html = _employee_reader(*reader) if reader is not None else None
                self.bundled_digest = library['digest'] if reader is not None else None
            if self.bundled_html is None:
                summary['reader_unavailable'] = True
            else:
                summary['url'] = self.prefix + 'index.html'
        return summary

    def open(self):
        if self.path is None:
            return self.bundled_view()
        with self.lock:
            if self.snapshot is None:
                self.snapshot = self._load()
            return dict(self.snapshot[3])

    def _load(self):
        if self.path.suffix.lower() != '.zip':
            raise InputError('Выберите ZIP библиотеки TechExpert.')
        data, identity = input_files.read(self.path, 16 * 1024**2, keep=True)
        members = input_zip.catalogue(BytesIO(data), LIMITS, max_entries=LIMITS['max_files'])
        allowed = {row['relative_path']: row['bytes'] for row in members if _visible(row['relative_path'])}
        if 'index.html' not in allowed:
            raise InputError('В ZIP отсутствует страница базы знаний TechExpert.')
        index_name = 'plugin/knowledge/index.json'
        if index_name not in allowed:
            raise InputError('В ZIP отсутствует индекс базы знаний.')
        (_, archive_index), (_, landing) = input_zip.members(
            data, LIMITS, [(index_name, allowed[index_name]), ('index.html', allowed['index.html'])])
        library = load_library(include_canonical_hashes=True)
        pinned = {'plugin/knowledge/' + name: checksum
                  for name, checksum in library['canonical_member_sha256'].items()}
        if sha256(canonical(archive_index)).hexdigest() != pinned[index_name]:
            raise ArchiveRevisionMismatch('Редакция ZIP отличается от редакции плагина.')

        archive_members = [(name, allowed[name]) for name in pinned if name != index_name and name in allowed]
        for name, content in input_zip.members(data, LIMITS, archive_members):
            if sha256(canonical(content)).hexdigest() != pinned[name]:
                raise ArchiveContentMismatch('Статьи в ZIP отличаются от редакции плагина.')
        allowed = {name: size for name, size in allowed.items()
                   if not name.startswith('plugin/knowledge/') or name in pinned}

        archived_reader = _reader_parts(landing)
        if archived_reader is not None:
            installed = _bound_reader(library)
            archived = _reader_payload(archived_reader)
            if installed is None:
                raise InputError('Не удалось сверить автономную страницу из комплекта.')
            current = installed[1]
            if (archived.get('knowledge_digest', library['digest']) != library['digest'] or
                    any(archived.get(key) != current[key] for key in ('revision', 'articles', 'sources'))):
                raise ArchiveContentMismatch('Статьи в ZIP отличаются от редакции плагина.')
            landing = _employee_reader(*installed)
        summary = dict(bundled_summary(library), mode='archive', url=self.prefix + 'index.html',
                       sha256=identity['sha256'])
        return data, allowed, landing, summary

    def page(self, route):
        if not route.startswith(self.prefix):
            return None
        name = unquote(route[len(self.prefix):], errors='strict')
        snapshot = self.snapshot
        if snapshot is None:
            if name != 'index.html' or self.bundled_html is None:
                return None
            body = self.bundled_html
        else:
            data, allowed, landing, _ = snapshot
            if name not in allowed:
                return None
            if name == 'index.html':
                body = landing
            else:
                (_, body), = input_zip.members(data, LIMITS, [(name, allowed[name])])
        if name in PAGES:
            if b'</head>' in body:
                return body.replace(b'</head>', FRAME_HEAD + b'</head>', 1)
            return body.replace(b'</style>', b'</style>' + FRAME_HEAD, 1)
        title = escape(PurePosixPath(name).name)
        text = escape(body.decode('utf-8-sig'))
        return (f'<!doctype html><html lang="ru"><meta charset="utf-8"><title>{title}</title>'
                '<style>body{margin:24px;color:#262820;background:#faf9f5;font:15px/1.5 system-ui}'
                'pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit}</style>'
                f'<a href="{self.prefix}index.html">← Библиотека</a><h1>{title}</h1>'
                f'<pre>{text}</pre></html>').encode('utf-8')
