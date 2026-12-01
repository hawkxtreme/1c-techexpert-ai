"""Pinned, read-only library pages for the local desktop portal."""

from html import escape
from io import BytesIO
from pathlib import Path, PurePosixPath
import secrets
from threading import Lock
from urllib.parse import unquote

from . import input_files, input_zip
from .inputs import InputError
from .knowledge import canonical, get_card, load_library, search


PAGES = ('index.html', 'all-search.html', 'archives.html', 'registries.html')
TEXT_FILES = {'README.md', 'USAGE.md', 'REBUILD.md'}
TEXT_ROOTS = ('plugin/knowledge/', 'references/', 'evaluations/', 'build-info/')
LIMITS = dict(max_files=1024, max_depth=12, max_file_bytes=12 * 1024**2, max_total_bytes=64 * 1024**2)
# The archive's inline search remains in an opaque sandbox. Its relative links
# stay here, and a user can open a bibliographical source in a separate tab.
FRAME_POLICY = ("sandbox allow-scripts allow-popups allow-popups-to-escape-sandbox; "
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                "img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'self'")
FRAME_HEAD = b"""<style>
body>header{display:none}
body.portal-reading .layout{display:grid;grid-template-columns:minmax(230px,1fr) minmax(0,2.1fr);align-items:start;gap:14px}
body.portal-reading .layout>aside{display:none}
body.portal-reading .layout>section{min-width:0;max-height:calc(100vh - 38px);overflow:auto;padding-right:4px}
body.portal-reading .hero{display:none}
body.portal-reading #reader{width:auto;min-width:0;padding:0;margin:0}
body.portal-reading #sheet{padding:18px 22px}
body.portal-reading #sheet h1{font-size:clamp(23px,3vw,34px)}
body.portal-reading #results [aria-current=page]{box-shadow:inset 4px 0 #ffdd00;background:#f7f6ef}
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
  const update = () => {
    const split = !reader.hidden && list.childElementCount > 0;
    document.body.classList.toggle('portal-reading', split);
    if (split) {
      browse.hidden = false;
      if (reader.parentElement !== layout) layout.append(reader);
      const selected = new URLSearchParams(location.hash.slice(1)).get('card');
      for (const link of list.querySelectorAll('a[data-card]')) {
        if (link.dataset.card === selected) link.setAttribute('aria-current', 'page');
        else link.removeAttribute('aria-current');
      }
    } else if (reader.parentElement !== container) {
      container.append(reader);
    }
  };
  new MutationObserver(update).observe(reader, {attributes:true, attributeFilter:['hidden']});
  new MutationObserver(update).observe(document.getElementById('sheet'), {childList:true});
  window.addEventListener('hashchange', update);
  update();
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


def bundled_summary():
    library = load_library()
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
    return dict(title=card['title'], status=card['status'], body=card['body'][:16000],
                review_required=card['review_required'],
                sources=[{key: row.get(key) for key in ('url', 'publisher')}
                         for row in card['sources_metadata']])


class Library:
    def __init__(self, path):
        self.path = Path(path) if path else None
        self.prefix = '/library/' + secrets.token_urlsafe(24) + '/'
        self.lock = Lock()
        self.snapshot = None

    def open(self):
        if self.path is None:
            return bundled_summary()
        with self.lock:
            if self.snapshot is None:
                self.snapshot = self._load()
            _, identity, _ = self.snapshot
        return dict(bundled_summary(), mode='archive', url=self.prefix + 'index.html', sha256=identity['sha256'])

    def _load(self):
        if self.path.suffix.lower() != '.zip':
            raise InputError('Выберите ZIP библиотеки TechExpert.')
        data, identity = input_files.read(self.path, 16 * 1024**2, keep=True)
        members = input_zip.catalogue(BytesIO(data), LIMITS, max_entries=LIMITS['max_files'])
        allowed = {row['relative_path']: row['bytes'] for row in members if _visible(row['relative_path'])}
        if not set(PAGES) <= allowed.keys():
            raise InputError('В ZIP отсутствуют страницы библиотеки TechExpert.')
        index_name = 'plugin/knowledge/index.json'
        if index_name not in allowed:
            raise InputError('В ZIP отсутствует индекс базы знаний.')
        (_, archive_index), = input_zip.members(data, LIMITS, [(index_name, allowed[index_name])])
        from .storage import ROOT
        if canonical(archive_index) != canonical((ROOT / 'knowledge/index.json').read_bytes()):
            raise InputError('Редакция ZIP отличается от редакции плагина. Используйте библиотеку из этого комплекта.')
        return data, identity, allowed

    def page(self, route):
        if not route.startswith(self.prefix) or self.snapshot is None:
            return None
        name = unquote(route[len(self.prefix):], errors='strict')
        data, _, allowed = self.snapshot
        if name not in allowed:
            return None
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
