"""Offline authored knowledge, explicit dependencies and noncausal review flags."""
from datetime import date
import hashlib
import json
from pathlib import Path,PurePosixPath
import re
import stat
import unicodedata
from urllib.parse import urlsplit

from .inputs import InputError,read_snapshot,json_value
from .knowledge_search import EVENT, MAX_EVENTS, SHA256, search
from .storage import ROOT

MAX_CARDS=512
MAX_SOURCES=512
MAX_INDEX_BYTES=4*1024*1024
MAX_CARD_BYTES=64*1024
MAX_README_BYTES=256*1024
MAX_TOTAL=8*1024*1024
ID=re.compile(r'[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z')
ENVIRONMENT=('platform_version','database_mode','dbms_engine','dbms_version','bsp_version',
             'configuration_name','configuration_version')

def canonical(data):return data.decode('utf-8-sig').replace('\r\n','\n').encode('utf-8')
def digest(value):return hashlib.sha256(json.dumps(value,sort_keys=True,ensure_ascii=False,allow_nan=False,separators=(',',':')).encode()).hexdigest()

_INVALID_TEXT = re.compile(r'[\x00-\x08\x0b\x0c\x0e-\x1f]')


def _text(value,limit=8192):
    if not isinstance(value,str) or not value or len(value)>limit or _INVALID_TEXT.search(value):raise InputError('invalid knowledge text')
    return value

def _url(value):
    parsed=urlsplit(_text(value,2048))
    if parsed.scheme!='https' or not parsed.hostname or parsed.username or parsed.password or any(c.isspace() or c in '<>"' for c in value):
        raise InputError('knowledge references require credential-free HTTPS URLs')
    try:parsed.port
    except ValueError as exc:raise InputError('invalid knowledge reference port') from exc
    return value

def validate_environment(value):
    value={} if value is None else value
    if not isinstance(value,dict) or set(value)-set(ENVIRONMENT):raise InputError('invalid applicability environment')
    for item in value.values():_text(item,128)
    return dict(value)

ERP_METADATA_NAME = 'УправлениеПредприятием'
ERP_NAMES = frozenset({
    ERP_METADATA_NAME.casefold(),
    'erp',
    'erp управление предприятием',
    'erp управление предприятием 2',
    'erp 2 (enterprise resource management)',
})


def _configuration_name_key(value):
    key = ' '.join(unicodedata.normalize('NFKC', value).casefold().split())
    key = key.removeprefix('1с:').removeprefix('1c:').strip()
    return 'erp' if key in ERP_NAMES else key


def environment_matches(dimension, reported, recorded):
    if dimension != 'configuration_name':
        return reported == recorded
    return _configuration_name_key(reported) == _configuration_name_key(recorded)


def recorded_environments(card):
    """Read published example environments without treating them as applicability constraints."""
    if 'recorded_environments' in card:
        return card['recorded_environments']
    recorded = card.get('recorded_environment')
    return [recorded] if recorded else []


def configuration_search_names(card):
    constraints = card.get('applicability_constraints', {}).get('configuration_name', ())
    recorded = (example.get('configuration_name') for example in recorded_environments(card))
    if any(_configuration_name_key(name) == 'erp' for name in (*constraints, *recorded) if name):
        return [ERP_METADATA_NAME]
    return []


def applicability_environment(value):
    known = {key: item for key, item in validate_environment(value).items() if item != 'unknown'}
    # The same version number can refer to different DBMS families.
    if 'dbms_engine' not in known:
        known.pop('dbms_version', None)
    return known


def _matches_constraint(dimension, environment, options):
    reported = environment[dimension]
    if any(environment_matches(dimension, reported, option) for option in options):
        return True
    if dimension != 'dbms_version' or environment.get('dbms_engine') != 'sqlserver':
        return False

    from .sqlserver_queries import RELEASES

    # A release named by the card covers builds in that SQL Server major series.
    build = re.fullmatch(r'([1-9][0-9]?)(?:\.0(?:\.[0-9]{1,9}){0,2}|\.x)?', reported.strip(), re.IGNORECASE)
    return build is not None and RELEASES.get(int(build[1])) in options


def _ids(value,limit=64):
    if not isinstance(value,list) or len(value)>limit or any(not isinstance(v,str) or not ID.fullmatch(v) for v in value) or len(set(value))!=len(value):
        raise InputError('invalid knowledge identifier list')
    return value

def _member(root,name):
    if not isinstance(name,str) or not name or '\\' in name or ':' in name or any(ord(c)<32 for c in name):raise InputError('invalid knowledge member')
    path=PurePosixPath(name)
    if path.is_absolute() or '..' in path.parts or path.as_posix()!=name:raise InputError('invalid knowledge member')
    current=root
    for part in path.parts:
        current=current/part;info=current.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:raise InputError('linked knowledge member rejected')
    if not stat.S_ISREG(info.st_mode):raise InputError('knowledge member is not a regular file')
    return current

def _lifecycle(value):
    if value is None:return dict(state='active')
    if not isinstance(value,dict) or set(value)-{'state','reason','effective_at'} or value.get('state') not in ('active','under_review','withdrawn'):
        raise InputError('invalid knowledge lifecycle')
    if value['state']!='active':_text(value.get('reason'),2048)
    if 'reason' in value:_text(value['reason'],2048)
    if 'effective_at' in value:_text(value['effective_at'],128)
    return dict(value)

def _link(value):
    if value is None:return dict(state='not_checked')
    if not isinstance(value,dict) or set(value)-{'state','checked_at','reason'} or value.get('state') not in ('not_checked','available','unavailable'):
        raise InputError('invalid source link state')
    if value['state']!='not_checked':_text(value.get('checked_at'),128)
    for key in ('checked_at','reason'):
        if key in value and value[key] is not None:_text(value[key],2048)
    return dict(value)

def _rights(value):
    if value is None:return dict(status='link_only',basis='Original republication not established; only URL and authored notes are stored.')
    if not isinstance(value,dict) or set(value)-{'status','basis','conditions_url','attribution','allowed_actions'} or value.get('status') not in ('allowed','allowed_with_conditions','link_only','needs_clarification','excluded'):
        raise InputError('invalid source rights state')
    _text(value.get('basis'))
    for key in ('conditions_url','attribution'):
        if key in value:_text(value[key],2048)
    if 'conditions_url' in value:_url(value['conditions_url'])
    actions=value.get('allowed_actions',[])
    if not isinstance(actions,list) or len(actions)>16 or any(not isinstance(a,str) or len(a)>256 for a in actions):raise InputError('invalid permitted source actions')
    return dict(value)

def _validate_source_material(source, rights):
    if 'material_type' not in source:
        return
    if source['material_type'] not in ('text', 'code', 'image', 'test_data'):
        raise InputError('invalid knowledge source material type')
    _text(source.get('title'), 512)
    if 'version' not in source:
        raise InputError('knowledge source needs a version or an explicit unknown value')
    if source['version'] is not None:
        _text(source['version'], 128)
    for field in ('date', 'rights_checked_at'):
        value = source.get(field)
        if field == 'date' and field in source and value is None:
            continue
        try:
            canonical_date = date.fromisoformat(value).isoformat()
        except (TypeError, ValueError) as exc:
            raise InputError('invalid knowledge source ' + field) from exc
        if value != canonical_date:
            raise InputError('invalid knowledge source ' + field)
    if source.get('rights') is None or 'allowed_actions' not in rights or 'attribution' not in rights:
        raise InputError('knowledge source material requires explicit rights and attribution')
    if rights['status'] == 'allowed_with_conditions' and 'conditions_url' not in rights:
        raise InputError('conditional source rights require a conditions URL')


def source_basis(source):
    return {key: value for key, value in source.items()
            if key not in ('link', 'checked_at', 'rights_checked_at')}


def _validate_technical_links(card):
    """Navigation alone never propagates withdrawal or applicability restrictions."""
    if 'technical_links' not in card:
        return  # Older libraries and pinned snapshots contain only identifier lists.
    links = card['technical_links']
    if not isinstance(links, list) or not 1 <= len(links) <= 8:
        raise InputError('invalid technical link count')
    related = set(_ids(card.get('related', [])))
    seen = set()
    required = set()
    for link in links:
        if not isinstance(link, dict) or set(link) != {'target', 'kind', 'basis', 'applicability'}:
            raise InputError('invalid technical link fields')
        target = link['target']
        if (not isinstance(target, str) or target == card['id'] or target in seen or target not in related
                or link['kind'] not in ('requires', 'check', 'hypothesis', 'context', 'example')):
            raise InputError('invalid technical link target or kind')
        if not all(_text(link[key], 512).strip() for key in ('basis', 'applicability')):
            raise InputError('technical link needs a basis and scope')
        if link['kind'] == 'requires':
            required.add(target)
        seen.add(target)
    if required != set(_ids(card.get('depends_on', []))):
        raise InputError('technical links disagree with knowledge dependencies')


def _validate_symptom_pairs(pairs):
    if not isinstance(pairs, list) or len(pairs) > 8:
        raise InputError('invalid knowledge symptom pairs')
    for pair in pairs:
        if not isinstance(pair, list) or len(pair) != 2:
            raise InputError('knowledge symptom pair needs two clues')
        for alternatives in pair:
            if not isinstance(alternatives, list) or not 1 <= len(alternatives) <= 8:
                raise InputError('invalid knowledge clue alternatives')
            for phrase in alternatives:
                if not any(char.isalnum() for char in _text(phrase, 96)):
                    raise InputError('invalid knowledge clue phrase')


def search_symptom_pairs(library, card):
    search_phrases = library.get('search_phrases', {})
    return [*card.get('symptom_pairs', ()), *search_phrases.get(card['id'], ())]


def validate_card_annotations(card):
    _validate_technical_links(card)
    if 'symptom_pairs' in card:
        _validate_symptom_pairs(card['symptom_pairs'])
    event_card = card.get('type') == 'tj_event'
    if not event_card and 'event_types' not in card and 'claims' not in card:
        return
    withdrawn = _lifecycle(card.get('lifecycle'))['state'] == 'withdrawn'
    if 'event_types' in card or (event_card and not withdrawn):
        names = card.get('event_types')
        if (not event_card or not isinstance(names, list) or not 1 <= len(names) <= MAX_EVENTS
                or any(not isinstance(name, str) or not EVENT.fullmatch(name) or name != name.upper() for name in names)
                or len(set(names)) != len(names)):
            raise InputError('invalid knowledge card event types')
    if withdrawn:
        if 'claims' in card:
            raise InputError('withdrawn knowledge card must omit claims')
        return
    if 'claims' not in card and not event_card:
        return
    claims = card.get('claims')
    if not isinstance(claims, list) or not 1 <= len(claims) <= 16:
        raise InputError('knowledge card requires 1..16 annotated claims')
    source_ids = set(_ids(card.get('sources', [])))
    seen = set()
    for item in claims:
        if (not isinstance(item, dict) or set(item) != {'id','status','text','applicability','sources'}
                or not isinstance(item['id'], str) or not ID.fullmatch(item['id']) or item['id'] in seen
                or item['status'] not in ('documented','hypothesis')):
            raise InputError('invalid knowledge claim')
        _text(item['text'],1024)
        _text(item['applicability'],1024)
        sources = _ids(item['sources'],8)
        if set(sources)-source_ids or (item['status']=='documented' and not sources):
            raise InputError('invalid knowledge claim source binding')
        seen.add(item['id'])


def _library_root(root):
    root=Path(ROOT/'knowledge' if root is None else root).absolute()
    if '..' in root.parts:raise InputError('knowledge root must not contain parent traversal')
    # Preserve the selected boundary until every ancestor has been inspected.
    for component in (root,*root.parents):
        info=component.lstat()
        if stat.S_ISLNK(info.st_mode) or getattr(info,'st_file_attributes',0)&0x400:
            raise InputError('linked knowledge root or ancestor rejected')
    return root.resolve()


def _member_digests(members, *, include_snapshot):
    legacy = hashlib.sha256()
    hashes = [] if include_snapshot else None
    for name, data in members:
        legacy.update(('knowledge/' + name).encode('utf-8'))
        legacy.update(data)
        if hashes is not None:
            # Frame the paths and byte hashes separately from the legacy digest.
            hashes.append((name, hashlib.sha256(data).hexdigest()))
    return legacy.hexdigest(), digest(hashes) if hashes is not None else None


def read_member_digests(root, names):
    """Check the exact bytes of the members pinned by a previously validated plan."""
    root = _library_root(root)
    if (root/'README.md').exists() != ('README.md' in names):
        raise InputError('knowledge member list changed')

    def members():
        remaining = MAX_TOTAL
        limits = {'index.json': MAX_INDEX_BYTES, 'README.md': MAX_README_BYTES}
        for name in sorted(names):
            data = read_snapshot(_member(root, name), min(remaining, limits.get(name, MAX_CARD_BYTES)))
            remaining -= len(data)
            yield name, data

    return _member_digests(members(), include_snapshot=True)


def load_library(root=None, *, expected_knowledge_digest=None, include_member_digest=False,
                 include_canonical_hashes=False):
    return _load_library(root, expected_knowledge_digest=expected_knowledge_digest,
                         include_member_digest=include_member_digest,
                         include_canonical_hashes=include_canonical_hashes)


def _load_library(root, *, expected_knowledge_digest=None, include_member_digest=False,
                  include_canonical_hashes=False, verified_members=None):
    if expected_knowledge_digest is not None and (
            not isinstance(expected_knowledge_digest,str) or not SHA256.fullmatch(expected_knowledge_digest)):
        raise InputError('invalid expected knowledge digest')
    root = _library_root(root)

    def read_member(name, limit):
        if verified_members is None:
            return read_snapshot(_member(root, name), limit)
        # Readiness supplies only this pass's inventoried bytes. The library's
        # own per-member and remaining-total bounds still apply.
        data = verified_members.get(name)
        if not isinstance(data, bytes) or len(data) > limit:
            raise InputError('missing or oversized verified knowledge member')
        return data

    metadata = read_member('index.json', MAX_INDEX_BYTES)
    index=json_value(metadata.decode('utf-8'),reject_duplicates=True)
    if not isinstance(index,dict) or type(index.get('schema_version')) is not int or index['schema_version'] not in (1,2):raise InputError('unsupported knowledge index')
    _text(index.get('revision'),128)
    source_items=index.get('sources',[])
    if not isinstance(source_items,list) or len(source_items)>MAX_SOURCES:raise InputError('invalid knowledge source count')
    sources={};cards=[];raw_members={'index.json':metadata};total=len(metadata)
    for item in source_items:
        if not isinstance(item,dict) or not isinstance(item.get('id'),str) or not ID.fullmatch(item['id']) or item['id'] in sources:raise InputError('duplicate or invalid knowledge source')
        _url(item.get('url'))
        if item.get('storage')!='url_only':raise InputError('original source storage is not permitted')
        _text(item.get('checked_at'),128);_text(item.get('publisher'),512)
        rights = _rights(item.get('rights'))
        _validate_source_material(item, rights)
        sources[item['id']]=dict(item,lifecycle=_lifecycle(item.get('lifecycle')),link=_link(item.get('link')),rights=rights)
    entries=index.get('cards')
    if not isinstance(entries,list) or len(entries)>MAX_CARDS:raise InputError('invalid knowledge card count')
    ids=set();paths=set()
    for card in entries:
        required={'id','title','type','status','author','date','revision','applicability','signs','steps','evidence_basis','related','sources','path'}
        if not isinstance(card,dict) or required-set(card):raise InputError('knowledge card metadata missing')
        if set(card)&{'body','content_sha256','metadata_sha256','review_required','technical_truth_judged','link_warnings','reasons'}:
            raise InputError('reserved computed knowledge fields')
        if not isinstance(card['id'],str) or not ID.fullmatch(card['id']) or card['id'] in ids or card['status'] not in ('draft','reviewed','validated_in_lab','deprecated'):raise InputError('invalid card identity/status')
        for key in ('title','author','date','applicability','evidence_basis','type'):_text(card[key])
        if type(card['revision']) not in (str,int) or isinstance(card['revision'],str) and not 1<=len(card['revision'])<=128:raise InputError('invalid card revision')
        for key in ('signs','steps'):
            if not isinstance(card[key],list) or len(card[key])>64:raise InputError('invalid card steps/signs')
            for value in card[key]:_text(value)
        for key in ('related','sources'):_ids(card[key])
        dependencies=_ids(card.get('depends_on',[]));lifecycle=_lifecycle(card.get('lifecycle'))
        if set(card['sources'])-sources.keys():raise InputError('unregistered knowledge source')
        constraints=card.get('applicability_constraints',{})
        if not isinstance(constraints,dict) or set(constraints)-set(ENVIRONMENT):raise InputError('invalid applicability dimensions')
        for values in constraints.values():
            if not isinstance(values,list) or not 1<=len(values)<=64:raise InputError('invalid applicability values')
            for value in values:_text(value,128)
        normalized=dict(card,depends_on=dependencies,lifecycle=lifecycle,applicability_constraints=constraints)
        if 'recorded_environment' in card:
            recorded = card['recorded_environment']
            if not isinstance(recorded, dict) or 'recorded_environments' in card:
                raise InputError('invalid recorded knowledge environment')
            normalized['recorded_environment'] = validate_environment(recorded)
        if 'recorded_environments' in card:
            examples = card['recorded_environments']
            if (not isinstance(examples, list) or not 1 <= len(examples) <= 64
                    or any(not isinstance(example, dict) or not example for example in examples)):
                raise InputError('invalid recorded knowledge environments')
            validated = [validate_environment(example) for example in examples]
            if len({digest(example) for example in validated}) != len(validated):
                raise InputError('duplicate recorded knowledge environment')
            normalized['recorded_environments'] = validated
        validate_card_annotations(normalized)
        body=''
        if lifecycle['state']=='withdrawn':
            if card['path'] is not None:raise InputError('withdrawn card requires a body-free tombstone')
        else:
            path=card['path']
            if not isinstance(path,str) or PurePosixPath(path).suffix!='.md' or path in paths:raise InputError('invalid or repeated knowledge card path')
            data=read_member(path,min(MAX_CARD_BYTES,MAX_TOTAL-total));total+=len(data);raw_members[path]=data;paths.add(path)
            body=canonical(data).decode('utf-8')
        cards.append(dict(normalized,body=body,content_sha256=hashlib.sha256(body.encode()).hexdigest(),metadata_sha256=digest(normalized)))
        ids.add(card['id'])
    search_phrases = index.get('search_phrases', {})
    if not isinstance(search_phrases, dict) or search_phrases.keys() - ids:
        raise InputError('knowledge search phrases require existing cards')
    for pairs in search_phrases.values():
        _validate_symptom_pairs(pairs)
    if any(set(card['related'])-ids or set(card['depends_on'])-ids for card in cards):raise InputError('broken knowledge card relation')
    by_id={card['id']:card for card in cards};visited=set();active=set()
    def visit(cid):
        if cid in active:raise InputError('cyclic knowledge dependency')
        if cid in visited:return
        active.add(cid)
        for dependency in by_id[cid]['depends_on']:visit(dependency)
        active.remove(cid);visited.add(cid)
    for cid in by_id:visit(cid)
    conflicts=index.get('open_conflicts',[])
    if not isinstance(conflicts,list) or len(conflicts)>64:raise InputError('too many knowledge conflicts')
    conflict_ids=set()
    for conflict in conflicts:
        if (not isinstance(conflict,dict) or set(conflict)!={'id','cards','summary'} or not isinstance(conflict.get('id'),str)
            or not ID.fullmatch(conflict['id']) or conflict['id'] in conflict_ids):raise InputError('invalid knowledge conflict')
        members=_ids(conflict['cards'],8)
        if len(members)<2 or set(members)-ids:raise InputError('unresolved conflict positions')
        _text(conflict['summary'],2048);conflict_ids.add(conflict['id'])
    has_readme = (root / 'README.md').exists()
    if verified_members is not None and has_readme != ('README.md' in verified_members):
        raise InputError('knowledge member list changed')
    if has_readme:
        raw_members['README.md'] = read_member('README.md', min(MAX_README_BYTES, MAX_TOTAL-total))
    names = sorted(raw_members)
    legacy, member_digest = _member_digests(((name, raw_members[name]) for name in names),
                                           include_snapshot=include_member_digest)
    fingerprint=dict(index=index,cards=[dict(id=c['id'],content_sha256=c['content_sha256']) for c in cards])
    library_digest=digest(fingerprint)
    if expected_knowledge_digest is not None and expected_knowledge_digest!=library_digest:
        raise InputError('knowledge revision changed; search the current revision again')
    result = dict(schema_version=index['schema_version'],revision=index['revision'],digest=library_digest,legacy_digest=legacy,
        digest_normalization='canonical_json_and_utf8_lf',cards=cards,sources=sources,open_conflicts=conflicts,
        search_phrases=search_phrases,
        package_members=names,original_materials_stored=False,capture_consistency='per_file_stable_reads_not_atomic_library_snapshot')
    if include_member_digest:
        result['members_sha256'] = member_digest
    if include_canonical_hashes:
        result['canonical_member_sha256'] = {
            name: hashlib.sha256(canonical(raw_members[name])).hexdigest() for name in names
        }
    return result

def package_members(root=None):return load_library(root)['package_members']

def card_review(library,card_id,*,environment=None):
    environment=applicability_environment(environment)
    by_id={card['id']:card for card in library['cards']};queue=[card_id];seen=set();reasons=[];links=[];conflicts=[]
    while queue:
        cid=queue.pop(0)
        if cid in seen:continue
        seen.add(cid);card=by_id[cid]
        if card['lifecycle']['state']!='active':reasons.append(dict(code='card_'+card['lifecycle']['state'],card=cid,reason=card['lifecycle'].get('reason')))
        if card['status']=='deprecated':reasons.append(dict(code='card_deprecated',card=cid))
        for key,values in card['applicability_constraints'].items():
            if key in environment and not _matches_constraint(key, environment, values):
                reasons.append(dict(code='outside_recorded_applicability',card=cid,dimension=key,
                                    recorded=values,reported=environment[key]))
        for sid in card['sources']:
            source=library['sources'][sid]
            if source['lifecycle']['state']!='active':reasons.append(dict(code='source_'+source['lifecycle']['state'],card=cid,source=sid,reason=source['lifecycle'].get('reason')))
            if source['rights']['status']=='excluded':reasons.append(dict(code='source_rights_excluded',card=cid,source=sid))
            if source['link']['state']=='unavailable':links.append(dict(code='source_link_unavailable',card=cid,source=sid,url=source['url'],observation=source['link']))
        for conflict in library['open_conflicts']:
            if cid in conflict['cards'] and conflict not in conflicts:
                conflicts.append(conflict);reasons.append(dict(code='open_conflict',card=cid,conflict=conflict['id']))
        queue.extend(card['depends_on'])
    return dict(review_required=bool(reasons),reasons=reasons,link_warnings=links,open_conflicts=conflicts,
        technical_truth_judged=False,requires_applicability_check=True)

def get_card(card_id,*,root=None,expected_knowledge_digest=None):
    library=load_library(root,expected_knowledge_digest=expected_knowledge_digest)
    card=next((c for c in library['cards'] if c['id']==card_id),None)
    if card is None:raise InputError('unknown knowledge card')
    return dict(card,knowledge_revision=library['revision'],knowledge_digest=library['digest'],
        sources_metadata=[library['sources'][s] for s in card['sources']],
        untrusted_reference_content=True,**card_review(library,card_id))
