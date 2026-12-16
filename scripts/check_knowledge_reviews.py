"""Check editorial declarations against the exact knowledge supplied by this checkout."""
import argparse
from datetime import date
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from src.techexpert import knowledge
from src.techexpert.inputs import json_value


VERIFIED = ('reviewed', 'validated_in_lab')
BASELINE = ROOT / 'scripts' / 'knowledge-review-baseline.json'


def fingerprints(library):
    """Include required foundations transitively. Changes to link availability are independent."""
    cards = {card['id']: card for card in library['cards']}
    done = {}

    def visit(cid):
        if cid not in done:
            card = cards[cid]
            metadata = {k: v for k, v in card.items()
                        if k not in ('body', 'metadata_sha256', 'editorial_review')}
            sources = [knowledge.source_basis(library['sources'][sid]) for sid in card['sources']]
            foundations = {dep: visit(dep) for dep in card['depends_on']}
            done[cid] = knowledge.digest(dict(card=metadata, sources=sources, dependencies=foundations))
        return done[cid]

    return {cid: visit(cid) for cid in cards}


def _text(value):
    return isinstance(value, str) and 0 < len(value) <= 2048 and value.strip() and value.isprintable()


def _receipt_errors(card, receipt, expected):
    fields = {'basis_sha256', 'reviewer', 'reviewed_on', 'anonymization', 'rights_check',
              'control', 'procedure', 'result', 'limits', 'claims'}
    if not isinstance(receipt, dict) or set(receipt) != fields:
        return ['missing_or_invalid_review']
    errors = []
    if receipt['basis_sha256'] != expected:
        errors.append('review_basis_changed')
    for key in ('reviewer', 'rights_check', 'control', 'procedure', 'result', 'limits'):
        if not _text(receipt[key]):
            errors.append('invalid_' + key)
    try:
        reviewed = date.fromisoformat(receipt['reviewed_on'])
        if reviewed.isoformat() != receipt['reviewed_on'] or not date.fromisoformat(card['date']) <= reviewed <= date.today():
            errors.append('invalid_review_date')
    except (TypeError, ValueError):
        errors.append('invalid_review_date')
    if 'reviewed_by' in card and card['reviewed_by'] != receipt['reviewer']:
        errors.append('reviewer_mismatch')
    check = receipt['anonymization']
    if (not isinstance(check, dict) or set(check) != {'status', 'basis'}
            or check['status'] != 'checked' or not _text(check['basis'])):
        errors.append('anonymization_not_checked')
    decisions = receipt['claims']
    expected_claims = {c['id']: c['status'] for c in card.get('claims', [])}
    if not expected_claims or not isinstance(decisions, dict) or decisions.keys() != expected_claims.keys():
        errors.append('missing_claim_decisions')
    else:
        for cid, status in expected_claims.items():
            decision = decisions[cid]
            required = 'supported' if status == 'documented' else 'hypothesis'
            if (not isinstance(decision, dict) or set(decision) != {'outcome', 'basis'}
                    or decision['outcome'] != required or not _text(decision['basis'])):
                errors.append('invalid_decision:' + cid)
    return errors


def audit(library, baseline, *, strict=False):
    """Read declarations only. Neither an identity check nor a judgment of technical truth."""
    hashes = fingerprints(library)
    rows = []
    for card in library['cards']:
        cid = card['id']
        if card['status'] not in VERIFIED or card['lifecycle']['state'] != 'active':
            continue
        review = knowledge.card_review(library, cid)
        legacy = 'editorial_review' not in card and baseline.get(cid) == hashes[cid]
        if legacy:
            errors = ['historical_review_incomplete'] if strict else []
        else:
            errors = _receipt_errors(card, card.get('editorial_review'), hashes[cid])
        if review['review_required']:
            errors.append('technical_review_required')
        if any(library['sources'][sid]['rights']['status'] == 'needs_clarification' for sid in card['sources']):
            errors.append('source_rights_unresolved')
        rows.append(dict(id=cid, revision=card['revision'], status=card['status'], basis_sha256=hashes[cid],
                         legacy=legacy, errors=errors, link_warnings=len(review['link_warnings'])))
    return dict(revision=library['revision'], knowledge_digest=library['digest'],
                total=len(library['cards']), drafts=sum(c['status']=='draft' for c in library['cards']),
                historical=sum(row['legacy'] for row in rows), failed=sum(bool(row['errors']) for row in rows),
                reviewer_identity_verified=False, technical_truth_judged=False, reviews=rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--strict', action='store_true', help='also fail on historical missing declarations')
    parser.add_argument('--json', action='store_true', help='include per-card hashes and findings')
    args = parser.parse_args()
    baseline = json_value(BASELINE.read_text(encoding='utf-8'), reject_duplicates=True)
    report = audit(knowledge.load_library(ROOT / 'knowledge'), baseline, strict=args.strict)
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for row in report['reviews']:
            if row['errors']:
                print(row['id'], ', '.join(row['errors']), row['basis_sha256'])
        print('Cards: {total}, drafts: {drafts}, historical without complete review: {historical}, '
              'failed: {failed}. Reviewer identity and technical claims are not verified.'.format(**report))
    return int(bool(report['failed']))


if __name__ == '__main__':
    raise SystemExit(main())
