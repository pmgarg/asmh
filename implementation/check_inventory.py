#!/usr/bin/env python3
"""Accounting lint, NOT an acceptance oracle or security control."""
import argparse, json, pathlib, sys
p=argparse.ArgumentParser(description=__doc__)
p.add_argument('ledger', type=pathlib.Path)
p.add_argument('--inventory',type=pathlib.Path,default=pathlib.Path(__file__).with_name('baseline-inventory.json'))
a=p.parse_args(); i=json.loads(a.inventory.read_text()); l=json.loads(a.ledger.read_text()); errors=[]
if l.get('baseline',{}).get('zip_sha256') != i['baseline']['zip_sha256']: errors.append('Baseline digest mismatch')
for group,key in [('requirements','req_id'),('stories','id'),('research_cards','inventory_id'),('risks','id')]:
 expected={r[key] for r in i[group]}; actual=set(l.get(group,{}));
 if expected-actual:errors.append(f'{group} missing: {sorted(expected-actual)}')
 if actual-expected:errors.append(f'{group} unknown: {sorted(actual-expected)}')
 for rid,v in l.get(group,{}).items():
  if group!='risks' and v.get('status')=='ACCEPTED':
   if not v.get('evidence') or not v.get('independent_review'): errors.append(f'{group} {rid} accepted without evidence/review reference')
   if group=='requirements' and not v.get('code_refs'):errors.append(f'{rid} accepted without implementation/artifact references')
  if group=='risks' and v.get('status')=='CLOSED' and (not v.get('treatment_evidence') or not v.get('owner_decision')):errors.append(f'{rid} closed without treatment evidence/decision')
 print(f'{group}: {len(expected)} expected, {len(actual)} present; accepted/closed {sum(v.get("status") in ("ACCEPTED","CLOSED") for v in l.get(group,{}).values())}')
for r in i['requirements']:
 if r['mc']=='Yes' and l.get('requirements',{}).get(r['req_id'],{}).get('status') in ('WAIVED','NOT_APPLICABLE','DEFERRED'):errors.append(f'Mandatory control {r["req_id"]} incorrectly waived/deferred')
if set(l.get('phase_reviews',{}))!={str(p['phase']) for p in i['phase_exit_checks']}:errors.append('Phase records missing or extra')
for e in errors:print('ERROR:',e)
print('ACCOUNTING LINT:', 'FAIL' if errors else 'PASS (not implementation acceptance)')
sys.exit(bool(errors))
