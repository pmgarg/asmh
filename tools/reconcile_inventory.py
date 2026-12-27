#!/usr/bin/env python3
"""Reconcile the kit inventory against the actual baseline sources. Usage: reconcile_inventory.py <baseline> <inventory.json>
Ends 1 when anything differs or a source gave no rows to compare (P0C-09: it printed the differences and ended 0)."""
import csv,json,re,sys,os,glob,yaml
root,invp=sys.argv[1],sys.argv[2]; inv=json.load(open(invp)); out={}
# requirements: RTM csv
rtm={r['req_id']:r for r in csv.DictReader(open(os.path.join(root,'07-rtm.csv')))}
ir={r['req_id']:r for r in inv['requirements']}
diff_fields=[k for k in ir and next(iter(ir.values())) if k not in('acceptance_condition',)]
fieldmis=[(k,f) for k in set(rtm)&set(ir) for f in rtm[k] if str(rtm[k][f])!=str(ir[k].get(f))]
srs_ids=set(re.findall(r'\b((?:FR|NFR)-[A-Z]{2,3}-\d{2,3}[a-z]?)\b',open(os.path.join(root,'02-SRS.md')).read()))
out['requirements']=dict(rtm=len(rtm),inventory=len(ir),missing_in_inv=sorted(set(rtm)-set(ir)),extra_in_inv=sorted(set(ir)-set(rtm)),
  mc_rtm=sum(r['mc']=='Yes' for r in rtm.values()),mc_inv=sum(r['mc']=='Yes' for r in ir.values()),
  field_mismatches=fieldmis[:20],n_field_mismatches=len(fieldmis),srs_ids_not_in_rtm=sorted(srs_ids-set(rtm)))
# stories: backlog.md tables
bl=open(os.path.join(root,'06-backlog.md')).read()
bs={m.group(1):m.group(2) for m in re.finditer(r'^\| (S\d+\.\d+\.\d+) \| [SML] \| ([^|]+) \|',bl,re.M)}
ist={s['id']:s for s in inv['stories']}
out['stories']=dict(backlog=len(bs),inventory=len(ist),missing_in_inv=sorted(set(bs)-set(ist)),extra_in_inv=sorted(set(ist)-set(bs)),
  title_mismatch=[k for k in set(bs)&set(ist) if bs[k].strip()!=ist[k]['title'].strip()])
# acceptance catalogue
at=open(os.path.join(root,'09-acceptance-tests.md')).read()
ats=set(re.findall(r'\bAT-[A-Z]+-[A-Z]{2,3}-\d{2,3}[a-z]?\b',at))
need={r['test_id'] for r in rtm.values() if r['test_id']}
out['acceptance']=dict(catalogue_ids=len(ats),rtm_test_ids=len(need),rtm_ids_missing_in_catalogue=sorted(need-ats)[:30],n_missing=len(need-ats))
# fidelity cards
cards=[]
for f in sorted(glob.glob(os.path.join(root,'tools/source-data/fidelity/P*.yaml'))):
    y=yaml.safe_load(open(f)); p=os.path.basename(f)[:-5]
    for n,c in enumerate(y.get('cards',[]),1): cards.append((f'{p}#{n:02d}',c.get('verdict')))
ic={c['inventory_id']:c for c in inv['research_cards']}
from collections import Counter
out['research_cards']=dict(source=len(cards),inventory=len(ic),missing=sorted({c for c,_ in cards}-set(ic)),extra=sorted(set(ic)-{c for c,_ in cards}),
  verdicts=dict(Counter(v for _,v in cards)),verdict_mismatch=[c for c,v in cards if c in ic and ic[c].get('verdict')!=v])
# risks
rr=open(os.path.join(root,'18-open-risk-register.md')).read()
rows={m.group(1):m.group(0) for m in re.finditer(r'^\| (R\d+) \|.*$',rr,re.M)}
iri={r['id']:r for r in inv['risks']}
status=Counter(row.rstrip(' |').split('|')[-1].strip() for row in rows.values())
out['risks']=dict(register=len(rows),inventory=len(iri),missing=sorted(set(rows)-set(iri)),extra=sorted(set(iri)-set(rows)),row_mismatch=[k for k in rows if k in iri and rows[k].strip()!=iri[k]['source_row'].strip()],register_status=dict(status))
# phase exit checks
out['phase_exit_checks']=len(inv['phase_exit_checks'])
# every list above is a list of differences; the counts must agree too, and nothing found is no agreement
differs=[f"{g}.{k}" for g,v in out.items() if isinstance(v,dict) for k,x in v.items() if isinstance(x,list) and x]
q,s,c,r,a=(out[g] for g in ('requirements','stories','research_cards','risks','acceptance'))
differs+=[n for n,x,y in (('requirements.mc',q['mc_rtm'],q['mc_inv']),('requirements.count',q['rtm'],q['inventory']),('requirements.records',q['inventory'],len(inv['requirements'])),
  ('stories.count',s['backlog'],s['inventory']),('stories.records',s['inventory'],len(inv['stories'])),
  ('research_cards.count',c['source'],c['inventory']),('research_cards.records',c['inventory'],len(inv['research_cards'])),
  ('risks.count',r['register'],r['inventory']),('risks.records',r['inventory'],len(inv['risks']))) if x!=y]
differs+=[n for n,x in (('no requirements',q['rtm']),('no stories',s['backlog']),('no cards',c['source']),('no risks',r['register']),('no acceptance tests',a['catalogue_ids']),('no phase exit checks',out['phase_exit_checks'])) if not x]
out['differs']=differs
print(json.dumps(out,indent=1))
sys.exit(1 if differs else 0)
