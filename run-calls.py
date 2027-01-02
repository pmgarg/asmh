"""usage: calls.py FIRST.log SECOND.log (job logs): the scripted calls of both reports: those of the first part are in the second, unchanged and once; the sums fit"""
import json,re,sys
def rep(p):
    t=open(p,encoding='utf-8-sig').read().split('\n'); t=[re.sub(r'^\S+Z ','',l) for l in t]; i=[n for n,l in enumerate(t) if l.strip()=='"accounting": {'][-1]
    a,_=json.JSONDecoder().raw_decode('\n'.join(['{']+t[i+1:])); return a
a,b=map(rep,sys.argv[1:3]); A,B=a['calls'],b['calls']
ids=lambda c:[x['call'] for x in c]
print(len(A),'calls in part 1;',len(B),'in part 2; part 2 repeats no id:',len(set(ids(B)))==len(B),'; part 1 repeats none:',len(set(ids(A)))==len(A))
B_={x['call']:x for x in B}; print('each call of part 1 is in part 2, unchanged:',all(B_.get(x['call'])==x for x in A),'| overlap',len(set(ids(A))&set(ids(B))))
sa,sb=(round(sum(x['charged_usd'] for x in c),6) for c in (A,B)); print('sums',sa,sb,'accounts',a['budget'],b['budget'])
