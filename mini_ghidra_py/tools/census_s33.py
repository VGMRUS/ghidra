import json,collections,subprocess,sys
S='/home/user/ghidra/mini_ghidra_py'
SAMPLES=['s33_v79_40','s33_libm40','s33_v78_valid','s33_v80_fresh21','s33_corpus120','s33_holdout34','s33_pool_rest37','s33_fresh40','s33_v81_gcc40','s33_v82_gcc60','s33_v83_gcc40b','s33_v84_gcc40c']
M='/home/user/ghidra/.venv/bin/python'
import os
from concurrent.futures import ThreadPoolExecutor
JOBS=int(os.environ.get('CENSUS_JOBS', str(min(2, len(os.sched_getaffinity(0))))))
def _run(f):
    # Una muestra por proceso (--jobs 1): evita oversubscription con el pool interno.
    subprocess.run([M,'tools/mini_spec_run.py',f'evidence/s33/{f}.json','--jobs','1'],cwd=S,capture_output=True,timeout=900)
with ThreadPoolExecutor(max_workers=JOBS) as ex:
    list(ex.map(_run, SAMPLES))
tot=0; ok=0; C=collections.Counter(); per={}
for f in SAMPLES:
    d=json.load(open(f'{S}/evidence/s33/{f}.json'))
    rows={l.split('\t')[0]:l.split('\t')[-1] for l in open(f'{S}/evidence/s33/{f}.mini.txt') if '\t' in l}
    o=0
    for k,v in d.items():
        g=' '.join(v['ghidra'].split()); m=' '.join(rows.get(k,'').split())
        gr=g.split('(')[0].rsplit(' ',1)[0]; mr=m.split('(')[0].rsplit(' ',1)[0]
        tot+=1
        if gr==mr: ok+=1; o+=1
        else: C[(gr,mr)]+=1
    per[f]=f'{o}/{len(d)}'
print('per-sample ret:',per)
print('TOTAL ret',ok,'/',tot)
for k,c in C.most_common(15): print(c,k)
