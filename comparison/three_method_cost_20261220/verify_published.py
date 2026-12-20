"""Recompute published timing summaries and all saved Trace models/decisions.

This checks the published observations/features, not unpublished event streams.
"""
import ast,csv,gzip,json,math,statistics
from pathlib import Path
import numpy as np
from scipy.stats import chi2
ROOT=Path(__file__).resolve().parent
facts=json.loads((ROOT/'results.json').read_text(encoding='utf-8'))
items={}
with gzip.open(ROOT/'timing_records.jsonl.gz','rt',encoding='utf-8') as stream:
    for line in stream:
        item=json.loads(line);items[item['path']]=item['record']
rows=[r for r in items.values() if isinstance(r,dict) and r.get('phase') in ('measured','warmup')]
assert len(rows)==468 and sum(r['phase']=='measured' for r in rows)==360
for r in rows:
    assert r['measurement_valid'] and r['request_ns']==r['startup_ns']+r['check_ns']
    assert r['request_ns']==r['result_ready_ns']-r['request_start_ns']
    if r['method']=='trace':assert r['iterations']==100 and not any(r['reserve_failures'].values())
for c in facts['conditions']:
    values=sorted(r['check_ns']/1e6 for r in rows if r['phase']=='measured' and (r['method'],r['visible'],r['state'])==(c['method'],c['visible'],c['state']))
    assert len(values)==30
    assert abs(statistics.median(values)-c['check_ms']['median'])<1e-8
    assert abs(values[math.ceil(.95*len(values))-1]-c['check_ms']['p95'])<1e-8
tree=ast.parse((ROOT/'upstream_trace_evaluate.py').read_text(encoding='utf-8'))
names={'get_stats_shift','get_crits_shift'}
env={'np':np,'chi2':chi2}
exec(compile(ast.Module(body=[n for n in tree.body if isinstance(n,ast.FunctionDef) and n.name in names],type_ignores=[]),'pinned_trace_shift','exec'),env)
q=np.linspace(0,.9,10)[1:]
models=0;decisions=0
for boot in range(1,4):
    for size in (64,512):
        prefix=f'results/boot_{boot:02d}/visible_{size:05d}/trace/'
        cal=[items[prefix+f'calibration_{n:03d}.json'] for n in range(50)]
        values={};counts={}
        for row in cal:
            assert row['measurement_valid'] and not any(row['reserve_failures'].values())
            for name,vector in row['features'].items():
                values.setdefault(name,[]).append(np.asarray(vector));counts[name]=counts.get(name,0)+row['interval_counts'][name]
        mean,var,inv=env['get_stats_shift'](values,50)
        saved=items[prefix+'calibration_summary.json']['model']
        for name in mean:np.testing.assert_allclose(mean[name],saved['mean'][name],rtol=1e-10,atol=1e-8)
        models+=1
        for row in rows:
            if row['method']!='trace' or row['visible']!=size or row['boot_index']!=boot:continue
            vectors={name:[np.asarray(vector)] for name,vector in row['features'].items()}
            p=env['get_crits_shift'](mean,var,inv,counts,vectors,row['interval_counts'],q)
            for name,value in p.items():np.testing.assert_allclose(value,row['pvalues'][name],atol=1e-8,rtol=1e-8)
            assert row['alarm']==any(value<.05 for value in p.values())
            decisions+=1
print(json.dumps(dict(status='pass',measured=360,warmup=108,models=models,trace_decisions=decisions,scope='published timing, feature and model records; no raw-event replay')))
