"""Replay saved collector payloads and summarize this one-boot pilot."""
from pathlib import Path
import collections,csv,hashlib,json,math,shutil,statistics,struct,sys
ROOT=Path(__file__).resolve().parent
# Replays recorded observations; does not attach probes or run the fixture filter.
import argparse,tarfile
parser=argparse.ArgumentParser()
parser.add_argument('--extract',action='store_true',help='extract the local evidence archive before verifying')
arguments=parser.parse_args()

manifest=json.loads((ROOT/'PUBLIC_FILES_SHA256.json').read_text(encoding='utf-8'))
for name,expected in manifest['files'].items():
    raw=(ROOT/name).read_bytes()
    assert len(raw)==expected['bytes'] and hashlib.sha256(raw).hexdigest()==expected['sha256'],name
if arguments.extract:
    with tarfile.open(ROOT/'evidence.tar.gz') as archive:archive.extractall(ROOT,filter='data')

PROJECT=ROOT/'sources'
sys.path.insert(0,str(PROJECT/'src'))
from kicba.library_consistency import parse_application_output,parse_syscall_trace
def decode(data,complete=True):
    out=[];pos=0
    while pos<len(data):
        ino,off,n,kind=struct.unpack_from('<QqHB',data,pos)
        end=pos+n if complete else len(data);assert end<=len(data)
        name=data[pos+19:end].split(b'\0',1)[0];assert name
        out.append([name.hex(),ino,kind]);pos=end
    return out
def med(values):return statistics.median(values)
rows=[];payloads=0
for path in sorted((ROOT/'results/paired_r1').glob('*/result.json')):
    r=json.loads(path.read_text());rows.append(r)
    assert r['measurement_valid'] and r['request_ns']==r['program_ready_ns']+r['check_ns']
    app,pid=parse_application_output((path.parent/'application.txt').read_text())
    assert [[n.hex(),i,k]for n,i,k in app]==r['application_entries'] and pid==r['pid']
    if r['method']=='strace':
        s,calls=parse_syscall_trace((path.parent/'getdents64.trace').read_text())
        assert [[n.hex(),i,k]for n,i,k in s]==r['syscall_entries'] and calls==r['getdents64_calls']
    else:
        packets=json.loads((path.parent/'perf_records.json').read_text())
        s=[p for p in packets if p[0]==1]
        assert s[-1][3]==0 and r['stats'][0]==r['stats'][1]==len(s)
        assert all(len(bytes.fromhex(p[4]))==p[3] for p in s)
        assert [e for p in s for e in decode(bytes.fromhex(p[4]))]==r['syscall_entries']
        assert not any(r['stats'][i]for i in (2,3,4,5,7)) and r['perf_lost']==0
        if r['method']=='ebpf_sl':
            l=[p for p in packets if p[0]==2];assert l[-1][3]==0
            assert [e for p in l if p[3] for e in decode(bytes.fromhex(p[4]),False)]==r['application_entries']
            assert len(l)==r['L']+1==r['stats'][6]
        payloads+=1
    assert r['S']==r['visible']+18 and r['L']==r['S']-(16 if r['filtered'] else 0)
    assert r['alarm']==r['filtered'] and (not r['filtered'] or r['recovery_verified'])
assert len(rows)==156 and sum(not r['warmup']for r in rows)==120
groups=collections.defaultdict(list)
for r in rows:groups[r['visible'],r['filtered'],r['repeat']].append(r)
for group in groups.values():
    assert len(group)==3
    for name in ('syscall_entries','application_entries','upstream_only','downstream_only'):
        assert len({json.dumps(r[name])for r in group})==1
measured=[r for r in rows if not r['warmup']]
summary=[]
for size in (64,512):
    for filtered in (False,True):
        for method in ('strace','ebpf_s','ebpf_sl'):
            rs=[r for r in measured if (r['visible'],r['filtered'],r['method'])==(size,filtered,method)]
            paired=[]
            for r in rs:
                base=next(b for b in measured if (b['visible'],b['filtered'],b['repeat'],b['method'])==(size,filtered,r['repeat'],'strace'))
                paired.append(r['check_ns']/base['check_ns'])
            summary.append(dict(visible=size,filtered=filtered,method=method,n=len(rs),
                check_ms=med(r['check_ns']/1e6 for r in rs),check_p95_ms=sorted(r['check_ns']/1e6 for r in rs)[math.ceil(.95*len(rs))-1],
                request_ms=med(r['request_ns']/1e6 for r in rs),acquire_ms=med(r['acquire_ns']/1e6 for r in rs),
                analysis_ms=med(r['analysis_ns']/1e6 for r in rs),L_attach_ms=med(r['uretprobe_attachment_ns']/1e6 for r in rs),
                paired_ratio_to_strace=med(paired),alarms=sum(r['alarm']for r in rs)))

expected=json.loads((ROOT/'VERIFICATION.json').read_text(encoding='utf-8'))
assert summary==expected['conditions']
assert payloads==expected['payload_replays']==104 and len(groups)==expected['matched_triples']==52
source_env=json.loads((ROOT/'results/paired_r1/environment.json').read_text())
for name,digest in source_env['sources'].items():
    assert hashlib.sha256((PROJECT/name).read_bytes()).hexdigest()==digest,name
from kicba.library_consistency import compare_entries
for row in rows:
    s=[(bytes.fromhex(n),i,k)for n,i,k in row['syscall_entries']]
    l=[(bytes.fromhex(n),i,k)for n,i,k in row['application_entries']]
    again=compare_entries(s,l,row['seeds'],row['cells'])
    for key,value in again.items():assert value==row[key],(row['method'],key)
location=ROOT/'results/location_control'
record=json.loads((location/'captured/result.json').read_text())
packets=json.loads((location/'captured/perf_records.json').read_text())
s=[(bytes.fromhex(n),i,k)for n,i,k in record['syscall_entries']]
libc=[(bytes.fromhex(n),i,k)for p in packets if p[0]==2 and p[3]for n,i,k in decode(bytes.fromhex(p[4]),False)]
app,pid=parse_application_output((location/'captured/application.txt').read_text())
assert len(s)==len(libc)==530 and len(app)==514
assert compare_entries(s,app,record['seeds'])['alarm']
assert not compare_entries(s,libc,record['seeds'])['alarm']
assert json.loads((location/'SUMMARY.json').read_text())==expected['location_control']
print(json.dumps(dict(status='pass',measured=len(measured),warmup=len(rows)-len(measured),payload_replays=payloads,matched_triples=len(groups),recomputed_verdicts=len(rows),location_control='pass',file_hashes='pass')))
