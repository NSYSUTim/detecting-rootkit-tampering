"""One-boot controlled S-L collector feasibility / cost pilot, not a universal monitor."""
from pathlib import Path
import collections,ctypes,hashlib,json,os,platform,random,statistics,struct,subprocess,sys,threading,time
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'src'))
from kicba.library_consistency import compare_entries,parse_application_output,parse_syscall_trace
from bcc import BPF
ENV={**os.environ,'LC_ALL':'C','OPENBLAS_NUM_THREADS':'1','OMP_NUM_THREADS':'1'}
ENV.pop('LD_PRELOAD',None);ENV.pop('LD_AUDIT',None)
def stamp():return time.perf_counter_ns()
def put(path,value):path.write_text(json.dumps(value,indent=2),encoding='utf-8')
def run(cmd):return subprocess.run(cmd,check=True,env=ENV,capture_output=True,text=True).stdout
def rows_from_bytes(data,complete=True):
    rows=[];pos=0
    while pos<len(data):
        assert len(data)-pos>=20
        ino,off,length,kind=struct.unpack_from('<QqHB',data,pos)
        assert 20<=length<=32768 and length%8==0
        end=pos+length if complete else len(data)
        assert end<=len(data)
        raw=data[pos+19:end];at=raw.index(0);name=raw[:at]
        assert 0<len(name)<=255 and b'/' not in name
        rows.append((name,ino,kind));pos=end
    return rows
class Observer:
    def __init__(self):
        t=stamp();self.bpf=BPF(text=(ROOT/'observer.c').read_text());self.records=[];self.lost=0
        self.bpf['events'].open_perf_buffer(self.receive,page_cnt=512,lost_cb=self.on_lost)
        self.callback_errors=[];self.library=None;self.startup_ns=stamp()-t;self.select(0)
    def receive(self,cpu,data,size):
        raw=ctypes.string_at(data,size)
        if size<24:
            self.callback_errors.append(dict(size=size,error='short header'));return
        kind,pid,fd,n,ret=struct.unpack_from('<IIIIq',raw)
        # perf raw samples can include up to seven bytes of alignment padding.
        valid=(24+n<=size<24+n+8) if kind==1 else (n<=275 and 304<=size<312) if kind==2 else False
        if not valid:
            self.callback_errors.append(dict(size=size,declared=n,error='bad sample length'));return
        self.records.append((kind,pid,fd,ret,raw[24:24+n]))
    def on_lost(self,cpu,count):self.lost+=count
    def select(self,pid):self.bpf['target'][ctypes.c_int(0)]=ctypes.c_uint(pid)
    def attach(self,library):
        if self.library is not None:self.bpf.detach_uretprobe(name=self.library,sym='readdir64')
        self.library=library
        t=stamp()
        if library:self.bpf.attach_uretprobe(name=library,sym='readdir64',fn_name='on_l_return')
        return stamp()-t
    def reset(self):
        self.select(0);self.bpf.perf_buffer_poll(timeout=0);self.records=[];self.lost=0;self.callback_errors=[]
        for k in self.bpf['stats'].keys():self.bpf['stats'][k]=ctypes.c_ulonglong(0)
        assert not list(self.bpf['active'].keys())
    def close(self):self.select(0);self.bpf.cleanup()
def observe(observer,method,directory,filtered,folder,seeds):
    folder.mkdir();observer.reset()
    attachment_ns=observer.attach(str(ROOT/'fixture_filter.so') if filtered and method=='ebpf_sl' else '/lib/x86_64-linux-gnu/libc.so.6' if method=='ebpf_sl' else None)
    trace=folder/'getdents64.trace';env=dict(ENV)
    command=[str(ROOT/'library_probe'),str(directory),'full']
    if method=='strace':
        command=['strace','-qq','-v','-xx','-s','256','-e','trace=getdents64','-o',str(trace)]+(['-E','LD_PRELOAD='+str(ROOT/'fixture_filter.so')] if filtered else [])+command
    elif filtered:env['LD_PRELOAD']=str(ROOT/'fixture_filter.so')
    start=stamp();child=subprocess.Popen(command,stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,env=env)
    try:
        first=child.stdout.readline();assert first.startswith('PID '),first
        pid=int(first.split()[1]);observer.select(pid if method!='strace' else 0)
        ready=stamp();done={}
        def communicate():
            try:done['value']=child.communicate('\n',timeout=15)
            except BaseException as error:done['error']=repr(error)
        thread=threading.Thread(target=communicate);thread.start()
        while thread.is_alive():
            if method!='strace':observer.bpf.perf_buffer_poll(timeout=1)
            else:thread.join(.001)
        thread.join();assert 'error' not in done,done
        tail,stderr=done['value'];stdout=first+tail
        assert child.returncode==0 and not stderr,(child.returncode,stderr)
        if method!='strace':observer.bpf.perf_buffer_poll(timeout=0)
        acquisition=stamp()
        assert not observer.callback_errors,observer.callback_errors
        l_rows,_=parse_application_output(stdout)
        stats=[int(observer.bpf['stats'][ctypes.c_int(i)].value) for i in range(8)]
        if method=='strace':s_rows,calls=parse_syscall_trace(trace.read_text())
        else:
            s=[r for r in observer.records if r[0]==1];assert s and s[-1][3]==0
            assert all(r[1]==pid for r in observer.records) and len({r[2] for r in s})==1
            assert stats[0]==stats[1]==len(s) and not any(stats[i] for i in (2,3,4,5,7)) and not observer.lost,stats
            s_rows=[row for r in s for row in rows_from_bytes(r[4])];calls=len(s)
            if method=='ebpf_sl':
                l=[r for r in observer.records if r[0]==2];assert l and l[-1][3]==0
                observed_l=[row for r in l if r[3] for row in rows_from_bytes(r[4],False)]
                assert observed_l==l_rows,'outer readdir stream differs from application output'
                assert stats[6]==len(l)==len(l_rows)+1
                l_rows=observed_l
        result=compare_entries(s_rows,l_rows,seeds,256)
        finish=stamp()
        expected=[(os.fsencode(p.name),p.stat().st_ino,8) for p in directory.iterdir()]
        expected.extend([(b'.',directory.stat().st_ino,4),(b'..',directory.parent.stat().st_ino,4)])
        wanted=[r for r in expected if not filtered or not r[0].startswith(b'sl_pilot_hidden_')]
        assert collections.Counter(s_rows)==collections.Counter(expected)
        assert collections.Counter(l_rows)==collections.Counter(wanted)
        assert result['measurement_valid'] and result['alarm']==filtered
        if filtered:assert result['recovery_verified'] and len(result['upstream_only'])==16
        result.update(method=method,filtered=filtered,pid=pid,S=len(s_rows),L=len(l_rows),getdents64_calls=calls,
                      request_ns=finish-start,program_ready_ns=ready-start,check_ns=finish-ready,
                      acquire_ns=acquisition-ready,analysis_ns=finish-acquisition,
                      uretprobe_attachment_ns=attachment_ns,stats=stats,perf_lost=observer.lost,
                      syscall_entries=[[n.hex(),ino,k] for n,ino,k in s_rows],
                      application_entries=[[n.hex(),ino,k] for n,ino,k in l_rows])
        (folder/'application.txt').write_text(stdout)
        (folder/'perf_records.json').write_text(json.dumps([[a,b,c,d,e.hex()]for a,b,c,d,e in observer.records]))
        put(folder/'result.json',result)
        return result
    finally:
        observer.select(0)
        if child.poll() is None:child.kill();child.wait()
def main():
    label=sys.argv[1];out=ROOT/'results'/label;out.mkdir(parents=True,exist_ok=False)
    run(['gcc','-O2','-Wall','-Wextra',str(ROOT/'library_probe.c'),'-o',str(ROOT/'library_probe')])
    run(['gcc','-O2','-shared','-fPIC','-Wall','-Wextra',str(ROOT/'fixture_filter.c'),'-o',str(ROOT/'fixture_filter.so'),'-ldl'])
    inputs={str(p.relative_to(ROOT)):hashlib.sha256(p.read_bytes()).hexdigest() for p in [ROOT/'pilot.py',ROOT/'observer.c',ROOT/'fixture_filter.c',ROOT/'library_probe.c',*(ROOT/'src/kicba').glob('*.py')]}
    put(out/'environment.json',dict(kernel=platform.release(),boot_id=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),cpu_count=os.cpu_count(),clock='perf_counter_ns CLOCK_MONOTONIC',sources=inputs,modules=Path('/proc/modules').read_text(),routes=run(['ip','route']),filter_library_sha256=hashlib.sha256((ROOT/'fixture_filter.so').read_bytes()).hexdigest()))
    observer=Observer();all_rows=[]
    try:
        for size in ((64,) if label.startswith('smoke') else (64,512)):
            fixture=out/f'fixture_{size}';fixture.mkdir()
            for i in range(size):(fixture/f'sl_pilot_visible_{i:08d}').touch()
            for i in range(16):(fixture/f'sl_pilot_hidden_{i:09d}').touch()
            for filtered in (False,True):
                repetitions=1 if label.startswith('smoke') else 13
                for repeat in range(repetitions):
                    methods=['strace','ebpf_s','ebpf_sl'];random.Random(20261221+size+repeat+100*filtered).shuffle(methods)
                    seeds=(0x12612345+repeat,0x98456789+size)
                    for method in methods:
                        folder=out/f'{size}_{int(filtered)}_{repeat:02d}_{method}'
                        result=observe(observer,method,fixture,filtered,folder,seeds)
                        result.update(visible=size,repeat=repeat,warmup=not label.startswith('smoke') and repeat<3)
                        put(folder/'result.json',result);all_rows.append(result)
                    group=all_rows[-3:]
                    assert len({json.dumps(r['syscall_entries'])for r in group})==1
                    assert len({json.dumps(r['application_entries'])for r in group})==1
                    assert len({json.dumps(r['upstream_only'])for r in group})==1
        summary=[]
        for size in sorted({r['visible']for r in all_rows}):
            for filtered in (False,True):
                for method in ('strace','ebpf_s','ebpf_sl'):
                    rows=[r for r in all_rows if not r['warmup'] and (r['visible'],r['filtered'],r['method'])==(size,filtered,method)]
                    summary.append(dict(visible=size,filtered=filtered,method=method,n=len(rows),check_ms=statistics.median(r['check_ns']/1e6 for r in rows),request_ms=statistics.median(r['request_ns']/1e6 for r in rows),acquire_ms=statistics.median(r['acquire_ns']/1e6 for r in rows),analysis_ms=statistics.median(r['analysis_ns']/1e6 for r in rows),alarms=sum(r['alarm']for r in rows)))
        put(out/'SUMMARY.json',dict(status='pass',label=label,bpf_startup_ms=observer.startup_ns/1e6,measured=sum(not r['warmup']for r in all_rows),warmup=sum(r['warmup']for r in all_rows),conditions=summary,scope='one-boot controlled prototype; filter is a test-only shim, not Medusa; same exact S/L streams and unchanged comparison/recovery; BPF compilation and L attachment reported separately'))
        print((out/'SUMMARY.json').read_text(),flush=True)
    finally:observer.close()
if __name__=='__main__':main()
