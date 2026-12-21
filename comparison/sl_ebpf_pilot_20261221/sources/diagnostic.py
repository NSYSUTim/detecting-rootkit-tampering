"""Negative location control: libc returns precede the fixture shim's filtering."""
from pilot import *
out=ROOT/'results'/'location_control';out.mkdir(exist_ok=False)
fixture=ROOT/'results/paired_r1/fixture_512'
observer=Observer()
try:
    attach=observer.attach
    observer.attach=lambda requested:attach('/lib/x86_64-linux-gnu/libc.so.6')
    seeds=(0x12612345,0x98456789)
    original=observe(observer,'ebpf_s',fixture,True,out/'captured',seeds)
    s_rows=[(bytes.fromhex(n),ino,k) for n,ino,k in original['syscall_entries']]
    libc_rows=[row for r in observer.records if r[0]==2 and r[3] for row in rows_from_bytes(r[4],False)]
    wrong=compare_entries(s_rows,libc_rows,seeds,256)
    assert len(s_rows)==len(libc_rows)==530 and original['L']==514
    assert original['alarm'] and not wrong['alarm'] and not observer.lost
    put(out/'SUMMARY.json',dict(status='pass',S=len(s_rows),application_L=original['L'],libc_return_L=len(libc_rows),correct_application_observation_alarm=original['alarm'],wrong_libc_observation_alarm=wrong['alarm'],lost=observer.lost,meaning='libc probe precedes the fixture filtering wrapper; same eBPF technology but wrong boundary misses the 16 filtered entries',bpf_startup_ms=observer.startup_ns/1e6))
    print((out/'SUMMARY.json').read_text())
finally:observer.close()
