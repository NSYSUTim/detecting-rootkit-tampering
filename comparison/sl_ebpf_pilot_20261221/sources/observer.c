#include <uapi/linux/ptrace.h>
struct call_t { u64 ptr; u32 fd; u32 capacity; };
struct packet_t { u32 kind; u32 pid; u32 fd; u32 size; s64 ret; unsigned char data[32768]; };
BPF_ARRAY(target, u32, 1);
BPF_HASH(active, u32, struct call_t);
/* The pilot selects exactly one single-threaded child at a time. */
BPF_ARRAY(scratch, struct packet_t, 1);
BPF_ARRAY(stats, u64, 8);
BPF_PERF_OUTPUT(events);
static inline void count(u32 n) { u64 *p=stats.lookup(&n); if(p) __sync_fetch_and_add(p,1); }
static inline int selected(void) { u32 z=0; u32 *p=target.lookup(&z); return p && *p && *p==(bpf_get_current_pid_tgid()>>32); }
TRACEPOINT_PROBE(syscalls, sys_enter_getdents64) {
    if(!selected()) return 0;
    u32 tid=bpf_get_current_pid_tgid();
    struct call_t c={.ptr=(u64)args->dirent,.fd=args->fd,.capacity=args->count};
    if(active.update(&tid,&c)) count(5);
    count(0); return 0;
}
TRACEPOINT_PROBE(syscalls, sys_exit_getdents64) {
    if(!selected()) return 0;
    count(1); u32 tid=bpf_get_current_pid_tgid(), z=0;
    struct call_t *c=active.lookup(&tid);
    if(!c) { count(5); return 0; }
    struct packet_t *p=scratch.lookup(&z);
    if(!p) { count(5); active.delete(&tid); return 0; }
    p->kind=1; p->pid=bpf_get_current_pid_tgid()>>32; p->fd=c->fd; p->ret=args->ret; p->size=0;
    if(args->ret<0 || args->ret>32768 || args->ret>c->capacity) { count(4); active.delete(&tid); return 0; }
    u32 n=args->ret;
    if(n && bpf_probe_read_user(p->data,n,(void*)c->ptr)) { count(2); active.delete(&tid); return 0; }
    p->size=n;
    if(events.perf_submit(args,p,24+n)) count(3);
    active.delete(&tid); return 0;
}
int on_l_return(struct pt_regs *ctx) {
    if(!selected()) return 0;
    count(6); u32 z=0; struct packet_t *p=scratch.lookup(&z);
    if(!p) { count(7); return 0; }
    void *address=(void*)PT_REGS_RC(ctx);
    p->kind=2; p->pid=bpf_get_current_pid_tgid()>>32; p->fd=0; p->ret=(u64)address; p->size=0;
    if(address) {
        if(bpf_probe_read_user(p->data,19,address)) { count(7); return 0; }
        int n=bpf_probe_read_user_str(p->data+19,256,address+19);
        if(n<=1 || n>256) { count(7); return 0; }
        p->size=19+n;
    }
    /* Fixed envelope avoids a signed helper-result size on older BCC/LLVM. */
    if(events.perf_submit(ctx,p,304)) count(3);
    return 0;
}
