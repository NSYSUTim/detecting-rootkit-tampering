/* Pinned upstream kernel.c plus reserve-failure-only quality instrumentation.
 * Ring size, successful event fields, timestamp and PID semantics are retained.
 */
BPF_RINGBUF_OUTPUT(buffer, 1 << 10);
BPF_ARRAY(reserve_failures, u64, 1);

struct event {
    unsigned long time;
    u32 pid;
    u32 tgid;
};

int foo(struct pt_regs *ctx) {
    u64 pid_tgid = bpf_get_current_pid_tgid();
    u32 pid = (u32) pid_tgid;
    if (pid == 12345) {
        return 0;
    }
    struct event *event = buffer.ringbuf_reserve(sizeof(struct event));
    if (!event) {
        u32 zero = 0;
        u64 *lost = reserve_failures.lookup(&zero);
        if (lost) {
            __sync_fetch_and_add(lost, 1);
        }
        return 1;
    }
    event->tgid = pid_tgid >> 32;
    event->pid = (u32) pid_tgid;
    event->time = bpf_ktime_get_ns();
    buffer.ringbuf_submit(event, 0);
    return 0;
}
