/* UDP socket operations. Elapsed time includes blocking, not network transit. */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define DIR_SEND 1
#define DIR_RECV 2

struct udp_stats_key_t {
    char comm[TASK_COMM_LEN];
    u32 direction;
};

struct udp_stats_value_t {
    u64 count;
    u64 total_bytes;
    u64 total_ns;
    u64 min_ns;
    u64 max_ns;
};

struct udp_call_t {
    u64 pid_tgid;
    u64 direction;
};

BPF_HASH(pid_allow, u32, u8, 1024);
BPF_HASH(udp_stats, struct udp_stats_key_t, struct udp_stats_value_t, 10240);
BPF_HASH(udp_start_ts, struct udp_call_t, u64, 10240);

static __always_inline int enter_udp(u64 direction) {
    struct udp_call_t call = {bpf_get_current_pid_tgid(), direction};
    u32 pid = call.pid_tgid >> 32;
    if (!pid) return 0;
#ifdef ENABLE_PID_FILTER
    if (!pid_allow.lookup(&pid)) return 0;
#endif
    u64 now = bpf_ktime_get_ns();
    udp_start_ts.update(&call, &now);
    return 0;
}

static __always_inline int exit_udp(struct pt_regs *ctx, u64 direction) {
    struct udp_call_t call = {bpf_get_current_pid_tgid(), direction};
    u64 *start = udp_start_ts.lookup(&call);
    if (!start) return 0;
    u64 elapsed = bpf_ktime_get_ns() - *start;
    udp_start_ts.delete(&call);

    /* Both functions return signed int. Zero-length datagrams are valid. */
    int bytes = (int)PT_REGS_RC(ctx);
    if (bytes < 0) return 0;
#ifdef UDP_MIN_BYTES
    if (bytes < UDP_MIN_BYTES) return 0;
#endif
    struct udp_stats_key_t key = {};
    key.direction = direction;
    /* Match /proc/<tgid>/comm even when a worker has its own thread name. */
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    struct task_struct *leader = task->group_leader;
    if (bpf_probe_read(&key.comm, sizeof(key.comm), leader->comm)) return 0;

    struct udp_stats_value_t *val = udp_stats.lookup(&key);
    if (!val) {
        struct udp_stats_value_t zero = {};
        udp_stats.insert(&key, &zero);
        val = udp_stats.lookup(&key);
        if (!val) return 0;
    }
    __sync_fetch_and_add(&val->count, 1);
    __sync_fetch_and_add(&val->total_bytes, (u64)bytes);
    __sync_fetch_and_add(&val->total_ns, elapsed);
    if (!val->min_ns || elapsed < val->min_ns) val->min_ns = elapsed;
    if (elapsed > val->max_ns) val->max_ns = elapsed;
    return 0;
}

int kprobe__udp_sendmsg(struct pt_regs *ctx) {
    return enter_udp(DIR_SEND);
}

int kretprobe__udp_sendmsg(struct pt_regs *ctx) {
    return exit_udp(ctx, DIR_SEND);
}

int kprobe__udp_recvmsg(struct pt_regs *ctx) {
    return enter_udp(DIR_RECV);
}

int kretprobe__udp_recvmsg(struct pt_regs *ctx) {
    return exit_udp(ctx, DIR_RECV);
}
