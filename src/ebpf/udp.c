/* UDP socket operations. Elapsed time includes blocking, not network transit. */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

#define DIR_SEND 1
#define DIR_RECV 2

struct udp_stats_key_t {
    char comm[TASK_COMM_LEN];
    u32 direction;
    u32 generation;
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
BPF_TABLE("percpu_hash", struct udp_stats_key_t, struct udp_stats_value_t, udp_stats, 10240);
BPF_ARRAY(udp_generation, u32, 1);
/* Odd while a CPU may still write the generation it observed. */
BPF_PERCPU_ARRAY(udp_sequence, u64, 1);
enum failure { START_FAILED, REPLACED, UNPAIRED, COMM_FAILED, STATS_FAILED, DELETE_FAILED };
BPF_PERCPU_ARRAY(udp_failures, u64, 6);
BPF_HASH(udp_start_ts, struct udp_call_t, u64, 10240);

static __always_inline int failure(u32 index) {
    u64 *n = udp_failures.lookup(&index);
    if (n) (*n)++;
    return 0;
}

static __always_inline int enter_udp(u64 direction) {
    struct udp_call_t call = {bpf_get_current_pid_tgid(), direction};
    u32 pid = call.pid_tgid >> 32;
    if (!pid) return 0;
#ifdef ENABLE_PID_FILTER
    if (!pid_allow.lookup(&pid)) return 0;
#endif
    u64 now = bpf_ktime_get_ns();
    if (udp_start_ts.lookup(&call)) failure(REPLACED);
    if (udp_start_ts.update(&call, &now)) return failure(START_FAILED);
    return 0;
}

static __always_inline int exit_udp(struct pt_regs *ctx, u64 direction) {
    struct udp_call_t call = {bpf_get_current_pid_tgid(), direction};
    u64 *start = udp_start_ts.lookup(&call);
    if (!start) {
#ifdef ENABLE_PID_FILTER
        u32 pid = call.pid_tgid >> 32;
        if (!pid_allow.lookup(&pid)) return 0;
#endif
        return failure(UNPAIRED);
    }
    u64 elapsed = bpf_ktime_get_ns() - *start;
    if (udp_start_ts.delete(&call)) failure(DELETE_FAILED);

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
    if (bpf_probe_read(&key.comm, sizeof(key.comm), leader->comm)) return failure(COMM_FAILED);

    u32 index = 0;
    u64 *seq = udp_sequence.lookup(&index);
    u32 *generation = udp_generation.lookup(&index);
    if (!seq || !generation) return failure(STATS_FAILED);
    /* On x86_64 the locked add orders publication before reading generation. */
    __sync_fetch_and_add(seq, 1);
    key.generation = *(volatile u32 *)generation;
    struct udp_stats_value_t *val = udp_stats.lookup(&key);
    if (!val) {
        struct udp_stats_value_t zero = {};
        udp_stats.insert(&key, &zero);
        val = udp_stats.lookup(&key);
    }
    if (val) {
        if (!val->count || elapsed < val->min_ns) val->min_ns = elapsed;
        if (elapsed > val->max_ns) val->max_ns = elapsed;
        val->count++;
        val->total_bytes += bytes;
        val->total_ns += elapsed;
    } else {
        failure(STATS_FAILED);
    }
    __sync_fetch_and_add(seq, 1);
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
