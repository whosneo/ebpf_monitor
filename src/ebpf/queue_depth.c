/* 进程侧磁盘队列深度。
 *
 * 独立程序，map 是 queue_depth_stats，不读 bio.c 的 bio_stats。
 * 深度是该进程在 block_rq_issue 时的 inflight 数（含本次请求）。
 * 完成时把这个深度和延迟记入统计。平均深度、平均延迟由 Python 用
 * total_depth/count、total_ns/count 计算。这不是硬件队列或 ring 深度。
 *
 * 请求配对键与 bio.c 相同：dev 高 32 位 + sector 低 32 位。扇区重用会
 * 覆盖尚未完成的配对，被覆盖的旧请求只减 inflight、不记延迟。
 * LRU 淘汰掉的在途请求无法在这里减 inflight，深度可能偏高。
 */

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

struct comm_key_t {
    char comm[TASK_COMM_LEN];
};

struct queue_depth_value_t {
    u64 count;
    u64 total_bytes;
    u64 total_ns;
    u64 min_ns;
    u64 max_ns;
    u64 total_depth;
};

struct qd_request_info_t {
    u64 start_ts;
    char comm[TASK_COMM_LEN];
    u32 nr_bytes;
    u32 depth_at_issue;
};

BPF_HASH(queue_depth_stats, struct comm_key_t, struct queue_depth_value_t, 10240);
BPF_HASH(comm_inflight, struct comm_key_t, u64, 10240);
BPF_TABLE("lru_hash", u64, struct qd_request_info_t, qd_start_times, 10240);

static inline void comm_key_from_current(struct comm_key_t *key) {
    __builtin_memset(key, 0, sizeof(*key));
    bpf_get_current_comm(&key->comm, sizeof(key->comm));
}

static inline u64 inflight_add(struct comm_key_t *key, long delta) {
    u64 *cur = comm_inflight.lookup(key);
    if (!cur) {
        u64 zero = 0;
        comm_inflight.insert(key, &zero);
        cur = comm_inflight.lookup(key);
        if (!cur)
            return 0;
    }
    /* 这个 BCC 不能使用 xadd 的返回值。先原子更新，再读当前值。 */
    if (delta < 0) {
        if (*cur == 0)
            return 0;
        __sync_fetch_and_add(cur, -1);
        return *cur;
    }
    __sync_fetch_and_add(cur, 1);
    return *cur;
}

static inline void note_replaced_request(u64 req_key) {
    struct qd_request_info_t *old = qd_start_times.lookup(&req_key);
    if (!old)
        return;
    struct comm_key_t old_key = {};
    __builtin_memset(&old_key, 0, sizeof(old_key));
    __builtin_memcpy(old_key.comm, old->comm, TASK_COMM_LEN);
    inflight_add(&old_key, -1);
    qd_start_times.delete(&req_key);
}

static inline void update_stats(struct comm_key_t *key, u64 bytes, u64 ns, u64 depth) {
    struct queue_depth_value_t *val = queue_depth_stats.lookup(key);
    if (!val) {
        struct queue_depth_value_t zero = {};
        queue_depth_stats.insert(key, &zero);
        val = queue_depth_stats.lookup(key);
        if (!val)
            return;
    }
    __sync_fetch_and_add(&val->count, 1);
    __sync_fetch_and_add(&val->total_bytes, bytes);
    __sync_fetch_and_add(&val->total_ns, ns);
    __sync_fetch_and_add(&val->total_depth, depth);
    if (val->min_ns == 0 || ns < val->min_ns)
        val->min_ns = ns;
    if (ns > val->max_ns)
        val->max_ns = ns;
}

TRACEPOINT_PROBE(block, block_rq_issue) {
    u64 req_key = ((u64)args->dev << 32) | ((u64)args->sector & 0xFFFFFFFF);
    note_replaced_request(req_key);

    struct comm_key_t key = {};
    comm_key_from_current(&key);
    u64 depth = inflight_add(&key, 1);

    struct qd_request_info_t info = {};
    info.start_ts = bpf_ktime_get_ns();
    __builtin_memcpy(info.comm, key.comm, TASK_COMM_LEN);
    info.nr_bytes = args->bytes > 0 ? args->bytes : args->nr_sector * 512;
    info.depth_at_issue = (u32)depth;
    qd_start_times.update(&req_key, &info);
    return 0;
}

TRACEPOINT_PROBE(block, block_rq_complete) {
    u64 req_key = ((u64)args->dev << 32) | ((u64)args->sector & 0xFFFFFFFF);
    struct qd_request_info_t *info = qd_start_times.lookup(&req_key);
    if (!info)
        return 0;

    u64 end_ts = bpf_ktime_get_ns();
    u64 duration_ns = end_ts - info->start_ts;
    struct comm_key_t key = {};
    __builtin_memset(&key, 0, sizeof(key));
    __builtin_memcpy(key.comm, info->comm, TASK_COMM_LEN);
    u32 bytes = info->nr_bytes;
    u32 depth = info->depth_at_issue;
    qd_start_times.delete(&req_key);
    inflight_add(&key, -1);

    if (duration_ns > 10000000000ULL)
        return 0;
    update_stats(&key, bytes, duration_ns, depth);
    return 0;
}
