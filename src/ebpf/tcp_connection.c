/* TCP 状态变迁计数。
 *
 * 探针：sock:inet_sock_set_state（Kylin 4.19 有此 tracepoint，没有 tcp:tcp_set_state）。
 * 只统计 attach 之后观察到的 TCP 状态变迁次数，不是当前连接数。
 * attach 前已经存在的 socket 不会出现。不要把 transition_count 读成连接存量。
 */

#include <uapi/linux/ptrace.h>

#define IPPROTO_TCP 6

struct tcp_transition_key_t {
    u32 old_state;
    u32 new_state;
};

struct tcp_transition_value_t {
    u64 transition_count;
};

BPF_HASH(tcp_transition_stats, struct tcp_transition_key_t, struct tcp_transition_value_t, 64);

TRACEPOINT_PROBE(sock, inet_sock_set_state) {
    if (args->protocol != IPPROTO_TCP)
        return 0;

    struct tcp_transition_key_t key = {};
    __builtin_memset(&key, 0, sizeof(key));
    key.old_state = (u32)args->oldstate;
    key.new_state = (u32)args->newstate;

    struct tcp_transition_value_t *val = tcp_transition_stats.lookup(&key);
    if (!val) {
        struct tcp_transition_value_t zero = {};
        tcp_transition_stats.insert(&key, &zero);
        val = tcp_transition_stats.lookup(&key);
        if (!val)
            return 0;
    }
    __sync_fetch_and_add(&val->transition_count, 1);
    return 0;
}
