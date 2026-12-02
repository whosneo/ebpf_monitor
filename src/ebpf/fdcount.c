/* eBPF fdcount 程序 - 进程文件描述符计数（BCC kprobe）

设计特点：
1. 统计模式：在内核态按进程pid计数打开文件描述符
2. 定期输出：Python端定时读取统计数据并输出（默认2秒周期）
3. 监控目标：每个进程的打开文件描述符计数

统计维度：
- pid: 进程ID
- fd_count: 打开文件描述符数量

探针：
- kprobe/sys_enter_open: 记录打开计数
- kretprobe/sys_close: 记录关闭计数

性能优化：
- 使用原子操作(__sync_fetch_and_add)保证并发安全
- Kylin 4.19；使用 lookup+update 模式
- Hash Map大小：pid_fd_count=1024（约330KB内存）
*/

#include <uapi/linux/ptrace.h>
#include <linux/sched.h>

/* 统计Key：pid */
struct fdcount_key_t {
    u32 pid;
};

/* 统计Value */
struct fdcount_value_t {
    u64 fd_count;  // 打开文件描述符计数
};

/* BPF映射：value 与 fdcount_update 使用的结构一致，不能声明成裸 u64。 */
BPF_HASH(pid_fd_count, struct fdcount_key_t, struct fdcount_value_t, 1024);

/* 统计更新函数：更新进程fd计数 */
static inline void fdcount_update(struct fdcount_key_t *key, s64 delta) {
    struct fdcount_value_t *val = pid_fd_count.lookup(key);
    if (!val) {
        struct fdcount_value_t zero = {};
        pid_fd_count.insert(key, &zero);
        val = pid_fd_count.lookup(key);
        if (!val)
            return;
    }
    __sync_fetch_and_add(&val->fd_count, delta);
}

/* kprobe: sys_enter_open - 打开文件 */
int trace_sys_enter_open(struct pt_regs *ctx) {
    u32 pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (pid == 0) return 0;

    struct fdcount_key_t key = {.pid = pid};
    fdcount_update(&key, 1);
    return 0;
}

/* kretprobe: sys_close - 关闭文件 */
int trace_sys_close_ret(struct pt_regs *ctx, s64 ret) {
    u32 pid = (u32)(bpf_get_current_pid_tgid() >> 32);
    if (pid == 0) return 0;

    struct fdcount_key_t key = {.pid = pid};
    fdcount_update(&key, -1);
    return 0;
}