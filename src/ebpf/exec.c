/* eBPF exec_monitor 程序 - 使用 kprobe 监控 execve 系统调用
 *
 * 使用的探测点：
 * - kprobe:__x64_sys_execve: 监控 execve 系统调用入口
 */
#include <uapi/linux/ptrace.h>
#include <linux/sched.h>
#include <linux/fs.h>

#define MAX_PATH_LEN  256        // 文件路径最大长度

struct exec_event {
    u32 uid;                     // 用户 ID
    u32 pid;                     // 进程 ID
    char comm[TASK_COMM_LEN];    // 进程名
    char filename[MAX_PATH_LEN]; // 文件路径
};

/* BPF映射和输出管道 */
BPF_PERF_OUTPUT(exec_events);              // 事件输出管道

/* 入口：kprobe:__x64_sys_execve */
int trace_execve_entry(struct pt_regs *ctx) {
    struct exec_event event = {};
    event.uid = bpf_get_current_uid_gid() & 0xffffffff;
    event.pid = bpf_get_current_pid_tgid() >> 32;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    // __x64_sys_execve(const struct pt_regs *regs)
    // 实际参数在 regs->di (filename), regs->si (argv), regs->dx (envp)
    struct pt_regs *real_regs = (struct pt_regs *)PT_REGS_PARM1(ctx);
    const char *filename_ptr = NULL;
    bpf_probe_read(&filename_ptr, sizeof(filename_ptr), &real_regs->di);

    if (filename_ptr) {
        bpf_probe_read_str(&event.filename, sizeof(event.filename), filename_ptr);
    } else {
        event.filename[0] = '\0';
    }

    // 提交事件到用户态
    exec_events.perf_submit(ctx, &event, sizeof(event));

    return 0;
}
