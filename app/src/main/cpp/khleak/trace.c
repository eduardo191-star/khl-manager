/*
 * trace.c -- tracefs / kprobe 控制、rss_stat 间接 arm、raw trace 读取
 *
 * 全部行为来自 miro 真机实测（见 ../../FACTS.md）：
 *
 *   1. events/<grp>/<ev>/enable 是 0640 或 EACCES，写不了。
 *      唯一可用的 arm 通道是 events/kmem/rss_stat/trigger（0666）。
 *   2. kprobe_events 是 0777，可写。
 *   3. tracing_on / buffer_size_kb / trace / per_cpu/cpuN/trace 是 0666。
 *      per_cpu/cpuN/trace_pipe_raw 是 0440，组 readtracefs 可读。
 *   4. 写 kprobe_events / trigger 绝不能带 O_TRUNC（内核回 EBUSY）。
 *   5. trigger 注册后，必须让 rss_stat 真正产生一次事件才会执行。
 *      而 rss_stat 是按「每任务 RSS 事件计数跨过 TASK_RSS_EVENTS_THRESH」
 *      才发事件的，所以必须在本进程内真的 fault 新匿名页：
 *      字符串增长（复用 arena）与 fork/exec 都不算。
 *   6. trace 里混有 MIUI 的 bcc 探针记录（enter_fd_install_miuibpf 等），
 *      解析时必须按事件名 + pid 过滤。
 */

#include "miro.h"

#include <fcntl.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>

uint64_t g_slide;

/* estado original de tracefs, para restaurar en el cleanup (ver abajo) */
static int g_saved_tracing_on = -1;
static int g_saved_buffer_kb = -1;

/* ------------------------------------------------------------------ 基础 IO */

int tr_write(const char *path, const char *text)
{
	int fd = open(path, O_WRONLY | O_APPEND | O_CLOEXEC);
	size_t want = strlen(text);
	ssize_t got;
	int err;

	if (fd < 0)
		return -errno;
	got = write(fd, text, want);
	err = errno;
	close(fd);
	if (got < 0)
		return -err;
	return got == (ssize_t)want ? 0 : -EIO;
}

int tr_read(const char *path, char *buf, size_t cap)
{
	int fd = open(path, O_RDONLY | O_CLOEXEC);
	ssize_t got;
	int err;

	if (cap == 0)
		return -EINVAL;
	if (fd < 0)
		return -errno;
	got = read(fd, buf, cap - 1);
	err = errno;
	close(fd);
	if (got < 0)
		return -err;
	buf[got] = '\0';
	return (int)got;
}

/*
 * 读一个整数。enable 类文件会带 "1*" 后缀表示 soft-disabled，
 * 所以只取开头的数字。
 */
int tr_read_num(const char *path, int *out)
{
	char buf[64];
	const char *p;
	char *end;
	long v;
	int rc = tr_read(path, buf, sizeof(buf));

	if (rc < 0)
		return rc;
	p = buf;
	while (*p == ' ' || *p == '\t')
		p++;
	v = strtol(p, &end, 10);
	if (end == p)
		return -EINVAL;
	*out = (int)v;
	return 0;
}

/* ------------------------------------------------------------------ kprobe */

/*
 * 核对 kprobe_events 里 <group>/<event> 的真实定义是否就是 spec。
 *
 * 只比 fetch 参数部分（第一个空格之后）：内核会把符号名补成
 * "symbol+0x0" 形式，符号那一半不能逐字比。
 *
 * 返回 1 = 匹配 / 0 = 不匹配 / -1 = 没找到或无法比较
 */
static int kprobe_spec_matches(const char *group, const char *event,
			       const char *spec)
{
	FILE *f = fopen(MIRO_KPROBE_EVENTS, "r");
	char line[1024];
	char pat[128];
	const char *args = strchr(spec, ' ');
	int found = -1;

	if (!f)
		return -1;
	if (!args || !args[1]) {	/* 没有 fetch 参数，无从比较 */
		fclose(f);
		return 1;
	}
	args++;
	snprintf(pat, sizeof(pat), "%s/%s ", group, event);
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, pat)) {
			found = strstr(line, args) ? 1 : 0;
			break;
		}
	}
	fclose(f);
	return found;
}

int kprobe_add(const char *group, const char *event, const char *spec,
	       bool retprobe)
{
	char cmd[512];
	int rc;

	/*
	 * 幂等：先删掉同名旧探针（不存在时回 ENOENT，无害）。
	 *
	 * 【EBUSY 的真正含义】
	 * 事件还处于 enabled 状态时，tracefs 拒绝删除探针（回 EBUSY）。
	 * 以前只是打印一行然后继续 —— 因为后面的 write 会回 EEXIST，
	 * 而 EEXIST 被当成“已存在即目标状态”，于是【旧 spec 冒充新 spec】
	 * 静默生效。日志里那三行 rc=-16 就是这个场景，不报就永远查不出来。
	 *
	 * 现在两步兜底：
	 *   ① EBUSY 时先 trigger_purge()：去掉 enable_event 触发器后
	 *      enable 计数归零 → 事件变 disabled → 再删就能成功。
	 *   ② 仍删不掉也不慌：add 之后【逐字核对】kprobe_events 里的
	 *      实际定义，不一致就报错，绝不静默接受旧定义。
	 */
	rc = kprobe_del(group, event);
	if (rc == -EBUSY) {
		(void)trigger_purge(group, event);
		rc = kprobe_del(group, event);
	}
	if (rc < 0 && rc != -ENOENT)
		LOG("[kprobe] 删旧探针 %s/%s 失败 rc=%d（%s）%s", group, event,
		    rc, strerror(-rc),
		    rc == -EBUSY ? "—— 事件仍 enabled，下面会核对 spec" : "");

	snprintf(cmd, sizeof(cmd), "%c:%s/%s %s\n",
		 retprobe ? 'r' : 'p', group, event, spec);
	rc = tr_write(MIRO_KPROBE_EVENTS, cmd);
	if (rc == -EEXIST) {
		int m = kprobe_spec_matches(group, event, spec);

		if (m == 0) {
			ERR("[kprobe] %s/%s 已存在，但定义与本次请求不符！",
			    group, event);
			ERR("[kprobe]   本次请求: %s", spec);
			ERR("[kprobe]   ⇒ 探针参数可能沿用旧值，本次数据不可信");
			rc = -EEXIST;
		} else {
			if (m < 0)
				LOG("[kprobe] %s/%s 已存在，定义未能核对（不影响运行）",
				    group, event);
			rc = 0;	/* 已存在且定义就是本次要的 */
		}
	}
	return rc;
}

int kprobe_del(const char *group, const char *event)
{
	char cmd[192];

	snprintf(cmd, sizeof(cmd), "-:%s/%s\n", group, event);
	return tr_write(MIRO_KPROBE_EVENTS, cmd);
}

bool kprobe_exists(const char *group, const char *event)
{
	int fd = open(MIRO_KPROBE_EVENTS, O_RDONLY | O_CLOEXEC);
	char line[1024];
	char pat[128];
	FILE *f;
	bool found = false;

	if (fd < 0)
		return false;
	f = fdopen(fd, "r");
	if (!f) {
		close(fd);
		return false;
	}
	snprintf(pat, sizeof(pat), "%s/%s ", group, event);
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, pat)) {
			found = true;
			break;
		}
	}
	fclose(f);
	return found;
}

/* ------------------------------------------------------------------ 事件开关 */

int rss_enable(int on)
{
	return tr_write(MIRO_EV_RSS_ENABLE, on ? "1\n" : "0\n");
}

int tracing_set(int on)
{
	/*
	 * Guarda el estado ORIGINAL la primera vez que lo tocamos, para
	 * que trace_cleanup_all pueda restaurarlo en vez de dejar siempre
	 * tracing_on=0 (antes: cualquier test manual tras khleak fallaba
	 * en silencio porque el tracing quedaba apagado).
	 */
	if (g_saved_tracing_on < 0) {
		int cur = -1;

		if (tr_read_num(MIRO_TRACE_ROOT "/tracing_on", &cur) == 0)
			g_saved_tracing_on = cur;
		else
			g_saved_tracing_on = 1;	/* stock suele venir activo */
	}
	return tr_write(MIRO_TRACE_ROOT "/tracing_on", on ? "1\n" : "0\n");
}

int buffer_set_kb(int kb)
{
	char buf[32];

	/*
	 * Ídem: el primer buffer_set_kb guarda el tamaño original.
	 * (El viejo cleanup dejaba 7 KB: nuestros records se
	 * sobrescribían en milisegundos y cualquier prueba manual
	 * posterior daba "0 records" — horas de falsos negativos.)
	 */
	if (g_saved_buffer_kb < 0) {
		int cur = -1;

		if (tr_read_num(MIRO_TRACE_ROOT "/buffer_size_kb", &cur) == 0 &&
		    cur > 0)
			g_saved_buffer_kb = cur;
		else
			g_saved_buffer_kb = 4096;
	}
	snprintf(buf, sizeof(buf), "%d\n", kb);
	return tr_write(MIRO_TRACE_ROOT "/buffer_size_kb", buf);
}

int trace_clear(void)
{
	int fd = open(MIRO_TRACE_ROOT "/trace",
		      O_WRONLY | O_TRUNC | O_CLOEXEC);

	if (fd < 0)
		return -errno;
	close(fd);
	return 0;
}

/*
 * 在本进程内制造真实匿名页 fault。
 * 每次 mmap + 写满 + munmap，确保 rss_stat 的事件计数真的前进。
 *
 * rss_stat 是“每任务计数跨过 TASK_RSS_EVENTS_THRESH 才发事件”，
 * 所以要反复多推几次，否则 enable_event trigger 可能根本不执行。
 */
void kick_rss(int pages)
{
	int round;
	void *maps[4];
	size_t lens[4];
	int nm = 0;
	int i;

	/*
	 * 【关键】mmap+memset 之后必须【保持映射】再让出 CPU：
	 * rss_stat 的阈值检查发生在 context switch（check_sync_rss_stat），
	 * 如果先 munmap 再 usleep，RSS 峰值已经回吐，delta≈0，
	 * 事件永远不会触发。旧实现的 kick 从未真正触发过 rss_stat，
	 * khleak 一直靠其他进程的自然活动“碰巧”使能事件。
	 */
	for (round = 0; round < 4; round++) {
		size_t len = (size_t)pages * (size_t)MIRO_PAGE_SIZE;
		void *p;

		if (len == 0)
			len = MIRO_PAGE_SIZE;
		p = mmap(NULL, len, PROT_READ | PROT_WRITE,
			 MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (p == MAP_FAILED)
			break;
		memset(p, 0x41, len);
		maps[nm] = p;
		lens[nm] = len;
		nm++;
	}
	if (nm) {
		usleep(60000);	/* context switch 时 RSS 仍在峰值上 */
		for (i = 0; i < nm; i++)
			munmap(maps[i], lens[i]);
	}
}

/*
 * 经 rss_stat/trigger 间接 enable 一个事件。
 *
 * 顺序很重要：先注册 trigger -> 开 rss_stat -> kick（让 trigger 真的执行）
 * -> 之后目标事件才处于已启用状态。
 */
int ev_arm(const char *group, const char *event)
{
	char cmd[192];
	int rc;

	snprintf(cmd, sizeof(cmd), "!enable_event:%s:%s\n", group, event);
	(void)tr_write(MIRO_EV_TRIGGER, cmd);

	snprintf(cmd, sizeof(cmd), "enable_event:%s:%s\n", group, event);
	rc = tr_write(MIRO_EV_TRIGGER, cmd);
	if (rc == -EEXIST)
		rc = 0;		/* 已注册 = 目标状态 */
	if (rc) {
		ERR("enable_event:%s:%s 被拒 rc=%d (%s)", group, event, rc,
		    strerror(-rc));
		return rc;
	}

	/*
	 * tracing_on 先打开：事件触发器和 record 都依赖它，
	 * 并且放在 kick 之前更符合直觉（避免“先踢再开”的边界情况）。
	 */
	(void)tracing_set(1);
	(void)rss_enable(1);
	kick_rss(16);
	usleep(20000);
	kick_rss(16);
	usleep(20000);

	return 0;
}

/*
 * 清掉 rss_stat/trigger 里所有本程序可能误注册的残留。
 * 特别是 disable_event —— 它会让事件一开就被关。
 */
void trigger_purge(const char *group, const char *event)
{
	const char *kinds[] = { "enable_event", "disable_event" };
	char cmd[192];
	size_t i;

	for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); i++) {
		snprintf(cmd, sizeof(cmd), "!%s:%s:%s\n", kinds[i], group,
			 event);
		(void)tr_write(MIRO_EV_TRIGGER, cmd);
	}
}

/*
 * 关闭一个事件。
 *
 * 重要：【绝对不能】写 disable_event —— 那是一条“注册型”trigger，
 * 会永久留在 rss_stat/trigger 里，之后每次 rss_stat 触发都会把我们
 * 刚开的事件再关一次。曾经因此导致 raw trace 只能读到 4096 字节。
 *
 * 正确做法：只移除 enable_event trigger（!enable_event），
 * 并用 !disable_event 清掉历史上误注册的 disable 项。
 */
int ev_disarm(const char *group, const char *event)
{
	char cmd[192];

	snprintf(cmd, sizeof(cmd), "!enable_event:%s:%s\n", group, event);
	(void)tr_write(MIRO_EV_TRIGGER, cmd);

	/* 清理早年版本留下的 disable_event 残留 */
	snprintf(cmd, sizeof(cmd), "!disable_event:%s:%s\n", group, event);
	(void)tr_write(MIRO_EV_TRIGGER, cmd);

	return 0;
}

/* ------------------------------------------------------------------ 文本 trace */

/*
 * 从 trace 行里取 pid：格式 "<comm>-<pid> [<cpu>] ..."
 * 从 '[' 往回找最后一个 '-'。
 *
 * 【为什么对外】抢页命中必须按 pid 校验是【我们自己的】分配：
 * 同名 pfn 可能被别的进程（RenderThread / MB.GLThread）先抢走，
 * 认领别人的页等于拿别人的内容给 rb_erase 做旋转 -> panic。
 */
long trace_line_pid(const char *line)
{
	const char *br = strchr(line, '[');
	const char *p;
	char *end;
	long pid;

	if (!br)
		return -1;
	p = br;
	while (p > line && *p != '-')
		p--;
	if (*p != '-')
		return -1;
	pid = strtol(p + 1, &end, 10);
	if (end == p + 1 || end > br)
		return -1;
	return pid;
}

/*
 * 按事件名 + 钢点 + 可选 pid 过滤，抽取 key=0x... 的第一个值。
 *
 * 注意：ftrace 的文本 trace 里【只有事件名，不含 group】。
 *   注册 p:khprobe/kgp 后，trace 行里是 "kgp: (...)"，不是 "khprobe/kgp:"。
 * 所以 evname 必须传不带 group 的名字。
 *
 * anchor 是额外的钢点，例如 "(__arm64_sys_getpid+"，
 * 用来排除别的探针碰巧也带同一个 key 的情况。anchor 为 NULL 则跳过。
 */
int trace_grab_hex_pid(const char *evname, const char *anchor,
		       const char *key, long want_pid, uint64_t *out)
{
	FILE *f = fopen(MIRO_TRACE_ROOT "/trace", "r");
	char line[768];
	char pat[128];
	int found = 0;

	if (!f)
		return -errno;

	snprintf(pat, sizeof(pat), "%s:", evname);
	while (fgets(line, sizeof(line), f)) {
		const char *p;

		if (!strstr(line, pat))
			continue;
		if (anchor && !strstr(line, anchor))
			continue;
		if (want_pid >= 0 && trace_line_pid(line) != want_pid)
			continue;
		p = strstr(line, key);
		if (!p)
			continue;
		*out = strtoull(p + strlen(key), NULL, 16);
		if (*out) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found ? 0 : -ENOENT;
}

int trace_grab_hex(const char *evname, const char *anchor, const char *key,
		   uint64_t *out)
{
	return trace_grab_hex_pid(evname, anchor, key, -1, out);
}

/*
 * 同一行里同时取一个 0x 数值字段和一个字符串字段，用于探针自校验。
 *
 * 【为什么需要】
 * 想确认 "__set_task_comm 的 x0 到底是不是 task_struct"，
 * 光看数值没法判断（两个错地址都长得像内核指针）。
 * 但同一个探针可以多拄一个 fetch：
 *
 *   p:khl/htask __set_task_comm task=%x0:x64 comm=+0x830(%x0):string
 *
 * 如果 comm 读出来确实是我们刚设的名字，那 x0 就一定是那个 tsk ——
 * 指针和偏移同时被验证。反之则两个都是错的，不能继续。
 *
 * 返回 0 = 两者都取到了。str_out 为 NULL 时不要求字符串字段。
 */
int trace_grab_hex_str(const char *evname, long want_pid, const char *hexkey,
		       uint64_t *hex_out, char *str_out, size_t str_cap)
{
	FILE *f = fopen(MIRO_TRACE_ROOT "/trace", "r");
	char line[768];
	char pat[96];
	int got_hex = 0, got_str = 0;

	if (!f)
		return -errno;
	if (hex_out)
		*hex_out = 0;
	if (str_out && str_cap)
		str_out[0] = '\0';

	snprintf(pat, sizeof(pat), "%s:", evname);
	while (fgets(line, sizeof(line), f)) {
		const char *p;

		if (!strstr(line, pat))
			continue;
		if (want_pid >= 0 && trace_line_pid(line) != want_pid)
			continue;

		got_hex = 0;
		got_str = 0;
		if (hex_out) {
			p = strstr(line, hexkey);
			if (p) {
				*hex_out = strtoull(p + strlen(hexkey), NULL, 16);
				got_hex = *hex_out != 0;
			}
		}
		if (str_out && str_cap) {
			p = strstr(line, "comm=");
			if (p) {
				/*
				 * :string fetch 通常打印为 comm="khl-hol-a"（带引号），
				 * 但不同内核版本有可能不括。两种都认，
				 * 否则会得到一个假阴性（明明取到了却说没取到）。
				 */
				const char *v = p + 5;
				size_t n2;

				if (*v == '"') {
					const char *q = strchr(v + 1, '"');

					n2 = q ? (size_t)(q - (v + 1))
					       : strlen(v + 1);
					v++;
				} else {
					n2 = strcspn(v, " \t\r\n");
				}
				if (n2 >= str_cap)
					n2 = str_cap - 1;
				if (n2 > 0) {
					memcpy(str_out, v, n2);
					str_out[n2] = '\0';
					got_str = 1;
				}
			}
		}
		if (got_hex && (!str_out || got_str))
			break;
	}
	fclose(f);
	return (got_hex && (!str_out || got_str)) ? 0 : -ENOENT;
}

/*
 * 取 kprobe 探针输出里的 task 指针，并把【内核侧读回的两个字段】一并取回。
 *
 * 【为什么不用字符串做判据】
 * 早期版本把“探针触发前名字是什么”写成了常量（如 "khl-hol-a"），
 * 但那个名字是 fork 时从父进程继承来的，取决于父进程跑到哪一步，
 * 不可预测。结果就是明明取到了正确指针，却因为名字不符而中止。
 *
 * 真正硬的判据是 pid：
 *   p:khl/htask __set_task_comm task=%x0:x64 tpid=+0x618(%x0):u32
 * tpid 是内核从 task+0x618 读回来的 task->pid。
 * 它等于目标进程 pid，就同时证明三件事：
 *   ① %x0 确实是 task_struct；
 *   ② task_pid 偏移正确；
 *   ③ 这块内存就是【那个进程】的。
 * 不需要知道旧名、不需要 linear_base。
 *
 * task_out 必填；tpid_out / comm_out 为 NULL 则不要求对应字段。
 * 返回 0 = 所需字段全取到了。
 */
int trace_grab_htask(const char *evname, long want_pid, uint64_t *task_out,
		     long *tpid_out, char *comm_out, size_t comm_cap)
{
	FILE *f = fopen(MIRO_TRACE_ROOT "/trace", "r");
	char line[768];
	char pat[96];
	int got_task = 0, got_tpid = 0, got_comm = 0;

	if (!f)
		return -errno;
	if (task_out)
		*task_out = 0;
	if (tpid_out)
		*tpid_out = -1;
	if (comm_out && comm_cap)
		comm_out[0] = '\0';

	snprintf(pat, sizeof(pat), "%s:", evname);
	while (fgets(line, sizeof(line), f)) {
		const char *p;

		if (!strstr(line, pat))
			continue;
		if (want_pid >= 0 && trace_line_pid(line) != want_pid)
			continue;

		got_task = got_tpid = got_comm = 0;

		if (task_out) {
			p = strstr(line, "task=0x");
			if (p) {
				*task_out = strtoull(p + 7, NULL, 16);
				got_task = *task_out != 0;
			}
		}
		if (tpid_out) {
			p = strstr(line, "tpid=");
			if (p) {
				/* base 0：十进制/0x 都能吃 */
				*tpid_out = strtol(p + 5, NULL, 0);
				got_tpid = 1;
			}
		}
		if (comm_out && comm_cap) {
			p = strstr(line, "comm=");
			if (p) {
				/* :string 通常打印为 comm="x"，但不一定带引号 */
				const char *v = p + 5;
				size_t n2;

				if (*v == '"') {
					const char *q = strchr(v + 1, '"');

					n2 = q ? (size_t)(q - (v + 1))
					       : strlen(v + 1);
					v++;
				} else {
					n2 = strcspn(v, " \t\r\n");
				}
				if (n2 >= comm_cap)
					n2 = comm_cap - 1;
				if (n2 > 0) {
					memcpy(comm_out, v, n2);
					comm_out[n2] = '\0';
					got_comm = 1;
				}
			}
		}
		if (got_task && (!tpid_out || got_tpid) &&
		    (!comm_out || got_comm))
			break;
	}
	fclose(f);
	return (got_task && (!tpid_out || got_tpid) &&
		(!comm_out || got_comm))
		       ? 0
		       : -ENOENT;
}

/* 调试：打印包含 pat 的前 n 行（截断到 200 字符） */
void trace_debug_dump(const char *pat, int n)
{
	FILE *f = fopen(MIRO_TRACE_ROOT "/trace", "r");
	char line[768];
	int shown = 0;

	if (!f) {
		ERR("trace 不可读: %d", errno);
		return;
	}
	while (fgets(line, sizeof(line), f) && shown < n) {
		if (pat && !strstr(line, pat))
			continue;
		line[strcspn(line, "\r\n")] = '\0';
		LOG("  | %.200s", line);
		shown++;
	}
	fclose(f);
	if (shown == 0)
		LOG("  | (无匹配行)");
}

/* 调试：打印事件节点状态，定位"探针注册了但事件没开" */
void trace_debug_event(const char *group, const char *event)
{
	char path[256];
	struct stat st;
	int fd;
	char buf[64];
	ssize_t n;

	snprintf(path, sizeof(path), "%s/events/%s/%s/enable",
		 MIRO_TRACE_ROOT, group, event);

	if (stat(path, &st) != 0) {
		LOG("  enable stat: errno=%d (%s)", errno, strerror(errno));
		return;
	}
	LOG("  enable mode: %04o", (unsigned)(st.st_mode & 07777));

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		LOG("  enable read: errno=%d (%s)", errno, strerror(errno));
		return;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n > 0) {
		buf[n] = '\0';
		buf[strcspn(buf, "\r\n")] = '\0';
		LOG("  enable value: \"%s\"", buf);
	} else {
		LOG("  enable read: %zd", n);
	}
}

/* ------------------------------------------------------------------ raw trace */

int cpu_count(void)
{
	char buf[256];
	int fd, n = 0;
	char *p;

	fd = open("/sys/devices/system/cpu/present", O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return 8;
	memset(buf, 0, sizeof(buf));
	if (read(fd, buf, sizeof(buf) - 1) < 0) {
		close(fd);
		return 8;
	}
	close(fd);

	for (p = buf; *p;) {
		int v = 0;

		if (*p < '0' || *p > '9') {
			p++;
			continue;
		}
		while (*p >= '0' && *p <= '9')
			v = v * 10 + (*p++ - '0');
		if (v + 1 > n)
			n = v + 1;
	}
	return n > 0 ? n : 8;
}

int pin_cpu(int cpu)
{
	cpu_set_t set;

	CPU_ZERO(&set);
	CPU_SET(cpu, &set);
	return sched_setaffinity(0, sizeof(set), &set);
}

/*
 * 绑到一个“本进程被允许”的 CPU，返回它的编号；全失败返回 -1。
 *
 * 策略：
 *   1. 先用 sched_getcpu() 拿到当前实际跑的核，就绑它（最可靠）；
 *   2. 不行就逐个试 0..ncpu-1，第一个 setaffinity 成功的就用；
 *   3. 都不行返回 -1，调用方改走扫所有核。
 *
 * 为什么必要：kmem_cache_alloc 的记录只落在进程实际运行的那颗核上。
 * 若固定读 cpu0 而进程跑在 cpu5，就会得到 raw=0 / raw=4096（空缓冲）。
 */
int pin_any_cpu(void)
{
	int ncpu = cpu_count();
	int c;
	int cur = sched_getcpu();

	if (cur >= 0 && pin_cpu(cur) == 0)
		return cur;

	for (c = 0; c < ncpu; c++) {
		if (pin_cpu(c) == 0)
			return c;
	}
	return -1;
}

/*
 * 读指定 CPU 的 raw trace。
 *
 * trace_pipe_raw 是阻塞读，所以用 alarm 定时打断。
 * SIGALRM 的默认动作是【终止进程】，调用方必须先 install_alarm()。
 */
ssize_t raw_read_cpu(int cpu, uint8_t **out, size_t cap)
{
	char path[128];
	uint8_t *buf;
	size_t used = 0;
	int fd;

	snprintf(path, sizeof(path), "%s/per_cpu/cpu%d/trace_pipe_raw",
		 MIRO_TRACE_ROOT, cpu);

	buf = malloc(cap);
	if (!buf)
		return -ENOMEM;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		int err = -errno;

		free(buf);
		return err;
	}

	alarm(2);
	while (used + 4096 < cap) {
		ssize_t got = read(fd, buf + used, cap - used);

		if (got <= 0) {
			if (got < 0 && errno == EINTR)
				break;
			break;
		}
		used += (size_t)got;
	}
	alarm(0);
	close(fd);

	*out = buf;
	return (ssize_t)used;
}

/*
 * 扫描 trace_pipe_raw，抽克 kmem_cache_alloc 中 call_site == want_site 的记录。
 *
 * 为何用逐字节扫描而不是按记录分帧：
 *   实测按 u32 hdr 分帧只能走出 8 条记录（249856 字节），说明
 *   trace_pipe_raw 返回的数据并不从记录头开始（前面有页头/元数据）。
 *   而逐字节扫描能稳定拿到 2048/2048 精确匹配，所以以它为准。
 *
 * 字段相对关系（call_site 位置 cs 为基准）：
 *   cs + 0    call_site   (_RET_IP_)
 *   cs + 8    ptr         分配到的对象
 *   cs + 16   bytes_req
 *   cs + 24   bytes_alloc
 *
 * 三重过滤杀假阳性：
 *   1. ptr 是内核指针（高 16 位 ffff，8 字节对齐）
 *   2. bytes_req == bytes_alloc == 264（该缓存两者相等，必须全核）
 *   3. ptr 在 8KB slab 内的偏移是 264 的倍数（对象起点校验）
 */
int raw_scan_kmem_alloc(const uint8_t *buf, size_t used, uint64_t want_site,
			uint64_t *out, int cap, struct raw_scan_stat *st)
{
	size_t off = 0;
	int n = 0;

	if (st)
		memset(st, 0, sizeof(*st));

	while (off + 8 <= used) {
		uint64_t cs;

		memcpy(&cs, buf + off, 8);
		if (cs != want_site) {
			off++;
			continue;
		}

		if (st)
			st->records++;

		if (off + 8 + 24 <= used) {
			uint64_t ptr, req, alloc;
			int kptr, aligned;

			memcpy(&ptr, buf + off + 8, 8);
			memcpy(&req, buf + off + 16, 8);
			memcpy(&alloc, buf + off + 24, 8);

			if (st)
				st->site_hits++;

			kptr = is_kptr(ptr);
			aligned = kptr &&
				  ((((ptr - MIRO_LINEAR_BASE) &
				     (MIRO_KITIMER_SLAB_SIZE - 1)) %
				    MIRO_KITIMER_BYTES) == 0);

			if (!kptr || req != MIRO_KITIMER_BYTES ||
			    alloc != MIRO_KITIMER_BYTES) {
				if (st)
					st->bad_payload++;
			} else if (!aligned) {
				if (st)
					st->align_bad++;
			} else {
				if (st)
					st->align_ok++;
				if (n < cap)
					out[n++] = ptr;
			}
		}

		/* 跳过本条，避免重叠匹配 */
		off += 8;
	}
	return n;
}

/* 调试：打印 rss_stat/trigger 的当前内容（看残留） */
void trigger_dump(void)
{
	FILE *f = fopen(MIRO_EV_TRIGGER, "r");
	char line[256];
	int n = 0;

	if (!f) {
		LOG("trigger 不可读 errno=%d", errno);
		return;
	}
	LOG("--- rss_stat/trigger ---");
	while (fgets(line, sizeof(line), f)) {
		line[strcspn(line, "\r\n")] = '\0';
		if (!line[0] || line[0] == '#')
			continue;
		LOG("  %s", line);
		n++;
	}
	fclose(f);
	if (n == 0)
		LOG("  (空)");
	else
		LOG("  共 %d 项", n);
}

/*
 * 统计 /trace 里包含 pat 的行数。
 *
 * 这是判断“事件到底有没有真的在记录”的唯一可靠手段：
 *   events/<grp>/<ev>/enable 是 0640，uid 2000 读不到，无法直接查状态。
 * 但文本 trace 是 0666，只要事件真的触发了就会有对应行。
 * 注意：kmem_cache_alloc 的 ptr 会被 %p 哈希，但那不影响我们只数行数。
 */
int text_count(const char *pat)
{
	FILE *f = fopen(MIRO_TRACE_ROOT "/trace", "r");
	char line[512];
	int n = 0;

	if (!f)
		return -errno;
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, pat))
			n++;
	}
	fclose(f);
	return n;
}

/* 打印关键开关状态（均可读：都是 0666） */
void diag_state(const char *tag)
{
	int ton = -1, rss = -1, bufsz = -1;

	(void)tr_read_num(MIRO_TRACE_ROOT "/tracing_on", &ton);
	(void)tr_read_num(MIRO_EV_RSS_ENABLE, &rss);
	(void)tr_read_num(MIRO_TRACE_ROOT "/buffer_size_kb", &bufsz);
	LOG("[diag:%s] tracing_on=%d rss_stat/enable=%d buffer_size_kb=%d",
	    tag, ton, rss, bufsz);
}

/*
 * 依次读所有 CPU 的 raw trace，合并扫克。
 *
 * 用于“不知道进程到底跑在哪颗核”时的保底方案。
 * 注意：空的 CPU 会阻塞到 alarm 超时（每颗最长 2s），所以尽量避免。
 */
int raw_scan_all_cpus(uint64_t want_site, uint64_t *out, int cap,
		      struct raw_scan_stat *st)
{
	struct raw_scan_stat acc;
	int ncpu = cpu_count();
	int total = 0;
	int c;

	memset(&acc, 0, sizeof(acc));

	for (c = 0; c < ncpu && total < cap; c++) {
		uint8_t *buf = NULL;
		ssize_t got = raw_read_cpu(c, &buf, 4U << 20);
		struct raw_scan_stat one;
		int n;

		if (got <= 0) {
			free(buf);
			continue;
		}
		n = raw_scan_kmem_alloc(buf, (size_t)got, want_site,
					out + total, cap - total, &one);
		free(buf);

		total += n;
		acc.records += one.records;
		acc.site_hits += one.site_hits;
		acc.align_ok += one.align_ok;
		acc.align_bad += one.align_bad;
		acc.bad_payload += one.bad_payload;

		LOG("  [cpu%d] raw=%zd matched=%d", c, got, n);
	}

	if (st)
		*st = acc;
	return total;
}

/* ------------------------------------------------------------------ 清理 */

/*
 * 清掉可能残留的探针与事件。
 *
 * trace_cleanup_all() 会在程序退出前调用；即使中途失败也不会留下
 * 让后续运行 EBUSY 的残留探针。
 */
void trace_cleanup_all(void)
{
	static const char *events[] = {
		"kmem:kmem_cache_alloc",
		"kmem:kmem_cache_free",
		"kmem:mm_page_alloc",
		"kmem:mm_page_free",
		"filemap:mm_filemap_add_to_page_cache",
		"filemap:mm_filemap_delete_from_page_cache",
	};
	static const struct {
		const char *g;
		const char *e;
	} probes[] = {
		{ "khl", "slide" },
		{ "khl", "tid" },
		{ "khl", "task" },
		{ "khl", "kc" },
	};
	size_t i;

	for (i = 0; i < sizeof(events) / sizeof(events[0]); i++) {
		char *colon = strchr(events[i], ':');

		if (colon) {
			char g[64];
			size_t n = (size_t)(colon - events[i]);

			if (n >= sizeof(g))
				continue;
			memcpy(g, events[i], n);
			g[n] = '\0';
			/* 用 purge 而不是 disarm：要把 disable_event 残留也清掉 */
			trigger_purge(g, colon + 1);
		}
	}
	for (i = 0; i < sizeof(probes) / sizeof(probes[0]); i++)
		(void)kprobe_del(probes[i].g, probes[i].e);

	/*
	 * Restaurar el estado ORIGINAL de tracefs (guardado en la primera
	 * tracing_set/buffer_set_kb), no apagar a ciegas: dejar
	 * tracing_on=0 y buffer=7KB era el footgun que hacía que cualquier
	 * prueba manual posterior a khleak diera "0 records".
	 */
	if (g_saved_tracing_on >= 0)
		(void)tracing_set(g_saved_tracing_on);
	else
		(void)tracing_set(0);
	(void)rss_enable(0);
	if (g_saved_buffer_kb > 0)
		(void)buffer_set_kb(g_saved_buffer_kb);
}
