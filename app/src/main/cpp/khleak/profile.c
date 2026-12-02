/*
 * profile.c -- 每 build 一份的内核常量表 + 运行期选择
 *
 * 加新 build 的流程见 ../miro_profile.h 顶部。这里只强调一条：
 *
 *   【表里没有的构建一律拒绝运行】
 *
 * 因为唯一能保证“地址对”的办法是对着那个 build 自己的 Image 取符号。
 * 拿相近 build 的地址去写内核内存，出错方式不是返回失败，而是
 * rb_erase 拿垃圾页做旋转 → panic。宁可让用户看到一句
 * “不认识的构建”，也不猜。
 */

#include "miro.h"

#include <sys/utsname.h>

/* ------------------------------------------------------------------ 表 */

/*
 * 两条记录的差异只有 5 个符号（其余逐位相同）：
 *
 *   __set_task_comm   -0x1c
 *   do_timer_create   +0x8    （连带 timer_link 也 +0x8）
 *   selinux_state     -0x28
 *   memstart_addr     +0x1640
 *   kimage_voffset    +0x1640
 *
 * 三个 _RET_IP_ 偏移（0xa8 / 0x140 / 0x24）与全部结构体布局
 * 在两次构建之间【完全没变】—— 说明这是 GKI respin，不是 KMI 变更。
 * 这类差异必须逐项抄，不能用统一偏移推算：本次实测位移从 -0x28 到 +0x1640。
 */
static const struct kh_profile KH_PROFILES[] = {
	{
		.name	 = "HyperOS 3.0.304 / 3.0.305 (miro, K80 Pro)",
		.match	 = "abogki519650608",
		.release = "6.6.118-android15-8-gc44b714366cc-"
			   "abogki519650608-4k",
		.link = {
			.image_base	= 0xffffffc080000000ULL, /* [V] _text */
			.stext		= 0xffffffc080010000ULL, /* [V] _stext */
			.getpid		= 0xffffffc0800cda70ULL, /* [V] */
			.gettid		= 0xffffffc0800cdaa0ULL, /* [V] */
			.getppid	= 0xffffffc0800cdad0ULL, /* [V] */
			.set_task_comm	= 0xffffffc0803d4ae0ULL, /* [V] */
			.do_timer_create = 0xffffffc080195cecULL, /* [V] */
			.copy_process	= 0xffffffc0800ab7fcULL, /* [V] */
			.prepare_creds	= 0xffffffc0800e4040ULL, /* [V] */
			.commit_creds	= 0xffffffc0800e45e8ULL, /* [V] */
			.timer_link	= 0xffffffc080195d94ULL, /* [V] +0xa8 */
			.task_alloc_link = 0xffffffc0800ab93cULL, /* [V] +0x140 */
			.cred_link	= 0xffffffc0800e4064ULL, /* [V] +0x24 */
			.selinux_state	= 0xffffffc08237a378ULL, /* [V] */
			.user_ns	= 0xffffffc08214ef90ULL, /* [V] */
			.root_user	= 0xffffffc08214f220ULL, /* [V] */
			.init_groups	= 0xffffffc082150780ULL, /* [V] */
			.init_ucounts	= 0xffffffc082150cf0ULL, /* [V] */
			.init_task	= 0xffffffc08213e2c0ULL, /* [V] */
			.init_cred	= 0xffffffc082150788ULL, /* [V] */
			.posix_timers_cache = 0xffffffc08235c760ULL, /* [V] */
			.memstart_addr	= 0xffffffc081685da8ULL, /* [V] */
			.kimage_voffset	= 0xffffffc081685e60ULL, /* [V] */
		},
		.lay = {
			.page_size	= 4096,		/* [M] getconf */
			.online_cpus	= 8,		/* [M] */
			.kitimer_bytes	= 264,		/* [B] 0x108 */
			.kitimer_node	= 120,		/* [B] 0x78 */
			.kitimer_slab_objs = 31,	/* [M] */
			.kitimer_slab_order = 1,	/* [M] 8KB */
			.task_slab_objs	= 6,		/* [M] */
			.task_slab_order = 3,		/* [M] 32KB */
			.cred_slab_objsize = 192,	/* [M] */
			.cred_slab_objs	= 21,		/* [M] */
			.cred_slab_order = 0,		/* [M] 4KB */
			.task_struct_bytes = 4800,	/* [B] 0x12c0 */
			.task_cred	= 0x820,	/* [B] */
			.task_real_cred	= 0x818,	/* [B] */
			.task_comm	= 0x830,	/* [B] */
			.task_tasks	= 0x550,	/* [B] */
			.task_pid	= 0x618,	/* [B] */
			.task_tgid	= 0x61c,	/* [B] */
			.task_sighand	= 0x880,	/* [B] */
			.cred_bytes	= 184,		/* [B] 0xb8 */
			.cred_usage	= 0x00,		/* [B] */
			.cred_uid	= 0x08,		/* [B] */
			.cred_securebits = 0x28,	/* [B] */
			.cred_cap_inh	= 0x30,		/* [B] */
			.cred_cap_perm	= 0x38,		/* [B] */
			.cred_cap_eff	= 0x40,		/* [B] */
			.cred_cap_bset	= 0x48,		/* [B] */
			.cred_cap_amb	= 0x50,		/* [B] */
			.cred_security	= 0x80,		/* [B] */
			.cred_user	= 0x88,		/* [B] */
			.cred_user_ns	= 0x90,		/* [B] */
			.cred_ucounts	= 0x98,		/* [B] */
			.cred_group_info = 0xa0,	/* [B] */
			.selinux_enforcing_off = 0x00,	/* [B] 首成员 */
			.linear_base	= 0xffffff7f80000000ULL, /* [M] */
			.page_offset	= 0xffffff8000000000ULL, /* [C] VA=39 */
			.page_end	= 0xffffffc000000000ULL, /* [C] */
			.phys_offset	= 0x0000000080000000ULL, /* [M] */
			.pa_bits	= 48,
		},
	},
	{
		/*
		 * HyperOS 4.0.3.0 (piano/澎湃4)。同一个 6.6.118-android15-8
		 * KMI、同样 -4k 页，所以 ksu 的 .ko 仍能加载；
		 * 但 Image 重新链接过，5 个符号位置变了。
		 */
		.name	 = "HyperOS 4.0.3.0 (miro, K80 Pro)",
		.match	 = "abogki551678766",
		.release = "6.6.118-android15-8-gf72a02f47f4b-"
			   "abogki551678766-4k",
		.link = {
			.image_base	= 0xffffffc080000000ULL, /* [V] 未变 */
			.stext		= 0xffffffc080010000ULL, /* [V] 未变 */
			.getpid		= 0xffffffc0800cda70ULL, /* [V] 未变 */
			.gettid		= 0xffffffc0800cdaa0ULL, /* [V] 未变 */
			.getppid	= 0xffffffc0800cdad0ULL, /* [V] 未变 */
			.set_task_comm	= 0xffffffc0803d4ac4ULL, /* [V] -0x1c */
			.do_timer_create = 0xffffffc080195cf4ULL, /* [V] +0x8 */
			.copy_process	= 0xffffffc0800ab7fcULL, /* [V] 未变 */
			.prepare_creds	= 0xffffffc0800e4040ULL, /* [V] 未变 */
			.commit_creds	= 0xffffffc0800e45e8ULL, /* [V] 未变 */
			.timer_link	= 0xffffffc080195d9cULL, /* [V] +0xa8 */
			.task_alloc_link = 0xffffffc0800ab93cULL, /* [V] +0x140 */
			.cred_link	= 0xffffffc0800e4064ULL, /* [V] +0x24 */
			.selinux_state	= 0xffffffc08237a350ULL, /* [V] -0x28 */
			.user_ns	= 0xffffffc08214ef90ULL, /* [V] 未变 */
			.root_user	= 0xffffffc08214f220ULL, /* [V] 未变 */
			.init_groups	= 0xffffffc082150780ULL, /* [V] 未变 */
			.init_ucounts	= 0xffffffc082150cf0ULL, /* [V] 未变 */
			.init_task	= 0xffffffc08213e2c0ULL, /* [V] 未变 */
			.init_cred	= 0xffffffc082150788ULL, /* [V] 未变 */
			.posix_timers_cache = 0xffffffc08235c760ULL, /* [V] 未变 */
			.memstart_addr	= 0xffffffc0816873e8ULL, /* [V] +0x1640 */
			.kimage_voffset	= 0xffffffc0816874a0ULL, /* [V] +0x1640 */
		},
		.lay = {
			/* 结构体全部未变：BTF 逐项比对过 */
			.page_size	= 4096,
			.online_cpus	= 8,
			.kitimer_bytes	= 264,
			.kitimer_node	= 120,
			/*
			 * slab 的三组数字【只能真机取】。
			 *
			 * task_struct 的 objsize 已经取到了：/proc/slabinfo 实测
			 *   task_struct  objsize=5312  obj/slab=6  pages/slab=8
			 * 5312 = 4800 + 512，正是 CONFIG_ANDROID_VENDOR_TASK_STRUCT_SIZE
			 * 追加的保留区（piano 上也是 5312，同一个机理）。
			 *
			 * 6 x 5312 = 31872 <= 8 x 4096 = 32768，对象数不变。
			 * 注意：objsize 【只】影响 leak_task 的格点自检，
			 * task_cred/comm/pid 等偏移都在前 4800 字节内，不受影响。
			 */
			.kitimer_slab_objs = 31,
			.kitimer_slab_order = 1,
			.task_slab_objs	= 6,
			.task_slab_order = 3,
			.cred_slab_objsize = 192,
			.cred_slab_objs	= 21,
			.cred_slab_order = 0,
			.task_struct_bytes = 5312,	/* [M] slabinfo，不是 4800 */
			.task_cred	= 0x820,
			.task_real_cred	= 0x818,
			.task_comm	= 0x830,
			.task_tasks	= 0x550,
			.task_pid	= 0x618,
			.task_tgid	= 0x61c,
			.task_sighand	= 0x880,
			.cred_bytes	= 184,
			.cred_usage	= 0x00,
			.cred_uid	= 0x08,
			.cred_securebits = 0x28,
			.cred_cap_inh	= 0x30,
			.cred_cap_perm	= 0x38,
			.cred_cap_eff	= 0x40,
			.cred_cap_bset	= 0x48,
			.cred_cap_amb	= 0x50,
			.cred_security	= 0x80,
			.cred_user	= 0x88,
			.cred_user_ns	= 0x90,
			.cred_ucounts	= 0x98,
			.cred_group_info = 0xa0,
			.selinux_enforcing_off = 0x00,
			.linear_base	= 0xffffff7f80000000ULL,
			.page_offset	= 0xffffff8000000000ULL,
			.page_end	= 0xffffffc000000000ULL,
			.phys_offset	= 0x0000000080000000ULL,
			.pa_bits	= 48,
		},
	},
	{
		/*
		 * Motorola moto g06 (lagos, XT2535-2), MT6768, Android 15.
		 * uname: 6.6.118-android15-8-g350f378eb496-ab14943902-4k
		 *
		 * Derivación (sin BTF: el kernel no tiene CONFIG_DEBUG_INFO_BTF):
		 *   - símbolos: vmlinux-to-elf sobre boot.img (kallsyms), [V]
		 *   - _RET_IP_: objdump sobre vmlinux.elf, bl kmem_cache_alloc, [V]
		 *   - offsets de structs: desensamblado verificado campo por campo, [V]
		 *       cred/real_cred 0x820/0x818  (prepare_creds: ldr [x22,#0x820];
		 *                                    commit_creds: ldr #0x818/#0x820)
		 *       comm 0x830                  (__set_task_comm: add x0,x19,#0x830)
		 *       posix_cputimers 0x780       (posix_cpu_timers_exit: add x21,x19,#0x780)
		 *       k_itimer node 0x78 / pid 0xa0 (posix_cpu_timer_create:
		 *                                    add x8,x19,#0x78; str x8,[x19,#0x78];
		 *                                    str x20,[x19,#0xa0])
		 *       pid 0x618 / tgid 0x61c      (copy_process: str/ldr #0x618/#0x61c)
		 *       tasks 0x550, sighand 0x880  (copy_process)
		 *       cred_bytes 184              (prepare_creds: mov w2,#0xb8)
		 *       cred.uid 0x8                (__arm64_sys_getuid: ldr [x8,#0x8])
		 *   - slab: /proc/slabinfo en el dispositivo, [M]
		 *       posix_timers_cache 264/31/order-1, task_struct 4800/6/order-3,
		 *       cred_jar 192/21/order-0
		 *   - phys_offset 0x40000000: [C] DTB no legible desde shell (MT6768
		 *     DRAM base estándar); lo validan en runtime los self-checks.
		 *
		 * Diferencias de plataforma vs miro: kprobe_events NO accesible
		 * (SELinux); la capa de leak va reescrita sobre registros
		 * kmem_cache_alloc (ver lagos_leak.c).
		 */
		.name	 = "Android 15 (lagos, moto g06 XT2535-2)",
		.match	 = "ab14943902",
		.release = "6.6.118-android15-8-g350f378eb496-"
			   "ab14943902-4k",
		.link = {
			.image_base	= 0xffffffc080000000ULL, /* [V] _text */
			.stext		= 0xffffffc080010000ULL, /* [V] _stext */
			.getpid		= 0xffffffc0800cd7bcULL, /* [V] */
			.gettid		= 0xffffffc0800cd7ecULL, /* [V] */
			.getppid	= 0xffffffc0800cd81cULL, /* [V] */
			.set_task_comm	= 0xffffffc0803d2c44ULL, /* [V] */
			.do_timer_create = 0xffffffc08019542cULL, /* [V] */
			.copy_process	= 0xffffffc0800ab710ULL, /* [V] */
			.prepare_creds	= 0xffffffc0800e3d8cULL, /* [V] */
			.commit_creds	= 0xffffffc0800e4334ULL, /* [V] */
			.timer_link	= 0xffffffc0801954d4ULL, /* [V] +0xa8 */
			.task_alloc_link = 0xffffffc0800ab850ULL, /* [V] +0x140 */
			.cred_link	= 0xffffffc0800e3db0ULL, /* [V] +0x24 */
			.selinux_state	= 0xffffffc082358ee0ULL, /* [V] */
			.user_ns	= 0xffffffc08212ef50ULL, /* [V] */
			.root_user	= 0xffffffc08212f1e0ULL, /* [V] */
			.init_groups	= 0xffffffc082130740ULL, /* [V] */
			.init_ucounts	= 0xffffffc082130cb0ULL, /* [V] */
			.init_task	= 0xffffffc08211e280ULL, /* [V] */
			.init_cred	= 0xffffffc082130748ULL, /* [V] */
			.posix_timers_cache = 0xffffffc08233b360ULL, /* [V] */
			.memstart_addr	= 0xffffffc0816794c8ULL, /* [V] */
			.kimage_voffset	= 0xffffffc081679580ULL, /* [V] */
		},
		.lay = {
			.page_size	= 4096,		/* [M] getconf */
			.online_cpus	= 8,		/* [M] nproc */
			.kitimer_bytes	= 264,		/* [M] slabinfo */
			.kitimer_node	= 120,		/* [V] 0x78 */
			.kitimer_slab_objs = 31,	/* [M] */
			.kitimer_slab_order = 1,	/* [M] 8KB */
			.task_slab_objs	= 6,		/* [M] */
			.task_slab_order = 3,		/* [M] 32KB */
			.cred_slab_objsize = 192,	/* [M] */
			.cred_slab_objs	= 21,		/* [M] */
			.cred_slab_order = 0,		/* [M] 4KB */
			.task_struct_bytes = 4800,	/* [M] slabinfo (sin padding vendor) */
			.task_cred	= 0x820,	/* [V] */
			.task_real_cred	= 0x818,	/* [V] */
			.task_comm	= 0x830,	/* [V] */
			.task_tasks	= 0x550,	/* [V] */
			.task_pid	= 0x618,	/* [V] */
			.task_tgid	= 0x61c,	/* [V] */
			.task_sighand	= 0x880,	/* [V] */
			.cred_bytes	= 184,		/* [V] mov w2,#0xb8 */
			.cred_usage	= 0x00,
			.cred_uid	= 0x08,		/* [V] getuid */
			.cred_securebits = 0x28,
			.cred_cap_inh	= 0x30,
			.cred_cap_perm	= 0x38,
			.cred_cap_eff	= 0x40,
			.cred_cap_bset	= 0x48,
			.cred_cap_amb	= 0x50,
			.cred_security	= 0x80,
			.cred_user	= 0x88,
			.cred_user_ns	= 0x90,
			.cred_ucounts	= 0x98,
			.cred_group_info = 0xa0,
			.selinux_enforcing_off = 0x00,
			.linear_base	= 0xffffff7fc0000000ULL, /* [C] 0xffffff8000000000-0x40000000 */
			.page_offset	= 0xffffff8000000000ULL, /* [C] VA=39 */
			.page_end	= 0xffffffc000000000ULL, /* [C] */
			.phys_offset	= 0x0000000040000000ULL, /* [C] MT6768 */
			.pa_bits	= 48,
		},
	},
};

#define KH_NPROFILES (sizeof(KH_PROFILES) / sizeof(KH_PROFILES[0]))

/*
 * init 之前 g_kh 指向它。
 *
 * 所有地址都是 0 —— 任何“忘了 init 就先算地址”的路径都会立刻
 * 表现成 0 地址，而不是悄悄用了某一条真 profile 的值。
 */
static const struct kh_profile KH_POISON = {
	.name	 = "未初始化",
	.match	 = "",
	.release = "(未初始化)",
};

const struct kh_profile *g_kh = &KH_POISON;

/* ------------------------------------------------------------------ 自检 */

/*
 * 这些不变量一旦破了，就不是“换个地址”能解决的，必须当场拒绝：
 *
 *   - 页大小不符：4K 的几何套到 16K 内核上，8192 字节载体只占半页、
 *     pfn & ~1 指向错页、order-1 变 32KB —— 几何全错。
 *   - 24 字节平铺：plant.c 的模式按 24 字节步长平铺，靠
 *     k_itimer_bytes % 24 == 0 且 node % 24 == 0。不成立时平铺会
 *     跨对象边界，rb_node 里的指针就不是我们写的值。
 *   - node 越界：node_off + 24 必须落在对象内。
 */
static int kh_profile_check(const struct kh_profile *p, long ps)
{
	if ((uint32_t)ps != p->lay.page_size) {
		ERR("页大小不符：设备 %ld，profile %u（%s）",
		    ps, p->lay.page_size, p->name);
		return -EINVAL;
	}
	if (p->lay.page_size != 4096) {
		ERR("profile 声称的页大小 %u 不是 4096，几何未适配",
		    p->lay.page_size);
		return -EINVAL;
	}
	if (p->lay.kitimer_bytes == 0 || p->lay.kitimer_node == 0) {
		ERR("k_itimer 布局为 0（profile 没填？）");
		return -EINVAL;
	}
	if (p->lay.kitimer_bytes % 24 || p->lay.kitimer_node % 24) {
		ERR("k_itimer %u / node %u 不满足 24 字节平铺",
		    p->lay.kitimer_bytes, p->lay.kitimer_node);
		return -EINVAL;
	}
	if (p->lay.kitimer_node + 24 > p->lay.kitimer_bytes) {
		ERR("node 越界：%u + 24 > %u", p->lay.kitimer_node,
		    p->lay.kitimer_bytes);
		return -EINVAL;
	}
	if (!p->link.image_base || !p->link.selinux_state ||
	    !p->link.timer_link) {
		ERR("关键符号地址为 0（profile 没填全）");
		return -EINVAL;
	}
	/*
	 * 三个 _RET_IP_ 必须真的落在各自函数之后，否则说明抄错了行
	 * （例如把 do_timer_create 的偏移抄给了 copy_process）。
	 * 允许的范围给得很宽：函数体不可能有 64KB。
	 */
	if (p->link.timer_link <= p->link.do_timer_create ||
	    p->link.timer_link - p->link.do_timer_create > 0x10000) {
		ERR("timer_link 不在 do_timer_create 之后（+%#llx）",
		    (unsigned long long)(p->link.timer_link -
					 p->link.do_timer_create));
		return -EINVAL;
	}
	if (p->link.task_alloc_link <= p->link.copy_process ||
	    p->link.task_alloc_link - p->link.copy_process > 0x10000) {
		ERR("task_alloc_link 不在 copy_process 之后");
		return -EINVAL;
	}
	if (p->link.cred_link <= p->link.prepare_creds ||
	    p->link.cred_link - p->link.prepare_creds > 0x10000) {
		ERR("cred_link 不在 prepare_creds 之后");
		return -EINVAL;
	}
	return 0;
}

/* ------------------------------------------------------------------ init */

int kh_profile_init(const char *force)
{
	static bool done;
	struct utsname u;
	long ps;
	size_t i;
	int seen = 0;

	if (done)
		return 0;
	if (uname(&u)) {
		ERR("uname 失败 errno=%d", errno);
		return -errno;
	}
	ps = sysconf(_SC_PAGESIZE);
	if (ps <= 0) {
		ERR("sysconf(_SC_PAGESIZE) 失败");
		return -EINVAL;
	}

	for (i = 0; i < KH_NPROFILES; i++) {
		const struct kh_profile *p = &KH_PROFILES[i];

		if (force ? strcmp(force, p->match)
			  : !strstr(u.release, p->match))
			continue;
		seen = 1;
		if (kh_profile_check(p, ps)) {
			ERR("profile 自检失败，拒绝运行");
			return -EINVAL;
		}
		g_kh = p;
		done = true;
		LOG("[profile] %s", p->name);
		LOG("[profile] uname  %s", u.release);
		LOG("[profile] page=%ld  do_timer_create+%#x  selinux_state=%#llx",
		    ps, MIRO_OFF_TIMER_LINK,
		    (unsigned long long)p->link.selinux_state);
		return 0;
	}

	ERR("【拒绝运行】这台机器的内核没有对应的 profile");
	ERR("  uname -r = %s", u.release);
	ERR("  page     = %ld", ps);
	if (force)
		ERR("  指定的 KH_PROFILE=%s 不存在", force);
	for (i = 0; i < KH_NPROFILES; i++)
		ERR("  已知: %s\n          匹配 %s", KH_PROFILES[i].release,
		    KH_PROFILES[i].match);
	ERR("  用相近 build 的地址去写内核内存会 panic，所以这里不猜。");
	ERR("  新 build 请先跑 derive_profile.py 取一份自己的数值。");
	(void)seen;
	return -ENOENT;
}

int kh_profile_ready(void)
{
	return g_kh != &KH_POISON;
}

/* --------------------------------------------------------- 设备侧对账 */

/*
 * 这一整节的目的：【把“推断”换成“对账”】。
 *
 * profile 里有两类数字：
 *   [V]/[B]  。符号地址、结构体偏移 —— 从 Image/BTF 直接取的，可信。
 *   [M]/[C]  。slab 几何、linear_base —— 要么靠真机，要么靠推算。
 *
 * 后者以前无任何手段确认（只能看利用能不能跑），所以一旦跑不通就
 * 只能猜。这里改成：直接把内核自己报的数打出来对账。
 * 两边不一致就直说哪一项不一致，而不是让人去猜。
 */

/*
 * 用 /proc/iomem 校验 linear_base。
 *
 * ###############################################################
 * #  【v25 修正：这里以前算错了，会报假警】                    #
 * #                                                             #
 * #  旧实现直接把“最低 System RAM 起址”当成 memstart_addr，      #
 * #  然后要求 linear_base == PAGE_OFFSET - 它。                  #
 * #  4.0.3.0 实测：最低 System RAM = 0x81960000，于是算出        #
 * #  0xffffff7f7e6a0000，与 profile 的 0xffffff7f80000000 不符，  #
 * #  报“<<< 不一致”。                                         #
 * #                                                             #
 * #  但这是两个不同的量：                                       #
 * #    memstart_addr = round_down(DRAM 起址)  ← 包含底部保留区   #
 * #    iomem 的 System RAM                ← 【排除】保留区      #
 * #  底部 0x80000000..0x81960000 被 firmware/hyp 占着，          #
 * #  所以 System RAM 起点必然 >= memstart_addr。两者不相等是常态。 #
 * #                                                             #
 * #  正确的约束是【不等式】：                                    #
 * #    最低 System RAM >= memstart_addr                          #
 * #    RAM 最高地址   <  memstart_addr + 2^pa_bits               #
 * #  两条都成立才能说 linear_base 自洽。                         #
 * ###############################################################
 *
 * 但这仍然只是“自洽”，不是“证明”。真正的证明来自 plant：
 *   [stream] HIT pfn=0xa098da
 * 这一行里的 pfn 是内核自己从 mm_page_alloc 报的，而值是我们用
 * linear_base 从 kva 算出来去比对的 —— 两边相等就说明
 * linear_base 精确到页，不可能错（错一页就对不上）。
 */
static void kh_check_iomem(const struct kh_profile *p)
{
	unsigned long long lo = ~0ULL, hi = 0;
	FILE *f = fopen("/proc/iomem", "r");
	char line[256];
	int seg = 0;

	if (!f) {
		LOG("iomem   : 打不开 errno=%d（uid=%u，需 root）", errno,
		    (unsigned)getuid());
		return;
	}
	while (fgets(line, sizeof(line), f)) {
		unsigned long long a, b;
		char *c = strchr(line, ':');

		if (!c || !strstr(c, "System RAM"))
			continue;
		if (sscanf(line, "%llx-%llx", &a, &b) != 2)
			continue;
		if (a == 0 && b == 0)
			continue;	/* 被 iomem=... 限制屏蔽 */
		if (a < lo)
			lo = a;
		if (b > hi)
			hi = b;
		seg++;
	}
	fclose(f);

	if (!seg) {
		LOG("iomem   : 看不到 System RAM（被屏蔽，需 root）；"
		    "此项无法对账");
		return;
	}
	{
		/* profile 隐含的 memstart_addr */
		unsigned long long ms = p->lay.page_offset - p->lay.linear_base;
		unsigned long long lim = ms + (UINT64_C(1) << p->lay.pa_bits);
		int bad_lo = (lo < ms);
		int bad_hi = (hi >= lim);

		LOG("iomem   : System RAM %#llx-%#llx（%d 段）", lo, hi, seg);
		LOG("memstart: profile 隐含 %#llx｜最低 System RAM 段 %#llx"
		    "｜差 %#llx", ms, lo, lo - ms);
		/*
		 * 差值就是底部保留区（firmware / hyp / 各种 carveout）。
		 * 它必须 >= 0；等于 0 反而说明没有保留区，少见。
		 */
		LOG("  说明  : 差值 = 底部 firmware/hyp 保留区（不计入 System RAM）"
		    "  %s", bad_lo ? "<<< 最低段低于 memstart，profile 可能错"
				   : "OK");
		LOG("覆盖  : RAM 最高 %#llx vs memstart+2^%u = %#llx  %s",
		    hi, p->lay.pa_bits, lim,
		    bad_hi ? "<<< 超界" : "OK");
		LOG("  验证  : 真正确认靠 plant 的 [stream] HIT pfn="
		    "（内核报的 pfn 与我们算的一致 → 精确到页）");
		if (bad_lo || bad_hi) {
			LOG("线性映射: profile %#llx 与 iomem 不自洽"
			    "（不要靠它去算 pfn）",
			    (unsigned long long)p->lay.linear_base);
		} else {
			LOG("线性映射: profile %#llx 与 iomem 自洽",
			    (unsigned long long)p->lay.linear_base);
		}
	}
}

/* 在 /proc/slabinfo 里找一条缓存，和 profile 对账 */
static void kh_check_slab(FILE *f, const char *name, unsigned want_size,
			  unsigned want_objs, unsigned want_order)
{
	char line[256], nm[64];
	unsigned act, tot, osz, ops, pps;

	rewind(f);
	while (fgets(line, sizeof(line), f)) {
		if (sscanf(line, "%63s %u %u %u %u %u", nm, &act, &tot, &osz,
			   &ops, &pps) != 6)
			continue;
		if (strcmp(nm, name))
			continue;
		{
			unsigned want_pps = 1U << want_order;
			int ok = (osz == want_size) && (ops == want_objs) &&
				 (pps == want_pps);

			LOG("  %-20s objsize=%-5u obj/slab=%-4u pages/slab=%-3u %s",
			    name, osz, ops, pps, ok ? "OK" : "<<< 不一致");
			if (!ok)
				LOG("  %-20s profile 写的是 %u / %u / %u", "",
				    want_size, want_objs, want_pps);
		}
		return;
	}
	LOG("  %-20s 未在 slabinfo 里找到", name);
}

static void kh_check_device(const struct kh_profile *p)
{
	FILE *f;

	LOG("");
	LOG("=== 设备侧对账（这些数字以前全靠推断）===");
	kh_check_iomem(p);

	f = fopen("/proc/slabinfo", "r");
	if (!f) {
		LOG("slabinfo: 打不开 errno=%d（uid=%u，需 root）；"
		    "slab 几何无法对账", errno, (unsigned)getuid());
		return;
	}
	LOG("slabinfo:");
	kh_check_slab(f, "task_struct", p->lay.task_struct_bytes,
		      p->lay.task_slab_objs, p->lay.task_slab_order);
	kh_check_slab(f, "posix_timers_cache", p->lay.kitimer_bytes,
		      p->lay.kitimer_slab_objs, p->lay.kitimer_slab_order);
	kh_check_slab(f, "cred_jar", p->lay.cred_slab_objsize,
		      p->lay.cred_slab_objs, p->lay.cred_slab_order);
	fclose(f);
}

void kh_profile_dump(void)
{
	struct utsname u;
	long ps = sysconf(_SC_PAGESIZE);
	size_t i;

	if (uname(&u))
		strcpy(u.release, "(uname 失败)");

	LOG("=== kernel profile ===");
	LOG("uname   : %s", u.release);
	LOG("page    : %ld", ps);
	LOG("current : %s", g_kh->name);
	LOG("match   : %s", g_kh->match[0] ? g_kh->match : "(无)");
	if (kh_profile_ready()) {
		LOG("_text          = %#llx",
		    (unsigned long long)g_kh->link.image_base);
		LOG("getpid         = %#llx",
		    (unsigned long long)g_kh->link.getpid);
		LOG("do_timer_create= %#llx  +%#x -> %#llx",
		    (unsigned long long)g_kh->link.do_timer_create,
		    MIRO_OFF_TIMER_LINK,
		    (unsigned long long)g_kh->link.timer_link);
		LOG("copy_process   = %#llx  +%#x -> %#llx",
		    (unsigned long long)g_kh->link.copy_process,
		    MIRO_OFF_TASK_ALLOC,
		    (unsigned long long)g_kh->link.task_alloc_link);
		LOG("prepare_creds  = %#llx  +%#x -> %#llx",
		    (unsigned long long)g_kh->link.prepare_creds,
		    MIRO_OFF_CRED_LINK,
		    (unsigned long long)g_kh->link.cred_link);
		LOG("selinux_state  = %#llx",
		    (unsigned long long)g_kh->link.selinux_state);
		LOG("k_itimer       = %u B, node @ %u",
		    g_kh->lay.kitimer_bytes, g_kh->lay.kitimer_node);
		LOG("task_struct    = %u B", g_kh->lay.task_struct_bytes);
		LOG("linear_base    = %#llx",
		    (unsigned long long)g_kh->lay.linear_base);
		kh_check_device(g_kh);
	} else {
		LOG("（尚未选中：先跑任意需要内核地址的子命令，"
		    "或检查 uname 是否被表覆盖）");
	}

	LOG("");
	LOG("已知构建：");
	for (i = 0; i < KH_NPROFILES; i++)
		LOG("  [%zu] %-42s <- %s", i + 1, KH_PROFILES[i].release,
		    KH_PROFILES[i].match);
}
