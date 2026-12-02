/*
 * khlsu_policy.c -- implementation of the khlSU superuser policy.
 * See khlsu_policy.h for the file formats and the flow.
 */

#include "khlsu_policy.h"

#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define KHLSU_BASE	"/data/adb/khlsu"
#define KHLSU_VMAP	KHLSU_BASE "/policy.vmap"
#define KHLSU_REQDIR	KHLSU_BASE "/requests"
#define KHLSU_MANAGER	"com.khlsu.manager"
#define KHLSU_RECEIVER	KHLSU_MANAGER "/.superuser.RootRequestReceiver"

static long now_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_REALTIME, &ts) != 0)
		return (long)time(NULL) * 1000L;
	return (long)ts.tv_sec * 1000L + ts.tv_nsec / 1000000L;
}

int khlsu_policy_lookup(uid_t uid)
{
	FILE *f;
	int decision = KHLSU_DECIDE_UNKNOWN;
	char line[256];

	f = fopen(KHLSU_VMAP, "r");
	if (!f)
		return KHLSU_DECIDE_UNKNOWN;

	while (fgets(line, sizeof(line), f)) {
		int u;
		char what[16];
		long until;

		if (line[0] == '#' || line[0] == '\n')
			continue;
		if (sscanf(line, "%d %15s %ld", &u, what, &until) != 3)
			continue;
		if (u != (int)uid)
			continue;
		if (until != 0 && now_ms() >= until) {
			/* regla caducada -> volver a preguntar */
			decision = KHLSU_DECIDE_UNKNOWN;
		} else if (!strcmp(what, "allow")) {
			decision = KHLSU_DECIDE_ALLOW;
		} else if (!strcmp(what, "deny")) {
			decision = KHLSU_DECIDE_DENY;
		}
		break;
	}
	fclose(f);
	return decision;
}

/* package name from /proc/<pid>/cmdline, sanitized; falls back to uid:N */
static void pkg_of(pid_t pid, uid_t uid, char *out, size_t outsz)
{
	char path[64];
	FILE *f;
	size_t n = 0;
	int c;

	snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
	f = fopen(path, "r");
	if (f) {
		while ((c = fgetc(f)) != EOF && c != 0 && n + 1 < outsz) {
			if (isalnum((unsigned char)c) || c == '.' ||
			    c == '_' || c == '-' || c == '/' || c == ':')
				out[n++] = (char)c;
			else
				out[n++] = '_';
		}
		fclose(f);
	}
	out[n] = '\0';
	if (!out[0])
		snprintf(out, outsz, "uid:%d", (int)uid);
}

/* keep newlines/control chars out of fields written one-per-line */
static void sanitize(const char *in, char *out, size_t outsz)
{
	size_t n = 0;

	if (!in)
		in = "";
	for (; *in && n + 1 < outsz; in++) {
		unsigned char ch = (unsigned char)*in;

		out[n++] = (isalnum(ch) || strchr(" ._/@%+-=:,[]()", *in))
			? *in : '_';
	}
	out[n] = '\0';
	if (!out[0]) {
		snprintf(out, outsz, "(shell interactivo)");
	}
}

static int write_req(const char *path, uid_t uid, pid_t pid,
		     const char *pkg, const char *cmd)
{
	FILE *f = fopen(path, "w");

	if (!f)
		return -1;
	fprintf(f, "uid=%d\npid=%d\npackage=%s\ncommand=%s\n",
		(int)uid, (int)pid, pkg, cmd);
	fclose(f);
	return 0;
}

int khlsu_policy_decide(uid_t uid, pid_t pid, const char *cmd, int timeout_s)
{
	int looked = khlsu_policy_lookup(uid);

	if (looked != KHLSU_DECIDE_UNKNOWN)
		return looked == KHLSU_DECIDE_ALLOW;

	/* uids privilegiados: root y shell (adb) son de confianza */
	if (uid == 0 || uid == 2000)
		return 1;

	if (mkdir(KHLSU_REQDIR, 0700) != 0 && errno != EEXIST)
		return 0;	/* sin manager posible: denegar */

	{
		char cookie[64], reqpath[256], rsppath[256];
		char pkg[128], scmd[512], syscmd[512];
		long now = now_ms();
		FILE *f = NULL;
		int allow = 0;
		int i;

		snprintf(cookie, sizeof(cookie), "%d_%ld", (int)pid, now);
		snprintf(reqpath, sizeof(reqpath), "%s/%s.req",
			 KHLSU_REQDIR, cookie);
		snprintf(rsppath, sizeof(rsppath), "%s/%s.rsp",
			 KHLSU_REQDIR, cookie);

		pkg_of(pid, uid, pkg, sizeof(pkg));
		sanitize(cmd, scmd, sizeof(scmd));

		if (write_req(reqpath, uid, pid, pkg, scmd) != 0)
			return 0;

		/*
		 * Aviso al manager. `am` corre como uid 0 aquí, y
		 * ActivityManager permite a root componentes no exportados.
		 */
		snprintf(syscmd, sizeof(syscmd),
			 "/system/bin/am broadcast -n %s --es cookie %s "
			 ">/dev/null 2>&1",
			 KHLSU_RECEIVER, cookie);
		(void)system(syscmd);

		/* esperar la respuesta del manager (1 s de grano) */
		for (i = 0; i < (timeout_s > 0 ? timeout_s : 60); i++) {
			sleep(1);
			f = fopen(rsppath, "r");
			if (f)
				break;
		}

		if (f) {
			char line[32];

			if (fgets(line, sizeof(line), f) &&
			    strncmp(line, "allow", 5) == 0)
				allow = 1;
			fclose(f);
		}
		(void)unlink(reqpath);
		(void)unlink(rsppath);
		return allow;
	}
}
