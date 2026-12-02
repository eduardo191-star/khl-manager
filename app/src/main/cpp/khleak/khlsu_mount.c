/*
 * khlsu_mount.c — KhlSU magic mount engine.
 *
 * Faithful port of Magisk's module mounting (native/src/core/module.rs,
 * "Migrate module mounting to Rust") with KernelSU's module layout:
 *
 *   - A union tree is built over every enabled module's system/ (plus
 *     vendor/, product/, system_ext/ roots when present). Directories
 *     merge; files / symlinks / whiteouts: the FIRST module wins.
 *   - A directory needs a tmpfs mirror when its real counterpart does
 *     not exist or is a symlink, or when any of its children is a
 *     symlink, a whiteout (char device 0:0), a file whose real target
 *     is missing, or a `.replace`d dir whose target is missing.
 *   - tmpfs dirs are materialised in the worker (/dev/.khlsu/worker):
 *     real children are mirrored file-to-file with bind mounts (so
 *     init's dev.mnt tracking keeps working), module entries are laid
 *     over them, and the finished worker dir is bound over the target.
 *   - `.replace` marks a whole module dir: it is bind-mounted directly
 *     over the real one, no mirroring.
 *   - Whiteouts (mknod c 0 0, what the installer writes for REMOVE
 *     entries) hide the real entry: it is not mirrored.
 *   - Real attrs (uid/gid/mode/SELinux context) are cloned onto module
 *     files before they are mounted, exactly like Magisk's clone_attr.
 *
 * Entry point: khl modules-mount   (must run as uid 0; SELinux
 * permissive on this device so mount() is not blocked).
 */

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <unistd.h>

#define MODULEROOT "/data/adb/modules"
#define WORKER     "/dev/.khlsu/worker"

static const char *ROOTS[] = { "system", "vendor", "product", "system_ext" };
#define NROOTS 4

enum ntype { N_DIR, N_FILE, N_SYM, N_WHT };

struct node {
	char *name;
	enum ntype type;
	char *src;            /* module-side path (N_FILE) or target (N_SYM) */
	int replace;          /* dir carries a .replace marker               */
	struct node *child;   /* N_DIR only                                  */
	struct node *next;
};

static void logm(const char *fmt, ...) {
	va_list ap;
	fputs("[khl-mount] ", stderr);
	va_start(ap, fmt);
	vfprintf(stderr, fmt, ap);
	va_end(ap);
	fputc('\n', stderr);
}

static char *xstrdup(const char *s) {
	char *d = strdup(s);
	if (!d) { logm("OOM"); exit(1); }
	return d;
}

static struct node *node_new(const char *name, enum ntype t) {
	struct node *n = calloc(1, sizeof(*n));
	if (!n) { logm("OOM"); exit(1); }
	n->name = xstrdup(name);
	n->type = t;
	return n;
}

/* Sorted insert keeps traversal deterministic (Magisk uses BTreeMap). */
static struct node *node_child(struct node *dir, const char *name) {
	struct node **pp = &dir->child;
	int c;
	while (*pp && (c = strcmp((*pp)->name, name)) < 0)
		pp = &(*pp)->next;
	if (*pp && c == 0)
		return *pp;
	struct node *n = node_new(name, N_FILE);
	n->next = *pp;
	*pp = n;
	return n;
}

static int is_dir_path(const char *p) {
	struct stat st;
	return lstat(p, &st) == 0 && S_ISDIR(st.st_mode);
}

static int is_lnk(const char *p) {
	struct stat st;
	return lstat(p, &st) == 0 && S_ISLNK(st.st_mode);
}

static int exists_path(const char *p) {
	struct stat st;
	return lstat(p, &st) == 0;
}

/*
 * Phase 1 — build the union tree.
 *
 * walk_module_dir: merge one module's <root>/ subtree into `dir`.
 * Existing non-dir nodes win (first module wins); existing dirs merge.
 */
static void walk_module_dir(struct node *dir, const char *msrc) {
	DIR *d = opendir(msrc);
	if (!d)
		return;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		char mpath[512];
		snprintf(mpath, sizeof(mpath), "%s/%s", msrc, e->d_name);
		struct stat st;
		if (lstat(mpath, &st))
			continue;

		if (S_ISDIR(st.st_mode)) {
			/* .replace: bind the whole dir, do not descend */
			char rep[600];
			snprintf(rep, sizeof(rep), "%s/.replace", mpath);
			struct node *n = node_child(dir, e->d_name);
			if (exists_path(rep)) {
				if (n->type != N_DIR || n->src) {
					/* first module wins */
					continue;
				}
				n->type = N_DIR;
				n->replace = 1;
				n->src = xstrdup(mpath);
				continue;
			}
			if (n->type != N_DIR || n->src)
				continue; /* first module wins */
			n->type = N_DIR;
			walk_module_dir(n, mpath);
			continue;
		}

		if (S_ISREG(st.st_mode)) {
			struct node *n = node_child(dir, e->d_name);
			if (n->type != N_FILE || n->src)
				continue;
			n->type = N_FILE;
			n->src = xstrdup(mpath);
			continue;
		}

		if (S_ISLNK(st.st_mode)) {
			char tgt[512];
			ssize_t l = readlink(mpath, tgt, sizeof(tgt) - 1);
			if (l < 0)
				continue;
			tgt[l] = 0;
			struct node *n = node_child(dir, e->d_name);
			if (n->type != N_FILE || n->src)
				continue;
			n->type = N_SYM;
			n->src = xstrdup(tgt);
			continue;
		}

		if (S_ISCHR(st.st_mode) && major(st.st_rdev) == 0 &&
		    minor(st.st_rdev) == 0) {
			/* whiteout: hide the real entry */
			struct node *n = node_child(dir, e->d_name);
			if (n->type != N_FILE || n->src)
				continue;
			n->type = N_WHT;
			continue;
		}
		/* fifos / sockets / other devices: ignored, like Magisk */
	}
	closedir(d);
}

static struct node *build_tree(void) {
	struct node *root = node_new("", N_DIR);
	DIR *d = opendir(MODULEROOT);
	if (!d)
		return root;
	/* Deterministic order: alphabetical, first module wins. */
	struct dirent **list = NULL;
	int n = scandir(MODULEROOT, &list, NULL, alphasort);
	if (n < 0) {
		closedir(d);
		return root;
	}
	for (int i = 0; i < n; i++) {
		struct dirent *e = list[i];
		if (e->d_name[0] == '.')
			continue;
		char mdir[512];
		snprintf(mdir, sizeof(mdir), MODULEROOT "/%s", e->d_name);
		if (!is_dir_path(mdir))
			continue;
		/* enabled modules only */
		char flag[600];
		snprintf(flag, sizeof(flag), "%s/disable", mdir);
		int skip = exists_path(flag);
		snprintf(flag, sizeof(flag), "%s/remove", mdir);
		skip |= exists_path(flag);
		snprintf(flag, sizeof(flag), "%s/skip_mount", mdir);
		skip |= exists_path(flag);
		if (skip)
			continue;
		for (int r = 0; r < NROOTS; r++) {
			char rpath[600];
			snprintf(rpath, sizeof(rpath), "%s/%s", mdir, ROOTS[r]);
			if (is_dir_path(rpath))
				walk_module_dir(node_child(root, ROOTS[r]), rpath);
		}
	}
	for (int i = 0; i < n; i++)
		free(list[i]);
	free(list);
	closedir(d);
	return root;
}

/*
 * Phase 2 — mount.
 */
static void clone_attr(const char *src, const char *dst) {
	struct stat st;
	if (lstat(src, &st))
		return;
	lchown(dst, st.st_uid, st.st_gid);
	/* keep only permission bits; lchmod is unavailable on Android */
	if (S_ISLNK(st.st_mode))
		return;
	chmod(dst, st.st_mode & 07777);
	char ctx[256];
	ssize_t l = lgetxattr(src, "security.selinux", ctx, sizeof(ctx) - 1);
	if (l > 0) {
		ctx[l] = 0;
		lsetxattr(dst, "security.selinux", ctx, l, 0);
	}
}

static int do_mount(const char *src, const char *dst, int rec) {
	unsigned long flags = MS_BIND;
	if (rec)
		flags |= MS_REC;
	if (mount(src, dst, NULL, flags, NULL)) {
		logm("bind %s -> %s failed: %s", src, dst, strerror(errno));
		return -1;
	}
	return 0;
}

static void mkdirs(const char *p) {
	char tmp[600];
	snprintf(tmp, sizeof(tmp), "%s", p);
	for (char *c = tmp + 1; *c; c++) {
		if (*c == '/') {
			*c = 0;
			mkdir(tmp, 0755);
			*c = '/';
		}
	}
	mkdir(tmp, 0755);
}

/* Mirror every real child of `real` into `worker`, skipping whiteouts. */
static void mirror_children(const char *real, const char *worker,
			    struct node *dir) {
	DIR *d = opendir(real);
	if (!d)
		return;
	struct dirent *e;
	while ((e = readdir(d))) {
		if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, ".."))
			continue;
		char rpath[512], wpath[600];
		snprintf(rpath, sizeof(rpath), "%s/%s", real, e->d_name);
		snprintf(wpath, sizeof(wpath), "%s/%s", worker, e->d_name);

		/* whiteouted names are hidden, not mirrored */
		int hidden = 0;
		for (struct node *c = dir->child; c; c = c->next)
			if (!strcmp(c->name, e->d_name) && c->type == N_WHT)
				hidden = 1;
		if (hidden)
			continue;

		struct stat st;
		if (lstat(rpath, &st))
			continue;
		if (S_ISDIR(st.st_mode)) {
			mkdir(wpath, st.st_mode & 07777);
			clone_attr(rpath, wpath);
			do_mount(rpath, wpath, 1);
		} else if (S_ISREG(st.st_mode)) {
			int fd = open(wpath, O_CREAT | O_EXCL | O_WRONLY, 0700);
			if (fd >= 0)
				close(fd);
			clone_attr(rpath, wpath);
			do_mount(rpath, wpath, 0);
		} else if (S_ISLNK(st.st_mode)) {
			char tgt[512];
			ssize_t l = readlink(rpath, tgt, sizeof(tgt) - 1);
			if (l >= 0) {
				tgt[l] = 0;
				symlink(tgt, wpath);
			}
		}
	}
	closedir(d);
}

static int parent_needs_tmpfs(struct node *dir, const char *real) {
	if (!is_dir_path(real) || is_lnk(real))
		return 1;
	for (struct node *c = dir->child; c; c = c->next) {
		char rchild[600];
		snprintf(rchild, sizeof(rchild), "%s/%s", real, c->name);
		switch (c->type) {
		case N_SYM:
		case N_WHT:
			return 1;
		case N_FILE:
			if (!exists_path(rchild))
				return 1;
			break;
		case N_DIR:
			if (c->replace && !exists_path(rchild))
				return 1;
			break;
		}
	}
	return 0;
}

/*
 * do_dir: overlay module `dir` contents onto `tgt` (the live path —
 * either the real filesystem or the worker copy of an ancestor).
 * `wpath` is where a tmpfs mirror for this dir may be created.
 */
static void do_dir(struct node *dir, const char *tgt, const char *wpath) {
	if (dir->replace) {
		logm("replace %s <- %s", tgt, dir->src);
		do_mount(dir->src, tgt, 1);
		return;
	}

	if (!parent_needs_tmpfs(dir, tgt)) {
		/* plain file-to-file binds, like Magisk's fast path */
		for (struct node *c = dir->child; c; c = c->next) {
			if (c->type != N_FILE)
				continue; /* DIRs recurse below, rest impossible here */
			char dst[600];
			snprintf(dst, sizeof(dst), "%s/%s", tgt, c->name);
			clone_attr(dst, c->src);
			do_mount(c->src, dst, 0);
		}
		for (struct node *c = dir->child; c; c = c->next)
			if (c->type == N_DIR) {
				char dt[600], dw[600];
				snprintf(dt, sizeof(dt), "%s/%s", tgt, c->name);
				snprintf(dw, sizeof(dw), "%s/%s", wpath ? wpath : "", c->name);
				do_dir(c, dt, wpath ? dw : NULL);
			}
		return;
	}

	/* tmpfs path: worker mirror + overlay + bind over target */
	logm("tmpfs %s", tgt);
	mkdirs(wpath);
	if (mount("tmpfs", wpath, "tmpfs", 0, "mode=0755")) {
		logm("tmpfs mount failed at %s: %s", wpath, strerror(errno));
		return;
	}
	if (is_dir_path(tgt))
		mirror_children(tgt, wpath, dir);

	for (struct node *c = dir->child; c; c = c->next) {
		char wt[600], wp[600], rt[600];
		snprintf(wt, sizeof(wt), "%s/%s", wpath, c->name);
		snprintf(rt, sizeof(rt), "%s/%s", tgt, c->name);
		switch (c->type) {
		case N_FILE:
			/* attrs come from the real file when it exists */
			clone_attr(exists_path(rt) ? rt : "/", wt);
			do_mount(c->src, wt, 0);
			break;
		case N_SYM:
			unlink(wt);
			symlink(c->src, wt);
			break;
		case N_WHT:
			break; /* hidden: never mirrored, never created */
		case N_DIR:
			snprintf(wp, sizeof(wp), "%s/%s", wpath, c->name);
			/* children overlay the worker copy, not /system */
			do_dir(c, exists_path(wt) ? wt : rt, wp);
			break;
		}
	}

	/* the finished worker dir replaces the target */
	do_mount(wpath, tgt, 0);
}

static int mount_modules(void) {
	if (getuid() != 0) {
		logm("needs root");
		return 1;
	}
	mkdirs(WORKER);
	struct node *root = build_tree();
	for (int r = 0; r < NROOTS; r++) {
		struct node *rn = NULL;
		for (struct node *c = root->child; c; c = c->next)
			if (!strcmp(c->name, ROOTS[r]))
				rn = c;
		if (!rn || !rn->child)
			continue;
		char real[64], worker[128];
		snprintf(real, sizeof(real), "/%s", ROOTS[r]);
		snprintf(worker, sizeof(worker), WORKER "/%s", ROOTS[r]);
		logm("== %s ==", real);
		do_dir(rn, real, worker);
	}
	logm("mount complete");
	return 0;
}

int khlsu_mount_main(void) {
	return mount_modules();
}
