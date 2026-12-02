/*
 * khlsu_policy.h -- superuser policy for the khlSU manager (Magisk-style).
 *
 * Contract with the manager app (com.khlsu.manager), all paths root-owned
 * under /data/adb/khlsu/:
 *
 *   policy.vmap          flat policy the daemon reads directly, one rule per
 *                        line:  "<uid> <allow|deny> <until_epoch_ms>"
 *                        (until = 0 means forever; an expired rule counts
 *                        as unknown and triggers a new prompt)
 *   policy.json          rich policy document written by the manager (the
 *                        manager keeps it in sync with policy.vmap)
 *   requests/<c>.req     pending interactive request written by the daemon:
 *                          uid=<caller uid>
 *                          pid=<caller pid>
 *                          package=<package name or uid:N>
 *                          command=<sanitized command>
 *   requests/<c>.rsp     manager's answer, first line "allow" or "deny"
 *
 * Flow for an unknown uid: daemon writes the .req file, fires
 *   am broadcast -n com.khlsu.manager/.superuser.RootRequestReceiver
 * (uid 0 passes ActivityManager's component permission check, so the
 * receiver may be exported=false), then polls for the .rsp file until the
 * timeout. No answer -> deny. The manager persists the decision itself
 * (policy.json + policy.vmap) when the user chooses "remember".
 */

#ifndef KHLSU_POLICY_H
#define KHLSU_POLICY_H

#include <sys/types.h>

#define KHLSU_DECIDE_DENY	0
#define KHLSU_DECIDE_ALLOW	1
#define KHLSU_DECIDE_UNKNOWN	(-1)

/* Look the uid up in the persisted policy (no prompting). */
int khlsu_policy_lookup(uid_t uid);

/*
 * Full decision: persisted policy first; privileged uids (0, shell 2000)
 * are trusted; anything else triggers the interactive manager prompt and
 * waits up to timeout_s seconds for its answer.
 */
int khlsu_policy_decide(uid_t uid, pid_t pid, const char *cmd, int timeout_s);

#endif /* KHLSU_POLICY_H */
