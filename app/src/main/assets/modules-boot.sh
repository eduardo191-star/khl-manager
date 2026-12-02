#!/system/bin/sh
# KhlSU module boot engine.
#
# Faithful port of ksud's module lifecycle (userspace/ksud/src/module.rs):
#   apply-updates  handle_updated_modules(): move modules_update/<id> over
#                  modules/<id>, preserving the old disable/remove flags
#   prune          prune_modules(): run uninstall.sh, then rm -rf
#   props          load_system_prop(): apply every active module's
#                  system.prop with setprop (best effort; ro.* fails)
#   scripts <stg>  exec_common_scripts(<stg>.d) + per-module <stg>.sh with
#                  the ksud script environment (KSU, KSU_VER, KSU_MODULE,
#                  ASH_STANDALONE, cwd = module dir, MODDIR)
#   unmount        lazy-unmount every bind whose source is the worker
#                  tmpfs or a module dir (magic mount teardown)
#
# Magisk semantics for the same stages: upgrade_modules() + remove_modules()
# (native/src/core/module.rs) behave identically for these flag files.

MODULEROOT=/data/adb/modules
UPDATE_ROOT=/data/adb/modules_update
ADB=/data/adb
WORKER=/dev/.khlsu/worker

msg() { echo "[khl-boot] $*"; }

export KSU=true
export KSU_VER=khl-1.0.0
export KSU_VER_CODE=10000
export KSU_KERNEL_VER_CODE=10000
export ASH_STANDALONE=1
export BOOTMODE=true
PATH="$PATH:/data/adb/khlsu/bin"
export PATH

# run_module_script <module_dir> <script_path> — cwd = module dir, MODDIR
# set (Magisk docs: scripts use MODDIR=${0%/*}; we provide both).
run_module_script() {
	local d="$1" s="$2"
	[ -f "$s" ] || return 0
	msg "exec $s"
	(cd "$d" && MODDIR="$d" KSU_MODULE="$(basename "$d")" sh "$s") ||
		msg "FAILED: $s"
}

apply_updates() {
	for d in "$UPDATE_ROOT"/*/; do
		[ -d "$d" ] || continue
		id=$(basename "$d")
		[ -f "$d/module.prop" ] || { msg "skip $id (no module.prop)"; continue; }
		old="$MODULEROOT/$id"
		disabled=0
		removed=0
		if [ -d "$old" ]; then
			[ -f "$old/disable" ] && disabled=1
			[ -f "$old/remove" ] && removed=1
			rm -rf "$old"
		fi
		msg "apply update: $id"
		if mv "$d" "$old"; then
			if [ "$removed" = 1 ]; then
				: > "$old/remove"
			elif [ "$disabled" = 1 ]; then
				: > "$old/disable"
			fi
		else
			msg "FAILED moving $id into place"
		fi
	done
}

prune_modules() {
	for d in "$MODULEROOT"/*/; do
		[ -d "$d" ] || continue
		[ -f "$d/remove" ] || continue
		id=$(basename "$d")
		msg "removing module: $id"
		[ -f "$d/uninstall.sh" ] && run_module_script "$d" "$d/uninstall.sh"
		rm -rf "$d"
	done
}

load_props() {
	for d in "$MODULEROOT"/*/; do
		[ -d "$d" ] || continue
		[ -f "$d/disable" ] && continue
		[ -f "$d/remove" ] && continue
		[ -f "$d/system.prop" ] || continue
		id=$(basename "$d")
		msg "loading system.prop: $id"
		while IFS= read -r line || [ -n "$line" ]; do
			case "$line" in ''|\#*) continue ;; esac
			key=${line%%=*}
			val=${line#*=}
			[ "$key" = "$line" ] && continue
			setprop "$key" "$val" 2>/dev/null ||
				msg "  setprop failed (ro.?): $key"
		done < "$d/system.prop"
	done
}

run_stage_scripts() {
	stage="$2"
	# General scripts: only executable ones (Magisk/ksud rule).
	for s in "$ADB/$stage.d"/*; do
		[ -f "$s" ] || continue
		[ -x "$s" ] || continue
		msg "exec $s"
		sh "$s" || msg "FAILED: $s"
	done
	# Module scripts: enabled modules only.
	for d in "$MODULEROOT"/*/; do
		[ -d "$d" ] || continue
		[ -f "$d/disable" ] && continue
		[ -f "$d/remove" ] && continue
		run_module_script "$d" "$d/$stage.sh"
	done
}

unmount_all() {
	# Lazy unmount: worker binds first, then module-file binds. Sorting in
	# reverse gets deeper paths first; -l makes ordering non-fatal.
	cat /proc/self/mounts | while IFS=' ' read -r src tgt _rest; do
		case "$src" in
			"$WORKER"/* | "$MODULEROOT"/*) echo "$tgt" ;;
		esac
	done | sort -r | while IFS= read -r t; do
		umount -l "$t" 2>/dev/null || true
	done
	umount -l "$WORKER" 2>/dev/null || true
	msg "unmount complete"
}

case "$1" in
apply-updates) apply_updates ;;
prune) prune_modules ;;
props) load_props ;;
scripts) run_stage_scripts "$@" ;;
mount)
	# Magic mount (port of Magisk native/src/core/module.rs) lives in the
	# khl binary: union tree, tmpfs mirrors, whiteouts, .replace.
	if [ -n "$KHL_BIN" ] && [ -x "$KHL_BIN" ]; then
		"$KHL_BIN" modules-mount || msg "FAILED: modules-mount"
	else
		msg "khl binary not available, skipping mount"
	fi ;;
unmount) unmount_all ;;
*)
	echo "usage: $0 {apply-updates|prune|props|scripts <stage>|mount|unmount}" >&2
	exit 2
	;;
esac
