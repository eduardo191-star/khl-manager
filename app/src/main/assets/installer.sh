#!/system/bin/sh
# KhlSU module installer preamble.
#
# Sourced by the ModuleInstaller before the module's customize.sh. Provides
# the same helper functions and environment variables KernelSU's installer.sh
# provides (own implementation, same contract), so modules written for
# KernelSU/Magisk install unmodified.
#
# Exported here: KSU, KSU_VER, KSU_VER_CODE, MAGISK_VER, MAGISK_VER_CODE
# Provided by the caller: MODPATH, ZIPFILE, NVBASE, BOOTMODE, OUTFD

umask 022

ui_print() {
  if $BOOTMODE; then
    echo "$1"
  else
    echo -e "ui_print $1\nui_print" >> /proc/self/fd/$OUTFD
  fi
}

abort() {
  ui_print "! $1"
  exit 1
}

toupper() {
  echo "$@" | tr '[:lower:]' '[:upper:]'
}

grep_prop() {
  local REGEX="s/$1=//p"
  shift
  local FILES=$@
  [ -z "$FILES" ] && FILES='/system/build.prop'
  cat $FILES 2>/dev/null | sed -n "$REGEX" | head -n 1
}

grep_get_prop() {
  local result=$(grep_prop "$@")
  if [ -z "$result" ]; then
    result=$(getprop "$1")
  fi
  echo "$result"
}

api_level_arch_detect() {
  API=$(grep_get_prop ro.build.version.sdk)
  ABI=$(grep_get_prop ro.product.cpu.abi)
  if [ "$ABI" = "arm64-v8a" ]; then
    ARCH=arm64
    IS64BIT=true
  elif [ "$ABI" = "x86_64" ]; then
    ARCH=x64
    IS64BIT=true
  else
    ARCH=arm
    ABI32=armeabi-v7a
    IS64BIT=false
  fi
}

set_perm() {
  chown $2:$3 $1 || return 1
  chmod $4 $1 || return 1
  local CON=$5
  [ -z "$CON" ] && CON=u:object_r:system_file:s0
  chcon $CON $1 || return 1
}

set_perm_recursive() {
  find $1 -type d 2>/dev/null | while read dir; do
    set_perm $dir $2 $3 $4 $6
  done
  find $1 -type f -o -type l 2>/dev/null | while read file; do
    set_perm $file $2 $3 $5 $6
  done
}

mktouch() {
  mkdir -p ${1%/*} 2>/dev/null
  [ -z "$2" ] && touch $1 || echo $2 > $1
  chmod 644 $1
}

mark_remove() {
  mkdir -p ${1%/*} 2>/dev/null
  mknod $1 c 0 0
  chmod 644 $1
}
