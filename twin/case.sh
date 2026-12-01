#!/bin/bash
# Runs INSIDE the twin container. Usage: case.sh NAME EXPECTED_RC CMD [ARGS...]
# stdin/stdout pass through to CMD. Writes /out/NAME.res as
#   name=.. rc=.. expect=.. rss_kb=.. elapsed=.. cg_peak_kb=..
set -u
name=$1 expect=$2
shift 2
/usr/bin/time -v -o "/tmp/$name.time" "$@"
rc=$?
rss=$(awk -F': ' '/Maximum resident set size/{print $2}' "/tmp/$name.time")
el=$(awk '/Elapsed \(wall clock\)/{print $NF}' "/tmp/$name.time")
# cgroup v2 peak of the whole container (includes page cache charged to it)
cg=$(cat /sys/fs/cgroup/memory.peak 2>/dev/null || echo 0)
printf 'name=%s rc=%s expect=%s rss_kb=%s elapsed=%s cg_peak_kb=%s\n' \
  "$name" "$rc" "$expect" "${rss:-0}" "${el:-0}" "$((cg / 1024))" >"/out/$name.res"
cp "/tmp/$name.time" "/out/$name.time"
exit 0
