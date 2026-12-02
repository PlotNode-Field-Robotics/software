#!/bin/bash
# Sourced by run-twins.sh. parse_res FILE reads a case result file as DATA (J-17.a).
# The file is written by the code under test, so it is never eval'ed or sourced:
# every token must be key=value with a known key and a conservative value charset,
# and the numeric fields must be digits. Sets name rc expect rss_kb elapsed cg_peak_kb;
# returns 1 (variables cleared) on anything else. Shell: it only drives the twin containers.
parse_res() {
  local f=$1 line tok k v
  name='' rc='' expect='' rss_kb='' elapsed='' cg_peak_kb=''
  { [ -f "$f" ] && [ ! -L "$f" ]; } || return 1
  # One line, at most 4 KiB; a second line or an oversize file is malformed.
  [ "$(wc -c <"$f")" -le 4096 ] || return 1
  [ "$(wc -l <"$f")" -le 1 ] || return 1
  IFS= read -r line <"$f" || [ -n "$line" ] || return 1
  for tok in $line; do
    [[ "$tok" =~ ^([a-z_]+)=([A-Za-z0-9._:-]*)$ ]] || { parse_res_clear; return 1; }
    k=${BASH_REMATCH[1]} v=${BASH_REMATCH[2]}
    case $k in
      name|elapsed) printf -v "$k" '%s' "$v" ;;
      rc|expect|rss_kb|cg_peak_kb)
        [[ "$v" =~ ^[0-9]{1,12}$ ]] || { parse_res_clear; return 1; }
        printf -v "$k" '%s' "$v" ;;
      *) parse_res_clear; return 1 ;;
    esac
  done
  if [ -z "$name" ] || [ -z "$rc" ] || [ -z "$expect" ] || [ -z "$rss_kb" ] || [ -z "$elapsed" ]; then
    parse_res_clear; return 1
  fi
}
parse_res_clear() { name='' rc='' expect='' rss_kb='' elapsed='' cg_peak_kb=''; }
