#!/bin/bash
# usage: measure.sh [seconds]   Shows what watchman uses. Read-only; also fine on a server.
S=${1:-60}; cg=/sys/fs/cgroup/system.slice/watchman.service
u(){ awk '/^usage_usec/{print $2}' $cg/cpu.stat; }; io(){ awk '{for(i=2;i<=NF;i++)if($i~/^wbytes=/){sub("wbytes=","",$i);s+=$i}}END{print s+0}' $cg/io.stat 2>/dev/null; }
a=$(u); b=$(io); sleep $S; c=$(u); d=$(io)
awk -v u=$((c-a)) -v s=$S -v w=$(( ${d:-0}-${b:-0} )) 'BEGIN{printf "Always-on part: CPU %.3f%% of one core, %.1f KB written per second\n",u/s/10000,w/s/1024}'
for p in $(cat $cg/cgroup.procs); do awk -v n="$(cat /proc/$p/comm)" '/^Pss:/{p=$2}/^Rss:/{r=$2}/^Private_Dirty:/{d=$2}END{printf "  %s: %.1f MB resident, %.1f MB proportional, %.1f MB private\n",n,r/1024,p/1024,d/1024}' /proc/$p/smaps_rollup; done
journalctl -u watchman-probe -o json --since "-10 min" --no-pager 2>/dev/null | python3 -c 'import sys,json
v=[int(j["CPU_USAGE_NSEC"])/1e6 for j in map(json.loads,sys.stdin) if "CPU_USAGE_NSEC" in j]
print(f"Probe: {sum(v)/len(v):.0f} ms CPU per run, {len(v)} runs" if v else "Probe: no per-run CPU data in the journal")'
du -sh /var/lib/watchman | awk '{print "Local data: "$1}'
