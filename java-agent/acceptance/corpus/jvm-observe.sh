#!/usr/bin/env bash
# Runs inside the measured container, in the same PID namespace and as the same user.
# Never pass the workload's agent/recording flags into diagnostic tools.
unset JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS
umask 077
out=/ohmyrasp/out/jvm
mkdir -p "$out"
snapshot() {
    local proc pid stat exe dir key arg next home resource
    local -a fields
    for proc in /proc/[0-9]*; do
        pid=${proc##*/}
        exe=$(readlink "$proc/exe" 2>/dev/null) || continue
        case ${exe##*/} in bash|sh|sleep|grep|readlink|cat|awk|jcmd|timeout) continue ;; esac
        grep -q '/libjvm\.so' "$proc/maps" 2>/dev/null || continue
        IFS= read -r stat <"$proc/stat" || continue
        read -ra fields <<<"${stat##*) }"
        key="$pid-${fields[19]}"
        dir="$out/$key"
        if [[ ! -d $dir ]] && mkdir "$dir" 2>/dev/null; then
            printf '%s\n' "$exe" >"$dir/executable"
            readlink "$proc/cwd" >"$dir/cwd" 2>/dev/null
            cat "$proc/limits" >"$dir/limits" 2>/dev/null
            cat "$proc/cgroup" >"$dir/cgroup" 2>/dev/null
            home=${exe%/bin/*}
            for resource in "$home/release" "${home%/jre}/release"; do
                if [[ -r $resource ]]; then cp "$resource" "$dir/jdk-release"; break; fi
            done
            awk '/\/libjvm\.so|\/libjava\.so|\/libjli\.so/ {print $NF}' "$proc/maps" | sort -u >"$dir/jvm-libraries"
            next=''
            while IFS= read -r -d '' arg; do
                if [[ -n $next ]]; then printf '%s\0' "$arg" >>"$dir/$next"; next=''; continue; fi
                if [[ $arg =~ ^-Xm[sx][0-9]+[kKmMgGtT]?$ || $arg =~ ^-XX:(InitialHeapSize|MaxHeapSize)=[0-9]+[kKmMgGtT]?$ ]]; then
                    printf '%s\n' "$arg" >>"$dir/heap-options"
                fi
                case "$arg" in
                    @*/gradle-worker-classpath*.txt)
                        # Gradle puts the worker classpath on the line after -cp in its argument file.
                        local argfile=${arg#@} cp
                        if [[ -r $argfile ]]; then
                            cp=$(awk '/^(-cp|-classpath|--class-path)$/ && getline { print; exit }' "$argfile")
                            if [[ -n $cp ]]; then printf '%s\0' "$cp" >>"$dir/classpath.nul"; fi
                        fi ;;
                    -cp|-classpath|--class-path|-p|--module-path|-jar) next=classpath.nul ;;
                    --class-path=*|--module-path=*) printf '%s\0' "${arg#*=}" >>"$dir/classpath.nul" ;;
                    -Xmx*|-Xms*|-Xss*|-XX:[+-]*GC|-XX:ActiveProcessorCount=*|-XX:MaxRAMPercentage=*|-Dohmyrasp.corpus.arm=*)
                        printf '%s\n' "$arg" >>"$dir/selected-options" ;;
                    -javaagent:*) printf '%s\n' "${arg%%=*}" >>"$dir/selected-options" ;;
                esac
            done <"$proc/cmdline"
        fi
        # VmHWM is the kernel's high-water mark. Short-lived JVMs may exit between samples.
        awk '/^(Name|PPid|Threads|VmRSS|VmHWM):/ {printf "%s%s ",$1,$2} END {print ""}' "$proc/status" 2>/dev/null |
            { read -r stat; printf '%s %s UserTicks:%s SystemTicks:%s MinorFaults:%s MajorFaults:%s\n' "$(date +%s)" "$stat" "${fields[11]}" "${fields[12]}" "${fields[7]}" "${fields[9]}" >>"$dir/samples"; }
        if [[ ${1:-} == timeout ]]; then
            local tool="${exe%/*}/jcmd"
            if [[ ! -x $tool ]]; then tool="${exe%/jre/bin/*}/bin/jcmd"; fi
            if [[ -x $tool ]]; then
                if [[ -d $out/jfr ]]; then
                    timeout 4 "$tool" "$pid" JFR.dump name=corpus filename="$out/jfr/timeout-$key.jfr" >"$dir/timeout-jfr.txt" 2>&1
                fi
                timeout 4 "$tool" "$pid" Thread.print -l >"$dir/timeout-threads.txt" 2>&1
            fi
        fi
    done
}
if [[ ${1:-} == timeout ]]; then snapshot timeout; exit 0; fi
cp /etc/os-release "$out/os-release" 2>/dev/null
uname -srm >"$out/kernel"
getconf CLK_TCK >"$out/clock-ticks-per-second"
cat /proc/sys/kernel/random/boot_id >"$out/boot-id"
for f in memory.max cpu.max pids.max; do
    if [[ -r /sys/fs/cgroup/$f ]]; then cat "/sys/fs/cgroup/$f" >"$out/$f"; fi
done
while :; do snapshot; sleep 1; done
