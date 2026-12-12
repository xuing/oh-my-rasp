#!/usr/bin/env bash
# Runs inside the measured container, in the same PID namespace and as the same user.
# Never pass the workload's agent/recording flags into diagnostic tools.
unset JAVA_TOOL_OPTIONS JDK_JAVA_OPTIONS _JAVA_OPTIONS
umask 077
out=/ohmyrasp/out/jvm
mkdir -p "$out"
archive_tick=0
same_process() {
    local proc=$1 key=$2 stat
    local -a fields
    IFS= read -r stat 2>/dev/null <"$proc/stat" || return 1
    read -ra fields <<<"${stat##*) }"
    [[ ${proc##*/}-${fields[19]} == "$key" ]]
}
sample_open_archives() {
    local proc=$1 dir=$2 key=$3 pending
    pending=$(mktemp "$dir/.open-archives.XXXXXX") || return
    # Gradle can pass a test class loader its dependencies after the worker JVM has started.
    # Read link names in the measured PID namespace, never the contents of a live descriptor.
    {
        if [[ -f $dir/open-archives.nul && ! -L $dir/open-archives.nul ]]; then cat "$dir/open-archives.nul"; fi
        find "$proc/fd" -mindepth 1 -maxdepth 1 -type l -printf '%l\0' 2>/dev/null |
            LC_ALL=C grep -ziE '^/work/(src|home)/.*\.(jar|zip)$' || :
    } | LC_ALL=C sort -zu >"$pending" || { rm -f -- "$pending"; return; }
    if [[ -s $pending ]] && same_process "$proc" "$key" && ! cmp -s "$pending" "$dir/open-archives.nul"; then
        mv -fT -- "$pending" "$dir/open-archives.nul"
        return
    fi
    rm -f -- "$pending"
}
current_cgroup() {
    local entry relative dir
    while IFS= read -r entry; do
        [[ $entry == 0::* ]] || continue
        relative=${entry#0::}
        for dir in "/sys/fs/cgroup$relative" /sys/fs/cgroup; do
            # Some containers expose a namespace-relative root. Never select a host group based on its name alone.
            if [[ "$dir/" != */../* && -r $dir/cgroup.controllers ]] &&
                    grep -Fxq "$$" "$dir/cgroup.procs" 2>/dev/null; then
                printf '%s\n' "$dir"
                return
            fi
        done
    done </proc/self/cgroup
}
sample_cgroup() {
    local dir=$1 before after name value usage=- periods=- throttled=- wait_us=- memory=- oom=-
    before=$(date +%s%N)
    if [[ -r $dir/cpu.stat ]]; then
        while read -r name value; do
            [[ $value =~ ^[0-9]+$ ]] || continue
            case $name in
                usage_usec) usage=$value ;;
                nr_periods) periods=$value ;;
                nr_throttled) throttled=$value ;;
                throttled_usec) wait_us=$value ;;
            esac
        done <"$dir/cpu.stat"
    fi
    if [[ -r $dir/memory.current ]] && read -r value <"$dir/memory.current" && [[ $value =~ ^[0-9]+$ ]]; then
        memory=$value
    fi
    if [[ -r $dir/memory.events ]]; then
        while read -r name value; do
            if [[ $name == oom_kill && $value =~ ^[0-9]+$ ]]; then oom=$value; fi
        done <"$dir/memory.events"
    fi
    after=$(date +%s%N)
    if [[ $before =~ ^[0-9]+$ && $after =~ ^[0-9]+$ ]]; then
        printf '%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$before" "$after" "$usage" "$periods" "$throttled" "$wait_us" "$memory" "$oom" >>"$out/cgroup-samples.tsv"
    fi
}
snapshot() {
    local proc pid stat exe dir key arg next home resource
    local -a fields
    local last previous worker_regex="^Gradle Test Executor ([1-9][0-9]{0,9})$"
    local run_ns wait_ns slices sched_metrics
    for proc in /proc/[0-9]*; do
        pid=${proc##*/}
        exe=$(readlink "$proc/exe" 2>/dev/null) || continue
        case ${exe##*/} in bash|sh|sleep|grep|readlink|cat|awk|jcmd|timeout) continue ;; esac
        grep -q '/libjvm\.so' "$proc/maps" 2>/dev/null || continue
        IFS= read -r stat <"$proc/stat" || continue
        read -ra fields <<<"${stat##*) }"
        key="$pid-${fields[19]}"
        dir="$out/$key"
        local first=false
        if [[ ! -d $dir ]] && mkdir "$dir" 2>/dev/null; then
            first=true
            printf '%s\n' "$exe" >"$dir/executable"
            readlink "$proc/cwd" >"$dir/cwd" 2>/dev/null
            cat "$proc/limits" >"$dir/limits" 2>/dev/null
            cat "$proc/cgroup" >"$dir/cgroup" 2>/dev/null
            home=${exe%/bin/*}
            for resource in "$home/release" "${home%/jre}/release"; do
                if [[ -r $resource ]]; then cp "$resource" "$dir/jdk-release"; break; fi
            done
            awk '/\/libjvm\.so|\/libjava\.so|\/libjli\.so/ {print $NF}' "$proc/maps" | sort -u >"$dir/jvm-libraries"
            next='' last='' previous=''
            while IFS= read -r -d '' arg; do
                previous=$last
                last=$arg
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
            # Gradle's worker label may include literal quotes. Keep only the ordinal from the final
            # main-class/label pair, so a worker can be identified even if its recording never closes.
            case "$previous" in
                worker.org.gradle.process.internal.worker.GradleWorkerMain|org.gradle.process.internal.worker.GradleWorkerMain)
                    case "$last" in \'*\'|\"*\") last=${last:1:-1} ;; esac
                    if [[ $last =~ $worker_regex ]] && same_process "$proc" "$key"; then
                        printf '%s\n' "${BASH_REMATCH[1]}" >"$dir/gradle-test-executor"
                    fi ;;
            esac
        fi
        if [[ ${1:-} != timeout ]] && { $first || (( archive_tick % 5 == 0 )); }; then
            sample_open_archives "$proc" "$dir" "$key"
        fi
        # VmHWM is the kernel's high-water mark. Short-lived JVMs may exit between samples.
        sched_metrics=''
        if read -r run_ns wait_ns slices 2>/dev/null <"$proc/schedstat" &&
                [[ $run_ns =~ ^[0-9]+$ && $wait_ns =~ ^[0-9]+$ && $slices =~ ^[0-9]+$ ]]; then
            sched_metrics=" MainRunNs:$run_ns MainWaitNs:$wait_ns MainSlices:$slices"
        fi
        awk '/^(Name|State|PPid|Threads|VmRSS|VmHWM|voluntary_ctxt_switches|nonvoluntary_ctxt_switches):/ {printf "%s%s ",$1,$2} END {print ""}' "$proc/status" 2>/dev/null |
            { read -r stat; printf '%s %s UserTicks:%s SystemTicks:%s MinorFaults:%s MajorFaults:%s%s\n' "$(date +%s)" "$stat" "${fields[11]}" "${fields[12]}" "${fields[7]}" "${fields[9]}" "$sched_metrics" >>"$dir/samples"; }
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
group=$(current_cgroup)
if [[ -n $group ]]; then
    printf 'begin_ns\tend_ns\tusage_usec\tnr_periods\tnr_throttled\tthrottled_usec\tmemory_current_bytes\toom_kill\n' >"$out/cgroup-samples.tsv"
fi
while :; do
    if [[ -n $group ]]; then sample_cgroup "$group"; fi
    snapshot
    archive_tick=$((archive_tick + 1))
    sleep 1
done
