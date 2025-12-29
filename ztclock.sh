#!/usr/bin/env bash
# Time-ordering consistency checker (time logic bugs, not timing attacks).

set -euo pipefail

MAIN_PID=$$

# ------------------------- Config -------------------------
REFRESH_HZ="${REFRESH_HZ:-2}"
MAX_ROWS="${MAX_ROWS:-20}"         # per-table recent rows
DETAIL_W="${DETAIL_W:-84}"
COMM_W="${COMM_W:-16}"
SRC_W="${SRC_W:-10}"
TYPE_W="${TYPE_W:-18}"

ENABLE_TRACEFS="${ENABLE_TRACEFS:-1}"
ENABLE_UDEV="${ENABLE_UDEV:-1}"
ENABLE_CLOCKS="${ENABLE_CLOCKS:-1}"

DEFAULT_TRACE_EVENTS=(
  "sched/sched_process_fork"
  "sched/sched_process_exec"
  "sched/sched_process_exit"
  "sched/sched_switch"
  "power/suspend_resume"
  "timer/hrtimer_start"
  "timer/hrtimer_expire_entry"
  "timekeeping/timekeeping_update"
  "timekeeping/clock_set_rate"
  "timekeeping/timekeeping_adjust"
  "irq/irq_handler_entry"
  "irq/irq_handler_exit"
  "block/block_rq_issue"
  "block/block_rq_complete"
  "net/net_dev_queue"
  "net/netif_receive_skb"
  "sock/inet_sock_set_state"
)

# ------------------------- UI (colors) -------------------------
C_RESET=$'\033[0m'
C_BLUE=$'\033[34m'   # Normal
C_YELL=$'\033[33m'   # Anomaly
C_RED=$'\033[31m'    # Threat
C_DIM=$'\033[2m'
C_BOLD=$'\033[1m'

# ------------------------- Logging -------------------------
TS="$(date +%Y%m%d_%H%M%S)"
LOG_FILE="./ztclock_log_${TS}.txt"
strip_ansi() { sed 's/\x1B\[[0-9;]*[mK]//g'; }
iso_now() { date -Is 2>/dev/null || date "+%Y-%m-%dT%H:%M:%S%z"; }

# ------------------------- Temp plumbing -------------------------
WORKDIR="$(mktemp -d -t time_order_guard.XXXXXX)"
FIFO="${WORKDIR}/events.fifo"
mkfifo "$FIFO"

cleanup() {
  [[ "$$" -ne "$MAIN_PID" ]] && return
  tput cnorm >/dev/null 2>&1 || true
  stty echo 2>/dev/null || true
  rm -rf "$WORKDIR" >/dev/null 2>&1 || true
}
trap cleanup EXIT INT TERM

# ------------------------- Time helpers -------------------------
rt_ns() { date +%s%N; }

mono_ns() {
  local up s frac
  up="$(cut -d' ' -f1 /proc/uptime 2>/dev/null || echo 0)"
  s="${up%.*}"
  frac="${up#*.}"
  frac="${frac:0:9}"
  while ((${#frac} < 9)); do frac="${frac}0"; done
  printf "%s%09d" "$s" "$frac"
}

fmt_mono() {
  local ns="$1"
  local ms=$((ns/1000000))
  printf "%02d:%02d:%02d.%03d" \
    $((ms/3600000%100)) \
    $((ms/60000%60)) \
    $((ms/1000%60)) \
    $((ms%1000))
}

fmt_rt() {
  local ns="$1"
  local sec="${ns:0:${#ns}-9}"
  local ms="${ns: -9:3}"
  date -d "@$sec" "+%Y-%m-%d %H:%M:%S.${ms}" 2>/dev/null || \
  date "+%Y-%m-%d %H:%M:%S.${ms}"
}

# ------------------------- Unified event format -------------------------
# rt_ns|mono_ns|src|sev|type|pid|comm|detail
emit_event() {
  [[ -p "$FIFO" ]] || return 0
  local rt="${1:-0}"
  local mn="${2:-0}"
  local src="${3:-SRC}"
  local sev="${4:-NORM}"
  local type="${5:-evt}"
  local pid="${6:--}"
  local comm="${7:--}"
  local detail="${8:-}"
  detail="${detail//$'\n'/ }"
  detail="${detail//|/\/}"
  comm="${comm//|/\/}"
  echo "${rt}|${mn}|${src}|${sev}|${type}|${pid}|${comm}|${detail}" > "$FIFO" || true
}

sev_color() {
  case "${1:-NORM}" in
    NORM) echo -n "$C_BLUE" ;;
    ANOM) echo -n "$C_YELL" ;;
    THRT) echo -n "$C_RED" ;;
    *)    echo -n "$C_BLUE" ;;
  esac
}

# ------------------------- Global state for checks -------------------------
declare -A LAST_MN_BY_SRC
declare -A PID_FORK_MN PID_EXEC_MN PID_EXIT_MN

LAST_MN_SAMPLE=0
LAST_RT_SAMPLE=0
LAST_TIME_STEP_MN=0

CNT_NORM=0
CNT_ANOM=0
CNT_THRT=0

bump_counts() {
  case "$1" in
    NORM) ((CNT_NORM++)) ;;
    ANOM) ((CNT_ANOM++)) ;;
    THRT) ((CNT_THRT++)) ;;
  esac
}

# ------------------------- Per-table state -------------------------
# Counters + liveness markers
CLOCK_LAST_RT=0; CLOCK_LAST_MN=0; CLOCK_LAST_SEV="NORM"; CLOCK_LAST_DETAIL=""
CLOCK_UPD_MN=0; CLOCK_NORM=0; CLOCK_ANOM=0; CLOCK_THRT=0
PROC_UPD_MN=0;  PROC_NORM=0;  PROC_ANOM=0;  PROC_THRT=0
KERN_UPD_MN=0;  KERN_NORM=0;  KERN_ANOM=0;  KERN_THRT=0
PWR_UPD_MN=0;   PWR_NORM=0;   PWR_ANOM=0;   PWR_THRT=0

declare -a T_CLOCK=()
declare -a T_PROC=()
declare -a T_KERN=()
declare -a T_PWR=()

push_row() {
  local -n arr="$1"
  arr+=("$2")
  ((${#arr[@]} > MAX_ROWS)) && arr=("${arr[@]: -$MAX_ROWS}")
}

# ------------------------- Core checker -------------------------
check_event() {
  local rt="$1" mn="$2" src="$3" sev="$4" type="$5" pid="$6" comm="$7" detail="$8"

  # 1) per-source monotonicity (mn must not go backwards)
  local last="${LAST_MN_BY_SRC[$src]:-0}"
  if [[ "$mn" =~ ^[0-9]+$ ]] && (( last > 0 )) && (( mn < last )); then
    sev="THRT"
    detail="monotonic went backwards for src=${src}: ${mn} < ${last}; ${detail}"
  fi
  LAST_MN_BY_SRC["$src"]="$mn"

  # 2) global clock monotonicity + realtime backwards (clock samples)
  if [[ "$src" == "CLOCKS" && "$type" == "clock_sample" ]]; then
    if (( LAST_MN_SAMPLE > 0 )) && (( mn < LAST_MN_SAMPLE )); then
      sev="THRT"
      detail="CLOCK_MONO sample went backwards: ${mn} < ${LAST_MN_SAMPLE}; ${detail}"
    fi
    if (( LAST_RT_SAMPLE > 0 )) && (( rt < LAST_RT_SAMPLE )); then
      sev="THRT"
      detail="CLOCK_REALTIME went backwards: ${rt} < ${LAST_RT_SAMPLE}; ${detail}"
    fi
    LAST_MN_SAMPLE="$mn"
    LAST_RT_SAMPLE="$rt"
  fi

  # 3) time-step correlator
  if [[ "$type" == "time_step" || "$detail" =~ (Time\ has\ been\ changed|Clock\ set|time\ jumped|time\ went\ backwards|NTP|chrony|timesyncd) ]]; then
    LAST_TIME_STEP_MN="$mn"
    [[ "$sev" == "NORM" ]] && sev="ANOM"
  fi

  # 4) Process causal rules (fork -> exec -> exit)
  if [[ "$pid" =~ ^[0-9]+$ ]]; then
    case "$type" in
      proc_fork)
        PID_FORK_MN["$pid"]="$mn"
        ;;
      proc_exec)
        PID_EXEC_MN["$pid"]="$mn"
        if [[ -n "${PID_FORK_MN[$pid]:-}" ]] && (( mn < PID_FORK_MN[$pid] )); then
          sev="THRT"
          detail="exec before fork for pid=$pid (mn ${mn} < fork ${PID_FORK_MN[$pid]}); ${detail}"
        fi
        ;;
      proc_exit)
        PID_EXIT_MN["$pid"]="$mn"
        if [[ -n "${PID_EXEC_MN[$pid]:-}" ]] && (( mn < PID_EXEC_MN[$pid] )); then
          sev="THRT"
          detail="exit before exec for pid=$pid; ${detail}"
        fi
        ;;
    esac
  fi

  echo "${rt}|${mn}|${src}|${sev}|${type}|${pid}|${comm}|${detail}"
}

# ------------------------- Domain routing -------------------------
route_event() {
  local rt="$1" mn="$2" src="$3" sev="$4" type="$5" pid="$6" comm="$7" detail="$8"
  local row="${rt}|${mn}|${src}|${sev}|${type}|${pid}|${comm}|${detail}"

  case "$src" in
    CLOCKS)
      CLOCK_LAST_RT="$rt"; CLOCK_LAST_MN="$mn"; CLOCK_LAST_SEV="$sev"; CLOCK_LAST_DETAIL="$detail"
      CLOCK_UPD_MN="$mn"
      case "$sev" in NORM) ((CLOCK_NORM++));; ANOM) ((CLOCK_ANOM++));; THRT) ((CLOCK_THRT++));; esac
      push_row T_CLOCK "$row"
      ;;
    TRACEFS)
      # tracefs covers proc + kernel + timekeeping; split by type
      if [[ "$type" == proc_* ]]; then
        PROC_UPD_MN="$mn"
        case "$sev" in NORM) ((PROC_NORM++));; ANOM) ((PROC_ANOM++));; THRT) ((PROC_THRT++));; esac
        push_row T_PROC "$row"
      else
        KERN_UPD_MN="$mn"
        case "$sev" in NORM) ((KERN_NORM++));; ANOM) ((KERN_ANOM++));; THRT) ((KERN_THRT++));; esac
        push_row T_KERN "$row"
      fi
      ;;
    UDEV)
      PWR_UPD_MN="$mn"
      case "$sev" in NORM) ((PWR_NORM++));; ANOM) ((PWR_ANOM++));; THRT) ((PWR_THRT++));; esac
      push_row T_PWR "$row"
      ;;
    *)
      # default: kernel bucket
      KERN_UPD_MN="$mn"
      case "$sev" in NORM) ((KERN_NORM++));; ANOM) ((KERN_ANOM++));; THRT) ((KERN_THRT++));; esac
      push_row T_KERN "$row"
      ;;
  esac
}

# ------------------------- Collectors -------------------------
collector_clocks() {
  while true; do
    local rt mn
    rt="$(rt_ns)"
    mn="$(mono_ns)"
    emit_event "$rt" "$mn" "CLOCKS" "NORM" "clock_sample" "-" "-" "rt_ns=${rt} mn_ns=${mn}"
    sleep 0.2
  done
}

tracefs_mountpoint() {
  if [[ -d /sys/kernel/tracing ]]; then echo /sys/kernel/tracing
  elif [[ -d /sys/kernel/debug/tracing ]]; then echo /sys/kernel/debug/tracing
  else echo ""
  fi
}

collector_tracefs() {
  local tp; tp="$(tracefs_mountpoint)"
  [[ -n "$tp" ]] || return 0
  [[ -w "$tp/tracing_on" ]] || return 0

  echo 0 > "$tp/tracing_on" || true
  : > "$tp/trace" || true

  for ev in "${DEFAULT_TRACE_EVENTS[@]}"; do
    [[ -w "$tp/events/$ev/enable" ]] && echo 1 > "$tp/events/$ev/enable" || true
  done

  [[ -w "$tp/buffer_size_kb" ]] && echo 4096 > "$tp/buffer_size_kb" || true
  echo 1 > "$tp/tracing_on" || true

  cat "$tp/trace_pipe" 2>/dev/null | while read -r line; do
    local rt mn comm pid ts event detail type sev
    rt="$(rt_ns)"

    # comm-pid
    comm="$(echo "$line" | awk '{print $1}' | sed 's/-[0-9]\+$//')"
    pid="$(echo "$line" | awk '{print $1}' | sed -n 's/^.*-\([0-9]\+\)$/\1/p')"

    # trace timestamp to monotonic ns
    ts="$(echo "$line" | sed -n 's/.* \([0-9]\+\)\.\([0-9]\+\): .*/\1 \2/p')"
    if [[ -n "$ts" ]]; then
      local s frac
      s="$(echo "$ts" | awk '{print $1}')"
      frac="$(echo "$ts" | awk '{print $2}')"
      frac="${frac:0:9}"
      while ((${#frac} < 9)); do frac="${frac}0"; done
      mn="${s}${frac}"
    else
      mn="$(mono_ns)"
    fi

    event="$(echo "$line" | sed -n 's/.*: \([a-zA-Z0-9_\/]\+\):.*/\1/p')"
    detail="$line"

    type="trace"
    case "$event" in
      sched_process_fork) type="proc_fork" ;;
      sched_process_exec) type="proc_exec" ;;
      sched_process_exit) type="proc_exit" ;;
      timekeeping_update|timekeeping_adjust|clock_set_rate) type="time_step" ;;
      suspend_resume) type="power_event" ;;
      block_rq_issue|block_rq_complete) type="block_io" ;;
      inet_sock_set_state|netif_receive_skb|net_dev_queue) type="net_kern" ;;
      *) type="trace" ;;
    esac

    sev="NORM"
    [[ "$type" == "time_step" ]] && sev="ANOM"
    emit_event "$rt" "$mn" "TRACEFS" "$sev" "$type" "${pid:-"-"}" "${comm:-"-"}" "$detail"
  done || true
}

collector_udev() {
  command -v udevadm >/dev/null 2>&1 || return 0
  udevadm monitor --kernel --udev 2>/dev/null | while read -r line; do
    local rt mn sev type
    rt="$(rt_ns)"; mn="$(mono_ns)"
    sev="ANOM"; type="power_event"
    emit_event "$rt" "$mn" "UDEV" "$sev" "$type" "-" "-" "$line"
  done || true
}

# ------------------------- Ingestion (non-fatal) -------------------------
drain_fifo() {
  local line
  while read -r -t 0.01 line <&3; do
    IFS='|' read -r rt mn src sev type pid comm detail <<<"$line"

    [[ -z "${rt:-}" || "$rt" == "0" ]] && rt="$(rt_ns)"
    [[ -z "${mn:-}" || "$mn" == "0" ]] && mn="$(mono_ns)"
    [[ -z "${src:-}" ]] && src="SRC"
    [[ -z "${sev:-}" ]] && sev="NORM"
    [[ -z "${type:-}" ]] && type="evt"
    [[ -z "${pid:-}" ]] && pid="-"
    [[ -z "${comm:-}" ]] && comm="-"
    [[ -z "${detail:-}" ]] && detail=""

    local checked
    checked="$(check_event "$rt" "$mn" "$src" "$sev" "$type" "$pid" "$comm" "$detail")"
    IFS='|' read -r rt mn src sev type pid comm detail <<<"$checked"

    bump_counts "$sev"
    route_event "$rt" "$mn" "$src" "$sev" "$type" "$pid" "$comm" "$detail"
  done || true
}

# ------------------------- Rendering helpers -------------------------
truncate() {
  local s="$1" w="$2"
  ((${#s} > w)) && printf "%s…" "${s:0:w-1}" || printf "%s" "$s"
}

print_header_row() {
  printf "%s%-23s  %-12s  %-${SRC_W}s  %-5s  %-${TYPE_W}s  %-6s  %-${COMM_W}s  %-s%s\n" \
    "$C_BOLD" "REALTIME" "MONO" "SRC" "SEV" "TYPE" "PID" "COMM" "DETAIL" "$C_RESET"
}

print_row() {
  local rt="$1" mn="$2" src="$3" sev="$4" type="$5" pid="$6" comm="$7" detail="$8"
  local c; c="$(sev_color "$sev")"

  comm="$(truncate "$comm" "$COMM_W")"
  src="$(truncate "$src" "$SRC_W")"
  type="$(truncate "$type" "$TYPE_W")"
  detail="$(truncate "$detail" "$DETAIL_W")"

  printf "%s%-23s  %-12s  %-${SRC_W}s  %-5s  %-${TYPE_W}s  %-6s  %-${COMM_W}s  %-s%s\n" \
    "$c" "$(fmt_rt "$rt")" "$(fmt_mono "$mn")" "$src" "$sev" "$type" "$pid" "$comm" "$detail" "$C_RESET"
}

render_table() {
  local title="$1"; shift
  local norm="$1" anom="$2" thrt="$3" lastmn="$4" ; shift 4
  local -n arr="$1"

  printf "%s%s%s  %sNORM=%s%s%s  %sANOM=%s%s%s  %sTHRT=%s%s%s  %sLastMN:%s %s\n" \
    "$C_BOLD" "$title" "$C_RESET" \
    "$C_BLUE" "$C_RESET" "$norm" "$C_RESET" \
    "$C_YELL" "$C_RESET" "$anom" "$C_RESET" \
    "$C_RED"  "$C_RESET" "$thrt" "$C_RESET" \
    "$C_DIM" "$C_RESET" "$(fmt_mono "${lastmn:-0}")"
  print_header_row
  local r
  for r in "${arr[@]}"; do
    IFS='|' read -r rt mn src sev type pid comm detail <<<"$r"
    print_row "$rt" "$mn" "$src" "$sev" "$type" "$pid" "$comm" "$detail"
  done
}

render_summary() {
  printf "%sSUMMARY%s  %slog:%s %s\n" "$C_BOLD" "$C_RESET" "$C_DIM" "$C_RESET" "$LOG_FILE"
  printf "Now: %s | Uptime: %s | Global: NORM=%d ANOM=%d THRT=%d\n" \
    "$(fmt_rt "$(rt_ns)")" "$(fmt_mono "$(mono_ns)")" "$CNT_NORM" "$CNT_ANOM" "$CNT_THRT"
}

render_screen() {
  tput home >/dev/null 2>&1 || true
  tput clear >/dev/null 2>&1 || true

  render_summary
  echo

  render_table "CLOCK DOMAIN" "$CLOCK_NORM" "$CLOCK_ANOM" "$CLOCK_THRT" "$CLOCK_UPD_MN" T_CLOCK
  echo

  render_table "PROCESS LIFECYCLE" "$PROC_NORM" "$PROC_ANOM" "$PROC_THRT" "$PROC_UPD_MN" T_PROC
  echo

  render_table "KERNEL / TRACEFS" "$KERN_NORM" "$KERN_ANOM" "$KERN_THRT" "$KERN_UPD_MN" T_KERN
  echo

  render_table "POWER / UDEV" "$PWR_NORM" "$PWR_ANOM" "$PWR_THRT" "$PWR_UPD_MN" T_PWR
}

log_render() {
  {
    echo "===== SNAPSHOT $(iso_now) ====="
    render_screen | strip_ansi
    echo
  } >> "$LOG_FILE"
}

# ------------------------- Main -------------------------
main() {
  tput civis >/dev/null 2>&1 || true
  stty -echo 2>/dev/null || true

  {
    echo "Time-Order Guard started: $(iso_now)"
    echo "Collectors: CLOCKS=${ENABLE_CLOCKS} TRACEFS=${ENABLE_TRACEFS} UDEV=${ENABLE_UDEV}"
    echo
  } >> "$LOG_FILE"

  [[ "$ENABLE_CLOCKS" == "1" ]] && collector_clocks &>/dev/null & disown || true
  [[ "$ENABLE_TRACEFS" == "1" ]] && collector_tracefs &>/dev/null & disown || true
  [[ "$ENABLE_UDEV" == "1" ]] && collector_udev &>/dev/null & disown || true

  exec 3<>"$FIFO"

  local sleep_s
  sleep_s="$(awk "BEGIN {print 1.0/${REFRESH_HZ}}")"

  while true; do
    drain_fifo
    render_screen
    log_render
    sleep "$sleep_s"
  done
}

main