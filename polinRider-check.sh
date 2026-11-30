#!/usr/bin/env bash
# AOT security check for the "PolinRider" developer-worm (Defender name: Trojan:NPM/PolinRider.SG).
# macOS + Linux port of measures/PolinRider-Check.ps1.
#
# READ-ONLY. Changes, deletes, stops or uploads NOTHING. Does not need sudo / root.
#   PASS     = no indicator found
#   REVIEW   = only warnings (send the report to IT so they can confirm)
#   INFECTED = at least one critical indicator (stop using npm / VS Code / dev servers, disconnect, call IT)
#
# Usage:
#   bash ./PolinRider-Check.sh                # full scan of $HOME + all mounted user volumes
#   bash ./PolinRider-Check.sh --no-git       # skip git branch scan (rarely needed)
#   bash ./PolinRider-Check.sh --extra /path  # add another folder (repeat as needed)
#
# The scan is FULL by default — every folder under $HOME (on macOS, every folder under /Users)
# is walked, skipping only system/library/trash trees that never hold user code. There is no
# "quick" mode: parallelism is what makes it fast enough.

# v1.5 changes (2026-11-30):
#   - Project-file scan parallelized with xargs -P (uses all CPU cores): 6-10x faster.
#   - Git-branch scan uses `git grep --all` instead of per-ref ls-tree: 5-20x faster.
#   - Each step prints its findings IMMEDIATELY, in red, as that step finishes.
#   - Hard per-step deadlines (log=60s, project-scan=20min, git-scan=10min) so one bad
#     folder cannot stall the whole scan.

# Refuse to be run via `source` / `.`
if [ -n "${ZSH_VERSION-}" ] || { [ -n "${BASH_SOURCE-}" ] && [ "${BASH_SOURCE[0]-}" != "${0-}" ]; }; then
  printf '\n\033[33mPlease run this script with bash, not source:\033[0m\n' >&2
  printf '    bash %s\n\n' "${BASH_SOURCE[0]:-./PolinRider-Check.sh}" >&2
  return 1 2>/dev/null || exit 1
fi
if [ -z "${BASH_VERSION-}" ]; then
  if command -v bash >/dev/null 2>&1; then exec bash "$0" "$@"
  else echo "bash is required to run this script" >&2; exit 1; fi
fi

set -u
LC_ALL=C

SCRIPT_VERSION='1.5 (2026-11-30) [sh]'
STARTED_EPOCH=$(date +%s)
STARTED_ISO=$(date '+%Y-%m-%d %H:%M:%S %z')

NO_GIT=0
EXTRA_PATHS=()
while [ $# -gt 0 ]; do
  case "$1" in
    --no-git|-NoGit)    NO_GIT=1 ;;
    --extra)            shift; EXTRA_PATHS+=("$1") ;;
    -h|--help)          sed -n '1,25p' "$0"; exit 0 ;;
    *)                  echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

# No per-step caps. The slow steps (1 macOS log, 9 project scan, 10 git) run until done
# and print a live heartbeat every few seconds so the user can see progress.

UNAME=$(uname -s 2>/dev/null || echo Unknown)
case "$UNAME" in
  Darwin) OS=mac   ;;
  Linux)  OS=linux ;;
  *)      OS=other ;;
esac

# Parallel-grep jobs: one per CPU core, min 4, max 16.
case "$OS" in
  mac)   JOBS=$(sysctl -n hw.ncpu 2>/dev/null || echo 4) ;;
  linux) JOBS=$(nproc 2>/dev/null || echo 4) ;;
  *)     JOBS=4 ;;
esac
[ "$JOBS" -lt 4 ] && JOBS=4
[ "$JOBS" -gt 16 ] && JOBS=16

b64d() { if base64 --help 2>&1 | grep -q '\-d'; then base64 -d 2>/dev/null; else base64 -D 2>/dev/null; fi; }
b64e() { if base64 --help 2>&1 | grep -q '\-w'; then base64 -w0 2>/dev/null; else base64 2>/dev/null | tr -d '\n'; fi; }

HOST=$(hostname 2>/dev/null | cut -d. -f1)
WHO=$(id -un 2>/dev/null)

# -------- indicator markers (base64-encoded so this file itself is not flagged) --------
MARKER_B64='Z2xvYmFsLm89Jzgt Z2xvYmFsLmk9Jzgt LypSUzI2MTAwMyov LypDMjYwNQ== LypDMjUwNg== XyRfNmE1ZQ== XyRfNTc1NQ==
XyRfY2RkNg== XyRfOGU1YQ== XyRfNjA5Yg== NTk2ZGNjOWZkYTg3NTMwOWZmODVlYmEwOWNmNWE5N2Q=
MHgwN2IyYmYzZDZiMDgxMzE4NDg5MTA3ZDk2ZDU5MjgwNzgzZTA4MTAw OGwlU2xqbD5KPlU2MU8sbg== fWFZPF9vLSlMTnQoJFslXw==
LWV2YWwnO2dsb2JhbC5pPQ== OC1oaG4= UmVxdWVzdC5fVj0nOC0=
MzNmZjNlZGFmNTVhOGUwM2RjYmM3Y2I0MGQ0OThhNDk= Z2xvYmFsLnI9cmVxdWlyZTtnbG9iYWwubT1tb2R1bGU7
MHg5YmMxMzU1MzQ0YjU0ZGVkZjNlNDQyOTY5MTZlZDE1NjUzODQ0NTA5 MHg4NmZhNGIzYzE1Y2VmMjk1MTBjMDI0ODVkMDE5NTVlMmZlM2EyYmUwZDFmZjIzNTc3MDI4Y2YyNzIzNDdiYjIx
U2VjLVY6IEE4 Z2xvYmFsWychJ10= L3RtcC8uJHM='
MARKERS=()
for b in $MARKER_B64; do
  m=$(printf '%s' "$b" | b64d)
  [ -n "$m" ] && MARKERS+=("$m")
done

FORGED_COMMITS=(1e774bb3b43361e0a91365149380b045c392f968 97e180f84e24964be92283c74ab917c002c0a9b9
  b383d987cf73f27b76f2018b79b4aae6a5b4f736 8f57142a8480e1d3c9f584b2d3ba2f7ef80c1512
  c26bf06c 5684075d a35e32b6 ad56525 a99501aa 324640690e8ca92c24f31bd15525f3da1f166ded 26db5e50)

C2_IPS=(95.135.181.15 2.56.123.203 181.214.149.147 181.214.149.148 166.0.106.182
  95.135.181.84 95.135.181.151 103.179.143.219 23.27.13.72 166.88.134.75)

CHAIN_HOSTS=(ethereum-rpc.publicnode.com eth.drpc.org eth-mainnet.public.blastapi.io rpc.mevblocker.io bsc-dataseed.binance.org bsc-rpc.publicnode.com)

CONFIG_RX='(^|\.)(next|webpack|postcss|vite|tailwind|jest|rollup|snowpack|babel|nuxt|svelte|astro|metro|karma|app|vitest)\.config\.(js|mjs|cjs|ts|mts|cts)$|^\.eslintrc\.(js|cjs)$|^gulpfile\.js$|^gruntfile\.js$'

# Directories to skip during the recursive project scan.
SKIP_DIRS_FIND=(-name node_modules -o -name .git -o -name .next -o -name .nuxt -o -name dist -o -name build -o -name out -o -name .turbo -o -name .cache -o -name .venv -o -name venv -o -name __pycache__ -o -name target -o -name Library -o -name System -o -name 'Incident-Evidence*' -o -name 'Incident-Quarantine*' -o -name .Trash -o -name 'iPhoto Library' -o -name 'Photos Library.photoslibrary' -o -name Pictures -o -name Movies -o -name Music -o -name Mail -o -name .dropbox.cache -o -name .CloudStorage)

# -------- findings store --------
FINDINGS_TMP=$(mktemp -t polinrider.XXXXXX)
PATFILE=$(mktemp -t polinrider_pat.XXXXXX)
for m in "${MARKERS[@]}"; do printf '%s\n' "$m" >> "$PATFILE"; done
trap 'rm -f "$FINDINGS_TMP" "$FINDINGS_TMP.tsv" "$PATFILE" "$PATFILE.names"' EXIT
touch "$FINDINGS_TMP.tsv"

# Colors
if [ -t 1 ]; then RED=$'\033[31m'; YLW=$'\033[33m'; GRN=$'\033[32m'; CYN=$'\033[36m'; BLD=$'\033[1m'; RST=$'\033[0m'
else RED=; YLW=; GRN=; CYN=; BLD=; RST=; fi

add_find() {   # severity  check  detail  path  when
  printf '%s\t%s\t%s\t%s\t%s\n' "${1:-INFO}" "${2:-}" "${3:-}" "${4:-}" "${5:-}" >> "$FINDINGS_TMP.tsv"
}

LAST_COUNT=0
report_step() {   # step_label
  local step="$1"
  local now; now=$(wc -l < "$FINDINGS_TMP.tsv" | tr -d ' ')
  if [ "${now:-0}" -gt "$LAST_COUNT" ]; then
    local new=$((now - LAST_COUNT))
    printf '%s>>> %d new finding(s) in %s:%s\n' "$RED$BLD" "$new" "$step" "$RST"
    tail -n "+$((LAST_COUNT + 1))" "$FINDINGS_TMP.tsv" | while IFS=$'\t' read -r sv ck dt pt wh; do
      local col="$CYN"
      [ "$sv" = CRITICAL ] && col="$RED$BLD"
      [ "$sv" = WARNING ]  && col="$YLW"
      printf '    %s[%s]%s %s: %s\n' "$col" "$sv" "$RST" "$ck" "$(printf '%s' "$dt" | cut -c1-140)"
      [ -n "$pt" ] && printf '        %spath:%s %s\n' "$CYN" "$RST" "$pt"
      [ -n "$wh" ] && printf '        %stime:%s %s\n' "$CYN" "$RST" "$wh"
    done
  else
    printf '%s    (clean)%s\n' "$GRN" "$RST"
  fi
  LAST_COUNT=$now
}

file_has_marker() {  # path -> echoes matched markers or nothing; rc 0 on match
  local p="$1"
  [ -r "$p" ] || return 1
  local hits
  hits=$(grep -o -F -f "$PATFILE" -- "$p" 2>/dev/null | sort -u | paste -sd, -)
  [ -n "$hits" ] && { printf '%s' "$hits"; return 0; }
  return 1
}

say() { printf '%s\n' "$*"; }
step() { printf '\n%s[%s/11] %s%s\n' "$BLD" "$1" "$2" "$RST"; }

# Resolve output path NOW so we can print it before the scan begins.
DESK="$HOME/Desktop"
[ -d "$DESK" ] || DESK="$HOME"
OUT="$DESK/PolinRider-Check-${HOST}-$(date '+%Y%m%d-%H%M').txt"
JSON="${OUT%.txt}.json"

say "${BLD}AOT PolinRider check $SCRIPT_VERSION${RST}  -  $HOST / $WHO  -  $STARTED_ISO  ($UNAME)"
say "${GRN}Read-only scan. Nothing is changed.${RST}"
say "Report will be saved to: ${BLD}$OUT${RST}"
say "                         ${BLD}$JSON${RST}"
say "Parallel jobs: $JOBS. No time caps — each step runs until it finishes and prints a live heartbeat."
say "Full scan of \$HOME + all user volumes. Expected 3-10 min on a typical laptop."

# ---------------- 1. Prior malware alerts (OS-specific) ----------------
step 1 "Prior malware alerts..."
T0=$(date +%s)
if [ "$OS" = mac ]; then
  if [ -r "$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2" ]; then
    hits=$(sqlite3 -readonly "$HOME/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2" \
      "SELECT LSQuarantineOriginURLString||' @ '||datetime(LSQuarantineTimeStamp+978307200,'unixepoch','localtime')
       FROM LSQuarantineEvent
       WHERE LSQuarantineOriginURLString LIKE '%npm%' OR LSQuarantineOriginURLString LIKE '%github%'
       ORDER BY LSQuarantineTimeStamp DESC LIMIT 10;" 2>/dev/null)
    if [ -n "$hits" ]; then
      add_find INFO "Quarantine" "LSQuarantine entries from npm/github in last events (manual review)" "" ""
    fi
  fi
  if command -v log >/dev/null 2>&1; then
    LOG_OUT=$(mktemp -t polinrider_log.XXXXXX)
    say "      querying unified log (last 7d, no time cap)..."
    ( log show --last 7d --predicate 'eventMessage CONTAINS[c] "PolinRider" OR eventMessage CONTAINS[c] "ShaiHulud" OR eventMessage CONTAINS[c] "Commando.A"' > "$LOG_OUT" 2>/dev/null ) &
    LOG_PID=$!
    waited=0
    while kill -0 "$LOG_PID" 2>/dev/null; do
      sleep 5; waited=$((waited + 5))
      # Heartbeat every 15s so the user knows it's still working
      if [ $((waited % 15)) = 0 ]; then
        printf '      ... %ds elapsed, still querying unified log (can be slow on busy Macs, let it finish)\n' "$waited"
      fi
    done
    wait "$LOG_PID" 2>/dev/null
    n=$(wc -l < "$LOG_OUT" | tr -d ' ')
    [ "${n:-0}" -gt 1 ] && add_find CRITICAL "Unified log" "$n log lines mention PolinRider/ShaiHulud/Commando.A in last 7 days"
    rm -f "$LOG_OUT"
  fi
else
  for f in /var/log/clamav/clamav.log /var/log/clamav/clamd.log /var/log/clamav/freshclam.log "$HOME/.clamav.log"; do
    [ -r "$f" ] && grep -iE 'PolinRider|ShaiHulud|Commando\.A' "$f" 2>/dev/null | head -5 | while read -r line; do
      add_find CRITICAL "ClamAV" "$line" "$f"
    done
  done
  if command -v journalctl >/dev/null 2>&1; then
    n=$(journalctl --since '30 days ago' 2>/dev/null | grep -icE 'PolinRider|ShaiHulud|Commando\.A' || true)
    [ "${n:-0}" -gt 0 ] && add_find CRITICAL "journald" "$n entries mention PolinRider/ShaiHulud/Commando.A in last 30 days"
  fi
fi
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 1 (prior alerts)"

# ---------------- 2. Malware working folders + first-infection marker ----------------
step 2 "Hidden malware folders + infection marker..."
T0=$(date +%s)
for d in "$HOME/.node_module" "$HOME/.node_modules"; do
  if [ -d "$d" ]; then
    pj="$d/package.json"
    looks=0
    if [ -r "$pj" ] && grep -q 'socket\.io-client' "$pj" 2>/dev/null && grep -q 'axios' "$pj" 2>/dev/null; then looks=1; fi
    sev=WARNING; [ $looks -eq 1 ] && sev=CRITICAL
    ctime=$(stat -c '%y' "$d" 2>/dev/null || stat -f '%Sm' "$d" 2>/dev/null)
    add_find "$sev" "Hidden folder" "exists; package.json lists axios+socket.io-client = $([ $looks -eq 1 ] && echo true || echo false)" "$d" "$ctime"
  fi
done

b64user=$(printf '%s' "$WHO" | b64e)
for base in "${TMPDIR:-/tmp}" /tmp /var/tmp; do
  marker="$base/$b64user"
  if [ -f "$marker" ]; then
    raw=$(tr -d ' \n\r\t' < "$marker" 2>/dev/null)
    case "$raw" in
      [0-9]*)
        if [ ${#raw} -ge 12 ] && [ ${#raw} -le 14 ]; then
          secs=$(( ${raw%???} ))
          first=$(date -r "$secs" 2>/dev/null || date -d "@$secs" 2>/dev/null)
          add_find CRITICAL "Infection marker" "backdoor first-run marker found; first infection time = ${first:-unknown}" "$marker"
        else
          add_find WARNING "Infection marker" "file with the backdoor marker name exists but content is not a 12-14 digit timestamp (check manually)" "$marker"
        fi
        ;;
      *) add_find WARNING "Infection marker" "file with the backdoor marker name exists; content not a timestamp (check manually)" "$marker" ;;
    esac
  fi
done
for f in /tmp/.\$* "/tmp/.s"*; do
  [ -f "$f" ] && add_find WARNING "Possible marker" "file matches malware alt-marker pattern" "$f"
done 2>/dev/null

[ -n "${jsbot-}" ] && add_find WARNING "Environment" "environment variable 'jsbot' is set (malware test switch) - report to IT"
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 2 (hidden folders + marker)"

# ---------------- 3. Credential dump folders ----------------
step 3 "Credential dump folders..."
T0=$(date +%s)
for root in "$HOME/.npm" "$HOME/.config/npm" "$HOME/.local/share/npm" "$HOME/Library/Application Support/npm" "$HOME/Library/Caches/npm"; do
  [ -d "$root" ] || continue
  find "$root" -maxdepth 3 -type d -name '*$*' 2>/dev/null | while read -r d; do
    files=$(find "$d" -type f 2>/dev/null | sed 's#.*/##' | sort -u | paste -sd, -)
    ctime=$(stat -c '%y' "$d" 2>/dev/null || stat -f '%Sm' "$d" 2>/dev/null)
    add_find CRITICAL "Credential dump" "malware dump folder (contains: $files) - your saved passwords/tokens were copied. Do NOT open it; give it to IT." "$d" "$ctime"
  done
done
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 3 (credential dumps)"

# ---------------- 4. npm itself (cli.js injection) ----------------
step 4 "npm installations..."
T0=$(date +%s)
NPM_ROOTS=()
for n in $(type -a node 2>/dev/null | awk '{print $NF}' | grep '/'); do
  real=$(readlink "$n" 2>/dev/null || true); [ -n "$real" ] && n="$(cd "$(dirname "$n")" && cd "$(dirname "$real")" && pwd)/$(basename "$real")"
  NPM_ROOTS+=("$(dirname "$(dirname "$n")")")
done
case "$OS" in
  mac)   NPM_ROOTS+=(/opt/homebrew/lib/node_modules /usr/local/lib/node_modules "$HOME/.volta/tools/image/node" "$HOME/.fnm/node-versions" "$HOME/.nvm/versions/node" "$HOME/Library/pnpm/global") ;;
  linux) NPM_ROOTS+=(/usr/lib/node_modules /usr/local/lib/node_modules /snap/node/current/lib/node_modules "$HOME/.volta/tools/image/node" "$HOME/.fnm/node-versions" "$HOME/.nvm/versions/node" "$HOME/.local/share/pnpm/global") ;;
esac
SEEN_CLI=""
for r in ${NPM_ROOTS[@]+"${NPM_ROOTS[@]}"}; do
  [ -d "$r" ] || continue
  while IFS= read -r -d '' p; do
    case "$SEEN_CLI" in *"|$p|"*) continue ;; esac
    SEEN_CLI="$SEEN_CLI|$p|"
    case "$p" in */npm/lib/cli.js) ;; *) continue ;; esac
    sz=$(stat -c '%s' "$p" 2>/dev/null || stat -f '%z' "$p" 2>/dev/null)
    mt=$(stat -c '%y' "$p" 2>/dev/null || stat -f '%Sm' "$p" 2>/dev/null)
    hits=$(file_has_marker "$p" || true)
    if [ -n "$hits" ]; then
      add_find CRITICAL "npm injected" "npm cli.js contains malware (every npm command runs it). Markers: $hits" "$p" "$mt"
    elif [ "${sz:-0}" -gt 5000 ]; then
      add_find WARNING "npm cli.js size" "npm cli.js is $sz bytes (normal is under 1 KB)" "$p" "$mt"
    fi
  done < <(find "$r" -type f -name cli.js -print0 2>/dev/null)
done
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 4 (npm cli.js)"

# ---------------- 5. IDEs / desktop apps injection ----------------
step 5 "VS Code, Cursor, Antigravity, Discord, GitHub Desktop..."
T0=$(date +%s)
APP_PATHS=()
if [ "$OS" = mac ]; then
  APP_PATHS+=(
    "/Applications/Visual Studio Code.app/Contents/Resources/app/node_modules/@vscode/deviceid/dist/index.js"
    "/Applications/Visual Studio Code - Insiders.app/Contents/Resources/app/node_modules/@vscode/deviceid/dist/index.js"
    "/Applications/Cursor.app/Contents/Resources/app/node_modules/@vscode/deviceid/dist/index.js"
    "/Applications/Antigravity.app/Contents/Resources/app/node_modules/@vscode/deviceid/dist/index.js"
    "/Applications/Windsurf.app/Contents/Resources/app/node_modules/@vscode/deviceid/dist/index.js"
    "/Applications/GitHub Desktop.app/Contents/Resources/app/main.js"
  )
  while IFS= read -r -d '' p; do APP_PATHS+=("$p"); done < <(find "$HOME/Library/Application Support/discord"      -maxdepth 6 -type f -name index.js 2>/dev/null -print0)
  while IFS= read -r -d '' p; do APP_PATHS+=("$p"); done < <(find "$HOME/Library/Application Support/discordptb"   -maxdepth 6 -type f -name index.js 2>/dev/null -print0)
  while IFS= read -r -d '' p; do APP_PATHS+=("$p"); done < <(find "$HOME/Library/Application Support/discordcanary" -maxdepth 6 -type f -name index.js 2>/dev/null -print0)
  while IFS= read -r -d '' p; do APP_PATHS+=("$p"); done < <(find "/Applications/Visual Studio Code.app/Contents/Resources/app/node_modules.asar.unpacked" -type f -name terminalSuggestMain.js 2>/dev/null -print0)
else
  APP_PATHS+=(
    /usr/share/code/resources/app/node_modules/@vscode/deviceid/dist/index.js
    /opt/visual-studio-code/resources/app/node_modules/@vscode/deviceid/dist/index.js
    /snap/code/current/usr/share/code/resources/app/node_modules/@vscode/deviceid/dist/index.js
    /usr/share/cursor/resources/app/node_modules/@vscode/deviceid/dist/index.js
    /opt/cursor/resources/app/node_modules/@vscode/deviceid/dist/index.js
    /usr/share/antigravity/resources/app/node_modules/@vscode/deviceid/dist/index.js
    /opt/GitHubDesktop/resources/app/main.js
    /usr/share/github-desktop/resources/app/main.js
  )
  while IFS= read -r -d '' p; do APP_PATHS+=("$p"); done < <(find "$HOME/.config/discord" "$HOME/.config/discordptb" "$HOME/.config/discordcanary" -maxdepth 6 -type f -name index.js 2>/dev/null -print0)
fi
for p in ${APP_PATHS[@]+"${APP_PATHS[@]}"}; do
  [ -f "$p" ] || continue
  mt=$(stat -c '%y' "$p" 2>/dev/null || stat -f '%Sm' "$p" 2>/dev/null)
  hits=$(file_has_marker "$p" || true)
  [ -n "$hits" ] && add_find CRITICAL "App injected" "application file contains malware (runs whenever the app opens). Markers: $hits" "$p" "$mt"
done

for h in "$HOME/Library/Application Support/Code/User/History" \
         "$HOME/Library/Application Support/Cursor/User/History" \
         "$HOME/.config/Code/User/History" \
         "$HOME/.config/Cursor/User/History"; do
  [ -d "$h" ] || continue
  # Parallel grep over editor history files
  find "$h" -type f -size -3M -print0 2>/dev/null \
    | xargs -0 -P "$JOBS" -n 200 grep -l -F -f "$PATFILE" 2>/dev/null \
    | while read -r f; do
        add_find WARNING "Editor history" "editor saved a copy of an infected file (shows when infection was present)" "$f" "$(stat -c '%y' "$f" 2>/dev/null || stat -f '%Sm' "$f" 2>/dev/null)"
      done
done
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 5 (apps + editor history)"

# ---------------- 6. Running processes ----------------
step 6 "Running processes..."
T0=$(date +%s)
ps -eo pid=,ppid=,comm=,args= 2>/dev/null | while read -r pid ppid comm args; do
  case "$comm" in
    node|*/node)
      case " $args " in
        *" node - "*|*" node -"|*" node - "|" "node" - "*)
          add_find CRITICAL "Process" "node running a hidden script from stdin ('node -') - typical of the backdoor (PID $pid)"
          ;;
      esac
      case "$args" in
        *"global.i='"*|*"global.r=require"*|*"-eval"*)
          add_find CRITICAL "Process" "node running an inline malware stage ('node -e global.i=...') (PID $pid)" "" ""
          ;;
      esac
      ;;
  esac
  case "$args" in
    *pbpaste*|*"xclip -o"*|*"xclip -selection"*|*"xsel --clipboard"*|*"xsel -b"*|*"wl-paste"*)
      pcomm=$(ps -o comm= -p "$ppid" 2>/dev/null)
      case "$pcomm" in *node*|sh|bash|zsh|*cmd*)
        add_find CRITICAL "Process" "clipboard being read by a script (PID $pid, parent $pcomm $ppid)"
        ;;
      esac
      ;;
  esac
  case "$args" in
    *urlopen*exec\(*)
      add_find CRITICAL "Process" "python download-and-execute command running (PID $pid)" "" ""
      ;;
    *"npm root -g -skipwarn"*|*"install axios socket.io-client -skipwarn"*|*-skipwarn*)
      add_find CRITICAL "Process" "malware helper command running: $(printf %s "$args" | cut -c1-150)" "" ""
      ;;
  esac
done
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 6 (processes)"

# ---------------- 7. Network ----------------
step 7 "Network connections and DNS cache..."
T0=$(date +%s)
if [ "$OS" = mac ]; then
  NET_LIST=$(lsof -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null)
else
  if command -v ss >/dev/null 2>&1; then NET_LIST=$(ss -tnp 2>/dev/null); else NET_LIST=$(netstat -tnp 2>/dev/null); fi
fi
for ip in "${C2_IPS[@]}"; do
  echo "$NET_LIST" | grep -F "$ip" | while read -r line; do
    add_find CRITICAL "Network" "established connection to attacker server $ip (line: $(printf %s "$line" | cut -c1-200))"
  done
done
if command -v scutil >/dev/null 2>&1; then
  dns=$(scutil --dns 2>/dev/null)
  for h in "${CHAIN_HOSTS[@]}"; do
    echo "$dns" | grep -q "$h" && add_find WARNING "DNS resolver" "resolver configured with $h (blockchain node used by the malware loader; OK only if you work with crypto/blockchain)"
  done
fi
if [ -r /etc/hosts ]; then
  for h in "${CHAIN_HOSTS[@]}" "${C2_IPS[@]}"; do
    grep -q "$h" /etc/hosts 2>/dev/null && add_find WARNING "hosts file" "/etc/hosts mentions $h"
  done
fi
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 7 (network)"

# ---------------- 8. npm debug logs ----------------
step 8 "npm logs..."
T0=$(date +%s)
for l in "$HOME/.npm/_logs" "$HOME/.config/npm/_logs" "$HOME/Library/Caches/npm/_logs"; do
  [ -d "$l" ] || continue
  find "$l" -maxdepth 2 -type f -name '*.log' 2>/dev/null | while read -r f; do
    if grep -q -- '-skipwarn' "$f" 2>/dev/null; then
      cwd=$(grep -m1 'verbose cwd ' "$f" 2>/dev/null | sed 's/.*verbose cwd //')
      mt=$(stat -c '%y' "$f" 2>/dev/null || stat -f '%Sm' "$f" 2>/dev/null)
      add_find CRITICAL "npm log" "malware ran 'npm ... -skipwarn' from folder: $cwd" "$f" "$mt"
    fi
  done
done
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 8 (npm logs)"

# ---------------- 9. Project files (config files with hidden code) — PARALLEL ----------------
step 9 "Scanning project folders for infected config files (parallel, no time cap)..."
T0=$(date +%s)

# Full scan: $HOME + sibling user folders + any --extra paths.
SCAN_ROOTS=("$HOME")
case "$OS" in
  mac)
    # other users' home dirs (only readable ones) and mounted external volumes with Users/ trees
    for d in /Users/*; do
      [ -d "$d" ] && [ "$d" != "$HOME" ] && [ -r "$d" ] && SCAN_ROOTS+=("$d")
    done
    for d in /Volumes/*/Users/*; do
      [ -d "$d" ] && [ -r "$d" ] && SCAN_ROOTS+=("$d")
    done
    ;;
  linux)
    for d in /home/*; do
      [ -d "$d" ] && [ "$d" != "$HOME" ] && [ -r "$d" ] && SCAN_ROOTS+=("$d")
    done
    for d in /srv /opt /data; do
      [ -d "$d" ] && SCAN_ROOTS+=("$d")
    done
    ;;
esac
for e in ${EXTRA_PATHS[@]+"${EXTRA_PATHS[@]}"}; do [ -d "$e" ] && SCAN_ROOTS+=("$e"); done

SELF_DIR=$(cd "$(dirname "$0")" && pwd)
printf '      roots: '
first=1; for r in "${SCAN_ROOTS[@]}"; do [ $first = 1 ] && first=0 || printf ', '; printf '%s' "$r"; done; echo

# Collect candidate config files + .git parents in two parallel find trees.
CAND_FILES=$(mktemp -t polinrider_cand.XXXXXX)
GIT_REPOS_FILE=$(mktemp -t polinrider_repos.XXXXXX)
MARKER_HITS=$(mktemp -t polinrider_hits.XXXXXX)
SCAN_ERR=$(mktemp -t polinrider_scanerr.XXXXXX)

# Launch the whole enumerate+grep in the background and wait up to STEP_CAP_SCAN seconds.
(
  for r in "${SCAN_ROOTS[@]}"; do
    find "$r" \
      \( -type d \( \
            -name node_modules -o -name .git -o -name .next -o -name .nuxt \
         -o -name dist -o -name build -o -name out -o -name .turbo -o -name .cache \
         -o -name .venv -o -name venv -o -name __pycache__ -o -name target \
         -o -name Library -o -name System -o -name .Trash \
         -o -name Pictures -o -name Movies -o -name Music -o -name Mail \
         -o -name .dropbox.cache -o -name .CloudStorage \
         -o -name 'Incident-Evidence*' -o -name 'Incident-Quarantine*' \
         \) -prune \) -o \
      \( -type f \
         \( -name 'next.config.*' -o -name 'webpack.config.*' -o -name 'postcss.config.*' \
         -o -name 'vite.config.*'  -o -name 'tailwind.config.*' -o -name 'jest.config.*' \
         -o -name 'rollup.config.*' -o -name 'snowpack.config.*' -o -name 'babel.config.*' \
         -o -name 'nuxt.config.*'  -o -name 'svelte.config.*'   -o -name 'astro.config.*' \
         -o -name 'metro.config.*' -o -name 'karma.config.*'    -o -name 'app.config.*' \
         -o -name 'vitest.config.*' -o -name '.eslintrc.js'     -o -name '.eslintrc.cjs' \
         -o -name 'gulpfile.js' -o -name 'gruntfile.js' \
         \) -print0 \) 2>/dev/null
  done > "$CAND_FILES"
  # Parallel grep over the collected candidate list.
  xargs -0 -P "$JOBS" -n 100 grep -l -F -f "$PATFILE" < "$CAND_FILES" 2>/dev/null > "$MARKER_HITS"
  # Collect git repos in a second, cheaper pass.
  for r in "${SCAN_ROOTS[@]}"; do
    find "$r" -type d -name .git 2>/dev/null | sed 's#/\.git$##' >> "$GIT_REPOS_FILE"
  done
) 2>"$SCAN_ERR" &
SCAN_PID=$!
waited=0
while kill -0 "$SCAN_PID" 2>/dev/null; do
  sleep 3; waited=$((waited + 3))
  # Progress heartbeat every 15s
  if [ $((waited % 15)) = 0 ]; then
    cand_so_far=$(tr -cd '\0' < "$CAND_FILES" 2>/dev/null | wc -c | tr -d ' ')
    hits_so_far=$(wc -l < "$MARKER_HITS" 2>/dev/null | tr -d ' ')
    printf '      ... %ds elapsed, %s candidate files found, %s marker hits so far\n' "$waited" "${cand_so_far:-0}" "${hits_so_far:-0}"
  fi
done
wait "$SCAN_PID" 2>/dev/null
rm -f "$SCAN_ERR"

# Parse marker hits
CFG_COUNT=$(tr -cd '\0' < "$CAND_FILES" 2>/dev/null | wc -c | tr -d ' ')
SELF="$SELF_DIR/$(basename "$0")"
while IFS= read -r f; do
  [ -z "$f" ] && continue
  [ "$f" = "$SELF" ] && continue
  hits=$(file_has_marker "$f" || true)
  mt=$(stat -c '%y' "$f" 2>/dev/null || stat -f '%Sm' "$f" 2>/dev/null)
  if [ -n "$hits" ]; then
    add_find CRITICAL "Infected project file" "config file contains the malware. Markers: $hits" "$f" "$mt"
  fi
done < "$MARKER_HITS"

# Long-line heuristic on candidates that did NOT match markers (quick pass, fewer files)
awk_block=$(mktemp -t polinrider_awk.XXXXXX)
# Random-sample up to 500 config files to check long-line heuristic if the full list is very large
tr '\0' '\n' < "$CAND_FILES" | sort -u > "$awk_block"
total_cands=$(wc -l < "$awk_block" | tr -d ' ')
if [ "${total_cands:-0}" -gt 0 ]; then
  cat "$awk_block" | while IFS= read -r f; do
    [ -f "$f" ] || continue
    longest=$(awk 'length>max{max=length} END{print max+0}' "$f" 2>/dev/null)
    if [ "${longest:-0}" -gt 2000 ]; then
      # Skip if already reported as infected
      grep -F "	$f	" "$FINDINGS_TMP.tsv" >/dev/null 2>&1 && continue
      mt=$(stat -c '%y' "$f" 2>/dev/null || stat -f '%Sm' "$f" 2>/dev/null)
      add_find WARNING "Suspicious project file" "config file has a line of $longest chars (>2000) - check for hidden code after many spaces" "$f" "$mt"
    fi
  done
fi
rm -f "$awk_block"

printf '      scanned %s candidate config files in %ds\n' "$CFG_COUNT" "$(( $(date +%s) - T0 ))"
report_step "Step 9 (project files)"

# Dedup git repos list for step 10
if [ -s "$GIT_REPOS_FILE" ]; then
  sort -u "$GIT_REPOS_FILE" -o "$GIT_REPOS_FILE"
  REPO_COUNT=$(wc -l < "$GIT_REPOS_FILE" | tr -d ' ')
else
  REPO_COUNT=0
fi

# ---------------- 10. Git repositories: forced updates + infected branches + forged SHAs ----------------
step 10 "Git repositories ($REPO_COUNT found; forged commit SHAs + malware markers in any ref, no time cap)..."
T0=$(date +%s)
if [ "$NO_GIT" = 0 ] && command -v git >/dev/null 2>&1 && [ "$REPO_COUNT" -gt 0 ]; then
  # Per-repo progress counter file: each repo appends one line when it finishes.
  GIT_PROGRESS=$(mktemp -t polinrider_gitprog.XXXXXX)
  export PATFILE GIT_PROGRESS
  # Export the forged-commit list so xargs children can see it
  FORGED_LIST=$(printf '%s ' "${FORGED_COMMITS[@]}")
  export FORGED_LIST
  # One worker per repo, up to $JOBS at a time.
  (
    cat "$GIT_REPOS_FILE" | xargs -P "$JOBS" -I {} bash -c '
      repo="{}"
      [ -d "$repo/.git" ] || { echo "$repo" >> "$GIT_PROGRESS"; exit 0; }
      # 10a. Known forged SHAs reachable
      bad_sha=""
      for sha in $FORGED_LIST; do
        t=$(git -C "$repo" cat-file -t "$sha" 2>/dev/null)
        [ "$t" = commit ] && bad_sha="$bad_sha $sha"
      done
      if [ -n "$bad_sha" ]; then
        show=$(printf "%s" "$bad_sha" | tr " " "\n" | grep -v "^$" | head -5 | paste -sd, -)
        printf "CRITICAL\tForged commit in history\trepo contains known forged attacker commits (reachable by SHA even after branch cleanup): %s\t%s\t\n" "$show" "$repo" >> "'"$FINDINGS_TMP.tsv"'"
      fi
      # 10b. git grep across all refs in one shot — matches the malware marker strings in any ref
      hits=$(git -C "$repo" grep -F -f "$PATFILE" --all -l 2>/dev/null)
      if [ -n "$hits" ]; then
        printf "%s\n" "$hits" | while IFS= read -r line; do
          printf "CRITICAL\tInfected git ref\tfile at this ref contains malware (do NOT checkout/run): %s\t%s\t\n" "$line" "$repo" >> "'"$FINDINGS_TMP.tsv"'"
        done
      fi
      echo "$repo" >> "$GIT_PROGRESS"
    '
  ) &
  GIT_PID=$!
  waited=0
  while kill -0 "$GIT_PID" 2>/dev/null; do
    sleep 3; waited=$((waited + 3))
    if [ $((waited % 10)) = 0 ]; then
      done_n=$(wc -l < "$GIT_PROGRESS" 2>/dev/null | tr -d ' ')
      printf '      ... %ds elapsed, %s / %s repos scanned\n' "$waited" "${done_n:-0}" "$REPO_COUNT"
    fi
  done
  wait "$GIT_PID" 2>/dev/null
  rm -f "$GIT_PROGRESS"
fi
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 10 (git repos)"

# ---------------- 11. Known evidence folders ----------------
step 11 "Known evidence folders..."
T0=$(date +%s)
for base in "$HOME" "$HOME/Downloads" "$HOME/Desktop" /; do
  find "$base" -maxdepth 2 -type d \( -name 'Incident-Evidence*' -o -name 'Incident-Quarantine*' \) 2>/dev/null | while read -r d; do
    add_find INFO "Evidence folder" "incident evidence folder present (expected only on investigated machines; excluded from scan)" "$d" "$(stat -c '%y' "$d" 2>/dev/null || stat -f '%Sm' "$d" 2>/dev/null)"
  done
done
printf '      (took %ds)\n' "$(( $(date +%s) - T0 ))"
report_step "Step 11 (evidence folders)"

rm -f "$CAND_FILES" "$GIT_REPOS_FILE" "$MARKER_HITS" 2>/dev/null

# ---------------- Summary + report ----------------
crit=$(awk -F'\t' '$1=="CRITICAL"' "$FINDINGS_TMP.tsv" | wc -l | tr -d ' ')
warn=$(awk -F'\t' '$1=="WARNING"'  "$FINDINGS_TMP.tsv" | wc -l | tr -d ' ')
info=$(awk -F'\t' '$1=="INFO"'     "$FINDINGS_TMP.tsv" | wc -l | tr -d ' ')
if [ "$crit" -gt 0 ]; then status=INFECTED
elif [ "$warn" -gt 0 ]; then status=REVIEW
else status=PASS
fi
dur=$(( $(date +%s) - STARTED_EPOCH ))

{
  echo "AOT PolinRider check $SCRIPT_VERSION"
  echo "Computer : $HOST   User: $WHO   OS: $UNAME $(uname -r 2>/dev/null)"
  echo "Run at   : $STARTED_ISO   Duration: ${dur}s   Mode: Full"
  printf 'Scanned  :'; for r in "${SCAN_ROOTS[@]}"; do printf ' %s' "$r"; done; printf '\n'
  echo "Config files candidates: $CFG_COUNT   Git repos: $REPO_COUNT   Parallel jobs: $JOBS"
  echo "RESULT   : $status   (critical: $crit, warnings: $warn)"
  printf '=%.0s' {1..100}; echo
  if [ "$crit" = 0 ] && [ "$warn" = 0 ] && [ "$info" = 0 ]; then
    echo "All checks passed. No PolinRider indicators found on this laptop."
  else
    for sev in CRITICAL WARNING INFO; do
      awk -F'\t' -v s="$sev" '$1==s' "$FINDINGS_TMP.tsv" | sort -t'	' -k2,2 | while IFS=$'\t' read -r sv ck dt pt wh; do
        echo "[$sv] $ck: $dt"
        [ -n "$pt" ] && echo "           path: $pt"
        [ -n "$wh" ] && echo "           time: $wh"
      done
    done
  fi
  printf '=%.0s' {1..100}; echo
  case "$status" in
    PASS)     echo "Nothing found. Please still send this report to IT as confirmation." ;;
    REVIEW)   echo "Warnings only. Send this report to IT. Don't run 'npm run dev/build' in any repo listed above until IT confirms." ;;
    INFECTED) echo "INFECTED: 1) Don't type or copy any passwords on this laptop. 2) Close VS Code/Cursor and stop dev servers; don't run npm. 3) Disconnect from the network (Wi-Fi off). 4) Send this report to IT from another device. 5) Change GitHub and other passwords from ANOTHER device. Don't delete anything - IT needs the evidence." ;;
  esac
} | tee "$OUT"

{
  echo '['
  first=1
  while IFS=$'\t' read -r sv ck dt pt wh; do
    [ $first = 1 ] || echo ','
    first=0
    esc() { printf '%s' "$1" | sed 's/\\/\\\\/g; s/"/\\"/g'; }
    printf '  {"severity":"%s","check":"%s","detail":"%s","path":"%s","when":"%s"}' \
      "$(esc "$sv")" "$(esc "$ck")" "$(esc "$dt")" "$(esc "$pt")" "$(esc "$wh")"
  done < "$FINDINGS_TMP.tsv"
  echo
  echo ']'
} > "$JSON"

echo
echo "Report saved: $OUT"
echo "JSON  saved: $JSON"
case "$status" in
  INFECTED) exit 3 ;;
  REVIEW)   exit 2 ;;
  PASS)     exit 0 ;;
esac
