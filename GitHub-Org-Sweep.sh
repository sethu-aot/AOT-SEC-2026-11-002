#!/usr/bin/env bash
# AOT GitHub org-wide sweep for the PolinRider / Shai-Hulud / CHAINDROP worm.
# Run from a clean laptop by a GitHub org owner/admin (needs `gh auth login`
# with org:read, repo:read, read:audit_log).  READ-ONLY. Changes nothing.
#
# Writes one combined CSV + three per-check CSVs into ./sweep-report-<yyyymmdd>/.
#
# Three independent detectors:
#   1. Marker grep org-wide via GitHub code-search (one query per marker)
#   2. Force-push audit on every repo since --from (events + audit log)
#   3. Committer-metadata forgery check on EVERY branch of EVERY repo since --from
#      (+ known forged SHAs by HEAD-check)
#
# Usage:
#   gh auth login            # once, with an account that has org:read + repo:read on AOT-Technologies
#   bash ./GitHub-Org-Sweep.sh AOT-Technologies
#   bash ./GitHub-Org-Sweep.sh AOT-Technologies --from 2026-08-01

# v1.1 changes (2026-11-30):
#   - Each detector prints every hit IMMEDIATELY as it's found, in red, with repo/path.
#   - Detector 3 runs in parallel across repos via xargs -P (one gh api call per CPU core).
#   - Full scan: every branch of every repo (not just default) — parallelism is what makes it fast.
#   - Progress heartbeat every 20s during detector 3.
#   - Read-only. Does not push, delete, or modify anything on GitHub or the local filesystem.

set -u
LC_ALL=C

ORG="${1:-AOT-Technologies}"
FROM_DATE='2026-08-01'
shift || true
while [ $# -gt 0 ]; do
  case "$1" in
    --from)   shift; FROM_DATE="$1" ;;
    *) echo "unknown arg: $1" >&2; exit 2 ;;
  esac
  shift
done

# Parallel per-repo gh api calls. One per CPU core, min 4, max 16. GitHub REST API
# gives individual auth'd tokens 5000 req/h so 8-16 concurrent is well within limits.
case "$(uname -s)" in
  Darwin) JOBS=$(sysctl -n hw.ncpu 2>/dev/null || echo 4) ;;
  Linux)  JOBS=$(nproc 2>/dev/null || echo 4) ;;
  *)      JOBS=4 ;;
esac
[ "$JOBS" -lt 4 ] && JOBS=4
[ "$JOBS" -gt 16 ] && JOBS=16

command -v gh >/dev/null 2>&1 || { echo "gh (GitHub CLI) is required. brew install gh / apt install gh"; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "jq is required. brew install jq / apt install jq"; exit 1; }
gh auth status >/dev/null 2>&1 || { echo "Run 'gh auth login' first"; exit 1; }

OUTDIR="sweep-report-$(date +%Y%m%d-%H%M)"
mkdir -p "$OUTDIR"
OUTDIR_ABS=$(cd "$OUTDIR" && pwd)
MARK_CSV="$OUTDIR/01-marker-hits.csv"
FORCE_CSV="$OUTDIR/02-force-pushes.csv"
FORG_CSV="$OUTDIR/03-forgery-hits.csv"
COMBINED="$OUTDIR/00-combined.csv"
SUMMARY="$OUTDIR/SUMMARY.txt"

echo 'repo,ref,path,marker,committer_date' > "$MARK_CSV"
echo 'repo,ref,actor,created_at,sha,source' > "$FORCE_CSV"
echo 'repo,sha,author,author_date,committer,committer_date,delta_seconds,committer_tz,reason' > "$FORG_CSV"
echo 'repo,severity,detector,detail' > "$COMBINED"

if [ -t 1 ]; then RED=$'\033[31m'; YLW=$'\033[33m'; GRN=$'\033[32m'; BLD=$'\033[1m'; RST=$'\033[0m'
else RED=; YLW=; GRN=; BLD=; RST=; fi

MARKERS=(
  "global.o='8-"
  "global.i='8-"
  "/*RS261003*/"
  "/*C2605"
  "/*C2506"
  "Request._V='8-"
  "global.r=require;global.m=module;"
  "0x07b2bf3d6b081318489107d96d59280783e08100"
  "0x9bc1355344b54dedf3e44296916ed15653844509"
  "0x86fa4b3c15cef29510c02485d01955e2fe3a2be0d1ff2357702028cf272347bb21"
)

FORGED_SHAS=(
  1e774bb3b43361e0a91365149380b045c392f968
  97e180f84e24964be92283c74ab917c002c0a9b9
  b383d987cf73f27b76f2018b79b4aae6a5b4f736
  8f57142a8480e1d3c9f584b2d3ba2f7ef80c1512
  c26bf06c 5684075d a35e32b6 ad56525 a99501aa
  324640690e8ca92c24f31bd15525f3da1f166ded 26db5e50
)

csv_escape() { printf '%s' "$1" | sed 's/"/""/g'; }
row() { # repo severity detector detail
  printf '"%s","%s","%s","%s"\n' "$(csv_escape "$1")" "$(csv_escape "$2")" "$(csv_escape "$3")" "$(csv_escape "$4")" >> "$COMBINED"
}
hit_crit() { # msg
  printf '%s>>> CRITICAL:%s %s\n' "$RED$BLD" "$RST" "$1"
}
hit_warn() { # msg
  printf '%s>>> WARNING:%s %s\n' "$YLW" "$RST" "$1"
}

printf '%sAOT GitHub org-wide sweep (PolinRider / Shai-Hulud / CHAINDROP)%s\n' "$BLD" "$RST"
printf '%sRead-only scan. Nothing is changed on GitHub or locally.%s\n' "$GRN" "$RST"
printf 'Org      : %s\n' "$ORG"
printf 'Audit    : since %s (every branch of every repo)\n' "$FROM_DATE"
printf 'Parallel : %s concurrent gh-api workers\n' "$JOBS"
printf 'Report   : %s%s/%s\n' "$BLD" "$OUTDIR_ABS" "$RST"
printf '           - 00-combined.csv  01-marker-hits.csv  02-force-pushes.csv  03-forgery-hits.csv  SUMMARY.txt\n\n'

printf '%sListing repos in org %s ...%s\n' "$BLD" "$ORG" "$RST"
REPOS=$(gh repo list "$ORG" --limit 1000 --json name,defaultBranchRef --jq '.[] | "\(.name)\t\(.defaultBranchRef.name // "main")"')
N_REPOS=$(printf '%s\n' "$REPOS" | grep -c . || true)
printf '%sFound %s repos.%s\n' "$BLD" "$N_REPOS" "$RST"

# -------- Detector 1: marker grep (org-wide code-search, one query per marker) --------
printf '\n%s[1/3] Code-searching the org for %s markers ...%s\n' "$BLD" "${#MARKERS[@]}" "$RST"
D1_HITS=0
for m in "${MARKERS[@]}"; do
  printf '  ... %s"%s"%s\n' "$BLD" "$m" "$RST"
  # paginate the code-search; print findings as they arrive.
  gh api -X GET "search/code" \
    -f q="org:$ORG \"$m\"" \
    --paginate --jq '.items[]? | [.repository.full_name, .path, .sha] | @tsv' 2>/dev/null \
    | while IFS=$'\t' read -r rfull path sha; do
        [ -z "$rfull" ] && continue
        printf '"%s","%s","%s","%s",""\n' \
          "$(csv_escape "$rfull")" "$(csv_escape "main")" "$(csv_escape "$path")" "$(csv_escape "$m")" \
          >> "$MARK_CSV"
        row "$rfull" CRITICAL marker "marker \"$m\" in $path (sha $sha)"
        hit_crit "marker \"$m\" in $rfull :: $path"
      done
done
D1_HITS=$(( $(wc -l < "$MARK_CSV") - 1 ))
printf '%s[1/3 done] %d marker hits.%s\n' "$BLD" "$D1_HITS" "$RST"

# -------- Detector 2: force pushes since $FROM_DATE --------
printf '\n%s[2/3] Force-push audit since %s ...%s\n' "$BLD" "$FROM_DATE" "$RST"
# Audit-log (requires org admin + Enterprise plan)
if gh api "orgs/$ORG/audit-log?phrase=action:git.push+created:>=$FROM_DATE" >/dev/null 2>&1; then
  gh api "orgs/$ORG/audit-log?phrase=action:git.push+created:>=$FROM_DATE" --paginate \
    --jq '.[] | select(.force // false) | [.repo, .ref, .actor, (.created_at // ._document_id), .after] | @tsv' 2>/dev/null \
    | while IFS=$'\t' read -r r ref actor created sha; do
        [ -z "$r" ] && continue
        printf '"%s","%s","%s","%s","%s","%s"\n' \
          "$(csv_escape "$r")" "$(csv_escape "$ref")" "$(csv_escape "$actor")" \
          "$(csv_escape "$created")" "$(csv_escape "$sha")" "audit-log" >> "$FORCE_CSV"
        row "$r" WARNING force-push "ref $ref force-pushed by $actor at $created (sha $sha)"
        hit_warn "force-push $r :: $ref by $actor @ $created"
      done
fi
# Fallback: per-repo events feed (last 300 events). Parallel over repos.
# NOTE: embedding the whole bash -c body inline exceeds macOS xargs ARG_MAX on large
# input ("command line cannot be assembled, too long"). Write the per-repo command
# to a temp script and invoke that from xargs instead.
D2_PER_REPO=$(mktemp -t ghsweep_d2.XXXXXX)
cat > "$D2_PER_REPO" <<'D2PERREPO'
#!/usr/bin/env bash
set -u
ORG="$1"; name="$2"; FROM_DATE="$3"
[ -z "$name" ] && exit 0
gh api "repos/$ORG/$name/events" --paginate \
  --jq ".[] | select(.type==\"PushEvent\" and .payload.forced==true and (.created_at >= \"${FROM_DATE}T00:00:00Z\")) | [.repo.name, .payload.ref, .actor.login, .created_at, .payload.head] | @tsv" 2>/dev/null
D2PERREPO
chmod +x "$D2_PER_REPO"

printf '%s\n' "$REPOS" \
  | awk -F'\t' '{print $1}' \
  | xargs -P "$JOBS" -I {} "$D2_PER_REPO" "$ORG" {} "$FROM_DATE" \
  | while IFS=$'\t' read -r r ref actor created sha; do
      [ -z "$r" ] && continue
      printf '"%s","%s","%s","%s","%s","%s"\n' \
        "$(csv_escape "$r")" "$(csv_escape "$ref")" "$(csv_escape "$actor")" \
        "$(csv_escape "$created")" "$(csv_escape "$sha")" "events" >> "$FORCE_CSV"
      row "$r" WARNING force-push "ref $ref force-pushed by $actor at $created (sha $sha, from events)"
      hit_warn "force-push $r :: $ref by $actor @ $created (events)"
    done
rm -f "$D2_PER_REPO"
D2_HITS=$(( $(wc -l < "$FORCE_CSV") - 1 ))
printf '%s[2/3 done] %d force-push events.%s\n' "$BLD" "$D2_HITS" "$RST"

# -------- Detector 3: committer-metadata forgery check (PARALLEL across repos) --------
printf '\n%s[3/3] Committer-metadata forgery check — EVERY branch, EVERY repo (parallel=%s) ...%s\n' "$BLD" "$JOBS" "$RST"

PER_REPO_SCRIPT=$(mktemp -t ghsweep_perrepo.XXXXXX)
cat > "$PER_REPO_SCRIPT" <<'PERREPO'
#!/usr/bin/env bash
set -u
LC_ALL=C
ORG="$1"; name="$2"; FROM_DATE="$3"
FORGED_SHAS=(
  1e774bb3b43361e0a91365149380b045c392f968
  97e180f84e24964be92283c74ab917c002c0a9b9
  b383d987cf73f27b76f2018b79b4aae6a5b4f736
  8f57142a8480e1d3c9f584b2d3ba2f7ef80c1512
  c26bf06c 5684075d a35e32b6 ad56525 a99501aa
  324640690e8ca92c24f31bd15525f3da1f166ded 26db5e50
)

# 3a. Known forged SHAs: HEAD check against this repo
for sha in "${FORGED_SHAS[@]}"; do
  if gh api "repos/$ORG/$name/commits/$sha" --jq '.sha' >/dev/null 2>&1; then
    printf 'FORGED_SHA\t%s\t%s\n' "$name" "$sha"
  fi
done

# 3b. Scan commits on EVERY branch since FROM_DATE.
# We filter out the benign tz=Z + delta=0 shapes that are NOT attack forgeries:
#   - GitHub web-UI PR merges: committer.name == "GitHub" OR committer.email == "noreply@github.com"
#   - Bot commits: Dependabot, github-actions, Renovate etc. — name contains "[bot]" or email ends with ".bots.github.com" / "users.noreply.github.com"
#   - Commits where author and committer are byte-identical (local commit whose machine clock is UTC)
# The real BCBC forgery is the opposite: a real named developer + tz=+00:00 but their
# own commits are normally +05:30, pushed via a stolen token, not via github.com's web UI.
branches=$(gh api "repos/$ORG/$name/branches?per_page=100" --paginate --jq '.[].name' 2>/dev/null)
for br in $branches; do
  [ -z "$br" ] && continue
  gh api "repos/$ORG/$name/commits?sha=$br&since=${FROM_DATE}T00:00:00Z&per_page=100" --paginate \
    --jq '.[] | [.sha, .commit.author.name, .commit.author.email, .commit.author.date, .commit.committer.name, .commit.committer.email, .commit.committer.date] | @tsv' 2>/dev/null \
  | awk -F'\t' -v repo="$name" '
      function to_epoch(s,   cmd, e) {
        cmd = "date -d \"" s "\" +%s 2>/dev/null || date -jf \"%Y-%m-%dT%H:%M:%SZ\" \"" s "\" +%s 2>/dev/null"
        cmd | getline e; close(cmd); return e+0
      }
      function lower(s) { return tolower(s) }
      {
        sha=$1; aname=$2; aemail=$3; adate=$4; cname=$5; cemail=$6; cdate=$7
        if (sha=="") next

        # Exclude web-UI merges: committer is literally the GitHub service identity.
        if (cname == "GitHub") next
        if (lower(cemail) == "noreply@github.com") next
        if (lower(cemail) ~ /@users\.noreply\.github\.com$/) next

        # Exclude bot commits on either side.
        if (aname ~ /\[bot\]/ || cname ~ /\[bot\]/) next
        if (lower(aemail) ~ /@users\.noreply\.github\.com$/ && aname ~ /bot/) next

        # Exclude identical author/committer (local commit on a UTC machine).
        if (aname == cname && aemail == cemail) next

        # Timezone check: must be UTC.
        tz=""
        if (match(cdate, /Z$/)) tz="Z"
        else if (match(cdate, /[+-][0-9][0-9]:[0-9][0-9]$/)) tz=substr(cdate, RSTART, RLENGTH)
        if (tz != "Z" && tz != "+00:00") next

        # Timing check: within 1 second.
        ae=to_epoch(adate); ce=to_epoch(cdate)
        delta=ce-ae
        if (delta<0) delta=-delta
        if (delta>1) next

        print "FORGERY\t" repo "\t" sha "\t" aname "\t" adate "\t" cname "\t" cdate "\t" delta "\t" tz
      }
    '
done
PERREPO
chmod +x "$PER_REPO_SCRIPT"

# Export the per-repo script path and other globals for xargs children.
export ORG FROM_DATE PER_REPO_SCRIPT

D3_OUT=$(mktemp -t ghsweep_d3out.XXXXXX)

# Start detector 3 in the background so we can watch and heartbeat.
(
  printf '%s\n' "$REPOS" | awk -F'\t' '{print $1}' \
    | xargs -P "$JOBS" -I {} bash -c '
        repo="{}"
        [ -z "$repo" ] && exit 0
        "$PER_REPO_SCRIPT" "$ORG" "$repo" "$FROM_DATE"
      '
) > "$D3_OUT" 2>/dev/null &
D3_PID=$!

# Live tail + heartbeat
tail -F "$D3_OUT" 2>/dev/null &
TAIL_PID=$!
waited=0
while kill -0 "$D3_PID" 2>/dev/null; do
  sleep 5; waited=$((waited + 5))
  if [ $((waited % 20)) = 0 ]; then
    n=$(wc -l < "$D3_OUT" 2>/dev/null | tr -d ' ')
    printf '%s      ... %ds elapsed, %s findings streamed, still scanning repos%s\n' "$BLD" "$waited" "${n:-0}" "$RST"
  fi
done
wait "$D3_PID" 2>/dev/null
sleep 1
kill "$TAIL_PID" 2>/dev/null
wait "$TAIL_PID" 2>/dev/null

# Parse streamed output into CSVs
while IFS=$'\t' read -r kind a b c d e f g h; do
  case "$kind" in
    FORGED_SHA)
      # a=repo b=sha
      row "$a" CRITICAL forgery "known forged SHA $b present in repo history"
      printf '"%s","%s","","","","","","","%s"\n' \
        "$(csv_escape "$a")" "$(csv_escape "$b")" "known-forged-SHA" >> "$FORG_CSV"
      hit_crit "known forged SHA $b present in $a"
      ;;
    FORGERY)
      # a=repo b=sha c=aname d=adate e=cname f=cdate g=delta h=ctz
      row "$a" CRITICAL forgery "sha $b has committer_tz=$h AND committer_date==author_date within 1s (committer=$e)"
      printf '"%s","%s","%s","%s","%s","%s","%s","%s","%s"\n' \
        "$(csv_escape "$a")" "$(csv_escape "$b")" "$(csv_escape "$c")" \
        "$(csv_escape "$d")" "$(csv_escape "$e")" "$(csv_escape "$f")" \
        "$g" "$h" "tz=$h AND delta<=1s" >> "$FORG_CSV"
      hit_crit "forgery fingerprint $a :: sha $b committer=$e tz=$h delta=${g}s"
      ;;
  esac
done < "$D3_OUT"
rm -f "$D3_OUT" "$PER_REPO_SCRIPT"

D3_HITS=$(( $(wc -l < "$FORG_CSV") - 1 ))
printf '%s[3/3 done] %d forgery findings.%s\n' "$BLD" "$D3_HITS" "$RST"

# -------- Summary --------
{
  echo "AOT GitHub org sweep for PolinRider / Shai-Hulud / CHAINDROP"
  echo "Org      : $ORG"
  echo "Scope    : all repos; every branch; audit from $FROM_DATE"
  echo "Date     : $(date '+%Y-%m-%d %H:%M %z')"
  echo "Repos    : $N_REPOS   Parallel jobs: $JOBS"
  echo "Results  : $D1_HITS marker hits, $D2_HITS force pushes, $D3_HITS forgery hits"
  echo ""
  echo "Files in this report folder:"
  echo "  00-combined.csv      - everything in one list"
  echo "  01-marker-hits.csv   - PolinRider markers found anywhere in the org (CRITICAL)"
  echo "  02-force-pushes.csv  - forced updates since $FROM_DATE (review each)"
  echo "  03-forgery-hits.csv  - committer-metadata forgery fingerprints (CRITICAL)"
  echo ""
  echo "What to do:"
  echo "  - Any row in 01 or 03 = treat the repo as compromised. Rotate every secret"
  echo "    used by its CI; coordinate a history rewrite with the owning team; run the"
  echo "    laptop check on every developer who pulled the affected branch since the"
  echo "    push date."
  echo "  - Rows in 02 are only suspicious when the actor's laptop was off at that time"
  echo "    or the ref change does not match an announced rebase. Cross-check against"
  echo "    team Slack / rebase notifications before raising."
} > "$SUMMARY"

cat "$SUMMARY"
echo
echo "Report folder: $(pwd)/$OUTDIR"
