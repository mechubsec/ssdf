#!/usr/bin/env bash
# Deploy one SSDF guest from a commit on origin/main, or show how it has drifted.
# The working tree is never read: everything shipped or compared comes from git.
#
# Usage:  ./scripts/deploy.sh <702|703|704> [--check] [--rev <commit>]
#         --rev defaults to origin/main (give the previous SHA to roll back)
# Exit:   0 done / no drift, 1 drift or failed deploy, 2 usage or refused
# Env:    PVE_HOST_SSH (default root@pve2.example.com),
#         SSDF_DEPLOY_ROOT (prefix for guest paths; used by the tests)
# shellcheck disable=SC2029  # remote command lines are meant to expand here
set -euo pipefail
shopt -s inherit_errexit # a failing guest call inside $(...) must not look clean
umask 022 # units run as dynamic users and must be able to read the source

PVE_HOST="${PVE_HOST_SSH:-root@pve2.example.com}"
ROOT="${SSDF_DEPLOY_ROOT:-}"
CH_CTID=701

# ---- what runs where ---------------------------------------------------------

# "<venv>: <services>"; the venv's lock export comes from the last service.
venvs() {
  case "$CTID" in
    702 | 703) echo "ssdf-mcp: common policy mcp-query" ;;
    704) for s in entity topo health policy public-metrics; do echo "ssdf-$s: common $s"; done ;;
  esac
}
units() {
  case "$CTID" in
    702) echo ssdf-mcp-query ssdf-archiver ssdf-checkpoint ;;
    703) echo ssdf-mcp-public ;;
    704) echo ssdf-{entity,topo,health,policy,public-metrics,rule-usage,flow-tuples} ;;
  esac
}
# Long-running services and their MCP edge port; everything else is timer-driven.
long_running() {
  case "$CTID" in
    702) echo "ssdf-mcp-query.service 30032" ;;
    703) echo "ssdf-mcp-public.service 30033" ;;
  esac
}
module() {
  case "$1" in
    mcp-query) echo ssdf_mcp_query ;;
    public-metrics) echo ssdf_pubmetrics ;;
    *) echo "ssdf_$1" ;;
  esac
}

# ---- helpers -----------------------------------------------------------------

usage() { echo "usage: $0 <702|703|704> [--check] [--rev <commit>]" >&2; exit 2; }
refuse() { REFUSED=1; echo "refused: $*" >&2; exit 2; }
# Run the script on stdin inside the guest, with the given arguments.
guest() { ssh "$PVE_HOST" "pct exec $CTID -- bash -s -- $(printf '%q ' "$@")"; }

# One plain command in the guest.
on_guest() { ssh "$PVE_HOST" "pct exec $CTID -- $*" </dev/null; }

# <dir> <service>...: checksums of what a deploy owns (runs here and on the guest).
# shellcheck disable=SC2016  # expands where it runs
HASH_TREE='cd "$1" 2>/dev/null || exit 0; shift
for s; do for p in src scripts infra pyproject.toml uv.lock; do
  [ ! -e "$s/$p" ] || find "$s/$p" -type f ! -path "*/__pycache__/*" ! -path "*.egg-info/*" -exec sha256sum {} +
done; done'

# ---- arguments ---------------------------------------------------------------

CTID="${1:-}"
case "$CTID" in 702 | 703 | 704) shift ;; *) usage ;; esac
CHECK=0 REV=origin/main
while (($#)); do
  case "$1" in
    --check) CHECK=1; shift ;;
    --rev) (($# > 1)) || usage; REV="$2"; shift 2 ;;
    *) usage ;;
  esac
done

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TMP="$(mktemp -d)"
REFUSED=0 STAGE="" PREVIOUS="" # STAGE: "", installing, swapping, swapped, drift
finish() {
  local rc=$?
  rm -rf "$TMP"
  ((rc == 0 || REFUSED)) && exit "$rc"
  if [[ "$STAGE" == swapping ]]; then
    echo "FAIL: the /opt/src swap may be incomplete; rerun: $0 $CTID --rev $COMMIT" >&2
  elif [[ "$STAGE" == swapped ]]; then
    if [[ -n "$PREVIOUS" ]]; then
      echo "FAIL: roll back with: $0 $CTID --rev $PREVIOUS" >&2
    else
      echo "FAIL: no previous revision; restore /opt/src.prev on the guest by hand" >&2
    fi
  elif ((!CHECK)); then
    echo "FAIL: the running source is unchanged." >&2
    [[ "$STAGE" != installing ]] || echo "A venv may be partly updated: rerun, or deploy the current revision again." >&2
  elif [[ "$STAGE" != drift ]]; then
    echo "FAIL: the check did not complete" >&2
  fi
  exit 1
}
trap finish EXIT

# ---- the commit --------------------------------------------------------------

git -C "$REPO_ROOT" fetch -q origin || refuse "cannot fetch origin"
COMMIT="$(git -C "$REPO_ROOT" rev-parse --verify -q --end-of-options "$REV^{commit}")" ||
  refuse "unknown revision $REV"
git -C "$REPO_ROOT" merge-base --is-ancestor "$COMMIT" origin/main ||
  refuse "$COMMIT is not on origin/main"

mapfile -t VENVS < <(venvs)
mapfile -t SERVICES < <(printf '%s\n' "${VENVS[@]#*: }" | tr ' ' '\n' | sort -u)
git -C "$REPO_ROOT" -c tar.umask=0022 archive "$COMMIT" "${SERVICES[@]/#/services/}" |
  tar -x -p -C "$TMP"
SRC="$TMP/services"

# ---- migrations --------------------------------------------------------------

applied="$(ssh "$PVE_HOST" "pct exec $CH_CTID -- clickhouse-client -q \"SELECT DISTINCT migration_file FROM ssdf.migrations_applied\"" </dev/null)" ||
  refuse "cannot read ssdf.migrations_applied on $CH_CTID"
listing="$(git -C "$REPO_ROOT" ls-tree --name-only "$COMMIT" infra/clickhouse/)"
migrations="$(grep '^[0-9].*_.*\.sql$' <<<"${listing//infra\/clickhouse\//}")" ||
  refuse "$COMMIT has no numbered migrations"
pending=()
while read -r file; do
  grep -qxF -- "$file" <<<"$applied" || pending+=("$file")
done <<<"$migrations"

# ---- units and their environment ---------------------------------------------

UNITS=() TIMERS=() ENV_FILES=()
BLOCK=()    # "<env file> <NAME>": the deploy refuses without these
EXPECTED=() # same shape, from the example files: reported by --check only
for name in $(units); do
  for unit in "$SRC"/*/infra/"$name".{service,timer}; do
    [[ -f "$unit" ]] || continue
    UNITS+=("${unit#"$SRC"/}")
    [[ "$unit" == *.timer ]] && TIMERS+=("${unit##*/}")
    env_file="$(sed -n 's/^EnvironmentFile=\([^-].*\)/\1/p' "$unit")"
    [[ -n "$env_file" ]] || continue
    ENV_FILES+=("$env_file")
    # The units carry documentation addresses that the guest's file must override.
    mapfile -t vars < <(sed -nE 's/^Environment=([A-Za-z_][A-Za-z0-9_]*)=.*(198\.51\.100\.|192\.0\.2\.|203\.0\.113\.|example\.com).*/\1/p' "$unit")
    BLOCK+=("${vars[@]/#/$env_file }")
    service="${env_file#/etc/ssdf-}"
    for example in "$SRC/${service%/ENV.local}"/infra/ENV{,.local}.example; do
      [[ -f "$example" ]] || continue
      mapfile -t vars < <(sed -n 's/^\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$example")
      EXPECTED+=("${vars[@]/#/$env_file }")
    done
  done
done

# "<file> <NAME>" per variable the guest defines, "<file> -" if the file is absent.
# Values never leave the guest.
defined="$(guest "$ROOT" "${ENV_FILES[@]}" <<'EOS'
root=$1; shift
for f; do
  [ -f "$root$f" ] || { echo "$f -"; continue; }
  sed -n 's/^[[:space:]]*\([A-Za-z_][A-Za-z0-9_]*\)=.*/\1/p' "$root$f" | while read -r n || [ -n "$n" ]; do echo "$f $n"; done
done
EOS
)"
# env_problems <"file NAME">...: what the guest's env files lack.
env_problems() {
  local file var
  for file in "${ENV_FILES[@]}"; do
    ! grep -qxF -- "$file -" <<<"$defined" || echo "env $file missing"
  done
  for want; do
    read -r file var <<<"$want"
    grep -qxF -e "$file -" -e "$want" <<<"$defined" || echo "env $file lacks $var"
  done
}

# ---- --check -----------------------------------------------------------------

if ((CHECK)); then
  bash -c "$HASH_TREE" _ "$SRC" "${SERVICES[@]}" >"$TMP/want"
  guest "$ROOT/opt/src" "${SERVICES[@]}" <<<"$HASH_TREE" >"$TMP/have"
  sums=() # "<unit> <checksum>" argument pairs
  for u in "${UNITS[@]}"; do sums+=("${u##*/}" "$(sha256sum <"$SRC/$u" | cut -d' ' -f1)"); done
  drift="$(
    awk '{ path = substr($0, 67) } # after "<sha256>  "; paths may hold spaces
         FNR == NR { want[path] = $1; next }
         !(path in want) { print "extra " path; next }
         { if (want[path] != $1) print "differs " path; delete want[path] }
         END { for (f in want) print "missing " f }' "$TMP/want" "$TMP/have"
    guest "$ROOT/opt/src" "${SERVICES[@]}" REVISION .verified .requirements .build <<'EOS'
cd "$1" 2>/dev/null || exit 0; shift
shopt -s dotglob nullglob
for entry in *; do printf '%s\n' "$@" | grep -qxF -- "$entry" || echo "extra $entry"; done
EOS
    guest "$ROOT" "${#UNITS[@]}" "${sums[@]}" "${TIMERS[@]}" <<'EOS'
root=$1 count=$2; shift 2
dir=$root/etc/systemd/system
for ((i = 0; i < count; i++)); do
  if [ ! -f "$dir/$1" ]; then echo "unit $1 missing"
  elif [ "$(sha256sum <"$dir/$1" | cut -d' ' -f1)" != "$2" ]; then echo "unit $1 differs"; fi
  for conf in "$dir/$1".d/*.conf; do
    [ ! -e "$conf" ] || [ "${conf##*/}" = edge.conf ] || echo "drop-in ${conf#"$root"}"
  done
  shift 2
done
for timer; do systemctl is-enabled --quiet "$timer" </dev/null || echo "timer $timer not enabled"; done
EOS
    env_problems "${BLOCK[@]}" "${EXPECTED[@]}" | sort -u
    for file in "${pending[@]}"; do echo "migration $file pending"; done
  )"
  [[ -z "$drift" ]] && exit 0
  echo "$drift"
  STAGE=drift
  exit 1
fi

# ---- deploy ------------------------------------------------------------------

((${#pending[@]} == 0)) || refuse "pending migrations: ${pending[*]}"
problems="$(env_problems "${BLOCK[@]}")"
[[ -z "$problems" ]] || refuse "$problems"

echo "=== [$CTID] upload $COMMIT ==="
echo "$COMMIT" >"$SRC/REVISION"
# Lock exports travel with the source; a venv is reinstalled only when its hash moved.
mkdir "$SRC/.requirements"
STALE=() # "<venv> <hash> <services>"
for entry in "${VENVS[@]}"; do
  venv="${entry%%:*}"
  read -ra members <<<"${entry#*: }"
  (cd "$SRC/${members[-1]}" &&
    uv export -q --locked --no-dev --no-emit-project --no-emit-local) >"$SRC/.requirements/$venv"
  hash="$( (cd "$SRC" && cat ".requirements/$venv" "${members[@]/%//pyproject.toml}") | sha256sum | cut -d' ' -f1)"
  # shellcheck disable=SC2016  # expands on the guest
  recorded="$(guest "$ROOT/opt/$venv/.ssdf-requirements" <<<'[ ! -e "$1" ] || cat "$1"')"
  [[ "$hash" == "$recorded" ]] || STALE+=("$venv $hash ${members[*]}")
done
# The build backend is pinned too, so the editable install downloads nothing.
(cd "$SRC/common" &&
  uv export -q --locked --only-group build --no-emit-project --no-emit-local) >"$SRC/.requirements/build"
on_guest "rm -rf $ROOT/opt/src.new"
on_guest "mkdir -p $ROOT/opt/src.new"
tar -C "$SRC" --owner=0 --group=0 -c . | ssh "$PVE_HOST" "pct exec $CTID -- tar -x -p -C $ROOT/opt/src.new"

# Dependencies first: if this fails, the running source has not been touched.
# Wheels only: building an sdist would fetch its build tools without hashes.
for entry in "${STALE[@]}"; do
  read -r venv _ <<<"$entry"
  echo "=== [$CTID] install dependencies into /opt/$venv ==="
  STAGE=installing
  on_guest "rm -f $ROOT/opt/$venv/.ssdf-requirements"
  on_guest "$ROOT/opt/$venv/bin/pip install -q --require-hashes --only-binary :all: -r $ROOT/opt/src.new/.requirements/$venv"
done

# Kept out of the venvs, so its pins cannot fight with theirs.
if ((${#STALE[@]})); then
  STAGE=installing
  read -r venv _ <<<"${STALE[0]}"
  on_guest "$ROOT/opt/$venv/bin/pip install -q --require-hashes --only-binary :all: --target $ROOT/opt/src.new/.build -r $ROOT/opt/src.new/.requirements/build"
fi

echo "=== [$CTID] swap /opt/src ==="
STAGE=swapping
# src.prev must stay the last good tree: a src without .verified is our own failed
# deploy (reproducible from git) unless it predates REVISION. Prints src.prev's SHA.
PREVIOUS="$(
  guest "$ROOT/opt" <<'EOS'
set -e
cd "$1"
rm -rf src.failed
if [ -e src/REVISION ] && [ ! -e src/.verified ]; then
  mv src src.failed
elif [ -e src ]; then
  rm -rf src.prev
  mv src src.prev
fi
mv src.new src
rm -rf src.failed
[ ! -e src.prev/REVISION ] || cat src.prev/REVISION
EOS
)"
STAGE=swapped

# Editable installs are only redone for a venv whose dependencies or pyproject moved.
for entry in "${STALE[@]}"; do
  read -r venv hash members <<<"$entry"
  editable=()
  for s in $members; do editable+=(-e "$ROOT/opt/src/$s"); done
  guest "$ROOT/opt/$venv" "$hash" "$ROOT/opt/src/.build" "${editable[@]}" <<'EOS'
set -e
venv=$1 hash=$2 build=$3; shift 3
PIP_NO_INDEX=1 PYTHONPATH=$build "$venv/bin/pip" install -q --no-deps --no-build-isolation "$@" </dev/null
echo "$hash" >"$venv/.ssdf-requirements"
EOS
done

echo "=== [$CTID] install units and restart ==="
read -r service port <<<"$(long_running)"
guest "$ROOT" "$service" "${#TIMERS[@]}" "${TIMERS[@]}" "${UNITS[@]}" <<'EOS'
set -e
root=$1 service=$2 count=$3; shift 3
timers=("${@:1:count}"); shift "$count"
for unit; do install -m 644 "$root/opt/src/$unit" "$root/etc/systemd/system/"; done
systemctl daemon-reload </dev/null
[ "$count" = 0 ] || systemctl enable --now "${timers[@]}" </dev/null
[ -z "$service" ] || systemctl restart "$service" </dev/null
EOS

echo "=== [$CTID] verify ==="
for entry in "${VENVS[@]}"; do
  imports=""
  for s in ${entry#*: }; do imports+="${imports:+, }$(module "$s")"; done
  on_guest "$ROOT/opt/${entry%%:*}/bin/python -c 'import $imports'"
done
guest "$ROOT" "$service" "$port" "${TIMERS[@]}" <<'EOS'
root=$1 service=$2 port=$3; shift 3
if [ -n "$service" ]; then
  ip=$(hostname -I | awk '{print $1}')
  for _ in $(seq 1 15); do
    code=$(curl -s -o /dev/null -w '%{http_code}' --cacert "$root/etc/nginx/ssdf/ssdf-ca.crt" "https://$ip:$port/mcp" </dev/null || true)
    [ "$code" != 000 ] && [ "$code" != 502 ] && break
    sleep 1
  done
  [ "$code" = 401 ] || { echo "FAIL: https://$ip:$port/mcp -> $code (expected 401)" >&2; exit 1; }
  systemctl is-active --quiet "$service" </dev/null || { echo "FAIL: $service is not active" >&2; exit 1; }
fi
for timer; do
  systemctl is-active --quiet "$timer" </dev/null || { echo "FAIL: $timer is not active" >&2; exit 1; }
done
EOS
on_guest "touch $ROOT/opt/src/.verified"
echo "done: guest $CTID runs $COMMIT"
