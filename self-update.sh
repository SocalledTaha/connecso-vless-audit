#!/usr/bin/env bash
set -Eeuo pipefail

APP_NAME="vless-audit"
APP_DIR="/opt/vless-audit"
DATA_DIR="/var/lib/vless-audit"
CONFIG_DIR="/etc/vless-audit"
STATE_FILE="$CONFIG_DIR/install-state.env"
LEGACY_STATE_FILE="$DATA_DIR/install-state.env"
REQUEST="$DATA_DIR/results/update-request.json"
STATUS="$DATA_DIR/results/update-status.json"
LOCK="$DATA_DIR/update.lock"
stage="startup"
backup=""
stage_started_at=""
last_message=""
heartbeat_pid=""

exec 9>"$LOCK"
flock -n 9 || exit 0
[[ -s "$REQUEST" ]] || exit 0
REQUEST_ACTIVE="$REQUEST.active.$$"
mv -- "$REQUEST" "$REQUEST_ACTIVE"

request_id="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("id", ""))' "$REQUEST_ACTIVE" 2>/dev/null || true)"
[[ "$request_id" =~ ^[a-f0-9]{20}$ ]] || request_id="unknown"
rm -f -- "$REQUEST_ACTIVE"
status_written=0

write_status() {
  local state="$1" error="${2:-}" message="${3:-}" temp="$STATUS.tmp"
  local new_stage=0
  if [[ "$message" != "$last_message" || -z "$stage_started_at" ]]; then
    stage_started_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    last_message="$message"
    new_stage=1
  fi
  python3 - "$request_id" "$state" "$error" "$message" "$stage_started_at" > "$temp" <<'PY'
import datetime,json,sys
print(json.dumps({"id":sys.argv[1],"state":sys.argv[2],"error":sys.argv[3],"message":sys.argv[4],"stageStartedAt":sys.argv[5],"updatedAt":datetime.datetime.now(datetime.timezone.utc).isoformat()}))
PY
  chown "$APP_NAME:$APP_NAME" "$temp"
  chmod 0640 "$temp"
  mv -f -- "$temp" "$STATUS"
  if (( new_stage )) && [[ -n "$message" ]]; then
    logger -t connecso-panel-update -- "Update stage: $message" 2>/dev/null || true
  fi
}
fail() { status_written=1; write_status failed "$1" updateFailed; exit 1; }
stop_heartbeat() {
  if [[ -n "$heartbeat_pid" ]]; then
    kill "$heartbeat_pid" 2>/dev/null || true
    wait "$heartbeat_pid" 2>/dev/null || true
    heartbeat_pid=""
  fi
}
on_error() {
  local code="$1" line="$2" command="$3"
  (( code != 0 )) || return 0
  trap - ERR
  stop_heartbeat
  status_written=1
  local detail="Unexpected failure during ${stage} (line ${line}, exit ${code}): ${command}"
  write_status failed "$detail" updateFailed || true
  logger -t connecso-panel-update -- "$detail" 2>/dev/null || true
  if [[ -n "$backup" && -s "$backup" ]]; then
    tar -C "$APP_DIR" -xzf "$backup" 2>/dev/null || true
    systemctl restart "$APP_NAME.service" 2>/dev/null || true
    rm -f -- "$backup" 2>/dev/null || true
  fi
  exit "$code"
}
on_exit() { local code=$?; stop_heartbeat; if (( code != 0 && status_written == 0 )); then write_status failed "Update stopped unexpectedly during ${stage} (exit ${code})." || true; fi; }
trap 'on_error "$?" "$LINENO" "$BASH_COMMAND"' ERR
trap on_exit EXIT

stage="checking installation"
write_status checking "" updateChecking
if [[ -e "$STATE_FILE" || -L "$STATE_FILE" ]]; then
  [[ -f "$STATE_FILE" && ! -L "$STATE_FILE" && "$(stat -c '%u:%a' "$STATE_FILE" 2>/dev/null || true)" == '0:600' ]] \
    || fail "Installer state permissions are unsafe; refusing to load it as root."
  # The installer writes this root-owned file with shell-escaped values.
  # shellcheck disable=SC1090
  source "$STATE_FILE"
elif [[ -e "$LEGACY_STATE_FILE" || -L "$LEGACY_STATE_FILE" ]]; then
  [[ -f "$LEGACY_STATE_FILE" && ! -L "$LEGACY_STATE_FILE" && "$(stat -c '%u:%a' "$LEGACY_STATE_FILE" 2>/dev/null || true)" == '0:600' ]] \
    || fail "Legacy installer state permissions are unsafe; refusing to load it as root."
  # Older releases stored the same root-owned, shell-escaped state under DATA_DIR.
  # shellcheck disable=SC1090
  source "$LEGACY_STATE_FILE"
else
  # The updater only needs the trusted source checkout and Node runtime. Recover
  # those from the installer's stable locations when state was never migrated.
  PROJECT_DIR="/opt/vless-audit/project-source"
fi
PROJECT_DIR="${PROJECT_DIR:-/opt/vless-audit/project-source}"
if [[ -z "${NODE_BIN:-}" || ! -x "${NODE_BIN:-/nonexistent}" ]]; then
  NODE_BIN="$(command -v node 2>/dev/null || true)"
fi
if [[ -z "${NODE_BIN:-}" || ! -x "$NODE_BIN" ]]; then
  for candidate in "$APP_DIR"/runtime/node-*/bin/node; do
    if [[ -x "$candidate" ]]; then NODE_BIN="$candidate"; break; fi
  done
fi
[[ -n "${NODE_BIN:-}" && -x "$NODE_BIN" ]] || fail "Could not locate the installed Node.js runtime. Rerun the installer to repair runtime settings."
[[ -n "$PROJECT_DIR" && -d "$PROJECT_DIR/.git" ]] || fail "GitHub source checkout was not found."
[[ "$(git -C "$PROJECT_DIR" remote get-url origin 2>/dev/null || true)" =~ ^(https://github\.com/SocalledTaha/connecso-vless-audit\.git|git@github\.com:SocalledTaha/connecso-vless-audit\.git)$ ]] || fail "The configured source is not the expected GitHub repository."
[[ -z "$(git -C "$PROJECT_DIR" status --porcelain 2>/dev/null)" ]] || fail "Local source changes were found; update cancelled to protect them."
branch="$(git -C "$PROJECT_DIR" branch --show-current)"
[[ "$branch" == main ]] || fail "The source checkout is not on the main branch."

stage="fetching GitHub source"
git_http_proxy="${VLESS_AUDIT_GIT_PROXY:-}"
if [[ -z "$git_http_proxy" ]] && timeout 1 bash -c 'exec 3<>/dev/tcp/127.0.0.1/18711' 2>/dev/null; then
  git_http_proxy="http://127.0.0.1:18711"
fi
git_command=(git)
[[ -z "$git_http_proxy" ]] || git_command+=(-c "http.proxy=$git_http_proxy")
git_command+=(-C "$PROJECT_DIR")
run_git() { "${git_command[@]}" "$@"; }

# First ask GitHub for the branch hash. This transfers only a tiny ref response
# and avoids fetching or reinstalling anything when the panel is already current.
write_status downloading "" updateCheckingGitHub
ref_log="$(mktemp /var/lib/vless-audit/github-ref.XXXXXX)"
ref_exit=0
timeout --foreground --signal=TERM --kill-after=2s 12s "${git_command[@]}" ls-remote origin refs/heads/main >"$ref_log" 2>&1 || ref_exit=$?
if (( ref_exit != 0 )); then
  rm -f -- "$ref_log"
  if (( ref_exit == 124 || ref_exit == 137 )); then fail "Checking GitHub timed out after 12 seconds; check the server's GitHub connection or proxy and retry."; fi
  fail "Could not check the latest GitHub version; check the server's GitHub connection or proxy and retry."
fi
remote_revision="$(awk 'NR == 1 {print $1; exit}' "$ref_log")"
rm -f -- "$ref_log"
[[ "$remote_revision" =~ ^[a-f0-9]{40,64}$ ]] || fail "GitHub did not return a valid main-branch revision."
current_revision="$(run_git rev-parse HEAD 2>/dev/null)" || fail "Could not read the installed source revision."
if [[ "$current_revision" != "$remote_revision" ]]; then
  write_status downloading "" updateDownloading
  fetch_log="$(mktemp /var/lib/vless-audit/github-fetch.XXXXXX)"
  fetch_exit=0
  timeout --foreground --signal=TERM --kill-after=2s 12s "${git_command[@]}" fetch --prune origin main >"$fetch_log" 2>&1 || fetch_exit=$?
  if (( fetch_exit != 0 )); then
    fetch_detail="$(tr '\n' ' ' <"$fetch_log" | sed -E 's#(https?://)[^/@ ]+@#\1[redacted]@#g' | cut -c 1-500)"
    logger -t connecso-panel-update -- "GitHub fetch failed (exit $fetch_exit): $fetch_detail" 2>/dev/null || true
    rm -f -- "$fetch_log"
    if (( fetch_exit == 124 || fetch_exit == 137 )); then fail "Downloading the update timed out after 12 seconds; check the server's GitHub connection or proxy and retry."; fi
    fail "Could not download the latest GitHub version; check the server's GitHub connection or proxy and retry."
  fi
  rm -f -- "$fetch_log"
fi
[[ -z "$(git -C "$PROJECT_DIR" status --porcelain 2>/dev/null)" ]] || fail "Local source changes were found; update cancelled to protect them."
target_revision="$(run_git rev-parse origin/main 2>/dev/null)" || fail "Could not read the GitHub source revision."
[[ "$target_revision" == "$remote_revision" ]] || fail "The GitHub branch changed during the update; retry to get the latest version."
if [[ "$current_revision" != "$target_revision" ]]; then
  backup_ref="backup/pre-update-$(date -u +%Y%m%dT%H%M%SZ)"
  git -C "$PROJECT_DIR" update-ref "refs/heads/$backup_ref" "$current_revision" || fail "Could not preserve the previous source revision."
  git -C "$PROJECT_DIR" reset --hard origin/main >/dev/null 2>&1 || fail "Could not switch the source checkout to the GitHub version."
fi

stage="backing up and installing panel files"
write_status installing "" updatePreparing
backup="$(mktemp /var/lib/vless-audit/panel-update-backup.XXXXXX.tar.gz)"
backup_paths=(server.mjs src public)
for item in package.json package-lock.json node_modules; do [[ -e "$APP_DIR/$item" ]] && backup_paths+=("$item"); done
tar -C "$APP_DIR" -czf "$backup" "${backup_paths[@]}" 2>/dev/null || fail "Could not create a rollback copy."
dependencies_changed=1
if [[ -s "$APP_DIR/package-lock.json" && -s "$APP_DIR/package.json" \
  && -f "$APP_DIR/node_modules/maxmind/package.json" ]] \
  && cmp -s "$PROJECT_DIR/package-lock.json" "$APP_DIR/package-lock.json" \
  && cmp -s "$PROJECT_DIR/package.json" "$APP_DIR/package.json"; then
  dependencies_changed=0
fi
install -d -o root -g "$APP_NAME" -m 0750 "$APP_DIR" "$APP_DIR/src" "$APP_DIR/public" "$APP_DIR/public/assets"
install -o root -g "$APP_NAME" -m 0640 "$PROJECT_DIR/server.mjs" "$APP_DIR/server.mjs"
install -o root -g "$APP_NAME" -m 0640 "$PROJECT_DIR/package.json" "$APP_DIR/package.json"
install -o root -g "$APP_NAME" -m 0640 "$PROJECT_DIR/package-lock.json" "$APP_DIR/package-lock.json"
while IFS= read -r -d '' file; do
  relative="${file#"$PROJECT_DIR/src/"}"
  install -D -o root -g "$APP_NAME" -m 0640 "$file" "$APP_DIR/src/$relative"
done < <(find "$PROJECT_DIR/src" -maxdepth 1 -type f -name '*.mjs' ! -name '*.test.mjs' -print0)
for file in index.html app.js app.css login.html login.js login.css favicon.svg; do install -o root -g "$APP_NAME" -m 0640 "$PROJECT_DIR/public/$file" "$APP_DIR/public/$file"; done
if [[ -d "$PROJECT_DIR/public/assets" ]]; then
  while IFS= read -r -d '' file; do
    relative="${file#"$PROJECT_DIR/public/"}"
    install -D -o root -g "$APP_NAME" -m 0640 "$file" "$APP_DIR/$relative"
  done < <(find "$PROJECT_DIR/public/assets" -type f -print0)
fi
install -d -o root -g root -m 0755 /usr/local/lib/connecso-tools
install -o root -g root -m 0755 "$PROJECT_DIR/self-update.sh" /usr/local/lib/connecso-tools/self-update.sh
if (( dependencies_changed )); then
stage="installing panel dependencies"
write_status installing "" updateDependencies
NODE_BIN="${NODE_BIN:-$(command -v node || true)}"
NPM_BIN="$(dirname -- "$NODE_BIN")/npm"
[[ -x "$NPM_BIN" ]] || NPM_BIN="$(command -v npm || true)"
[[ -n "$NPM_BIN" ]] || fail "npm is required to install the local GeoIP reader."
if command -v timeout >/dev/null 2>&1; then
  timeout --foreground --signal=TERM --kill-after=10s 240s \
    "$NODE_BIN" "$NPM_BIN" ci --prefix "$APP_DIR" --omit=dev --ignore-scripts --no-audit --no-fund --fetch-retries=1 --fetch-timeout=90000 &
else
  "$NODE_BIN" "$NPM_BIN" ci --prefix "$APP_DIR" --omit=dev --ignore-scripts --no-audit --no-fund --fetch-retries=1 --fetch-timeout=90000 &
fi
npm_pid=$!
(
  while kill -0 "$npm_pid" 2>/dev/null; do
    sleep 5
    kill -0 "$npm_pid" 2>/dev/null || break
    write_status installing "" updateDependencies || true
  done
) &
heartbeat_pid=$!
npm_exit=0
wait "$npm_pid" || npm_exit=$?
stop_heartbeat
if (( npm_exit != 0 )); then
  rm -rf -- "$APP_DIR/node_modules"
  tar -C "$APP_DIR" -xzf "$backup"
  rm -f -- "$backup"
  if (( npm_exit == 124 || npm_exit == 137 )); then
    fail "Dependency installation exceeded 4 minutes; the previous panel files were restored. Check access to registry.npmjs.org and retry."
  fi
  fail "Could not install the panel's GeoIP reader; the previous files were restored."
fi
chown -R root:"$APP_NAME" "$APP_DIR/node_modules"
find "$APP_DIR/node_modules" -type d -exec chmod 0750 {} +
find "$APP_DIR/node_modules" -type f -exec chmod 0640 {} +
else
  stage="dependencies unchanged; skipping installation"
  write_status installing "" updateDependenciesSkipped
fi

stage="restarting and checking panel service"
write_status restarting "" updateRestarting
if ! systemctl restart "$APP_NAME.service"; then
  tar -C "$APP_DIR" -xzf "$backup"
  systemctl restart "$APP_NAME.service" || true
  rm -f -- "$backup"
  fail "The panel did not restart; the previous files were restored."
fi
for _ in {1..30}; do
  systemctl is-active --quiet "$APP_NAME.service" && break
  sleep 1
done
if ! systemctl is-active --quiet "$APP_NAME.service"; then
  tar -C "$APP_DIR" -xzf "$backup"
  systemctl restart "$APP_NAME.service" || true
  rm -f -- "$backup"
  fail "The updated panel did not become ready; the previous files were restored."
fi
rm -f -- "$backup"
write_status complete "" updateComplete
status_written=1
