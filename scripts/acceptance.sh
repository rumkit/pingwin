#!/usr/bin/env bash
# Acceptance checks for the pingwin image (SOW section 8). Needs docker and bash
# with GNU date (Linux, WSL, git bash). Usage:
#   scripts/acceptance.sh                 # builds the image, then runs all checks
#   SKIP_BUILD=1 IMAGE=pingwin:ci scripts/acceptance.sh
# Variables: IMAGE (default pingwin:acceptance), PROBE_IP (default 1.1.1.1; use
# your gateway IP when offline), IDLE_SECS (default 120).
set -u -o pipefail
IMAGE=${IMAGE:-pingwin:acceptance}
PROBE_IP=${PROBE_IP:-1.1.1.1}
IDLE_SECS=${IDLE_SECS:-120}
SYSCTL='net.ipv4.ping_group_range=0 2147483647'
NAME=pingwin-acceptance
VOL=pingwin-acceptance-data
KEYVOL=pingwin-acceptance-keys
# MSYS_NO_PATHCONV stops git bash on Windows from rewriting /data style paths.
export MSYS_NO_PATHCONV=1
fails=0

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; fails=$((fails + 1)); }
cleanup() { docker rm -f "$NAME" >/dev/null 2>&1; docker volume rm "$VOL" "$KEYVOL" >/dev/null 2>&1; }
trap cleanup EXIT INT TERM
cleanup

[ "${SKIP_BUILD:-0}" = 1 ] || docker build -t "$IMAGE" . || { echo "build failed"; exit 1; }

# Same restrictions as docker-compose.example.yml: non-root (image USER), no
# capabilities, read-only root, no-new-privileges.
hardened=(--cap-drop ALL --read-only --security-opt no-new-privileges:true)

echo "== 1. ping works with only the sysctl, non-root, no capabilities"
out=$(docker run --rm "${hardened[@]}" --sysctl "$SYSCTL" "$IMAGE" probe "$PROBE_IP" 2>&1); rc=$?
echo "$out"
if [ $rc -eq 0 ] && echo "$out" | grep -q 'replies'; then pass "probe $PROBE_IP got ping replies"; else fail "probe $PROBE_IP (exit $rc)"; fi

echo "== 2. without ping_group_range the error is clear"
# "1 0" is the kernel's "no group allowed" value; newer Docker defaults to open.
out=$(docker run --rm "${hardened[@]}" --sysctl 'net.ipv4.ping_group_range=1 0' "$IMAGE" probe "$PROBE_IP" 2>&1); rc=$?
echo "$out"
if [ $rc -ne 0 ] && echo "$out" | grep -q 'net.ipv4.ping_group_range'; then pass "fails with a ping_group_range message"; else fail "expected failure naming ping_group_range (exit $rc)"; fi

echo "== 3. image size under 30 MB, non-root user 10001:10001"
user=$(docker image inspect "$IMAGE" --format '{{.Config.User}}')
if [ "$user" = 10001:10001 ]; then pass "image user $user"; else fail "image user is '$user'"; fi
bytes=$(docker image inspect "$IMAGE" --format '{{.Size}}')
echo "image size: $bytes bytes"
if [ "$bytes" -lt $((30 * 1000 * 1000)) ]; then pass "size $bytes bytes"; else fail "size $bytes bytes"; fi

echo "== 4. serve: healthy, idle memory under 50 MB, fast stop"
docker volume create "$VOL" >/dev/null
docker volume create "$KEYVOL" >/dev/null
docker run -d --name "$NAME" -v "$VOL:/data" -v "$KEYVOL:/keys" -p 127.0.0.1:18080:8080 "${hardened[@]}" \
  --sysctl "$SYSCTL" --health-interval 5s --health-start-period 5s \
  -e PINGWIN_PASSWORD=acceptance-password -e PINGWIN_KEY_FILE=/keys/encryption.key \
  -e PINGWIN_ALLOW_HTTP=true "$IMAGE" >/dev/null

health=starting
for _ in $(seq 1 30); do
  health=$(docker inspect "$NAME" --format '{{.State.Health.Status}}')
  [ "$health" = healthy ] && break
  sleep 2
done
if [ "$health" = healthy ]; then pass "healthcheck is healthy"; else fail "healthcheck is $health"; docker logs "$NAME" 2>&1 | tail -20; fi

# Targets are added through the dashboard like a user would (there is no CLI for it):
# log in (the login form carries a CSRF token), read the session's token from the page,
# then POST the add-target form with it in the X-CSRF-Token header.
BASE=http://127.0.0.1:18080
JAR=$(mktemp)
form_token=$(curl -s -c "$JAR" "$BASE/login" | sed -n 's/.*name="csrf_token" value="\([^"]*\)".*/\1/p' | head -1)
curl -s -o /dev/null -b "$JAR" -c "$JAR" --data-urlencode "password=acceptance-password" \
  --data-urlencode "csrf_token=$form_token" "$BASE/login"
csrf=$(curl -s -b "$JAR" "$BASE/" | sed -n 's/.*name="csrf-token" content="\([^"]*\)".*/\1/p' | head -1)
i=1
for ip in "$PROBE_IP" 8.8.8.8 9.9.9.9; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -b "$JAR" -H "X-CSRF-Token: $csrf" \
    --data-urlencode "name=t$i" --data-urlencode "host=$ip" --data-urlencode enabled=on \
    --data-urlencode interval_minutes=60 "$BASE/targets/new")
  if [ "$code" = 303 ]; then pass "target t$i ($ip) added through the dashboard"; else fail "adding target $ip gave HTTP $code"; fi
  i=$((i + 1))
done
rm -f "$JAR"

# First start: the key file is generated in the /keys volume, which must be writable
# for the non-root user (the image pre-creates /keys owned by 10001).
if docker logs "$NAME" 2>&1 | grep -q 'created a new encryption key file'; then pass "key file created in /keys"; else fail "no key file creation in the log"; docker logs "$NAME" 2>&1 | tail -20; fi

echo "letting it run for ${IDLE_SECS}s ..."
sleep "$IDLE_SECS"
if [ "$(docker inspect "$NAME" --format '{{.State.Running}}')" != true ]; then fail "container died"; docker logs "$NAME" 2>&1 | tail -20; fi
mem=$(docker stats --no-stream --format '{{.MemUsage}}' "$NAME" | awk '{print $1}')
echo "memory usage: $mem"
mib=$(echo "$mem" | awk '/GiB/ {sub("GiB",""); print $0*1024; next} /MiB/ {sub("MiB",""); print $0; next} /KiB/ {sub("KiB",""); print $0/1024; next} {print 0}')
if awk "BEGIN {exit !($mib < 50)}"; then pass "idle memory $mem"; else fail "idle memory $mem"; fi

start=$(date +%s.%N)
docker stop "$NAME" >/dev/null
end=$(date +%s.%N)
took=$(awk "BEGIN {printf \"%.2f\", $end - $start}")
if awk "BEGIN {exit !($took < 2)}"; then pass "docker stop took ${took}s"; else fail "docker stop took ${took}s"; fi

echo
if [ $fails -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; fi
exit $fails
