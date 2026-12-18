#!/usr/bin/env bash
# Read-only peer watchdog for a node outside the Hub failure domain (for example peer-node).
# One invocation probes once. Schedule every minute via cron or a systemd timer.
# This script only notifies. It does not fail over the SQLite writer.
#
# Required:
#   AEGIS_HUB_HEALTH_URL   e.g. http://<hub-tailscale-ip>:8787/healthz
#   AEGIS_FEISHU_WEBHOOK   Feishu bot webhook (host env only; never commit the value)
# Optional:
#   AEGIS_HUB_READY_URL
#   AEGIS_WATCHDOG_STATE_DIR
#   AEGIS_WATCHDOG_FAIL_THRESHOLD   default 2

set -euo pipefail
umask 077

if [[ -z "${AEGIS_HUB_HEALTH_URL:-}" ]]; then
  echo "AEGIS_HUB_HEALTH_URL is required (e.g. http://<hub-tailscale-ip>:8787/healthz)" >&2
  exit 2
fi
if [[ -z "${AEGIS_FEISHU_WEBHOOK:-}" ]]; then
  echo "AEGIS_FEISHU_WEBHOOK is required" >&2
  exit 2
fi
if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required" >&2
  exit 2
fi

HEALTH_URL="${AEGIS_HUB_HEALTH_URL%/}"
if [[ -n "${AEGIS_HUB_READY_URL:-}" ]]; then
  READY_URL="${AEGIS_HUB_READY_URL%/}"
else
  READY_URL="${HEALTH_URL%/healthz}/readyz"
fi

THRESHOLD="${AEGIS_WATCHDOG_FAIL_THRESHOLD:-2}"
case "${THRESHOLD}" in
  ''|*[!0-9]*)
    echo "AEGIS_WATCHDOG_FAIL_THRESHOLD must be a positive integer" >&2
    exit 2
    ;;
esac
if [[ "${THRESHOLD}" -lt 1 ]]; then
  echo "AEGIS_WATCHDOG_FAIL_THRESHOLD must be >= 1" >&2
  exit 2
fi

if [[ -n "${AEGIS_WATCHDOG_STATE_DIR:-}" ]]; then
  STATE_DIR="${AEGIS_WATCHDOG_STATE_DIR}"
elif [[ -n "${HOME:-}" ]]; then
  STATE_DIR="${HOME}/.aegisfleet-watchdog"
else
  echo "set AEGIS_WATCHDOG_STATE_DIR or HOME" >&2
  exit 2
fi
STATE_FILE="${STATE_DIR}/peer.state"
mkdir -p "${STATE_DIR}"

fail_count=0
alerted=0
if [[ -f "${STATE_FILE}" ]]; then
  while IFS='=' read -r key value; do
    case "${key}" in
      fail_count)
        case "${value}" in
          ''|*[!0-9]*) fail_count=0 ;;
          *) fail_count="${value}" ;;
        esac
        ;;
      alerted)
        if [[ "${value}" == "1" ]]; then
          alerted=1
        else
          alerted=0
        fi
        ;;
    esac
  done < "${STATE_FILE}"
fi

escape_json() {
  local s=$1
  s=${s//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '%s' "${s}"
}

notify() {
  local text=$1
  local escaped payload
  escaped="$(escape_json "${text}")"
  payload="$(printf '{"msg_type":"text","content":{"text":"%s"}}' "${escaped}")"
  curl -fsS --max-time 15 --retry 0 -o /dev/null \
    -X POST \
    -H 'Content-Type: application/json' \
    --data "${payload}" \
    -- "${AEGIS_FEISHU_WEBHOOK}"
}

probe_ok() {
  curl -fsS --max-time 10 --retry 0 -o /dev/null -- "$1" 2>/dev/null
}

write_state() {
  local tmp
  tmp="$(mktemp "${STATE_DIR}/peer.state.XXXXXX")"
  printf 'fail_count=%s\nalerted=%s\n' "${fail_count}" "${alerted}" > "${tmp}"
  mv "${tmp}" "${STATE_FILE}"
}

if probe_ok "${HEALTH_URL}" && probe_ok "${READY_URL}"; then
  if [[ "${alerted}" == "1" ]]; then
    notify "AegisFleet 主 Hub 已恢复：${HEALTH_URL} 与 ${READY_URL} 可达。"
    alerted=0
  fi
  fail_count=0
  write_state
  exit 0
fi

fail_count=$((fail_count + 1))
write_state
if [[ "${fail_count}" -ge "${THRESHOLD}" && "${alerted}" != "1" ]]; then
  notify "AegisFleet 主 Hub 失联：连续 ${fail_count} 次探测失败（${HEALTH_URL} 与 ${READY_URL}）。只告警，不切换写库。"
  alerted=1
  write_state
fi
exit 1
