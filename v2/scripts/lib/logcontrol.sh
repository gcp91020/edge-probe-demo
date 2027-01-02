#!/usr/bin/env bash
set -euo pipefail

ENV_FILE="${LOGCONTROL_ENV_FILE:-$HOME/cloudflare/edgeone-control/logcontrol.env}"

usage() {
  echo "Usage: $0 {on|off}" >&2
  exit 1
}

if [[ $# -ne 1 ]]; then
  usage
fi

case "$1" in
  on)
    CF_ENABLED="true"
    EO_STATUS="enabled"
    ;;
  off)
    CF_ENABLED="false"
    EO_STATUS="disabled"
    ;;
  *)
    usage
    ;;
esac

if [[ -f "$ENV_FILE" ]]; then
  set -a
  # shellcheck disable=SC1090
  source "$ENV_FILE"
  set +a
fi

# for var in CF_ZONE_ID CF_JOB_ID CF_API_TOKEN TENCENTCLOUD_SECRET_ID TENCENTCLOUD_SECRET_KEY EO_ZONE_ID EO_TASK_ID; do
#   if [[ -z "${!var:-}" ]]; then
#     echo "Error: missing env var $var (check $ENV_FILE)" >&2
#     exit 2
#   fi
# done

# echo "[CF] Setting Logpush job ${CF_JOB_ID} enabled=${CF_ENABLED}..."
# cf_resp=$(curl -sfS -X PUT \
#   "https://api.cloudflare.com/client/v4/zones/${CF_ZONE_ID}/logpush/jobs/${CF_JOB_ID}" \
#   -H "Authorization: Bearer ${CF_API_TOKEN}" \
#   -H "Content-Type: application/json" \
#   --data "{\"enabled\":${CF_ENABLED}}")

# echo "$cf_resp" | grep -q '"success"[[:space:]]*:[[:space:]]*true' || {
#   echo "[CF] Failed: $cf_resp" >&2
#   exit 3
# }
# echo "[CF] OK"

EO_API_ACTION="${EO_API_ACTION:-ModifyRealtimeLogDeliveryTask}"
EO_API_VERSION="${EO_API_VERSION:-2022-09-01}"
EO_REGION="${EO_REGION:-ap-guangzhou}"

echo "[EO] Setting task ${EO_TASK_ID} DeliveryStatus=${EO_STATUS} (zone=${EO_ZONE_ID})..."
python3 - "$EO_STATUS" << 'PYEOF'
import datetime, hashlib, hmac, json, os, sys, urllib.error, urllib.request

status = sys.argv[1]

secret_id = os.environ["TENCENTCLOUD_SECRET_ID"]
secret_key = os.environ["TENCENTCLOUD_SECRET_KEY"]
region = os.environ.get("EO_REGION", "ap-guangzhou")
action = os.environ.get("EO_API_ACTION", "ModifyRealtimeLogDeliveryTask")
version = os.environ.get("EO_API_VERSION", "2022-09-01")
zone_id = os.environ["EO_ZONE_ID"]
task_id = os.environ["EO_TASK_ID"]
extra_raw = os.environ.get("EO_EXTRA_PAYLOAD_JSON", "").strip()

host = "teo.tencentcloudapi.com"
service = "teo"

payload_dict = {
    "ZoneId": zone_id,
    "TaskId": task_id,
    "DeliveryStatus": status,
}
if extra_raw:
    extra = json.loads(extra_raw)
    if not isinstance(extra, dict):
        sys.exit("EO_EXTRA_PAYLOAD_JSON must be a JSON object")
    payload_dict.update(extra)
    payload_dict["ZoneId"] = zone_id
    payload_dict["TaskId"] = task_id
    payload_dict["DeliveryStatus"] = status

payload = json.dumps(payload_dict, separators=(",", ":"))

now = datetime.datetime.now(datetime.timezone.utc)
timestamp = int(now.timestamp())
date_str = now.strftime("%Y-%m-%d")

ct = "application/json; charset=utf-8"
hashed_payload = hashlib.sha256(payload.encode("utf-8")).hexdigest()
canonical_headers = f"content-type:{ct}\nhost:{host}\nx-tc-action:{action.lower()}\n"
signed_headers = "content-type;host;x-tc-action"
canonical_request = f"POST\n/\n\n{canonical_headers}\n{signed_headers}\n{hashed_payload}"

cred_scope = f"{date_str}/{service}/tc3_request"
hashed_req = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
string_to_sign = f"TC3-HMAC-SHA256\n{timestamp}\n{cred_scope}\n{hashed_req}"

def hmac_sha256(key, msg):
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

secret_date = hmac_sha256(("TC3" + secret_key).encode("utf-8"), date_str)
secret_service = hmac_sha256(secret_date, service)
secret_signing = hmac_sha256(secret_service, "tc3_request")
signature = hmac.new(secret_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

auth = (
    f"TC3-HMAC-SHA256 Credential={secret_id}/{cred_scope}, "
    f"SignedHeaders={signed_headers}, Signature={signature}"
)

req = urllib.request.Request(
    f"https://{host}/",
    data=payload.encode("utf-8"),
    method="POST",
    headers={
        "Authorization": auth,
        "Content-Type": ct,
        "Host": host,
        "X-TC-Action": action,
        "X-TC-Timestamp": str(timestamp),
        "X-TC-Version": version,
        "X-TC-Region": region,
    },
)

try:
    with urllib.request.urlopen(req, timeout=20) as resp:
        body = resp.read().decode("utf-8")
except urllib.error.HTTPError as e:
    body = e.read().decode("utf-8", errors="replace")
    print(body, file=sys.stderr)
    sys.exit(1)

print(body)
data = json.loads(body)
if "Error" in data.get("Response", {}):
    sys.exit(1)
PYEOF
echo "[EO] OK"