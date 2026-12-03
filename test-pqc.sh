#!/usr/bin/env bash
# test-pqc.sh - Does a public AWS endpoint negotiate post-quantum TLS?
#
# For each host this script runs ONE TLS handshake with openssl s_client,
# offering the hybrid post-quantum group X25519MLKEM768 first and the
# classical X25519 as fallback. It records what the server picked.
# It sends no request, no credentials, and calls no AWS API.
#
# Requires OpenSSL 3.5 or newer (first release with ML-KEM in TLS).
#
# Usage:  ./test-pqc.sh [output_dir]      (default: ./results)
# Output: pqc-<UTC timestamp>.md (Markdown table) and .csv in output_dir.

set -u

OUT_DIR="${1:-./results}"
mkdir -p "$OUT_DIR" || exit 1
GROUPS_OFFERED="X25519MLKEM768:X25519"
TIMEOUT_S=10
REGIONS="sa-east-1 us-east-1"

# Regional services: the endpoint is <service>.<region>.amazonaws.com
SERVICES="sts s3 kms secretsmanager ec2 dynamodb lambda sqs sns api.ecr logs
ssm acm monitoring events states cloudformation ecs rds kinesis
elasticloadbalancing apigateway cognito-idp athena glue bedrock-runtime"

# Global services (single endpoint, not per region)
GLOBAL_HOSTS="iam.amazonaws.com sts.amazonaws.com route53.amazonaws.com
cloudfront.amazonaws.com"

# Control cases: prove the script reports failures and non-PQ results.
#   1) same STS host, but offering ONLY classical X25519 -> must be NO_PQ
#   2) a name that cannot resolve (.invalid is reserved) -> must be DNS_FAIL
#   3) TEST-NET address (RFC 5737), never routed          -> must be TIMEOUT
CONTROLS="sts.us-east-1.amazonaws.com|X25519
does-not-exist.invalid|$GROUPS_OFFERED
192.0.2.1|$GROUPS_OFFERED"

OSSL_VERSION="$(openssl version)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
DATE_HUMAN="$(date -u '+%Y-%m-%d %H:%M:%S UTC')"
MD="$OUT_DIR/pqc-$STAMP.md"
CSV="$OUT_DIR/pqc-$STAMP.csv"

# probe <host> <groups> <label>
# Prints one CSV line: label,host,status,tls,group,cipher,cert_key,detail
probe() {
  local host="$1" groups="$2" label="$3"
  local out rc tls group cipher key status detail

  out="$(timeout "$TIMEOUT_S" openssl s_client -connect "$host:443" \
        -servername "$host" -groups "$groups" </dev/null 2>&1)"
  rc=$?

  # Fields printed by openssl after a successful handshake
  tls="$(sed -n 's/^Protocol: *//p' <<<"$out" | head -1)"
  cipher="$(sed -n 's/^New, [^,]*, Cipher is //p' <<<"$out" | head -1)"
  # TLS 1.3 prints the group; TLS 1.2 prints the ephemeral key, if any
  group="$(sed -n 's/^Negotiated TLS1.3 group: //p' <<<"$out" | head -1)"
  [ -z "$group" ] && group="$(sed -n 's/^\(Peer\|Server\) Temp Key: //p' <<<"$out" | head -1)"
  group="${group%%,*}"              # "X25519, 253 bits" -> "X25519"
  # First "a:PKEY" line belongs to the leaf (server) certificate
  # "a:PKEY: RSA, 2048 (bit); sigalg: ..." -> "RSA 2048"
  key="$(grep -m1 'a:PKEY:' <<<"$out" |
        sed 's/.*a:PKEY: *//; s/;.*//; s/,//; s/ (bit)//')"

  if [ "$rc" -eq 124 ]; then
    status="TIMEOUT"; detail="no answer in ${TIMEOUT_S}s"
  elif grep -q 'BIO_lookup\|Name or service not known\|nodename nor servname' <<<"$out"; then
    status="DNS_FAIL"; detail="hostname does not resolve"
  elif grep -q 'connect:errno\|Connection refused' <<<"$out"; then
    status="CONN_FAIL"; detail="TCP connection failed"
  elif [ -z "$tls" ] || [ "$cipher" = "(NONE)" ]; then
    status="TLS_FAIL"
    detail="$(grep -m1 -i 'alert\|error' <<<"$out" | cut -c1-80)"
  elif [[ "$group" == *MLKEM* ]]; then
    status="PQ"; detail=""
  else
    status="NO_PQ"; detail="classical key exchange"
    [ -z "$group" ] && group="none (RSA key transport)"
  fi

  # Commas inside a value would break the CSV
  echo "$label,$host,$status,${tls:--},${group:--},${cipher:--},${key:--},${detail//,/;}"
}

{
  echo "label,host,status,tls,group,cipher,cert_key,detail"
  for r in $REGIONS; do
    for s in $SERVICES; do
      probe "$s.$r.amazonaws.com" "$GROUPS_OFFERED" "$r"
    done
  done
  for h in $GLOBAL_HOSTS; do
    probe "$h" "$GROUPS_OFFERED" "global"
  done
  while IFS='|' read -r h g; do
    probe "$h" "$g" "control ($g)"
  done <<<"$CONTROLS"
} > "$CSV"

# Same data as a Markdown table, plus a count per status
{
  echo "# Post-quantum TLS on public AWS endpoints"
  echo
  echo "- Date: $DATE_HUMAN"
  echo "- Client: $OSSL_VERSION"
  echo "- Groups offered: \`$GROUPS_OFFERED\` (one handshake per host)"
  echo
  echo "| Scope | Host | Status | TLS | Group | Cipher | Cert key | Detail |"
  echo "|---|---|---|---|---|---|---|---|"
  tail -n +2 "$CSV" | sed 's/,/ | /g; s/^/| /; s/$/ |/'
  echo
  echo "## Count (excluding controls)"
  echo
  grep -v '^control' "$CSV" | tail -n +2 | cut -d, -f3 | sort | uniq -c |
    awk '{print "- " $2 ": " $1}'
} > "$MD"

echo "Wrote $MD and $CSV"
