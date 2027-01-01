#!/usr/bin/env bash
# Aegis WAF curl-based verification & attack test script.
# Usage:
#   ./scripts/attack-test.sh [BASE_URL]
# Optional environment variables:
#   ADMIN_PREFIX=/_aegis
#   AEGIS_ADMIN_API_KEY=...
#   USE_XFF=1            (set to 1 when Aegis has trustProxy=true so each rule uses its own client IP)
#   SKIP_BAN_TESTS=0     (set to 1 if running without trustProxy to avoid banning your own IP)
#   AUTH_PATH=/api/auth/login
#   AUTH_BURST=12

set -u

BASE_URL="${1:-http://127.0.0.1:8080}"
BASE_URL="${BASE_URL%/}"
ADMIN_PREFIX="${ADMIN_PREFIX:-/_aegis}"
USE_XFF="${USE_XFF:-1}"
SKIP_BAN_TESTS="${SKIP_BAN_TESTS:-0}"
AUTH_PATH="${AUTH_PATH:-/api/auth/login}"
AUTH_BURST="${AUTH_BURST:-12}"

PASS=0
FAIL=0
IP_COUNTER=1
CURRENT_IP=""

GREEN='\033[0;32m'
RED='\033[0;31m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RESET='\033[0m'

advance_ip() {
  IP_COUNTER=$((IP_COUNTER + 1))
  CURRENT_IP="198.51.100.${IP_COUNTER}"
}

curl_status() {
  local ip="$1"
  shift
  local -a extra=()
  if [[ "$USE_XFF" == "1" ]]; then
    extra+=(-H "X-Forwarded-For: ${ip}")
  fi
  curl -sS -o /dev/null -w "%{http_code}" --max-time 5 --path-as-is "${extra[@]}" "$@" 2>/dev/null || echo "000"
}

check_req() {
  local name="$1"
  local expected_csv="$2"
  shift 2
  advance_ip
  local actual
  actual="$(curl_status "$CURRENT_IP" "$@")"
  check_status "$name" "$expected_csv" "$actual"
}

check_status() {
  local name="$1"
  local expected_csv="$2"
  local actual="$3"
  local ok=0
  IFS=',' read -ra allowed <<< "$expected_csv"
  for code in "${allowed[@]}"; do
    if [[ "$actual" == "$code" ]]; then
      ok=1
      break
    fi
  done
  if [[ "$ok" == "1" ]]; then
    PASS=$((PASS + 1))
    printf "${GREEN}[PASS]${RESET} %-52s status=%s (expected %s)\n" "$name" "$actual" "$expected_csv"
  else
    FAIL=$((FAIL + 1))
    printf "${RED}[FAIL]${RESET} %-52s status=%s (expected %s)\n" "$name" "$actual" "$expected_csv"
  fi
}

section() {
  printf "\n${CYAN}=== %s ===${RESET}\n" "$1"
}

printf "${CYAN}Aegis Attack Test Suite${RESET} -> %s (USE_XFF=%s)\n" "$BASE_URL" "$USE_XFF"

section "1. Clean Baseline & Security Headers"
check_req "Clean GET /" "200" -A "Mozilla/5.0 Test" "${BASE_URL}/"
check_req "Clean GET /api/users" "200" -A "Mozilla/5.0 Test" "${BASE_URL}/api/users?page=1&limit=20"
check_req "Clean GET benign SQL prose" "200" -A "Mozilla/5.0 Test" "${BASE_URL}/api/search?q=how+to+select+the+best+coffee"
check_req "Clean POST JSON with apostrophe & percent" "200" -A "Mozilla/5.0 Test" -X POST -H "Content-Type: application/json" -d '{"name":"O'\''Brien","note":"50% off & free shipping!"}' "${BASE_URL}/api/posts"

HEADERS="$(curl -sS -D - -o /dev/null --max-time 5 "${BASE_URL}/" | tr -d '\r')"
for h in "x-content-type-options:" "x-frame-options:" "strict-transport-security:" "content-security-policy:"; do
  if echo "$HEADERS" | grep -iq "^${h}"; then
    PASS=$((PASS + 1))
    printf "${GREEN}[PASS]${RESET} %-52s present\n" "Response header ${h%:}"
  else
    FAIL=$((FAIL + 1))
    printf "${RED}[FAIL]${RESET} %-52s missing\n" "Response header ${h%:}"
  fi
done
for stripped in "x-powered-by:" "server:"; do
  if echo "$HEADERS" | grep -iq "^${stripped}"; then
    FAIL=$((FAIL + 1))
    printf "${RED}[FAIL]${RESET} %-52s leaked\n" "Fingerprint stripped ${stripped%:}"
  else
    PASS=$((PASS + 1))
    printf "${GREEN}[PASS]${RESET} %-52s stripped\n" "Fingerprint stripped ${stripped%:}"
  fi
done

section "2. Health, Readiness & Metrics"
check_req "Health check ${ADMIN_PREFIX}/health" "200" "${BASE_URL}${ADMIN_PREFIX}/health"
check_req "Readiness check ${ADMIN_PREFIX}/ready" "200" "${BASE_URL}${ADMIN_PREFIX}/ready"
AUTH_HDR=()
if [[ -n "${AEGIS_ADMIN_API_KEY:-}" ]]; then
  AUTH_HDR=(-H "X-API-Key: ${AEGIS_ADMIN_API_KEY}")
fi
check_req "Metrics JSON ${ADMIN_PREFIX}/metrics" "200" "${AUTH_HDR[@]}" "${BASE_URL}${ADMIN_PREFIX}/metrics"
check_req "Metrics Prometheus format" "200" "${AUTH_HDR[@]}" "${BASE_URL}${ADMIN_PREFIX}/metrics?format=prometheus"

section "3. SQL Injection (incl. encoding bypasses)"
check_req "SQLi tautology (' OR '1'='1)" "403" "${BASE_URL}/api/search?q=%27%20OR%20%271%27=%271"
check_req "SQLi UNION SELECT" "403" "${BASE_URL}/api/search?id=1%20UNION%20SELECT%20username,password%20FROM%20users"
check_req "SQLi inline comment UN/**/ION SEL/**/ECT" "403" "${BASE_URL}/api/search?id=1%20UN/**/ION%20SEL/**/ECT%201,2"
check_req "SQLi double-encoded UNION SELECT" "403" "${BASE_URL}/api/search?q=%2527%2520UNION%2520SELECT%25201,2"
check_req "SQLi base64 query param" "403" "${BASE_URL}/api/search?tok=JyBVTklPTiBTRUxFQ1QgcGFzc3dvcmQgRlJPTSB1c2Vycw=="
check_req "SQLi JSON POST body" "403" -X POST -H "Content-Type: application/json" -d '{"user":"admin'\'' OR 1=1--"}' "${BASE_URL}/api/items"
check_req "SQLi stacked DROP TABLE" "403" "${BASE_URL}/api/items?id=1;DROP%20TABLE%20users"
check_req "SQLi time-based SLEEP(5)" "403" "${BASE_URL}/api/items?id=1%20AND%20SLEEP(5)"

section "4. Cross-Site Scripting (XSS)"
check_req "XSS <script> tag" "403" "${BASE_URL}/api/search?q=%3Cscript%3Ealert(1)%3C/script%3E"
check_req "XSS double-encoded <script>" "403" "${BASE_URL}/api/search?q=%253Cscript%253Ealert(1)%253C/script%253E"
check_req "XSS <img onerror>" "403" "${BASE_URL}/api/search?q=%3Cimg%20src=x%20onerror=alert(1)%3E"
check_req "XSS HTML entity encoded" "403" "${BASE_URL}/api/search?q=%26%23x3c%3Bscript%26%23x3e%3Balert(1)"
check_req "XSS javascript: URI" "403" "${BASE_URL}/api/search?next=javascript:alert(1)"
check_req "XSS base64 query param" "403" "${BASE_URL}/api/search?p=PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="
check_req "XSS JSON POST body" "403" -X POST -H "Content-Type: application/json" -d '{"comment":"<svg onload=alert(1)>"}' "${BASE_URL}/api/comments"

section "5. Path Traversal"
check_req "Path traversal ../../etc/passwd" "403" "${BASE_URL}/../../etc/passwd"
check_req "Path traversal double-encoded" "403" "${BASE_URL}/%252e%252e%252fetc%252fpasswd"
check_req "Path traversal Windows win.ini" "403" "${BASE_URL}/files?path=..%5C..%5Cwindows%5Cwin.ini"
check_req "Path traversal sensitive /proc/self/environ" "403" "${BASE_URL}/files?f=/proc/self/environ"
check_req "Path traversal base64" "403" "${BASE_URL}/files?p=Li4vLi4vZXRjL3Bhc3N3ZA=="

section "6. Command Injection"
check_req "CMD injection ;whoami" "403" "${BASE_URL}/api/ping?host=example.com;whoami"
check_req "CMD injection pipe ls -la" "403" "${BASE_URL}/api/ping?host=example.com%20%7C%20ls%20-la"
check_req "CMD injection subshell \$(whoami)" "403" "${BASE_URL}/api/search?q=%24(whoami)"
check_req "CMD injection /bin/bash" "403" "${BASE_URL}/api/run?bin=/bin/bash"
check_req "CMD injection PowerShell -EncodedCommand" "403" "${BASE_URL}/api/run?cmd=powershell%20-EncodedCommand%20SQBFAFgA"

section "7. SSRF Patterns"
check_req "SSRF AWS metadata 169.254.169.254" "403" "${BASE_URL}/api/fetch?url=http://169.254.169.254/latest/meta-data/"
check_req "SSRF GCP metadata hostname" "403" "${BASE_URL}/api/fetch?url=http://metadata.google.internal/"
check_req "SSRF localhost" "403" "${BASE_URL}/api/fetch?url=http://localhost:8080/internal"
check_req "SSRF decimal IP 2130706433" "403" "${BASE_URL}/api/fetch?url=http://2130706433/"
check_req "SSRF file:///etc/passwd" "403" "${BASE_URL}/api/fetch?url=file:///etc/passwd"
check_req "SSRF gopher://127.0.0.1:6379" "403" "${BASE_URL}/api/fetch?url=gopher://127.0.0.1:6379/_INFO"
check_req "SSRF X-Forwarded-Host metadata" "403" -H "X-Forwarded-Host: 169.254.169.254" "${BASE_URL}/api/info"

section "8. Header Injection, Smuggling & Request Limits"
check_req "CRLF injection in URL (%0d%0a)" "400" "${BASE_URL}/redirect?to=/home%0d%0aSet-Cookie:%20pwn=1"
check_req "Double-encoded CRLF in header" "400" -H "X-Custom: val%250d%250aInjected: 1" "${BASE_URL}/api/info"
check_req "Smuggling TE + CL conflict" "400" --http1.1 -X POST -H "Transfer-Encoding: chunked" -H "Content-Length: 4" -d "test" "${BASE_URL}/api/info"
BIG_HDR="$(printf 'A%.0s' {1..9000})"
check_req "Oversized header (> maxHeaderSizeBytes)" "431" -H "X-Oversized: ${BIG_HDR}" "${BASE_URL}/api/info"
BIG_URL="$(printf 'a%.0s' {1..4200})"
check_req "Oversized URL (> maxUrlLength)" "414" "${BASE_URL}/${BIG_URL}"

section "9. Malformed Encoding & Null Bytes"
check_req "Malformed percent encoding (%ZZ)" "400" "${BASE_URL}/api/search?q=%ZZ"
check_req "Invalid/overlong UTF-8 (%c0%af)" "400" "${BASE_URL}/%c0%afetc/passwd"
check_req "Null byte (%00) in path" "400" "${BASE_URL}/image.png%00.jpg"
check_req "Double-encoded null byte (%2500)" "400" "${BASE_URL}/api/file?name=a%2500b"

section "10. Bot / Scanner Detection"
check_req "Scanner UA sqlmap" "403" -A "sqlmap/1.8" "${BASE_URL}/"
check_req "Scanner UA nikto" "403" -A "Nikto/2.1.6" "${BASE_URL}/"
check_req "Probe path /.env" "403" "${BASE_URL}/.env"
check_req "Probe path /.git/config" "403" "${BASE_URL}/.git/config"
check_req "Probe path /wp-admin" "403" "${BASE_URL}/wp-admin"

if [[ "$SKIP_BAN_TESTS" != "1" ]]; then
  section "11. Auth Rate Limiting, Auto-Ban & Honeypot"
  advance_ip
  RL_IP="$CURRENT_IP"
  SAW_429=0
  for _ in $(seq 1 "$AUTH_BURST"); do
    code="$(curl_status "$RL_IP" -X POST -H "Content-Type: application/json" -d '{"u":"a","p":"b"}' "${BASE_URL}${AUTH_PATH}")"
    if [[ "$code" == "429" ]]; then
      SAW_429=1
      break
    fi
  done
  if [[ "$SAW_429" == "1" ]]; then
    PASS=$((PASS + 1))
    printf "${GREEN}[PASS]${RESET} %-52s triggered 429\n" "Auth rate limit (${AUTH_PATH})"
  else
    FAIL=$((FAIL + 1))
    printf "${RED}[FAIL]${RESET} %-52s did not return 429 in %s hits\n" "Auth rate limit (${AUTH_PATH})" "$AUTH_BURST"
  fi

  advance_ip
  BAN_IP="$CURRENT_IP"
  for _ in 1 2 3 4 5; do
    curl_status "$BAN_IP" "${BASE_URL}/api/search?q=%27%20OR%20%271%27=%271" >/dev/null
  done
  check_status "Auto-ban blocks subsequent clean GET" "403" "$(curl_status "$BAN_IP" "${BASE_URL}/")"

  advance_ip
  TRAP_IP="$CURRENT_IP"
  check_status "Honeypot trap /__aegis_trap" "403" "$(curl_status "$TRAP_IP" "${BASE_URL}/__aegis_trap")"
  check_status "Honeypot instantly bans clean GET" "403" "$(curl_status "$TRAP_IP" "${BASE_URL}/")"
else
  printf "\n${YELLOW}Skipping ban/rate-limit tests (SKIP_BAN_TESTS=1)${RESET}\n"
fi

printf "\n======================================================\n"
printf "Summary: ${GREEN}%d passed${RESET}, ${RED}%d failed${RESET}\n" "$PASS" "$FAIL"
printf "======================================================\n"

if [[ "$FAIL" -gt 0 ]]; then
  exit 1
fi
