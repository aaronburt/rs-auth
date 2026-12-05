#!/bin/sh
set -eu

TRAEFIK_IP="172.30.1.10"
CA="/certs/cert.pem"
CURL_OPTS="--silent --show-error --cacert ${CA} \
  --resolve auth.example.test:443:${TRAEFIK_IP} \
  --resolve whoami.example.test:443:${TRAEFIK_IP} \
  --resolve admin.example.test:443:${TRAEFIK_IP}"

fail() {
  echo "FAIL: $1" >&2
  exit 1
}

req() {
  hdr="$1"
  body="$2"
  shift 2
  curl ${CURL_OPTS} -D "${hdr}" -o "${body}" "$@"
}

ready=0
for _ in $(seq 1 40); do
  code=$(curl ${CURL_OPTS} -o /dev/null -w '%{http_code}' https://auth.example.test/login || true)
  if [ "${code}" = "200" ]; then
    ready=1
    break
  fi
  sleep 0.5
done
[ "${ready}" -eq 1 ] || fail "Traefik did not become ready on https://auth.example.test/login"

echo "1. Verify /api/verify and /healthz are not exposed on public portal router"
for hidden in /api/verify /healthz; do
  code=$(curl ${CURL_OPTS} -o /dev/null -w '%{http_code}' "https://auth.example.test${hidden}")
  [ "${code}" = "404" ] || fail "expected 404 for public ${hidden}, got ${code}"
done

echo "2. Verify unauthenticated browser request receives 302 redirect to portal"
req /tmp/h2 /tmp/b2 -H "Accept: text/html" https://whoami.example.test/secret
status=$(awk 'NR==1{print $2}' /tmp/h2)
[ "${status}" = "302" ] || fail "expected 302 for browser, got ${status}"
loc=$(tr -d '\r' < /tmp/h2 | awk 'tolower($1)=="location:"{print $2}')
case "${loc}" in
  https://auth.example.test/login\?rd=https%3A%2F%2Fwhoami.example.test%2Fsecret*) ;;
  *) fail "unexpected redirect location: ${loc}" ;;
esac

echo "3. Verify unauthenticated API request receives 401"
code=$(curl ${CURL_OPTS} -o /dev/null -w '%{http_code}' -H "Accept: application/json" https://whoami.example.test/secret)
[ "${code}" = "401" ] || fail "expected 401 for API request, got ${code}"

echo "4. Fetch /login and verify CSRF cookie + zero-JS CSP security headers"
req /tmp/h4 /tmp/b4 "https://auth.example.test/login?rd=https%3A%2F%2Fwhoami.example.test%2Fsecret"
status=$(awk 'NR==1{print $2}' /tmp/h4)
[ "${status}" = "200" ] || fail "expected 200 on GET /login, got ${status}"
tr -d '\r' < /tmp/h4 | grep -qi "^content-security-policy:.*script-src 'none'" || fail "missing script-src 'none' CSP"
tr -d '\r' < /tmp/h4 | grep -qi "^x-content-type-options: *nosniff" || fail "missing X-Content-Type-Options"
tr -d '\r' < /tmp/h4 | grep -qi "^x-frame-options: *DENY" || fail "missing X-Frame-Options"

csrf_pair=$(tr -d '\r' < /tmp/h4 | sed -n 's/^[Ss]et-[Cc]ookie: *\(__Host-rs_auth_csrf=[^;]*\).*/\1/p' | head -n 1)
[ -n "${csrf_pair}" ] || fail "missing __Host-rs_auth_csrf cookie"
csrf_token=$(sed -n 's/.*name="csrf" value="\([^"]*\)".*/\1/p' /tmp/b4 | head -n 1)
[ -n "${csrf_token}" ] || fail "missing csrf hidden input"

echo "5. POST /login and receive session cookie + 303 redirect"
req /tmp/h5 /tmp/b5 -X POST \
  -H "Cookie: ${csrf_pair}" \
  --data-urlencode "username=alice" \
  --data-urlencode "password=testpassword" \
  --data-urlencode "csrf=${csrf_token}" \
  --data-urlencode "rd=https://whoami.example.test/secret" \
  https://auth.example.test/login
status=$(awk 'NR==1{print $2}' /tmp/h5)
[ "${status}" = "303" ] || fail "expected 303 after login, got ${status}"
loc=$(tr -d '\r' < /tmp/h5 | awk 'tolower($1)=="location:"{print $2}')
[ "${loc}" = "https://whoami.example.test/secret" ] || fail "unexpected post-login location: ${loc}"
sess_pair=$(tr -d '\r' < /tmp/h5 | sed -n 's/^[Ss]et-[Cc]ookie: *\(rs_auth_session=[^;]*\).*/\1/p' | head -n 1)
[ -n "${sess_pair}" ] || fail "missing rs_auth_session cookie"

echo "6. Authenticated request with mixed cookies preserves app_cookie and strips rs_auth_session"
req /tmp/h6 /tmp/b6 -H "Cookie: ${sess_pair}; app_cookie=keep" https://whoami.example.test/secret
status=$(awk 'NR==1{print $2}' /tmp/h6)
[ "${status}" = "200" ] || fail "expected 200 for authorized app, got ${status}"
tr -d '\r' < /tmp/b6 > /tmp/b6_clean
grep -q "^Remote-User: alice$" /tmp/b6_clean || fail "missing Remote-User header on backend"
grep -q "^Remote-Groups: users$" /tmp/b6_clean || fail "missing Remote-Groups header on backend"
grep -q "^Remote-Email: alice@example.test$" /tmp/b6_clean || fail "missing Remote-Email header on backend"
grep -q "^Remote-Name: Alice Tester$" /tmp/b6_clean || fail "missing Remote-Name header on backend"
grep -q "^Cookie: app_cookie=keep$" /tmp/b6_clean || fail "app_cookie=keep not preserved on backend"
! grep -q "rs_auth_session" /tmp/b6_clean || fail "rs_auth_session leaked to backend!"

echo "7. Authenticated request with only auth cookie omits Cookie header cleanly"
req /tmp/h7 /tmp/b7 -H "Cookie: ${sess_pair}" https://whoami.example.test/secret
status=$(awk 'NR==1{print $2}' /tmp/h7)
[ "${status}" = "200" ] || fail "expected 200 for authorized app (session-only cookie), got ${status}"
tr -d '\r' < /tmp/b7 > /tmp/b7_clean
grep -q "^Remote-User: alice$" /tmp/b7_clean || fail "missing Remote-User on session-only request"
! grep -qi "^Cookie:" /tmp/b7_clean || fail "unexpected Cookie header forwarded to backend!"

echo "8. Unauthorized group receives 403 HTML forbidden page referencing portal CSS & logout"
req /tmp/h8 /tmp/b8 -H "Cookie: ${sess_pair}" -H "Accept: text/html" https://admin.example.test/
status=$(awk 'NR==1{print $2}' /tmp/h8)
[ "${status}" = "403" ] || fail "expected 403 for forbidden host, got ${status}"
tr -d '\r' < /tmp/h8 | grep -qi "^content-security-policy:.*style-src https://auth.example.test" || fail "missing portal style-src in verify CSP"
grep -q "https://auth.example.test/style.css" /tmp/b8 || fail "forbidden.html missing portal stylesheet URL"
grep -q "https://auth.example.test/logout" /tmp/b8 || fail "forbidden.html missing portal logout URL"

echo "9. Duplicate session cookie is rejected with 400"
code=$(curl ${CURL_OPTS} -o /dev/null -w '%{http_code}' -H "Cookie: ${sess_pair}; rs_auth_session=attacker" https://whoami.example.test/secret)
[ "${code}" = "400" ] || fail "expected 400 for duplicate session cookies, got ${code}"

echo "10. Logout revokes session immediately and invalidates replayed cookie"
req /tmp/h10 /tmp/b10 -X POST \
  -H "Cookie: ${csrf_pair}; ${sess_pair}" \
  --data-urlencode "csrf=${csrf_token}" \
  https://auth.example.test/logout
status=$(awk 'NR==1{print $2}' /tmp/h10)
[ "${status}" = "303" ] || fail "expected 303 on logout, got ${status}"
tr -d '\r' < /tmp/h10 | grep -qi "^set-cookie: *rs_auth_session=;" || fail "logout did not clear session cookie"

code_api=$(curl ${CURL_OPTS} -o /dev/null -w '%{http_code}' -H "Cookie: ${sess_pair}" -H "Accept: application/json" https://whoami.example.test/secret)
[ "${code_api}" = "401" ] || fail "expected 401 when replaying revoked session cookie (API), got ${code_api}"

code_browser=$(curl ${CURL_OPTS} -o /dev/null -w '%{http_code}' -H "Cookie: ${sess_pair}" -H "Accept: text/html" https://whoami.example.test/secret)
[ "${code_browser}" = "302" ] || fail "expected 302 when replaying revoked session cookie (browser), got ${code_browser}"

echo "ALL E2E CHECKS PASSED"
