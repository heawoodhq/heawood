#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
cleanup() {
    rm -rf "$tmp"
}
trap cleanup EXIT

factory/run 47 > "$tmp/number"
factory/run HEA-47 > "$tmp/key"
cmp "$tmp/number" "$tmp/key"
test "$(head -1 "$tmp/key")" = 'Run the Heawood factory for HEA-47.'
factory/run HEA-53 --plan | grep -q '^Plan only. Stop after readiness checks.'
factory/run 53 | head -1 | grep -Fx 'Run the Heawood factory for HEA-53.'
# Both entry points must deliver the complete workflow.
tail -n +3 "$tmp/key" > "$tmp/workflow"
awk '/^---$/ { sections++; next } sections >= 2' factory/skills/factory/SKILL.md | cmp - "$tmp/workflow"
grep -q 'HEA-53' "$tmp/key"
grep -q 'In Review' "$tmp/key"

reject() {
    result=0
    factory/run "$@" >/dev/null 2>&1 || result=$?
    test "$result" = 2
}
reject
reject 0
reject HEA-
reject HEA-01
reject ABC-47
reject 'HEA-47;exit'
reject 47 48
reject 47 --plan extra
reject check --plan
reject check --skip
reject check --reports
reject check --website-only --race

# Release packaging must depend on validation, and validation must not see secrets.
grep -q 'uses: ./.github/workflows/quality.yml' .github/workflows/release.yml
grep -q 'needs: validate' .github/workflows/release.yml
grep -q 'needs: release' .github/workflows/release.yml
! grep -q 'secrets\.' .github/workflows/quality.yml
awk '
    /^jobs:/ { in_jobs=1; next }
    in_jobs && /^  [a-z]+:/ { job=$1; sub(":", "", job); next }
    in_jobs && job == "validate" && /secrets\./ { bad=1 }
    END { if (bad) exit 1 }
' .github/workflows/release.yml
grep -q 'factory/run check' .github/workflows/quality.yml
grep -q 'factory/test.sh' .github/workflows/quality.yml
grep -q 'upload-artifact' .github/workflows/quality.yml
grep -q 'GITHUB_STEP_SUMMARY' .github/workflows/quality.yml

export LOG="$tmp/log"
cat > "$tmp/tool" <<'TOOL'
#!/bin/sh
echo "${0##*/} $*" >> "$LOG"
case "${0##*/}" in
    gofmt)
        if [ -n "${GOFMT_OUTPUT:-}" ]; then printf '%s\n' "$GOFMT_OUTPUT"; fi
        exit "${GOFMT_RESULT:-0}"
        ;;
esac
case "$1" in
    build)
        test "$CGO_ENABLED" = 0 || exit 1
        exit "${BUILD_RESULT:-0}"
        ;;
    test)
        if [ "${TEST_RESULT:-0}" = 0 ]; then
            echo '{"Action":"pass","Package":"stub"}'
        else
            echo '{"Action":"fail","Package":"stub/pkg","Test":"TestStub"}'
        fi
        exit "${TEST_RESULT:-0}"
        ;;
esac
TOOL
chmod +x "$tmp/tool"
for tool in gofmt go npm; do ln -s tool "$tmp/$tool"; done
export PATH="$tmp:$PATH"
factory/run check --race --website --reports "$tmp/reports"
cat > "$tmp/expected" <<'EXPECTED'
gofmt -l .
go vet ./...
go test -json -count=1 ./...
go test -json -count=1 ./internal/contracttest
go test -json -count=1 -race ./...
go build ./...
npm ci
npm run types:check
npm run build
EXPECTED
diff -u "$tmp/expected" "$LOG"
grep -qF '"status": "pass"' "$tmp/reports/summary.json"
grep -qF 'Status: **pass**' "$tmp/reports/summary.md"
test -s "$tmp/reports/go-test.json"
test -s "$tmp/reports/contract.json"
test -s "$tmp/reports/race.json"
test -f "$tmp/reports/website-build.log"

: > "$LOG"
result=0
TEST_RESULT=7 factory/run check --reports "$tmp/fail-reports" || result=$?
test "$result" = 7
test "$(tail -1 "$LOG")" = 'go build ./...'
grep -qF '"status": "fail"' "$tmp/fail-reports/summary.json"
grep -qF 'Status: **fail**' "$tmp/fail-reports/summary.md"
grep -qF 'go test failed' "$tmp/fail-reports/summary.md"
grep -qF 'failing test: stub/pkg TestStub' "$tmp/fail-reports/summary.md"
test -s "$tmp/fail-reports/go-test.json"
test -f "$tmp/fail-reports/build.log"

: > "$LOG"
factory/run check --website-only --reports "$tmp/website-only"
cat > "$tmp/website-expected" <<'EXPECTED'
npm ci
npm run types:check
npm run build
EXPECTED
diff -u "$tmp/website-expected" "$LOG"
grep -qF 'Status: **pass** (3 passed, 0 failed)' "$tmp/website-only/summary.md"

mkdir -p "$tmp/stale"
echo old > "$tmp/stale/race.json"
echo old > "$tmp/stale/summary.md"
: > "$LOG"
factory/run check --reports "$tmp/stale"
test ! -e "$tmp/stale/race.json"
grep -qF '"status": "pass"' "$tmp/stale/summary.json"

: > "$LOG"
result=0
GOFMT_OUTPUT=bad.go factory/run check --reports "$tmp/format-fail" || result=$?
test "$result" = 1
test "$(tail -1 "$LOG")" = 'go build ./...'
grep -qF 'format failed (exit 1)' "$tmp/format-fail/summary.md"

: > "$LOG"
result=0
BUILD_RESULT=5 factory/run check --website --reports "$tmp/build-fail" || result=$?
test "$result" = 5
test "$(tail -1 "$LOG")" = 'npm run build'
grep -qF 'build failed (exit 5)' "$tmp/build-fail/summary.md"
test -f "$tmp/build-fail/website-build.log"
