#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
cleanup() {
    for file in number key workflow tool gofmt go npm expected log; do
        if [ -e "$tmp/$file" ] || [ -L "$tmp/$file" ]; then
            unlink "$tmp/$file"
        fi
    done
    rmdir "$tmp"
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

export LOG="$tmp/log"
cat > "$tmp/tool" <<'TOOL'
#!/bin/sh
echo "${0##*/} $*" >> "$LOG"
case "$1" in
    build) test "$CGO_ENABLED" = 0 ;;
    test) exit "${TEST_RESULT:-0}" ;;
esac
TOOL
chmod +x "$tmp/tool"
for tool in gofmt go npm; do ln -s tool "$tmp/$tool"; done
export PATH="$tmp:$PATH"
factory/run check --website
cat > "$tmp/expected" <<'EXPECTED'
gofmt -l .
go vet ./...
go test ./...
go build ./...
npm ci
npm run types:check
npm run build
EXPECTED
diff -u "$tmp/expected" "$LOG"
: > "$LOG"
result=0
TEST_RESULT=7 factory/run check || result=$?
test "$result" = 7
test "$(tail -1 "$LOG")" = 'go test ./...'
