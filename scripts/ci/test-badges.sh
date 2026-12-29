#!/bin/sh
# Tests the badge scripts against a local bare repository, with fixture
# coverage reports and a stand-in for curl. Needs git and jq, but no
# network, token or Rust toolchain.
#
#   scripts/ci/test-badges.sh
set -eu

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' INT TERM

# Commits here must not depend on the caller's git configuration.
export GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_SYSTEM=/dev/null
export GIT_AUTHOR_NAME=test GIT_AUTHOR_EMAIL=test@example.com
export GIT_COMMITTER_NAME=test GIT_COMMITTER_EMAIL=test@example.com

failures=0
pass() { echo "ok    $1"; }
fail() {
    echo "FAIL  $1"
    sed 's/^/      /' "$tmp/out"
    failures=$((failures + 1))
}
# `check NAME COMMAND...` passes when COMMAND succeeds.
check() {
    name=$1
    shift
    if "$@" >>"$tmp/out" 2>&1; then pass "$name"; else fail "$name"; fi
}
says() { grep -qF -- "$1" "$tmp/out"; }

report() { printf '{"data":[{"totals":{"lines":{"percent":%s}}}]}\n' "$1"; }
report 91.26 > "$tmp/good.json"
printf 'test result: ok. 3 passed; 0 failed\ntest result: ok. 4 passed; 0 failed\n' > "$tmp/good.log"

# `setup BRANCH` makes a new remote and a clone with BRANCH checked out and
# pushed. $sha is its tip.
setup() {
    rm -rf "$tmp/remote.git" "$tmp/clone"
    git init -q --bare "$tmp/remote.git"
    git init -q "$tmp/clone"
    cd "$tmp/clone"
    git remote add origin "$tmp/remote.git"
    git checkout -q -b "$1"
    echo 'fn main() {}' > main.rs
    echo readme > README.md
    advance "$1"
    sha=$(git rev-parse HEAD)
}
# Commits everything in the clone and pushes it to branch $1.
advance() {
    git add -A
    git commit -q -m change
    git push -q origin "HEAD:refs/heads/$1"
}
# `publish BRANCH [JSON [LOG]]` publishes figures for $sha. $rc is the result.
publish() {
    rc=0
    : > "$tmp/output"
    GITHUB_OUTPUT="$tmp/output" BADGES_ATTEMPTS=3 sh "$here/publish-badges.sh" "$1" "$sha" \
        "${2:-$tmp/good.json}" "${3:-$tmp/good.log}" > "$tmp/out" 2>&1 || rc=$?
}
superseded() { grep -qx 'superseded=true' "$tmp/output"; }
not_superseded() { ! superseded; }
published() { git -C "$tmp/remote.git" show "badges:$1"; }
no_badges() { ! git -C "$tmp/remote.git" rev-parse -q --verify refs/heads/badges; }
summary_is() {
    published "$1/summary.json" \
        | jq -e --arg b "$1" --arg c "$(git rev-parse --short "$sha")" \
            '. == {branch: $b, commit: $c, lines_percent: 91.3, tests_passed: 7}'
}

setup main
publish main
check "first publication succeeds" test "$rc" -eq 0
check "first publication is to be verified" not_superseded
check "first publication writes the summary" summary_is main
check "first publication writes the coverage badge" sh -c \
    'git -C "$1" show badges:main/coverage.svg | grep -qF "91.3%"' - "$tmp/remote.git"
check "first publication writes the tests badge" sh -c \
    'git -C "$1" show badges:main/tests.svg | grep -qF "7 passed"' - "$tmp/remote.git"

publish main
check "same figures again change nothing" says "badges unchanged"
check "unchanged badges are to be verified" not_superseded

setup main
echo '// more' >> main.rs
advance main
publish main
check "a newer commit supersedes" says "superseded"
check "a newer commit publishes nothing" no_badges
check "a newer commit skips verification" superseded
check "being superseded is not an error" test "$rc" -eq 0

setup main
git push -q origin :refs/heads/main
publish main
check "a deleted branch supersedes" says "branch gone"
check "a deleted branch skips verification" superseded

for branch in 'demo"branch' 'fix/#123' "it's/50%-\$HOME&co"; do
    setup "$branch"
    publish "$branch"
    check "branch $branch is recorded exactly" summary_is "$branch"
done

# Unusable figures must fail, not be published as 0%.
for percent in null nan '"91"' -1 101; do
    setup main
    report "$percent" > "$tmp/bad.json"
    publish main "$tmp/bad.json"
    check "line percentage $percent fails" test "$rc" -ne 0
    check "line percentage $percent publishes nothing" no_badges
done
setup main
echo '{"data":[' > "$tmp/bad.json"
publish main "$tmp/bad.json"
check "a truncated report fails" test "$rc" -ne 0
check "a truncated report publishes nothing" no_badges
setup main
echo 'no results here' > "$tmp/bad.log"
publish main "$tmp/good.json" "$tmp/bad.log"
check "a log without test results fails" test "$rc" -ne 0
check "a log without test results publishes nothing" no_badges

# A publication that lands between this one's fetch and its push. The hook
# runs on the commit that publish-badges.sh makes in between.
setup main
publish main
report 50 > "$tmp/other.json"
cat > .git/hooks/post-commit <<HOOK
#!/bin/sh
rm -f "$tmp/clone/.git/hooks/post-commit"
unset GIT_DIR GIT_INDEX_FILE GIT_WORK_TREE
git clone -q -b badges "$tmp/remote.git" "$tmp/other"
cd "$tmp/other" && echo other > other && git add other && git commit -q -m other && git push -q origin badges
HOOK
chmod +x .git/hooks/post-commit
publish main "$tmp/other.json"
check "a competing publication is retried" says "attempt 2"
check "a competing publication is kept" published other
rm -rf "$tmp/other"

# The same, but landing while the remote is applying the push.
setup main
publish main
cat > "$tmp/remote.git/hooks/update" <<HOOK
#!/bin/sh
rm -f "$tmp/remote.git/hooks/update"
new=\$(git commit-tree -p "\$1" -m other "\$1^{tree}") && git update-ref "\$1" "\$new"
HOOK
chmod +x "$tmp/remote.git/hooks/update"
publish main "$tmp/other.json"
check "a competing publication during the push is retried" says "attempt 2"

# The same, with the message that newer versions of Git give for it. The hook
# prints it, so this doesn't depend on the version installed here.
setup main
publish main
cat > "$tmp/remote.git/hooks/update" <<HOOK
#!/bin/sh
rm -f "$tmp/remote.git/hooks/update"
echo "incorrect old value provided" >&2
exit 1
HOOK
chmod +x "$tmp/remote.git/hooks/update"
publish main "$tmp/other.json"
check "newer Git's message for that is retried too" says "attempt 2"

# Any other rejection is reported at once, with its reason.
setup main
printf '#!/bin/sh\necho "badges is protected" >&2\nexit 1\n' > "$tmp/remote.git/hooks/pre-receive"
chmod +x "$tmp/remote.git/hooks/pre-receive"
publish main
check "a refused push fails" test "$rc" -ne 0
check "a refused push shows the reason" says "badges is protected"
check "a refused push is not retried" sh -c '! grep -qF "another publication landed" "$1"' - "$tmp/out"

# The render check, with a curl that records each URL and serves a README.
mkdir "$tmp/bin"
cat > "$tmp/bin/curl" <<'CURL'
#!/bin/sh
for url in "$@"; do :; done
printf '%s\n' "$url" >> "$CURL_LOG"
case $url in
    https://api.github.com/*)
        for badge in tests coverage; do
            printf '<img src="https://github.com/o/r/raw/badges/main/%s.svg">\n' "$badge"
        done ;;
    *) printf 'HTTP/2 200\r\ncontent-type: image/svg+xml\r\n\r\n' ;;
esac
CURL
chmod +x "$tmp/bin/curl"
# `verify BRANCH REF PATH`: REF and PATH are the encodings expected in the
# two kinds of URL.
verify() {
    : > "$tmp/urls"
    rc=0
    PATH="$tmp/bin:$PATH" CURL_LOG="$tmp/urls" GH_TOKEN=unused \
        sh "$here/verify-badges-render.sh" o/r "$1" > "$tmp/out" 2>&1 || rc=$?
    printf '%s\n' "https://api.github.com/repos/o/r/readme?ref=$2" \
        "https://raw.githubusercontent.com/o/r/badges/$3/tests.svg" \
        "https://raw.githubusercontent.com/o/r/badges/$3/coverage.svg" > "$tmp/want"
    check "render check passes for $1" test "$rc" -eq 0
    check "render check encodes $1" diff "$tmp/want" "$tmp/urls"
}
verify main main main
verify 'fix/#123' 'fix%2F%23123' 'fix/%23123'
verify 'a&b/50%' 'a%26b%2F50%25' 'a%26b/50%25'

if [ "$failures" -ne 0 ]; then
    echo "$failures checks failed"
    exit 1
fi
echo "all checks passed"
