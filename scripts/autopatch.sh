#!/usr/bin/env bash
# Security patch releases without a person in the loop.
#
#   scripts/autopatch.sh patch
#       security.yml runs this on main when its nightly check finds something a
#       release fixes. It fixes it and opens a pull request from the branch
#       autopatch/security, set to merge itself once CI passes:
#         advisories  a RustSec advisory against a crate in Cargo.lock:
#                     `cargo update -p` on just the crates named, to their newest
#                     semver-compatible versions. If an advisory remains, a full
#                     `cargo update`.
#         image       a high or critical CVE with a fix in the published image.
#                     No file changes: the Dockerfile upgrades Debian's packages
#                     on every build, so a new release is the fix.
#       The pull request also raises the patch version (0.5.0 -> 0.5.1), so
#       merging it makes a release. Running it again refreshes the same pull
#       request (rebuilt on main) rather than opening another.
#
#   scripts/autopatch.sh tag
#       patch-release.yml runs this after a push to main that changes
#       Cargo.toml. If the push is that pull request's merge and it raised the
#       version, it tags the commit vX.Y.Z, which starts release.yml.
#
# What it won't fix, it hands to a person with an issue ("Security patch needs a
# person"): an advisory that `cargo update` can't clear, a release that failed,
# or a release that's needed while main is held (below).
#
# A release ships all of main, not only the fix. To keep main from going out
# (it holds work that isn't ready), set Cargo.toml's version to the next
# release's and don't tag it. While main's version is untagged, `patch` still
# lands lockfile fixes on main, but makes no release.
#
# Environment:
#   GITHUB_REPOSITORY  owner/name
#   GH_TOKEN           a GitHub App installation token with contents and pull
#                      requests (and, for patch, issues) write
#   APP_BOT            (tag) the App's bot account, such as blackbook-autopatch[bot]
#   ADVISORIES         (patch) security.yml's advisories result: "failure" to fix
#   IMAGE              (patch) "true" when the image scan found a fixable CVE
#   RUN_URL            (patch) the Security run, linked from the pull request
#   GITHUB_SHA         (tag) the commit pushed to main
#   DRY_RUN=1          (patch) change the working tree and print what it would
#                      open, without writing to GitHub
set -euo pipefail

BRANCH=autopatch/security
ISSUE_TITLE="Security patch needs a person"
export CARGO_TERM_COLOR=never

note() { printf '%s\n' "$*" >&2; }
notice() { printf '::notice::%s\n' "$*"; }
die() { printf '::error::%s\n' "$*" >&2; exit 1; }

# The package version: the first `version = "..."` line, as release.yml reads it.
cargo_version() { sed -n 's/^version = "\(.*\)"$/\1/p' | head -n 1; }

repo() { printf '%s' "${GITHUB_REPOSITORY:?GITHUB_REPOSITORY is not set}"; }

# --- advisories --------------------------------------------------------------

# Runs `cargo deny check advisories`, its diagnostics (JSON lines) to $1.
deny() { cargo deny --locked --format json check advisories >/dev/null 2>"$1"; }

# The errors in a deny() log: one line per crate, name@version.
flagged() {
    jq -rR 'fromjson? | select(.type == "diagnostic" and .fields.severity == "error")
            | .fields.graphs[]?.Krate | "\(.name)@\(.version)"' "$1" | tr -d '\r' | sort -u
}

# The errors in a deny() log, as Markdown list items.
described() {
    jq -rR 'fromjson? | select(.type == "diagnostic" and .fields.severity == "error")
            | "- \(.fields.advisory.id // .fields.code): \(.fields.message) ("
              + ([.fields.graphs[]?.Krate | "\(.name) \(.version)"] | join(", ")) + ")"' "$1" |
        tr -d '\r' | sort -u
}

# Clears the advisories in Cargo.lock if `cargo update` can. Appends what it
# found and did to $NOTES; returns 1 if an advisory remains.
fix_advisories() {
    local log=$WORK/deny.json updates=$WORK/update.log crate
    local -a crates=() args=()
    if deny "$log"; then
        note "advisories: none any more (the nightly failure was something else)"
        return 0
    fi
    mapfile -t crates < <(flagged "$log")
    {
        echo "**Advisories** against crates in \`Cargo.lock\`:"
        echo
        described "$log"
        echo
    } >> "$NOTES"
    if [ ${#crates[@]} -eq 0 ]; then
        echo "cargo-deny failed without naming a crate, so there's nothing to update." >> "$NOTES"
        return 1
    fi
    for crate in "${crates[@]}"; do args+=(-p "$crate"); done
    cargo update "${args[@]}" 2> "$updates" || { cat "$updates" >&2; return 1; }
    local how="\`cargo update ${args[*]}\` (the flagged crates only)"
    if ! deny "$log"; then
        cargo update 2>> "$updates" || { cat "$updates" >&2; return 1; }
        how="\`cargo update\` (all crates: updating only the flagged ones didn't clear every advisory)"
        if ! deny "$log"; then
            {
                echo "\`cargo update\` doesn't clear them: the fix needs a major upgrade, or there's no fixed version yet. Still open:"
                echo
                described "$log"
            } >> "$NOTES"
            git checkout -- Cargo.lock
            return 1
        fi
    fi
    {
        echo "Fixed with $how:"
        echo
        echo '```'
        grep -E '^ *(Updating|Adding|Removing|Downgrading|Upgrading) [A-Za-z0-9_-]+ v' "$updates" | sed 's/^ *//' || true
        echo '```'
        echo
    } >> "$NOTES"
}

# --- GitHub ------------------------------------------------------------------

# Whether tag v$1 exists. Any answer but yes or no stops the script, so that a
# failed lookup isn't taken for "untagged".
tagged() {
    local out
    if out=$(gh api "repos/$(repo)/git/ref/tags/v$1" 2>&1); then
        return 0
    fi
    case $out in
        *"HTTP 404"*) return 1 ;;
        *) die "couldn't look up the tag v$1: $out" ;;
    esac
}

# Where version $1 stands: released (its GitHub release is out), running (its
# release run hasn't finished: still building, or waiting for approval), failed
# (tagged, but its release run ended without a release), or untagged.
release_state() {
    local v=$1 run
    if ! tagged "$v"; then
        echo untagged
        return
    fi
    if [ "$(gh release view "v$v" --repo "$(repo)" --json isDraft --jq .isDraft 2>/dev/null)" = false ]; then
        echo released
        return
    fi
    run=$(gh run list --repo "$(repo)" --workflow release.yml --branch "v$v" --limit 1 \
        --json status --jq '.[0].status // ""')
    case $run in
        completed | "") echo failed ;;
        *) echo running ;;
    esac
}

# Opens the issue $ISSUE_TITLE with the text in file $1, or comments on the
# open one, unless its last word already says the same (ignoring the run link,
# which changes every night).
ask_for_a_person() {
    local body=$1 number last
    if [ -n "${DRY_RUN:-}" ]; then
        note "would open or update the issue \"$ISSUE_TITLE\":"
        cat "$body" >&2
        return
    fi
    number=$(gh issue list --repo "$(repo)" --state open --search "\"$ISSUE_TITLE\" in:title" \
        --json number,title | jq -r --arg t "$ISSUE_TITLE" 'map(select(.title == $t))[0].number // empty')
    if [ -z "$number" ]; then
        gh issue create --repo "$(repo)" --title "$ISSUE_TITLE" --body-file "$body"
        return
    fi
    last=$(gh issue view "$number" --repo "$(repo)" --json body,comments \
        --jq '(.comments | last | .body) // .body')
    if [ "$(grep -v '^Found by' <<< "$last")" != "$(grep -v '^Found by' "$body")" ]; then
        gh issue comment "$number" --repo "$(repo)" --body-file "$body"
    fi
}

# Commits the working tree's changes onto HEAD (main) through the API, so the
# App is the commit's author, points $BRANCH at that commit, and opens or
# updates the pull request with auto-merge on. A pull request that already
# holds these changes on this main isn't touched; if its CI failed, a person is
# asked to look.
open_pull_request() {
    local title=$1 body=$2 base tree commit pr file failed fresh=yes
    local -a files
    base=$(git rev-parse HEAD)
    mapfile -t files < <(git diff --name-only)

    if [ -n "${DRY_RUN:-}" ]; then
        note "would open or update the pull request \"$title\" (${files[*]}):"
        cat "$body" >&2
        return
    fi

    if git fetch -q --depth=2 origin "refs/heads/$BRANCH" 2>/dev/null &&
        [ "$(git rev-parse FETCH_HEAD^)" = "$base" ] && git diff --quiet FETCH_HEAD; then
        fresh=no
    else
        jq -n --arg t "$(git rev-parse 'HEAD^{tree}')" '{base_tree: $t, tree: []}' > "$WORK/tree.json"
        for file in "${files[@]}"; do
            jq --arg p "$file" --rawfile c "$file" \
                '.tree += [{path: $p, mode: "100644", type: "blob", content: $c}]' \
                "$WORK/tree.json" > "$WORK/tree.next" && mv "$WORK/tree.next" "$WORK/tree.json"
        done
        tree=$(gh api "repos/$(repo)/git/trees" --input "$WORK/tree.json" --jq .sha)
        commit=$(jq -n --arg m "$title" --arg t "$tree" --arg p "$base" \
            '{message: $m, tree: $t, parents: [$p]}' |
            gh api "repos/$(repo)/git/commits" --input - --jq .sha)
        if gh api "repos/$(repo)/git/ref/heads/$BRANCH" >/dev/null 2>&1; then
            gh api -X PATCH "repos/$(repo)/git/refs/heads/$BRANCH" -f sha="$commit" -F force=true >/dev/null
        else
            gh api "repos/$(repo)/git/refs" -f ref="refs/heads/$BRANCH" -f sha="$commit" >/dev/null
        fi
    fi

    pr=$(gh pr list --repo "$(repo)" --head "$BRANCH" --state open --json number --jq '.[0].number // empty')
    if [ -z "$pr" ]; then
        pr=$(gh pr create --repo "$(repo)" --base main --head "$BRANCH" --title "$title" --body-file "$body")
        pr=${pr##*/}
    else
        gh pr edit "$pr" --repo "$(repo)" --title "$title" --body-file "$body" >/dev/null
    fi
    gh pr merge "$pr" --repo "$(repo)" --auto --squash
    notice "pull request #$pr: \"$title\", merging itself once CI passes"

    if [ "$fresh" = no ]; then
        failed=$(gh pr checks "$pr" --repo "$(repo)" --required --json bucket \
            --jq 'map(select(.bucket == "fail")) | length' 2>/dev/null || true)
        if [ "${failed:-0}" != 0 ]; then
            printf 'Pull request #%s ("%s") failed CI, so it can'\''t merge itself. Fix it on its branch, or re-run the checks if the failure was a fluke.\n\nFound by %s\n' \
                "$pr" "$title" "${RUN_URL:-the Security workflow}" > "$WORK/issue.md"
            ask_for_a_person "$WORK/issue.md"
        fi
    fi
}

cmd_patch() {
    local current next="" state hold="" lock_fixed=no title
    WORK=$(mktemp -d)
    NOTES=$WORK/notes.md
    trap 'rm -rf "$WORK"' EXIT
    : > "$NOTES"
    local found="Found by ${RUN_URL:-the Security workflow}"

    current=$(cargo_version < Cargo.toml)
    [ -n "$current" ] || die "no version in Cargo.toml"

    # 1. Fix what can be fixed in the working tree.
    if [ "${ADVISORIES:-}" = failure ]; then
        if ! fix_advisories; then
            {
                cat "$NOTES"
                echo
                echo "No pull request was opened: with an advisory left, CI's cargo-deny check would fail it."
                echo
                echo "$found"
            } > "$WORK/issue.md"
            ask_for_a_person "$WORK/issue.md"
            return 0
        fi
        git diff --quiet -- Cargo.lock || lock_fixed=yes
    fi
    if [ "${IMAGE:-}" = true ]; then
        {
            echo "**The published image** has a high or critical CVE in its OS packages that Debian has fixed. The Dockerfile upgrades those packages on every build, so the image the release builds has the fix; CI's image scan on this pull request checks that."
            echo
        } >> "$NOTES"
    fi
    if [ "$lock_fixed" = no ] && [ "${IMAGE:-}" != true ]; then
        note "nothing to fix"
        return 0
    fi

    # 2. Decide whether this makes a release.
    state=$(release_state "$current")
    case $state in
        running)
            notice "v$current is still being released (or waiting for approval); that has to finish first"
            return 0
            ;;
        failed)
            printf '**The release of v%s didn'\''t finish,** so no new patch release was made. Look at its run under %s.\n\n%s\n' \
                "$current" "https://github.com/$(repo)/actions/workflows/release.yml" "$found" > "$WORK/issue.md"
            ask_for_a_person "$WORK/issue.md"
            return 0
            ;;
        untagged)
            hold="main's version, $current, isn't tagged. Either main is held for a release by hand (see scripts/autopatch.sh), or patch-release.yml couldn't tag it."
            ;;
        released)
            if [[ $current =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
                next="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))"
            else
                hold="main's version, $current, is a prerelease, so there's no patch version to move to."
            fi
            ;;
    esac

    # 3. Open the pull request, or hand it to a person.
    if [ -n "$hold" ]; then
        {
            cat "$NOTES"
            echo "**No release:** $hold Release by hand (CONTRIBUTING.md, *Releasing*) to ship the fix."
            echo
            echo "$found"
        } > "$WORK/issue.md"
        ask_for_a_person "$WORK/issue.md"
        [ "$lock_fixed" = yes ] || return 0
        title="Security patch: update Cargo.lock"
        {
            cat "$NOTES"
            echo "**No release:** $hold Merging this changes only \`Cargo.lock\` on main."
        } > "$WORK/pr.md"
    else
        sed -i "0,/^version = \"$current\"\$/s//version = \"$next\"/" Cargo.toml
        [ "$(cargo_version < Cargo.toml)" = "$next" ] || die "couldn't set the version in Cargo.toml"
        cargo update --workspace 2>/dev/null
        title="Security patch v$next"
        {
            cat "$NOTES"
            echo "**Release:** this raises the version from $current to $next. It merges itself once CI passes; patch-release.yml then tags v$next and release.yml releases it."
        } > "$WORK/pr.md"
    fi
    printf '\nOpened by the nightly Security workflow: %s\n' "${RUN_URL:-(run not given)}" >> "$WORK/pr.md"
    open_pull_request "$title" "$WORK/pr.md"
}

cmd_tag() {
    local sha=${GITHUB_SHA:?GITHUB_SHA is not set} version previous pr tag
    : "${APP_BOT:?APP_BOT is not set}"
    version=$(git show "$sha:Cargo.toml" | cargo_version)
    previous=$(git show "$sha^:Cargo.toml" | cargo_version)
    if [ "$version" = "$previous" ]; then
        note "the version is still $version: nothing to tag"
        return 0
    fi
    pr=$(gh api "repos/$(repo)/commits/$sha/pulls" |
        jq -r --arg b "$BRANCH" --arg bot "$APP_BOT" \
            'map(select(.merged_at != null and .head.ref == $b and .user.login == $bot))[0].number // empty')
    if [ -z "$pr" ]; then
        notice "$version didn't come from a security patch pull request; tag it by hand when it's ready (CONTRIBUTING.md, Releasing)"
        return 0
    fi
    if tagged "$version"; then
        notice "v$version is tagged already"
        return 0
    fi
    tag=$(gh api "repos/$(repo)/git/tags" -f tag="v$version" -f message="v$version: security patch (#$pr)" \
        -f object="$sha" -f type=commit --jq .sha)
    gh api "repos/$(repo)/git/refs" -f ref="refs/tags/v$version" -f sha="$tag" >/dev/null
    notice "tagged v$version (#$pr); release.yml releases it"
}

case "${1:-}" in
    patch) cmd_patch ;;
    tag) cmd_tag ;;
    *) die "usage: scripts/autopatch.sh patch|tag" ;;
esac
