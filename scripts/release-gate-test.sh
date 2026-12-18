#!/usr/bin/env bash
# Runs release-gate.sh against a fixture matrix with no network and no git.
set -euo pipefail

readonly GATE="${GATE:-$(cd "$(dirname "$0")" && pwd)/release-gate.sh}"
readonly REPO="beskar7/beskar7"
readonly SHA="e1b37f40ce86c5716a9f7561693c55e19262b4dd"
readonly APP_ACTIONS=15368
readonly CI_SUITE=134473889546

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
failures=0

printf '%s\n' v0.14.0 v0.14.0-rc.3 v0.15.0 v0.15.1 v0.16.0-rc.1 v0.16.0 latest v0.1.0-dev contract/v5 > "$work/tags"
printf '%s\n' v0.14.0 v0.15.0 v0.15.1 v0.15.2 v0.16.0 > "$work/tags-with-patch"
printf '%s\n' HEAD main > "$work/on-main"
printf '%s\n' release-0.15 > "$work/on-release-0.15"
printf '%s\n' HEAD main release-0.15 > "$work/on-both"
printf '%s\n' feat/x > "$work/on-feature"

check_run() { # name conclusion app suite
  printf '{"total_count":1,"check_runs":[{"name":"%s","status":"completed","conclusion":"%s","app":{"id":%s},"check_suite":{"id":%s}}]}' "$@"
}
workflow_run() { # event path branch conclusion repo
  printf '{"workflow_runs":[{"event":"%s","path":"%s","head_branch":"%s","conclusion":"%s","check_suite_id":%s,"head_repository":{"full_name":"%s"}}]}' \
    "$1" "$2" "$3" "$4" "$CI_SUITE" "$5"
}
check_run "CI Success" success "$APP_ACTIONS" "$CI_SUITE" > "$work/ci-ok"
check_run "CI Success" failure "$APP_ACTIONS" "$CI_SUITE" > "$work/ci-failed"
check_run "CI Success" success 99999 "$CI_SUITE" > "$work/ci-other-app"
echo '{"total_count":0,"check_runs":[]}' > "$work/ci-none"
workflow_run push .github/workflows/ci.yml main success "$REPO" > "$work/runs-main"
workflow_run push .github/workflows/ci.yml release-0.15 success "$REPO" > "$work/runs-release-0.15"
workflow_run pull_request .github/workflows/ci.yml main success "$REPO" > "$work/runs-pr"
workflow_run push .github/workflows/ci.yml main success someone/beskar7 > "$work/runs-fork"
workflow_run push .github/workflows/ci.yml develop success "$REPO" > "$work/runs-develop"
workflow_run push .github/workflows/evil.yml main success "$REPO" > "$work/runs-other-workflow"

# case NAME EXPECTED_EXIT EXPECTED_OUTPUTS -- ENV...
case_() {
  local name="$1" want_rc="$2" want="$3"
  shift 4
  local outfile="$work/out" rc=0
  : > "$outfile"
  env -i PATH="$PATH" GITHUB_OUTPUT="$outfile" EXPECTED_REPOSITORY="$REPO" GITHUB_REPOSITORY="$REPO" \
    GITHUB_EVENT_NAME=push GITHUB_REF_TYPE=tag GITHUB_SHA="$SHA" GATE_TAGS_FILE="$work/tags" \
    GATE_BRANCHES_FILE="$work/on-main" GATE_CHECK_RUNS_FILE="$work/ci-ok" GATE_WORKFLOW_RUNS_FILE="$work/runs-main" \
    GATE_RELEASE_EXISTS=false "$@" bash "$GATE" > /dev/null 2> "$work/err" || rc=$?
  local got
  got="$(sort "$outfile" | tr '\n' ' ')"
  if [[ "$rc" != "$want_rc" ]]; then
    echo "FAIL $name: exit $rc, want $want_rc ($(tr '\n' ' ' < "$work/err"))"
    failures=$((failures + 1))
    return
  fi
  local kv
  for kv in $want; do
    if [[ " $got" != *" $kv "* ]]; then
      echo "FAIL $name: missing $kv in: $got"
      failures=$((failures + 1))
      return
    fi
  done
  echo "ok   $name"
}

ALL="publish=true publish_latest=true publish_major_alias=true publish_minor_alias=true make_latest=true prerelease=false"
NONE_PRE="publish=true publish_latest=false publish_major_alias=false publish_minor_alias=false make_latest=false prerelease=true"

case_ "stable newest on main" 0 "$ALL version=v0.16.1" -- GITHUB_REF_NAME=v0.16.1
case_ "stable rerun of the newest (not yet published)" 0 "$ALL" -- GITHUB_REF_NAME=v0.16.0
case_ "rc on main" 0 "$NONE_PRE version=v0.17.0-rc.1" -- GITHUB_REF_NAME=v0.17.0-rc.1
case_ "alpha on main" 0 "$NONE_PRE" -- GITHUB_REF_NAME=v0.17.0-alpha.2
case_ "beta on main" 0 "$NONE_PRE" -- GITHUB_REF_NAME=v0.17.0-beta.0
for bad in v0.17.0-rc1 v0.17 v0.17.0+build.1 v01.2.3 v0.17.0-RC.1 v0.17.0-dev.1 vfoo 0.17.0 v0.17.0-rc.01; do
  case_ "invalid tag $bad" 1 "" -- GITHUB_REF_NAME="$bad"
done
case_ "manual dispatch on a branch, dry run" 0 "publish=false publish_latest=false make_latest=false version=0.0.0-dev.e1b37f4" -- \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_TYPE=branch GITHUB_REF_NAME=main
case_ "manual dispatch on a branch, not a dry run" 1 "" -- \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_TYPE=branch GITHUB_REF_NAME=main DRY_RUN=false
case_ "manual dispatch on an old tag, dry run" 0 "publish=false publish_latest=false" -- \
  GITHUB_EVENT_NAME=workflow_dispatch GITHUB_REF_TYPE=tag GITHUB_REF_NAME=v0.8.0
case_ "push to a branch" 1 "" -- GITHUB_REF_TYPE=branch GITHUB_REF_NAME=main
case_ "maintenance patch on release-0.15" 0 \
  "publish=true publish_latest=false publish_major_alias=false publish_minor_alias=true make_latest=false" -- \
  GITHUB_REF_NAME=v0.15.2 GATE_BRANCHES_FILE="$work/on-release-0.15" GATE_WORKFLOW_RUNS_FILE="$work/runs-release-0.15"
case_ "older rerun, release already published" 1 "" -- GITHUB_REF_NAME=v0.15.1 GATE_RELEASE_EXISTS=true \
  GATE_BRANCHES_FILE="$work/on-release-0.15" GATE_WORKFLOW_RUNS_FILE="$work/runs-release-0.15"
case_ "older rerun after a newer patch, not yet published" 0 \
  "publish=true publish_latest=false publish_major_alias=false publish_minor_alias=false" -- \
  GITHUB_REF_NAME=v0.15.1 GATE_TAGS_FILE="$work/tags-with-patch" \
  GATE_BRANCHES_FILE="$work/on-release-0.15" GATE_WORKFLOW_RUNS_FILE="$work/runs-release-0.15"
case_ "commit on main and its release branch" 0 "$ALL" -- GITHUB_REF_NAME=v0.16.0 GATE_BRANCHES_FILE="$work/on-both"
case_ "commit on no allowed branch" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_BRANCHES_FILE="$work/on-feature"
case_ "tag on another line's release branch" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_BRANCHES_FILE="$work/on-release-0.15"
case_ "CI missing" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_CHECK_RUNS_FILE="$work/ci-none"
case_ "CI failed" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_CHECK_RUNS_FILE="$work/ci-failed"
case_ "CI Success from another app" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_CHECK_RUNS_FILE="$work/ci-other-app"
case_ "CI Success from a pull_request run only" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_WORKFLOW_RUNS_FILE="$work/runs-pr"
case_ "CI Success from a push to develop" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_WORKFLOW_RUNS_FILE="$work/runs-develop"
case_ "CI Success from another workflow file" 1 "" -- GITHUB_REF_NAME=v0.16.1 \
  GATE_WORKFLOW_RUNS_FILE="$work/runs-other-workflow"
case_ "fork repository with its own green CI" 1 "" -- GITHUB_REF_NAME=v0.16.1 GITHUB_REPOSITORY=someone/beskar7 \
  GATE_WORKFLOW_RUNS_FILE="$work/runs-fork"
case_ "CI Success from a fork's push run" 1 "" -- GITHUB_REF_NAME=v0.16.1 GATE_WORKFLOW_RUNS_FILE="$work/runs-fork"

if [[ "$failures" -ne 0 ]]; then
  echo "$failures case(s) failed"
  exit 1
fi
echo "all cases passed"
