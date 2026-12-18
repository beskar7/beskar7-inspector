#!/usr/bin/env bash
# Decides whether this release run may publish and which floating aliases it may move.
# Writes key=value lines to $GITHUB_OUTPUT (stdout when unset); exits non-zero when a tag push must not publish.
set -euo pipefail

readonly NUM='(0|[1-9][0-9]*)'
readonly STABLE_RE="^v${NUM}\.${NUM}\.${NUM}$"
readonly PRERELEASE_RE="^v${NUM}\.${NUM}\.${NUM}-(rc|alpha|beta)\.${NUM}$"
readonly MAIN_BRANCH="main"
readonly RELEASE_BRANCH_PREFIX="release-"
readonly CI_CHECK_NAME="${CI_CHECK_NAME:-CI Success}"
readonly CI_APP_ID="${CI_APP_ID:-15368}"
readonly CI_WORKFLOW_PATH="${CI_WORKFLOW_PATH:-.github/workflows/ci.yml}"
readonly DEV_VERSION_PREFIX="0.0.0-dev."

# Test seams: each GATE_* file replaces one git or GitHub API read.
list_tags() {
  if [[ -n "${GATE_TAGS_FILE:-}" ]]; then cat "$GATE_TAGS_FILE"; return; fi
  git tag -l 'v*'
}

list_branches_containing_sha() {
  if [[ -n "${GATE_BRANCHES_FILE:-}" ]]; then cat "$GATE_BRANCHES_FILE"; return; fi
  git for-each-ref --contains "$GITHUB_SHA" --format='%(refname:lstrip=3)' refs/remotes/origin
}

check_runs_json() {
  if [[ -n "${GATE_CHECK_RUNS_FILE:-}" ]]; then cat "$GATE_CHECK_RUNS_FILE"; return; fi
  gh api -X GET "repos/${GITHUB_REPOSITORY}/commits/${GITHUB_SHA}/check-runs" \
    -f check_name="$CI_CHECK_NAME" -f app_id="$CI_APP_ID" -f filter=latest
}

workflow_runs_json() {
  if [[ -n "${GATE_WORKFLOW_RUNS_FILE:-}" ]]; then cat "$GATE_WORKFLOW_RUNS_FILE"; return; fi
  gh api -X GET "repos/${GITHUB_REPOSITORY}/actions/runs" -f head_sha="$GITHUB_SHA" -f event=push -f per_page=100
}

release_exists() {
  if [[ -n "${GATE_RELEASE_EXISTS:-}" ]]; then [[ "$GATE_RELEASE_EXISTS" == "true" ]]; return; fi
  [[ "$(gh release view "$GITHUB_REF_NAME" -R "$GITHUB_REPOSITORY" --json isDraft -q '.isDraft' 2>/dev/null)" == "false" ]]
}

out() { printf '%s=%s\n' "$1" "$2" >> "${GITHUB_OUTPUT:-/dev/stdout}"; }

fail() {
  echo "::error::release gate: $*" >&2
  exit 1
}

# Sortable key for a vX.Y.Z tag.
version_key() {
  [[ "$1" =~ ^v([0-9]+)\.([0-9]+)\.([0-9]+) ]] || return 1
  printf '%09d%09d%09d' "${BASH_REMATCH[1]}" "${BASH_REMATCH[2]}" "${BASH_REMATCH[3]}"
}

# True when no stable tag that starts with $1 is newer than the version being released.
is_newest_stable_in() {
  local scope="$1" own tag
  own="$(version_key "$GITHUB_REF_NAME")"
  while read -r tag; do
    [[ "$tag" =~ $STABLE_RE ]] || continue
    [[ "$tag" == "$scope"* ]] || continue
    [[ "$(version_key "$tag")" > "$own" ]] && return 1
  done < <(list_tags)
  return 0
}

on_allowed_branch() {
  local line="$1" branch
  while read -r branch; do
    [[ "$branch" == "$MAIN_BRANCH" || "$branch" == "$line" ]] && return 0
  done < <(list_branches_containing_sha)
  return 1
}

# The named check run must be a successful GitHub Actions run of the CI workflow on a push to main or the line branch.
ci_passed() {
  local line="$1" suites
  suites="$(workflow_runs_json | jq -c --arg repo "$GITHUB_REPOSITORY" --arg path "$CI_WORKFLOW_PATH" \
    --arg main "$MAIN_BRANCH" --arg line "$line" \
    '[.workflow_runs[]
      | select(.event == "push" and .path == $path and .conclusion == "success")
      | select(.head_repository.full_name == $repo)
      | select(.head_branch == $main or .head_branch == $line)
      | .check_suite_id]')"
  check_runs_json | jq -e --arg name "$CI_CHECK_NAME" --argjson app "$CI_APP_ID" --argjson suites "$suites" \
    'any(.check_runs[]; .name == $name and .app.id == $app and .status == "completed"
      and .conclusion == "success" and (.check_suite.id as $s | any($suites[]; . == $s)))' > /dev/null
}

emit_no_publish() {
  out version "$1"
  out prerelease "$2"
  out publish false
  out publish_latest false
  out publish_major_alias false
  out publish_minor_alias false
  out make_latest false
}

main() {
  : "${EXPECTED_REPOSITORY:?}" "${GITHUB_REPOSITORY:?}" "${GITHUB_EVENT_NAME:?}" "${GITHUB_REF_TYPE:?}"
  : "${GITHUB_REF_NAME:?}" "${GITHUB_SHA:?}"

  if [[ "$GITHUB_EVENT_NAME" == "workflow_dispatch" ]]; then
    [[ "${DRY_RUN:-true}" == "true" ]] || fail "a manual run only builds and verifies; push a release tag to publish"
    emit_no_publish "${DEV_VERSION_PREFIX}${GITHUB_SHA:0:7}" false
    return 0
  fi
  [[ "$GITHUB_EVENT_NAME" == "push" && "$GITHUB_REF_TYPE" == "tag" ]] || fail "publishes only on a tag push"
  [[ "$GITHUB_REPOSITORY" == "$EXPECTED_REPOSITORY" ]] || fail "repository is $GITHUB_REPOSITORY, not $EXPECTED_REPOSITORY"

  local tag="$GITHUB_REF_NAME" prerelease
  if [[ "$tag" =~ $STABLE_RE ]]; then
    prerelease=false
  elif [[ "$tag" =~ $PRERELEASE_RE ]]; then
    prerelease=true
  else
    fail "$tag is not vX.Y.Z or vX.Y.Z-(rc|alpha|beta).N"
  fi
  local major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}"
  local line="${RELEASE_BRANCH_PREFIX}${major}.${minor}"

  on_allowed_branch "$line" || fail "$GITHUB_SHA is on neither $MAIN_BRANCH nor $line"
  ci_passed "$line" || fail "no successful '$CI_CHECK_NAME' from the CI push run on $GITHUB_SHA"
  if [[ "${GATE_REFUSE_PUBLISHED:-true}" == "true" ]] && release_exists; then
    fail "release $tag is already published; cut a new patch instead of re-running it"
  fi

  local latest=false major_alias=false minor_alias=false
  if [[ "$prerelease" == "false" ]]; then
    is_newest_stable_in "v" && latest=true
    is_newest_stable_in "v${major}." && major_alias=true
    is_newest_stable_in "v${major}.${minor}." && minor_alias=true
  fi
  out version "$tag"
  out prerelease "$prerelease"
  out publish true
  out publish_latest "$latest"
  out publish_major_alias "$major_alias"
  out publish_minor_alias "$minor_alias"
  out make_latest "$latest"
}

main "$@"
