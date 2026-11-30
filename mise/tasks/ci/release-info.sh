#!/usr/bin/env bash
#MISE description="Resolve the next release version and changelog"
#USAGE arg "[version]" help="Override the computed version, e.g. 1.2.3"
set -euo pipefail

# Only show git-cliff errors; its info and warnings about old non-conventional commits are noise here.
export RUST_LOG="${RUST_LOG:-error}"

output() {
	local key="$1" value="$2"
	if [[ -z "${GITHUB_OUTPUT:-}" ]]; then
		printf '%s:\n%s\n\n' "$key" "$value"
		return
	fi
	{
		echo "$key<<EOF"
		echo "$value"
		echo "EOF"
	} >>"$GITHUB_OUTPUT"
}

fail() {
	echo "::error ::$1" >&2
	exit 1
}

# Fork pull requests get a read-only token, so they get a job summary instead of a comment.
publish_preview() {
	local version="$1" changelog="$2" body
	if [[ -n "$changelog" ]]; then
		body="$(
			cat <<-EOF
				# :pencil: Changelog preview
				The next release (v$version) would include the following if this pull request is merged.
				Only commits that follow [Conventional Commits](https://www.conventionalcommits.org/) are included.

				$changelog
			EOF
		)"
	else
		body="$(
			cat <<-EOF
				# :information_source: No changelog entries
				No commits in this pull request appear in the changelog, so it does not change the next release.
				Only commits that follow [Conventional Commits](https://www.conventionalcommits.org/) are included.
			EOF
		)"
	fi

	if [[ "${IS_FORK:-false}" == "true" ]]; then
		echo "$body" >>"$GITHUB_STEP_SUMMARY"
	else
		gh pr comment "${GITHUB_REF_NAME%%/merge}" \
			--repo "$GITHUB_REPOSITORY" \
			--edit-last --create-if-none \
			--body "$body"
	fi
}

version="${1:-}"
version="${version#v}"
computed=false
if [[ -z "$version" ]]; then
	version="$(git-cliff --bumped-version)"
	version="${version#v}"
	computed=true
fi
if ! [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
	fail "Invalid version '$version'; expected MAJOR.MINOR.PATCH."
fi

# git-cliff returns the latest tag when no commits since then appear in the changelog.
if git rev-parse -q --verify "refs/tags/v$version" >/dev/null; then
	if [[ "$computed" == "true" && "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
		publish_preview "$version" ""
		exit 0
	elif [[ "$computed" == "true" && -z "${GITHUB_ACTIONS:-}" ]]; then
		echo "No changes to release since v$version."
		exit 0
	elif [[ "$computed" == "true" ]]; then
		fail "No changes to release since v$version."
	fi
	fail "Tag v$version already exists."
fi

if git describe --tags --abbrev=0 --match 'v[0-9]*.[0-9]*.[0-9]*' >/dev/null 2>&1; then
	changelog="$(git-cliff --unreleased --tag "v$version" --strip all)"
else
	changelog="Initial release."
fi

output "version" "$version"
output "changelog" "$changelog"

if [[ "${GITHUB_EVENT_NAME:-}" == "pull_request" ]]; then
	publish_preview "$version" "$changelog"
fi
