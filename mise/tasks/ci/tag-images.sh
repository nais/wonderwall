#!/usr/bin/env bash
#MISE description="Tag the image built for a commit with release versions"
#USAGE arg "<version>" help="Release version, e.g. 1.2.3"
#USAGE arg "<commit>" help="Commit whose build image is released"
#USAGE arg "<image>" var=#true help="Image repositories to tag; the first is used to find the build"
set -euo pipefail

fail() {
	echo "::error ::$1" >&2
	exit 1
}

version="$1"
commit="$2"
shift 2
images=("$@")

# The build workflow tags images as <timestamp>-<short commit>.
tags="$(crane ls "${images[0]}")"
build_tag="$(grep -E -- "-${commit::7}$" <<<"$tags" | sort | tail -n 1 || true)"
if [[ -z "$build_tag" ]]; then
	fail "No image found for $commit; wait for the build workflow to publish it."
fi

# Allow reruns of a partially completed release, but never move an existing version tag.
for image in "${images[@]}"; do
	build_digest="$(crane digest "$image:$build_tag")"
	if existing_digest="$(crane digest "$image:$version" 2>/dev/null)" && [[ "$existing_digest" != "$build_digest" ]]; then
		fail "$image:$version already exists with a different digest ($existing_digest)."
	fi
done

major="${version%%.*}"
minor="${version%.*}"
for image in "${images[@]}"; do
	for tag in "$version" "$minor" "$major"; do
		crane tag "$image:$build_tag" "$tag"
	done
	echo "Tagged $image:$build_tag as $version, $minor and $major."
done

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
	echo "build_version=$build_tag" >>"$GITHUB_OUTPUT"
fi
