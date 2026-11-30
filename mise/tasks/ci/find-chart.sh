#!/usr/bin/env bash
#MISE description="Print the published chart version for a build"
#USAGE arg "<chart>" help="OCI chart repository, e.g. europe-north1-docker.pkg.dev/nais-io/nais/feature/texas"
#USAGE arg "<build_version>" help="Build version the chart was packaged with, e.g. 2026-11-27-134244-797f8f5"
set -euo pipefail

chart="$1"
build_version="$2"

# The build workflow versions charts as <Chart.yaml version>-<build version>.
tags="$(crane ls "$chart")"
version="$(grep -E -- "^[0-9]+\.[0-9]+\.[0-9]+-${build_version}$" <<<"$tags" | tail -n 1 || true)"
if [[ -z "$version" ]]; then
	echo "::error ::No chart version found in $chart for build $build_version." >&2
	exit 1
fi
echo "$version"
