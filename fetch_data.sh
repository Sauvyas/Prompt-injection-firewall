#!/usr/bin/env bash
# Downloads the public benchmarks into ./external. Nothing here is redistributed
# by this repo; each project keeps its own licence.
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p external
for repo in uiuc-kang-lab/InjecAgent leolee99/PIGuard microsoft/BIPIA; do
  dir="external/${repo##*/}"
  [ -e "$dir" ] || git clone --depth 1 "https://github.com/$repo" "$dir"
done
