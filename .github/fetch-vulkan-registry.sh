#!/bin/bash

set -euo pipefail

source_dir="$1"
cache="${XDG_CACHE_HOME:-$HOME/.cache}/wine"
version="$(sed -n 's/^VK_XML_VERSION = "\([0-9.]*\)"$/\1/p' "$source_dir/dlls/winevulkan/make_vulkan")"
test -n "$version"
mkdir -p "$cache"

# make_vulkan only tries each download once, but it uses the cached files when they exist.
for registry in vk video; do
  target="$cache/$registry-$version.xml"
  test ! -s "$target" || continue
  curl --fail --location --retry 8 --retry-all-errors --output "$target.part" \
    "https://raw.githubusercontent.com/KhronosGroup/Vulkan-Docs/v$version/xml/$registry.xml"
  python3 -c 'import sys, xml.etree.ElementTree as tree; assert tree.parse(sys.argv[1]).getroot().tag == "registry"' "$target.part"
  mv "$target.part" "$target"
done
