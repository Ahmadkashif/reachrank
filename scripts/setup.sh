#!/bin/sh
# Fetch each project at its tag, and install it with the packages that existed on the chosen date.
# Everything goes into data/, which git ignores.
set -u
export UV_PYTHON_INSTALL_DIR="$PWD/data/python"
DATE=$(python3 -c 'import json;print(json.load(open("scripts/projects.json"))["date"])')
uv python install -q 3.10
python3 scripts/projects.py install |
while read -r name repo ref extra; do
  d="data/projects/$name"
  [ -f "$d/installed" ] && [ "$(cat "$d/installed")" = "$ref $extra" ] && continue
  if [ ! -d "$d/src" ]; then
    mkdir -p "$d/src"
    curl -sL -A reachrank-research/0.1 "https://codeload.github.com/$repo/tar.gz/refs/tags/$ref" | tar -xz --strip-components 1 -C "$d/src"
  fi
  [ -d "$d/env" ] || uv venv -q --python 3.10 --managed-python "$d/env"
  if SETUPTOOLS_SCM_PRETEND_VERSION="${ref#v}" uv pip install -q --exclude-newer "$DATE" --python "$d/env/bin/python" "$d/src" "pytest<7" $extra 2> "$d/log"; then
    echo "$ref $extra" > "$d/installed"; echo "$name: installed"
  else echo "$name: failed"; tail -5 "$d/log"; fi
done
