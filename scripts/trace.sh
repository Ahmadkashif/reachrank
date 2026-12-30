#!/bin/sh
# Run each project's own tests with the tracer on. No network: a dead proxy is set, and HOME is a scratch folder.
# Recordings go to data/traces<round>/<project>/. A project that has one is skipped.
set -u
ROOT=$PWD
ROUND=$(python3 -c 'import json;print(json.load(open("scripts/projects.json"))["round"])')
python3 scripts/projects.py trace "$@" |
while read -r name app tests; do
  d="$ROOT/data/projects/$name"
  t="$ROOT/data/traces$ROUND/$name"
  [ -d "$t" ] && continue
  mkdir -p "$ROOT/data/home/$name" "$t"
  site=$(echo "$d"/env/lib/python*/site-packages)
  if [ "$tests" = unittest ]; then set -- -c 'import trace_plugin, unittest; unittest.main(module=None, argv=["unittest", "discover", "-p", "*tests.py", "mkdocs"])'
  else set -- -m pytest -o addopts= -o 'python_files=test_*.py *_test.py' -p trace_plugin -q -p no:cacheprovider "$tests"
    case $name in datasette|jupyter_server) set -- "$@" --timeout=20 --timeout-method=signal;; esac; fi
  ( cd "$d/src" && SHELL=/bin/sh HOME="$ROOT/data/home/$name" PATH="$d/env/bin:$PATH" PYTHONPATH="$ROOT/scripts:$d/src:$d/src/src" PYTHONDONTWRITEBYTECODE=1 \
    http_proxy=http://127.0.0.1:9 https_proxy=http://127.0.0.1:9 no_proxy=127.0.0.1,localhost \
    REACH_APP="$d/src/$app" REACH_SITE="$site" REACH_OUT="$t/run" \
    timeout 420 "$d/env/bin/python" "$@" < /dev/null > "$t/tests.log" 2>&1 )
  echo "$name: $(tail -1 "$t/tests.log" | cut -c1-150)"
done
