#!/usr/bin/env bash
set -euo pipefail
if [[ ! -x .venv/bin/python ]]; then echo "Create .venv first: python3 -m venv .venv" >&2; exit 2; fi
.venv/bin/python -m pip check
.venv/bin/python -m pytest -q
.venv/bin/python -m compileall -q sentinel tests
echo "Parrot/Linux local E2E checks passed."
