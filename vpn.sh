#!/usr/bin/env bash
# Prepara l'ambiente Ansible alla prima esecuzione, poi passa il comando a scripts/vpn.py
set -euo pipefail
cd "$(dirname "$0")"

trova_python() {
  for p in python3.13 python3.12 python3.14 python3.11 python3; do
    if command -v "$p" >/dev/null && "$p" -c 'import sys; sys.exit(sys.version_info < (3, 11))' 2>/dev/null; then
      echo "$p"
      return
    fi
  done
  echo "Serve Python 3.11 o superiore (su Mac: brew install python)." >&2
  exit 1
}

stato="$(cat requirements.txt requirements.yml | cksum)"
if [ "$(cat .venv/.stato 2>/dev/null || true)" != "$stato" ]; then
  echo "Preparo l'ambiente (solo la prima volta)..."
  python="$(trova_python)"
  "$python" -m venv --clear .venv
  .venv/bin/pip install --quiet --disable-pip-version-check -r requirements.txt
  .venv/bin/ansible-galaxy collection install -r requirements.yml -p .ansible/collections >/dev/null
  echo "$stato" > .venv/.stato
fi

# Avviso innocuo di una libreria usata da Ansible
export PYTHONWARNINGS="ignore:DSA is deprecated"
exec .venv/bin/python scripts/vpn.py "$@"
