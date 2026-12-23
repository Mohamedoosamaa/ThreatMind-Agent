#!/usr/bin/env bash
# Prepares TreatMind on Kali Linux (also Debian and Ubuntu).
#
#   tools/setup_kali.sh --dry-run            show everything, change nothing
#   tools/setup_kali.sh --groups blue_team   only these groups (default: all)
#
# It shows the exact apt command and asks before it runs. It changes no firewall, network, DNS or service
# setting, downloads no script, and installs Python packages only into an environment inside this project.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
groups=() dry_run=no pass=()
while (($#)); do
  case "$1" in
    --dry-run) dry_run=yes ;;
    --groups) shift; while (($#)) && [[ "$1" != --* ]]; do groups+=("$1"); shift; done; continue ;;
    --help|-h) sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) pass+=("$1") ;;   # everything else goes to install_dependencies.py, for example --verify
  esac
  shift
done
((${#groups[@]})) || groups=(all)

if ! command -v apt-get >/dev/null || ! command -v python3 >/dev/null; then
  echo "This script needs apt-get and python3. Nothing was changed." >&2
  exit 2
fi
# shellcheck disable=SC1091
system="$(. /etc/os-release && echo "${PRETTY_NAME:-unknown}")"
echo "System: $system, $(python3 --version)"

listed="$(cd "$root" && python3 tools/install_dependencies.py --missing-programs apt --groups "${groups[@]}")"
packages=()
while IFS= read -r name; do
  [[ -n "$name" ]] || continue
  # Names differ between systems: docker-cli is a package of its own on Kali and part of docker.io on Ubuntu.
  if [[ "$name" == docker-cli ]] && ! apt-cache show "$name" >/dev/null 2>&1; then continue; fi
  packages+=("$name")
done <<<"$listed"
python3 -c 'import ensurepip, venv' 2>/dev/null || packages+=(python3-venv)

if ((${#packages[@]})); then
  command=(apt-get install --no-install-recommends "${packages[@]}")
  ((EUID == 0)) || command=(sudo "${command[@]}")
  echo
  echo "These system packages are missing. This command would install them for the whole machine:"
  echo "  ${command[*]}"
  if [[ "$dry_run" == no ]]; then
    if [[ ! -t 0 ]]; then
      echo "Start this script in a terminal to answer, or run the command yourself. The tools that need these programs stay unavailable." >&2
    else
      read -r -p "Run exactly this command? Type yes or no: " answer
      if [[ "$answer" == yes ]]; then
        "${command[@]}" || echo "apt-get did not succeed. If a package was not found, run 'apt-get update' and start this script again." >&2
      else
        echo "Not run. The tools that need these programs stay unavailable."
      fi
    fi
  fi
else
  echo "No system package is missing for: ${groups[*]}"
fi

echo
cd "$root"
[[ "$dry_run" == no ]] || pass+=(--dry-run)
exec python3 tools/install_dependencies.py --groups "${groups[@]}" ${pass[@]+"${pass[@]}"}
