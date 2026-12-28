#!/usr/bin/env bash
# Arch Linux setup. First: sudo pacman -S --needed git python
set -euo pipefail
cd "$(dirname "$0")"
[ -d Zircolite ] || git clone https://github.com/wagga40/Zircolite.git
git -C Zircolite checkout -q 3e05cb93ef5bcec86781db4b40f6fbebe24cbcd5
[ -d sigma ] || git clone https://github.com/SigmaHQ/sigma.git
git -C sigma checkout -q 7e5653f48a85fd2e12f79f2ead7451776e49dce0
python -m venv .venv
.venv/bin/pip install -q ./Zircolite
echo "Done. See README.md"
