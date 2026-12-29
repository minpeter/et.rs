#!/usr/bin/env bash
# Assert the extracted Unix release contract, not just the staging directory.
set -euo pipefail
archive="$1"
target="$2"
work_dir="$(mktemp -d)"
trap 'rm -rf -- "$work_dir"' EXIT
tar -xzf "$archive" -C "$work_dir"
root="$work_dir/$(basename "$archive" .tar.gz)"
[[ -f "$root/et" && -x "$root/et" && ! -L "$root/et" ]]
for role in etctl etserver etterminal htm htmd; do
  [[ -L "$root/$role" && "$(readlink "$root/$role")" == et ]]
done
[[ -f "$root/et1" && -x "$root/et1" && ! -L "$root/et1" ]]
cmp scripts/et1 "$root/et1"
cmp scripts/et-completion.bash "$root/completions/et-completion.bash"
cmp scripts/et-completion.zsh "$root/completions/et-completion.zsh"
if [[ "$target" == *linux* ]]; then
  cmp etc/et.cfg "$root/etc/et.cfg"
  cmp systemctl/et.service "$root/systemctl/et.service"
  grep -Fxq 'ExecStart=/usr/bin/etserver --cfgfile=/etc/et.cfg --logtostdout' "$root/systemctl/et.service"
  [[ "$(find "$root" -type f | wc -l | tr -d ' ')" == 6 ]]
else
  [[ "$(find "$root" -type f | wc -l | tr -d ' ')" == 4 ]]
fi
