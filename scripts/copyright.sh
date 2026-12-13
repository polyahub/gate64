#!/usr/bin/env bash
# Copyright 2026 polyahub
# SPDX-License-Identifier: Apache-2.0
#
# Keeps gate64's copyright notices consistent. The NOTICE file is the single
# source of truth: its second line, "Copyright <year> <holder>", is what
# every source file header, internal/version/version.go (shown by
# `gate64 version` and in the admin UI) and the documentation carry.
#
#   scripts/copyright.sh check                 verify all notices (CI runs this)
#   scripts/copyright.sh fix                   add missing headers, sync version.go
#   scripts/copyright.sh set HOLDER [YEAR]     change the holder (and year) everywhere
#
# Example: scripts/copyright.sh set "某某科技有限公司"
set -euo pipefail
cd "$(dirname "$0")/.."

SPDX="SPDX-License-Identifier: Apache-2.0"
# LICENSE stays the unmodified Apache-2.0 text the repository was created
# with: the copyright notice goes into NOTICE and the file headers, not
# into LICENSE (see docs/COPYRIGHT.md).
LICENSE_SHA256=c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4

die() {
	echo "copyright.sh: $*" >&2
	exit 1
}

notice_line() { sed -n 2p NOTICE; }

sha256() {
	if command -v sha256sum >/dev/null; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

# Files that need a header: tracked and new (not ignored) files.
sources() {
	git ls-files --cached --others --exclude-standard -- \
		'*.go' '*.js' '*.css' '*.html' '*.sh' '*.py' '*.service' '*.conf.example' '*.yml' '*.yaml' 'Makefile' |
		sort -u | while IFS= read -r f; do [ -f "$f" ] && printf '%s\n' "$f"; done
}

has_header() {
	local top
	top=$(head -n 12 "$1")
	[[ $top == *"$2"* && $top == *"$SPDX"* ]]
}

# replace_text FILE OLD NEW: replace the literal text OLD by NEW.
replace_text() {
	OLD=$2 NEW=$3 awk '
		BEGIN { old = ENVIRON["OLD"]; new = ENVIRON["NEW"] }
		{
			line = $0; out = ""
			while ((i = index(line, old)) > 0) {
				out = out substr(line, 1, i - 1) new
				line = substr(line, i + length(old))
			}
			print out line
		}' "$1" >"$1.tmp"
	cat "$1.tmp" >"$1" # keeps the file mode
	rm -f "$1.tmp"
}

# add_header FILE LINE: insert a header in the comment style of the file.
add_header() {
	local f=$1 line=$2 header after=0
	case "$f" in
	*.go | *.js) header="// $line"$'\n'"// $SPDX"$'\n' ;;
	*.css) header="/*"$'\n'" * $line"$'\n'" * $SPDX"$'\n'" */"$'\n' ;;
	*.html)
		header="<!--"$'\n'"  $line"$'\n'"  $SPDX"$'\n'"-->"
		head -n 1 "$f" | grep -qi '^<!doctype' && after=1
		;;
	*)
		header="# $line"$'\n'"# $SPDX"$'\n'
		head -n 1 "$f" | grep -q '^#!' && after=1
		;;
	esac
	HEADER=$header AFTER=$after awk '
		BEGIN { h = ENVIRON["HEADER"]; after = ENVIRON["AFTER"] + 0 }
		NR == 1 && !after { print h }
		{ print }
		NR == 1 && after { print h }' "$f" >"$f.tmp"
	cat "$f.tmp" >"$f"
	rm -f "$f.tmp"
	echo "added header: $f"
}

sync_version() {
	local line=$1 cur
	cur=$(sed -n 's/^const Copyright = "\(.*\)"$/\1/p' internal/version/version.go)
	[ -n "$cur" ] || die "internal/version/version.go: no Copyright constant"
	if [ "$cur" != "$line" ]; then
		replace_text internal/version/version.go "const Copyright = \"$cur\"" "const Copyright = \"$line\""
		echo "updated internal/version/version.go"
	fi
}

check() {
	local line bad=0 f
	line=$(notice_line)
	if [ "$(sed -n 1p NOTICE)" != gate64 ] || ! [[ $line =~ ^Copyright\ [0-9]{4}(-[0-9]{4})?\ [^\"\\]+$ ]]; then
		echo "NOTICE: must be the line 'gate64' followed by 'Copyright <year> <holder>'"
		bad=1
	fi
	if [ "$(sha256 LICENSE)" != "$LICENSE_SHA256" ]; then
		echo "LICENSE: modified; keep the Apache-2.0 text unchanged (the copyright notice belongs in NOTICE)"
		bad=1
	fi
	if ! grep -qF "const Copyright = \"$line\"" internal/version/version.go; then
		echo "internal/version/version.go: Copyright must be \"$line\" (run scripts/copyright.sh fix)"
		bad=1
	fi
	while IFS= read -r f; do
		if ! has_header "$f" "$line"; then
			echo "$f: missing header \"$line\" / \"$SPDX\" (run scripts/copyright.sh fix)"
			bad=1
		fi
	done < <(sources)
	if [ "$bad" = 0 ]; then
		echo "copyright notices OK: $line, Apache-2.0"
	fi
	return "$bad"
}

fix() {
	local line f
	line=$(notice_line)
	sync_version "$line"
	while IFS= read -r f; do
		has_header "$f" "$line" || add_header "$f" "$line"
	done < <(sources)
}

set_holder() {
	local holder=$1 old year new f
	old=$(notice_line)
	year=${2:-$(sed -n 's/^Copyright \([0-9-]*\) .*/\1/p' NOTICE)}
	[[ $year =~ ^[0-9]{4}(-[0-9]{4})?$ ]] || die "invalid year: $year"
	[[ -n $holder && $holder != *[$'\n\r\t"\\']* ]] || die "invalid holder: use one line without quotes or backslashes"
	new="Copyright $year $holder"
	[ "$new" != "$old" ] || {
		echo "already: $new"
		return 0
	}
	# Every file that carries the current notice, except LICENSE.
	while IFS= read -r f; do
		[ "$f" = LICENSE ] || [ ! -f "$f" ] && continue
		replace_text "$f" "$old" "$new"
		echo "updated: $f"
	done < <(git grep --untracked -I -lF -e "$old" -- . | sort -u) # -I: never binaries
	echo "$old -> $new"
	check
}

main() {
	case "${1:-}" in
	check) check ;;
	fix) fix ;;
	set)
		[ $# -ge 2 ] || die "usage: scripts/copyright.sh set HOLDER [YEAR]"
		set_holder "$2" "${3:-}"
		;;
	*)
		sed -n '2,15s/^# \{0,1\}//p' "$0"
		return 2
		;;
	esac
}

# `set` rewrites this file too (its header carries the notice), so bash must
# not read past this line once main has started: keep both on one line.
main "$@"; exit $?
