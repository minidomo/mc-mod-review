#!/usr/bin/env bash
# mcscan: static-analysis helpers for untrusted Minecraft mod jars.
# Runs inside the mcscan container. Never runs code from the jar under review.
#
#   /in    the agent's working directory, read-only (the jars to review live here)
#   /work  writable scratch area (.mcscan on the host); one folder per jar
#
# Commands:
#   list                     jars available in /in
#   extract   <jar>          hash, safety-check and unpack a jar (and nested jars)
#   inventory <name>         metadata, manifest, mixins, binaries, anomalies
#   decompile <name>         Vineflower-decompile every jar into <name>/src
#   scan      <name> [cat]   grep the source and resources for risky patterns
#   javap     <name> <class> bytecode listing for one class (use ~ for $)
#   strings   <name> <path>  printable strings from one extracted file (use ~ for $)
set -uo pipefail

IN=/in
WORK=/work
VF=/opt/mcscan/vineflower.jar
PATTERNS=/opt/mcscan/patterns.tsv
MAX_UNCOMPRESSED=$((1024 * 1024 * 1024))   # 1 GiB, per jar
MAX_ENTRIES=60000
MAX_NEST_DEPTH=3
HITS_PER_PATTERN=${HITS_PER_PATTERN:-25}

die() { echo "error: $*" >&2; exit 2; }

check_name() {
  [[ "$1" =~ ^[A-Za-z0-9][A-Za-z0-9._+-]*$ ]] || die "invalid name '$1': use letters, digits, '.', '_', '+', '-'"
}

# A path inside a work folder. '~' stands in for '$' so inner-class names
# survive the host shell. Rejects absolute paths and '..'.
check_rel() {
  local p=${1//\~/\$}
  [[ "$p" =~ ^[A-Za-z0-9_\$./+-]+$ ]] || die "invalid path '$1'"
  [[ "$p" != /* && "/$p/" != */../* ]] || die "path '$1' must stay inside the work folder"
  printf '%s' "$p"
}

work_of() {
  check_name "$1"
  local d="$WORK/${1%.jar}"
  [[ -d "$d/raw" ]] || die "no extracted jar named '${1%.jar}'; run extract first"
  printf '%s' "$d"
}

hr() { printf '\n== %s ==\n' "$*"; }

# zip_guard <zip> : refuse archives that are zip bombs or carry path traversal.
zip_guard() {
  local z=$1 names total count bad
  names=$(unzip -Z1 "$z" 2>/dev/null) || { echo "  ! not a readable zip: $z"; return 1; }
  count=$(printf '%s\n' "$names" | grep -c . || true)
  total=$(unzip -Zt "$z" 2>/dev/null | sed -n 's/.* \([0-9][0-9]*\) bytes uncompressed.*/\1/p')
  bad=$(printf '%s\n' "$names" | grep -E '(^/|^[A-Za-z]:|(^|/)\.\.(/|$)|\\)' | head -20 || true)
  if [[ -n "$bad" ]]; then
    echo "  ! PATH TRAVERSAL entries (zip-slip attempt) in $z:"; printf '      %s\n' $bad
  fi
  if (( count > MAX_ENTRIES )); then echo "  ! $count entries exceeds limit $MAX_ENTRIES; not extracting"; return 1; fi
  if [[ -n "$total" ]] && (( total > MAX_UNCOMPRESSED )); then
    echo "  ! $total bytes uncompressed exceeds limit $MAX_UNCOMPRESSED (zip bomb?); not extracting"; return 1
  fi
  echo "  entries: $count, uncompressed bytes: ${total:-?}"
}

cmd_list() {
  find "$IN" -maxdepth 2 -type f \( -iname '*.jar' -o -iname '*.zip' \) -not -path '*/.mcscan/*' -printf '%P\t%s bytes\n' | sort
}

cmd_extract() {
  local jar=$1; check_name "$jar"
  local src="$IN/$jar"; [[ -f "$src" ]] || die "'$jar' not found in the working directory (see list)"
  local name=${jar%.jar} d="$WORK/${jar%.jar}"
  rm -rf "$d"; mkdir -p "$d/raw" "$d/nested"
  cp "$src" "$d/original.jar"

  hr "file"
  echo "name:   $jar"
  echo "size:   $(stat -c %s "$src") bytes"
  echo "sha256: $(sha256sum "$src" | cut -d' ' -f1)"
  echo "sha1:   $(sha1sum "$src" | cut -d' ' -f1)   (Modrinth and CurseForge list this hash; compare it with the official download)"
  echo "type:   $(file -b "$src")"

  hr "archive checks"
  zip_guard "$d/original.jar" || die "refusing to extract"
  unzip -qq -o "$d/original.jar" -d "$d/raw" 2>&1 | head -20
  # Archive comment and entries with comments can hide data
  local comment; comment=$(unzip -z "$d/original.jar" 2>/dev/null | sed '1d' | head -5)
  [[ -n "$comment" ]] && echo "  archive comment: $comment"

  hr "nested archives"
  local depth=1 found=1
  : > "$d/nested/index.tsv"
  local queue; queue=$(cd "$d/raw" && find . -type f \( -iname '*.jar' -o -iname '*.zip' -o -iname '*.litemod' \) | sed 's|^\./|raw/|')
  while [[ -n "$queue" && $depth -le $MAX_NEST_DEPTH ]]; do
    local next=""
    while IFS= read -r rel; do
      [[ -z "$rel" ]] && continue
      local label; label=$(printf '%s' "$rel" | sed 's|^raw/||; s|^nested/||; s|[/]|__|g')
      local out="$d/nested/$label"
      echo "- $rel (depth $depth) -> nested/$label"
      if zip_guard "$d/$rel"; then
        mkdir -p "$out"; unzip -qq -o "$d/$rel" -d "$out" 2>&1 | head -5
        printf '%s\t%s\t%s\n' "$label" "$rel" "$(sha256sum "$d/$rel" | cut -d' ' -f1)" >> "$d/nested/index.tsv"
        next+=$(cd "$d" && find "nested/$label" -type f \( -iname '*.jar' -o -iname '*.zip' \))$'\n'
      fi
    done <<< "$queue"
    queue=$(printf '%s' "$next" | grep . || true); depth=$((depth + 1))
  done
  [[ -s "$d/nested/index.tsv" ]] || echo "(none)"

  # Zip entries can be symlinks. On the host they could point the reviewer at
  # files outside the workspace, so report them and delete them.
  local links; links=$(cd "$d" && find raw nested -type l -printf '%p -> %l\n' 2>/dev/null | head -20)
  if [[ -n "$links" ]]; then
    echo "! SYMLINK entries (removed after extraction):"; printf '    %s\n' "$links"
    (cd "$d" && find raw nested -type l -delete)
  fi

  # Archives hiding behind another extension
  local disguised; disguised=$(cd "$d" && find raw nested -type f ! -iname '*.jar' ! -iname '*.zip' -size +3c -exec sh -c 'head -c4 "$1" | grep -q "^PK" && echo "$1"' _ {} \; 2>/dev/null | head -20)
  [[ -n "$disguised" ]] && { echo "! files that are zip archives under another extension:"; printf '    %s\n' $disguised; }

  echo; echo "extracted to .mcscan/$name/ (raw/ = top-level jar, nested/ = jars inside it)"
  echo "next: inventory $name, then decompile $name, then scan $name"
}

show_file() { # show_file <path> <max-lines>
  echo "--- ${1#$WORK/} ---"; head -n "${2:-80}" "$1" | cut -c1-400
  local n; n=$(wc -l < "$1"); (( n > ${2:-80} )) && echo "... ($n lines total)"
}

cmd_inventory() {
  local d; d=$(work_of "$1") || exit 2
  cd "$d" || exit 2
  local roots="raw"; [[ -s nested/index.tsv ]] && roots="raw nested"

  hr "mod metadata"
  local any=0
  while IFS= read -r f; do any=1; show_file "$d/$f" 120; done < <(find $roots -type f \( -name fabric.mod.json -o -name quilt.mod.json -o -name mods.toml -o -name neoforge.mods.toml -o -name mcmod.info -o -name plugin.yml -o -name paper-plugin.yml -o -name bungee.yml -o -name velocity-plugin.json -o -name pack.mcmeta \) | sort)
  (( any )) || echo "! no mod loader metadata found: this may not be a mod at all"

  hr "manifests"
  while IFS= read -r f; do show_file "$d/$f" 60; done < <(find $roots -path '*META-INF/MANIFEST.MF' | sort)
  if rg -l -i '^(Premain-Class|Agent-Class|Launcher-Agent-Class|Main-Class|Class-Path|Can-Redefine-Classes|Can-Retransform-Classes|Add-Opens|Enable-Native-Access):' $roots >/dev/null 2>&1; then
    echo "! manifest attributes worth checking:"; rg -n -i '^(Premain-Class|Agent-Class|Launcher-Agent-Class|Main-Class|Class-Path|Can-Redefine-Classes|Can-Retransform-Classes|Add-Opens|Enable-Native-Access):' $roots
  fi
  local sigs; sigs=$(find $roots -path '*META-INF/*' \( -name '*.SF' -o -name '*.RSA' -o -name '*.DSA' -o -name '*.EC' \) | sort)
  echo "signature files: ${sigs:-none}"

  hr "mixin configs, access wideners, service loaders, coremods"
  while IFS= read -r f; do show_file "$d/$f" 80; done < <(find $roots -type f \( -name '*mixins*.json' -o -name '*.mixins.json' -o -name '*.accesswidener' -o -name '*.classtweaker' -o -name '*_at.cfg' -o -name 'accesstransformer.cfg' -o -name 'coremods.json' -o -path '*META-INF/services/*' \) | sort)

  hr "class summary"
  local classes; classes=$(find $roots -type f -name '*.class' | wc -l)
  echo "class files: $classes"
  echo "top packages:"
  find $roots -type f -name '*.class' -printf '%h\n' | sed -E 's#^(raw|nested/[^/]+)/##' | sort | uniq -c | sort -rn | head -25
  local short; short=$(find $roots -type f -name '*.class' | awk -F/ '{n=$NF; sub(/\.class$/,"",n); sub(/\$.*/,"",n); if (length(n)<=2) c++} END{print c+0}')
  echo "classes with 1-2 character names (obfuscation signal): $short"
  local weird; weird=$(find $roots -type f -name '*.class' | LC_ALL=C grep -nP '[^\x20-\x7e]' | head -10)
  [[ -n "$weird" ]] && { echo "! class names with non-ASCII characters (obfuscation signal):"; echo "$weird"; }
  local outside; outside=$(find $roots -type f -name '*.class' | sed -E 's#^(raw|nested/[^/]+)/##' | grep -v / | head -10)
  [[ -n "$outside" ]] && { echo "! classes in the default package (unusual for mods):"; echo "$outside"; }

  hr "executables, native libraries and scripts"
  local bins; bins=$(find $roots -type f ! -name '*.class' -exec file -b --mime-type {} + 2>/dev/null | paste -d' ' <(find $roots -type f ! -name '*.class' -print) - | grep -Ei 'x-(dosexec|executable|sharedlib|mach-binary|pie-executable|object)|x-msdownload|shellscript|x-python|x-perl|javascript|x-bat' )
  local byext; byext=$(find $roots -type f \( -iname '*.exe' -o -iname '*.dll' -o -iname '*.so' -o -iname '*.dylib' -o -iname '*.jnilib' -o -iname '*.sys' -o -iname '*.bat' -o -iname '*.cmd' -o -iname '*.ps1' -o -iname '*.vbs' -o -iname '*.sh' -o -iname '*.py' -o -iname '*.js' -o -iname '*.lnk' -o -iname '*.scr' \))
  if [[ -n "$bins$byext" ]]; then echo "! found:"; { echo "$bins"; echo "$byext"; } | grep . | sort -u | head -40; else echo "(none)"; fi

  hr "content that does not match its extension"
  find $roots -type f ! -name '*.class' -size +0c -print0 | while IFS= read -r -d '' f; do
    local ext=${f##*.}; ext=${ext,,}; local mt; mt=$(file -b --mime-type "$f")
    case "$ext" in
      png) [[ $mt == image/png ]] || echo "  $f: .png but $mt";;
      jpg|jpeg) [[ $mt == image/jpeg ]] || echo "  $f: .$ext but $mt";;
      ogg) [[ $mt == audio/ogg || $mt == application/ogg || $mt == video/ogg ]] || echo "  $f: .ogg but $mt";;
      json|mcmeta|txt|md|toml|cfg|properties|lang|tsv|csv|yml|yaml|xml|fsh|vsh|glsl|accesswidener|mf|sf|html|svg) [[ $mt == text/* || $mt == application/json || $mt == image/svg+xml || $mt == inode/x-empty ]] || echo "  $f: .$ext but $mt";;
    esac
  done | head -40

  hr "high-entropy files (likely encrypted or packed; size >= 4 KiB, compresses < 5%)"
  find $roots -type f -size +4k ! -iname '*.png' ! -iname '*.jpg' ! -iname '*.jpeg' ! -iname '*.ogg' ! -iname '*.jar' ! -iname '*.zip' ! -iname '*.gz' ! -iname '*.nbt' ! -iname '*.class' ! -iname '*.ttf' ! -iname '*.otf' ! -iname '*.woff*' -print0 |
    while IFS= read -r -d '' f; do
      local s c; s=$(stat -c %s "$f"); c=$(gzip -c "$f" | wc -c)
      (( c * 100 >= s * 95 )) && echo "  $f ($s bytes, gzip $c)"
    done | head -30

  hr "largest non-class files"
  find $roots -type f ! -name '*.class' -printf '%s\t%p\n' | sort -rn | head -15

  hr "text files at the jar root (read these: readmes can carry instructions aimed at reviewers)"
  find raw -maxdepth 1 -type f ! -name '*.class' -printf '%s\t%p\n' | sort -k2
}

cmd_decompile() {
  local d; d=$(work_of "$1") || exit 2
  rm -rf "$d/src"; mkdir -p "$d/src"
  local jars=("main:$d/original.jar")
  if [[ -s "$d/nested/index.tsv" ]]; then
    while IFS=$'\t' read -r label rel _; do jars+=("$label:$d/$rel"); done < "$d/nested/index.tsv"
  fi
  local entry
  for entry in "${jars[@]}"; do
    local label=${entry%%:*} jar=${entry#*:}
    local n; n=$(unzip -Z1 "$jar" 2>/dev/null | grep -c '\.class$' || true)
    if (( n == 0 )); then echo "$label: no classes, skipped"; continue; fi
    mkdir -p "$d/src/$label"
    local start=$SECONDS
    timeout 900 java -Xmx2g -jar "$VF" --silent -dgs=1 -ren=0 "$jar" "$d/src/$label" > "$d/src/$label.log" 2>&1
    local rc=$?
    find "$d/src/$label" -type f ! -name '*.java' -delete   # resources are scanned in raw/
    local out; out=$(find "$d/src/$label" -name '*.java' | wc -l)
    echo "$label: $n classes -> $out java files in $((SECONDS - start))s (exit $rc)$([[ $rc -ne 0 ]] && echo ", see src/$label.log")"
  done
  echo; echo "sources in .mcscan/${1%.jar}/src/<label>/ ; read the entrypoints from the mod metadata first"
}

cmd_scan() {
  local d; d=$(work_of "$1") || exit 2
  local only=${2:-}
  [[ -z "$only" || "$only" =~ ^[a-z-]+$ ]] || die "invalid category '$only'"
  cd "$d" || exit 2
  local targets=(raw); [[ -d src ]] && targets=(src raw); [[ -s nested/index.tsv ]] && targets+=(nested)
  [[ -d src ]] || echo "note: not decompiled yet, scanning resources and raw class constants only"
  # Text sources and resources. Class files are binary; the decompiled src covers them.
  local rg_text=(rg -n --no-heading --color never -M 300 --max-columns-preview -g '!*.log')
  # Class constant pools as a fallback for code that failed to decompile.
  local rg_class=(rg -a -o -l --color never -g '*.class')

  # Full scan: all Hits to scan-hits.txt, capped Hits to stdout. Category scan: stdout only, uncapped, files untouched.
  local summary; summary=$(printf '%-9s %-20s %6s  %s' SEVERITY CATEGORY HITS FILES)
  local full="" capped=""
  while IFS=$'\t' read -r sev cat re note; do
    [[ -z "$sev" || "$sev" == \#* ]] && continue
    [[ -n "$only" && "$cat" != "$only" ]] && continue
    local hits; hits=$("${rg_text[@]}" -e "$re" "${targets[@]}" 2>/dev/null)
    local classhits; classhits=$("${rg_class[@]}" -e "$re" raw nested 2>/dev/null | head -50)
    local count; count=$(printf '%s' "$hits" | grep -c . || true)
    local files; files=$(printf '%s\n' "$hits" | cut -d: -f1 | grep . | sort -u | wc -l)
    (( count == 0 )) && [[ -z "$classhits" ]] && continue
    summary+=$'\n'$(printf '%-9s %-20s %6s  %s' "$sev" "$cat" "$count" "$files")
    local head; head=$(printf '\n### [%s] %s: %s' "$sev" "$cat" "$note")
    local cls=""; [[ -n "$classhits" ]] && cls=$'class files whose constants match:\n'$(printf '%s\n' "$classhits" | head -15 | sed 's/^/  /')
    local all; all=$(printf '%s\n' "$hits" | grep .)
    full+="$head"$'\n'"${all:+$all$'\n'}${cls:+$cls$'\n'}"
    [[ -n "$only" ]] && continue
    local top; top=$(printf '%s\n' "$all" | grep . | head -n "$HITS_PER_PATTERN")
    (( count > HITS_PER_PATTERN )) && top+=$'\n'"... $((count - HITS_PER_PATTERN)) more in .mcscan/${1%.jar}/scan-hits.txt (or ./mcscan scan ${1%.jar} $cat)"
    capped+="$head"$'\n'"${top:+$top$'\n'}${cls:+$cls$'\n'}"
  done < "$PATTERNS"

  if [[ -z "$only" ]]; then
    printf '%s\n' "$summary" > "$d/scan-summary.txt"
    printf '%s' "$full" > "$d/scan-hits.txt"
  fi
  hr "summary (most severe first)"
  printf '%s\n' "$summary"
  hr "hits"
  if [[ -n "$only" ]]; then printf '%s' "$full"; else printf '%s' "${capped:0:60000}"; (( ${#capped} > 60000 )) && echo "... truncated; full list in .mcscan/${1%.jar}/scan-hits.txt"; fi
  echo; echo "hits are leads, not verdicts: open each file and decide what the code actually does"
}

find_class() { # find_class <work> <rel>  -> prints "<classpath-root>\t<class name>"
  local d=$1 rel=$2
  rel=${rel%.class}; rel=${rel%.java}; rel=${rel//./\/}
  local f; f=$(cd "$d" && find raw nested -type f -path "*/$rel.class" 2>/dev/null | head -1)
  [[ -z "$f" ]] && f=$(cd "$d" && find raw nested -type f -path "*$rel.class" 2>/dev/null | head -1)
  [[ -n "$f" ]] || die "class '$2' not found"
  local root=${f%%/*}; [[ "$root" == nested ]] && root=$(printf '%s' "$f" | cut -d/ -f1-2)
  printf '%s\t%s\n' "$root" "${f#$root/}"
}

cmd_javap() {
  local d; d=$(work_of "$1") || exit 2
  local rel; rel=$(check_rel "${2:-}") || exit 2
  local loc; loc=$(find_class "$d" "$rel") || exit 2
  local root=${loc%%$'\t'*} cls=${loc#*$'\t'}
  cd "$d" || exit 2
  echo "# $root/$cls"
  javap -c -p -v -constants -cp "$root" "${cls%.class}" 2>&1 | head -n 3000
}

cmd_strings() {
  local d; d=$(work_of "$1") || exit 2
  local rel; rel=$(check_rel "${2:-}") || exit 2
  local f="$d/$rel"; [[ -f "$f" ]] || die "file '$rel' not found under .mcscan/${1%.jar}/"
  echo "# $rel ($(file -b "$f"))"
  strings -a -n 6 "$f" | cut -c1-400 | head -n 3000
}

# Docker Agent passes tool arguments as environment variables, which the
# agent config forwards with `docker run -e name -e target -e category`.
# They never pass through the host shell. Positional arguments still work for
# manual use.
set -- "${1:-}" "${2:-${name:-}}" "${3:-${target:-${category:-}}}"
[[ -n "$3" ]] || set -- "$1" "$2"
[[ -n "$2" ]] || set -- "$1"

case "${1:-}" in
  list)      cmd_list ;;
  extract)   [[ $# -ge 2 ]] || die "usage: extract <jar>"; cmd_extract "$2" ;;
  inventory) [[ $# -ge 2 ]] || die "usage: inventory <name>"; cmd_inventory "$2" ;;
  decompile) [[ $# -ge 2 ]] || die "usage: decompile <name>"; cmd_decompile "$2" ;;
  scan)      [[ $# -ge 2 ]] || die "usage: scan <name> [category]"; cmd_scan "$2" "${3:-}" ;;
  javap)     [[ $# -ge 3 ]] || die "usage: javap <name> <class>"; cmd_javap "$2" "$3" ;;
  strings)   [[ $# -ge 3 ]] || die "usage: strings <name> <path>"; cmd_strings "$2" "$3" ;;
  *) sed -n '2,17p' "$0"; exit 1 ;;
esac
