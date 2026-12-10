# Reuse the previously pinned SELinux filter as the only embedded KPM.
buildBlazerKpm() {
  local commit=8ad91d00b9abd0fb3191d968b74fdc502126f8ca
  local source="$PWD/.tmp/blazer-kpm"
  git init -q "$source"
  git -C "$source" fetch --no-tags --depth=1 https://github.com/Admirepowered/selinux_hook.git "$commit"
  git -C "$source" checkout --quiet --detach FETCH_HEAD
  test "$(git -C "$source" rev-parse HEAD)" = "$commit"
  make -C "$source/selinux_hook" \
    KP_DIR="$PWD/$KERNELPATCH_SOURCE_DIR" TARGET_COMPILE="$KERNELPATCH_COMPILE_PREFIX"
  BLAZER_KPM="$source/selinux_hook/selinux_hook_1.1.7.kpm"
  test -s "$BLAZER_KPM"
}

verifyBlazerKpm() {
  local metadata
  metadata=$("$1" -i "$2" -l)
  python3 -c '
import re
import sys

entries = re.findall(r"(?m)^name=([^\r\n]+)\r?\nevent=([^\r\n]+)\r?$", sys.argv[1])
if entries != [("selinux_magisk_access_filter", "pre-kernel-init")]:
    raise SystemExit(f"Unexpected embedded KPMs: {entries!r}")
' "$metadata"
}
