#!/usr/bin/env python3
"""Adapt David's APatch builder for the two local blazer customizations."""

import shutil
import subprocess
import sys
from pathlib import Path


def insert_once(text, anchor, replacement):
    if text.count(anchor) != 1:
        raise ValueError(f"David's builder changed at {anchor.strip()!r}; review the adapter")
    return text.replace(anchor, replacement, 1)


def adapt(text):
    changes = (
        (
            '  cp \'.tmp/kptools-linux\' "$workDir/kptools"\n',
            '  buildBlazerKpm\n  cp \'.tmp/kptools-linux\' "$workDir/kptools"\n',
        ),
        (
            '    mv kernel kernel.ori\n',
            '    mv kernel kernel.ori\n'
            '    python3 "$OTA_SCRIPTS/prepare_stock_bbr.py" kernel.ori "$PWD/kptools" ../private-bbr\n',
        ),
        (
            '    ./kptools -p -i kernel.ori -k kpimg -o kernel 2>&1 | tee kptools-patch.log\n',
            '    ./kptools -p -i kernel.ori -k kpimg -o kernel'
            ' -M "$BLAZER_KPM" -T kpm -V pre-kernel-init 2>&1 | tee kptools-patch.log\n'
            '    verifyBlazerKpm ./kptools kernel\n',
        ),
        (
            '  if ! ./kptools -i kernel -l | grep -q \'patched=true\'; then\n',
            '  verifyBlazerKpm ./kptools kernel\n'
            '  if ! ./kptools -i kernel -l | grep -F \'patched=true\' >/dev/null; then\n',
        ),
        (
            '    if ! ./kptools -i kernel -f | grep -q \'CONFIG_KALLSYMS=y\'; then\n',
            '    if ! ./kptools -i kernel -f | grep -Fx \'CONFIG_KALLSYMS=y\' >/dev/null; then\n',
        ),
        (
            '    registerPatchModule \'updater_overlay.py\' \'UpdaterOverlayModule\'\n',
            '    registerPatchModule \'updater_overlay.py\' \'UpdaterOverlayModule\'\n'
            '    registerPatchModule \'private_bbr.py\' \'PrivateBbrModule\'\n',
        ),
        (
            '        args+=("--module-updater-overlay" ".tmp/updater-overlay.apk")\n',
            '        args+=("--module-updater-overlay" ".tmp/updater-overlay.apk")\n'
            '        args+=("--module-private-bbr" ".tmp/private-bbr")\n',
        ),
        (
            '    "Only in $dir/patched/product/fs_tree/overlay: UpdaterOverlay.apk")\n',
            '    "Only in $dir/patched/product/fs_tree/overlay: UpdaterOverlay.apk"\n'
            '    "Only in $dir/patched/system/fs_tree/system/etc/init: private_bbr.rc"\n'
            '    "Only in $dir/patched/system/fs_tree/system/etc: private-bbr.json")\n'
            '  cmp "$dir/patched/system/fs_tree/system/etc/init/private_bbr.rc" .tmp/private-bbr/private_bbr.rc\n'
            '  cmp "$dir/patched/system/fs_tree/system/etc/private-bbr.json" .tmp/private-bbr/BBR-PROFILE.json\n',
        ),
    )
    for anchor, replacement in changes:
        text = insert_once(text, anchor, replacement)
    return text + '\nsource "${OTA_SCRIPTS:?}/blazer_kpm.sh"\n'


def main():
    builder = Path(sys.argv[1]).resolve()
    scripts = Path(__file__).resolve().parent
    script = builder / "rooted-ota.blazer.sh"
    script.write_text(adapt((builder / "rooted-ota.sh").read_text(encoding="utf-8")),
                      encoding="utf-8", newline="\n")
    shutil.copyfile(scripts / "private_bbr_module.py", builder / "patch-modules/private_bbr.py")
    subprocess.run(["bash", "-n", str(script)], check=True)
    subprocess.run(["bash", "-n", str(scripts / "blazer_kpm.sh")], check=True)


if __name__ == "__main__":
    main()
