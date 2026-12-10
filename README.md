# GrapheneOS with APatch for Pixel 10 Pro

The GitHub Actions workflow rebuilds the GrapheneOS version published for
Pixel 10 Pro (blazer) in [David's APatch OTA feed](https://github.com/david568303/apatch-graphene/releases/tag/rolling-ota-feed).
It checks out the work of [david568303/apatch-graphene](https://github.com/david568303/apatch-graphene)
at a recorded commit and uses that project's APatch and KernelPatch settings.

The local build embeds the pinned SELinux filter KPM and selects the stock
kernel's verified BBRv1 implementation with fq. The workflow compares the
unpacked OTA partitions with David's expected changes plus the two BBR files.
The build manifest records the upstream asset digest, source commit, local
profile, and signed OTA checksum.

[The rolling release](https://github.com/Artemis311/ota/releases/tag/rolling-ota-feed)
serves the native GrapheneOS Updater included in the resulting OTA. The OTA uses
Artemis311's existing AVB and OTA signing keys. Devices signed by a different
builder need a signing-key migration before they can accept updates from this
feed. Installations using the previous Custota feed need their first
Updater-enabled build before the native Updater can follow the new feed.

GitHub Actions checks David's feed daily at 05:17 UTC. Dispatching the workflow
manually attaches a verified test OTA by default. Publishing is available from
the default branch. The signing and partition checks validate the OTA artifact.
Boot and runtime behavior require verification on a Pixel 10 Pro.
