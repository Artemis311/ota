# GrapheneOS with APatch for Pixel 10 Pro

The GitHub Actions workflow rebuilds the GrapheneOS version published for
Pixel 10 Pro (blazer) in [David's APatch OTA feed](https://github.com/david568303/apatch-graphene/releases/tag/rolling-ota-feed).
It checks out the work of [david568303/apatch-graphene](https://github.com/david568303/apatch-graphene)
at a reviewed revision and keeps the Pixel-specific KernelPatch fork pinned.

The local build embeds the pinned SELinux filter KPM and selects the stock
kernel's verified BBRv1 implementation with fq. The workflow embeds the signed Custota 6.12 module, checks its APK and XML files, and verifies the OTA and Custota signatures. The build manifest records the upstream asset digest, source commit, local profile, and signed OTA checksum.

## Custota updates

Use the following OTA source in Custota on a compatible blazer installation signed with Artemis311's AVB and OTA keys.

```text
https://github.com/Artemis311/ota/releases/download/custota-apatch/
```

Custota appends `blazer.json` and verifies the matching `.csig` before installing the full OTA. The [Custota release](https://github.com/Artemis311/ota/releases/tag/custota-apatch) is separate from the previous native Updater release. Devices using a different signing key need a key migration.

## Automatic maintenance

GitHub Actions checks David's blazer feed and the [latest stable APatch release](https://github.com/bmax121/APatch/releases/latest) daily at 05:17 UTC. The manager is part of the system image. The build verifies its SHA-256, signer, package, version code and installed bytes. The APatch version identifies the manager. The KernelPatch revision is recorded separately.

Changes to the OS, manager, upstream OTA digest or local build profile trigger a fresh build. The job rejects downgrades and stops on a signer mismatch. When inputs match, it checks the published ZIP digest and the presence of the signature, checksum and correct Custota links. A broken set triggers a rebuild. A missing build manifest requires review. Each build has a distinct ZIP name. The feed switches after upload and digest verification.

Review upstream builder changes and signing key rotations before changing the pins. Check [workflow runs](https://github.com/Artemis311/ota/actions/workflows/david-blazer.yaml) for failures and warnings. Dispatching the workflow
manually attaches a verified test OTA by default. Publishing is available from
the default branch. The signing and partition checks validate the OTA artifact.
Boot and runtime behavior require verification on a Pixel 10 Pro.
