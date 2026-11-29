# winget packaging template

These manifests publish the portable `framefault.exe` from a GitHub release.

Update on every release — 3 values, 2 manifest areas:

1. `PackageVersion` — in all three files (`pete702.FrameFault.yaml`,
   `pete702.FrameFault.installer.yaml`, `pete702.FrameFault.locale.en-US.yaml`).
2. `InstallerUrl` — in `pete702.FrameFault.installer.yaml`, pointing at
   `framefault-v<version>-win64.zip` in the GitHub release.
3. `InstallerSha256` — in `pete702.FrameFault.installer.yaml`, the SHA256 of
   that zip (printed by the release build).

Validate before submitting:

```powershell
winget validate packaging\winget
winget install --manifest packaging\winget
```

Submit to `microsoft/winget-pkgs` with `wingetcreate submit packaging\winget`
or by opening a PR with this folder as `manifests/p/pete702/FrameFault/<version>/`.
