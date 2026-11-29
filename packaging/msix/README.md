# MSIX packaging template

1. Replace the identity placeholders in `AppxManifest.xml`:
   - `Identity Name` and `Publisher` — values assigned in Partner Center;
   - `Version` — `0.3.1.0` for the 0.3.1 release;
   - `DisplayName` / `PublisherDisplayName` / `Description`;
   - `Assets\*.png` — real Store logos.
2. Stage `framefault.exe` and the `Assets` folder next to `AppxManifest.xml`.
3. Build and sign:

```powershell
MakeAppx pack /d . /p framefault.msix
SignTool sign /fd SHA256 /a /f <certificate.pfx> framefault.msix
```

The manifest requests only the base `runFullTrust` capability needed by a
packaged Win32 app. No administrator, driver or restricted capability is used.
