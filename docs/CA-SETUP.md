# Fumbo proxy and CA setup

1. Proxy: HTTP proxy `127.0.0.1:8080`.
   Recommended: FoxyProxy extension, profile `Fumbo`, HTTP proxy
   127.0.0.1 port 8080, patterns `*` or only your scope hosts.
2. Download the CA: CA cert button in Fumbo, or browse
   `http://fumbo.local/ca.pem` through the proxy.
3. Trust it as a root CA:
   - Chrome/Edge: Settings, Privacy and security, Security, Manage
     certificates, Trusted Root Certification Authorities, Import.
   - Firefox: Settings, Privacy and Security, View Certificates,
     Authorities, Import, trust to identify websites. Firefox has
     its own store, Chrome import does not cover it.
   - Windows: certmgr.msc, Trusted Root Certification Authorities,
     Import.
   - macOS: Keychain Access, System keychain, import, set Always
     Trust.
   - Android: Settings, Security, Install a certificate, CA
     certificate.
   - iOS: install the profile, then Settings, General, About,
     Certificate Trust Settings, enable the Fumbo CA.
4. Verify: open an HTTPS site in scope. No warning, and the request
   appears in Proxy / History.

## Troubleshooting cert warnings

- Imported in Chrome but Firefox still warns: import in Firefox too.
- Nothing in History: FoxyProxy profile off, wrong port, or Fumbo
  not running. Proxy must be 127.0.0.1:8080.
- Warning after import: restart the browser, check the CA is in
  Trusted Root / Authorities, not Personal.
- Mobile app refuses: certificate pinning. Expected, use a browser.
- Only install the CA on devices you own. Remove it when done if
  the device is shared.
