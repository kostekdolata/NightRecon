# Red Night: local checks in the Windows preview

Open **Checks** in the app menu. Neither check starts automatically.

- **Windows host inventory** reads the effective Windows Firewall profile settings,
  listening TCP endpoints, and bound UDP endpoints using local Windows commands.
  It distinguishes loopback-only, all-interface, and specific non-loopback
  bindings. A binding does not prove reachability from the LAN or Internet.
  Unavailable data is reported separately from an empty result. The app does not
  change settings or elevate permissions.
- **Local web / API check** accepts one HTTP or HTTPS URL on `localhost`
  (pinned to IPv4), `127.0.0.1`, or `[::1]`, for example
  `http://localhost:8080/health`. It sends one HEAD request and reports the
  status, presence of selected security headers, and negotiated TLS version if
  certificate verification succeeds. A self-signed development certificate
  must already be trusted by the system and match the URL. No credentials,
  query strings, redirects, proxies, or response bodies are used. Presence
  alone does not prove that a policy is correctly configured.

Results remain in the app; session history records only that a check finished.
These checks do not enable the Red engine, exploitation, or external scanning.
