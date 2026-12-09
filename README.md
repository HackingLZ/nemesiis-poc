# NemesIIS working PoC handoff

`nemesiis.py` is a stdlib-only Python PoC for CVE-2026-142748. Its default mode implements the full application-independent chain to the `default.aspx` present in the ASP.NET Framework WinSxS component. A custom application page, real cookieless session ID, writable web root, or detailed errors are not required.

## Stock/default installation mode

```bash
# One-request, response-header verification. This is the default action.
./nemesiis.py http://10.211.55.13

# Verify the carrier, then return command output directly.
./nemesiis.py --cmd whoami http://10.211.55.13

# Verify the carrier, then start the response-body command loop.
./nemesiis.py --interactive http://10.211.55.13

# Send only one side-effecting request, without the header-oracle preflight.
./nemesiis.py --no-verify --cmd 'whoami>%TEMP%\nemcmd.txt' \
  http://10.211.55.13
```

The target in stock mode is the website origin, not a page URL. `--check` is optional because it is the default when no command mode is selected.

The adjacent `winsxs_list.txt` is the authoritative default corpus and covers known amd64, ARM64, and x86 Framework revisions. Missing, empty, unreadable, invalid, and duplicate entries are handled deterministically: invalid corpora fail before requests, and duplicates are ignored. Add newly observed servicing revisions without changing code, supply another file with `--winsxs-list`, or bypass the corpus with one or more explicit `--winsxs-component NAME` arguments.

The search tests 8-, 12-, and 16-multidot physical-root profiles. For each profile, the path-info padding and promoted-parent count are derived automatically. Use repeatable `--multidots N` options for unusually deep physical site roots. Deterministic 404s move directly to the next profile; resets and managed 400/414/500-class failures are retried with a fresh compiler key up to `--retries N` times.

## Exact stock carrier

For the default eight-multidot profile, the request target is:

```text
/(X(A))/:<VB type-initializer breakout>/.../.../.../.../.../.../.../.../
Windows/WinSxS/<aspnet_webadmin>/default.aspx/<padding>/..?
\..\..\..\..\..\..\..\..\..\..\..\..\..\..?x
```

The three stages have distinct jobs:

1. Legacy multi-dot traversal maps `FilePath` outside the web root and onto the stock WinSxS file.
2. The cookieless stale-query rewrite promotes `multidots + 6` backslash-parent segments into path info: all `FilePath` components plus the promoted `?` component. The padding is three characters per parent. `Request.Path` reduces to `/`, so request-path validation does not see the colon, while `Request.FilePath` retains the compiler-tainted component.
3. U+201D breaks out of VB's generated `#ExternalSource`, and U+2028 supplies line boundaries. `Shared Sub New` executes during `BuildManager.CreateInstanceFromVirtualPath`, before the subsequently fatal path-info normalization.

The default check places a randomized value in `X-Nemesiis` and ends the response. A matching header is direct evidence that code ran. Commands are supplied as `X-Cmd`, wrapped as `cmd /d /c (<command>) 2>&1`, and synchronously read through `WScript.Shell.Exec`; stdout and stderr for the complete command group are returned in the HTTP body before `Response.End`. This keeps command text and metacharacters out of the vulnerable path and removes the old segment-length limit. Every command randomizes the compiler identity.

The script issues raw HTTP/1.1 over a socket to preserve the literal query-transition and backslashes in the request target.

## Stock-mode preconditions

- The unpatched server has IIS and ASP.NET Framework 4 registered, including `aspnet_filter.dll`.
- The request reaches `System.Web` with runtime compilation and vulnerable legacy physical-path handling active. A site that does not specify a modern `httpRuntime targetFramework`, including the stock site, uses the relevant legacy behavior.
- The selected `aspnet_webadmin` WinSxS component exists. It is compressed DCS data rather than a normal application page, but lacks a language directive and is therefore compiled as VB.
- The stock component is compiled with the normal non-debug configuration; debug checksum pragmas can reject the filename before `#ExternalSource`.

The application does not need to configure cookieless sessions. `/(X(A))/` activates the installed native rewrite filter and does not need to contain a valid `(S(...))` session token.

## Known-page compatibility mode

The earlier Gadgets A+C carrier is retained when there is an identified VB-backed application endpoint:

```bash
./nemesiis.py --known-page --marker nemesiis.txt \
  http://10.211.55.13/mail/auth/logon.aspx

./nemesiis.py --known-page --cmd 'whoami>%TEMP%\nemcmd.txt' \
  http://10.211.55.13/mail/auth/logon.aspx

./nemesiis.py --known-page --interactive \
  http://10.211.55.13/mail/auth/logon.aspx
```

This mode maps `<long VB breakout>/..../REAL_PAGE.aspx` back to the known file. It requires a functioning runtime-compiled VB page, and its error-based output requires detailed exception responses. `--use-cookieless`, `--session-id`, `--app-root`, and `--component-length` apply only to this compatibility mode.

## Patch boundaries

The December fix independently hardens the suspicious physical-path suffix, HTTP line-pragmas, virtual-path extraction, and CodeDOM pragma filename. `aspnet:UseLegacySuspiciousPhysicalPathCheck` is the compatibility opt-back switch; hardened handling is the default after patching.

## Troubleshooting

- Stock check returns no `X-Nemesiis`: confirm patch state and add the exact `aspnet_webadmin` revision if it is not yet in `winsxs_list.txt`. A 404 generally means that candidate did not resolve.
- Corpus error before probing: restore/fix `winsxs_list.txt`, select another `--winsxs-list`, or pass explicit `--winsxs-component` values.
- HTTP 400: confirm ASP.NET 4 is registered and the request target reaches its native filter without proxy normalization.
- Command HTTP 200 with no body: the command completed but produced no console output, as expected for a redirected side effect.
- Command HTTP 500: the command payload did not reach its `Response.End`; inspect proxy normalization and try a fresh compiler key/profile.
- A repeated command has no effect: inspect the printed request and ensure the randomized dummy procedure name is changing.
- Known-page `BC30217` in `#ExternalChecksum`: compilation debug mode is enabled.
