# NemesIIS detection and IoC assumptions

These indicators cover CVE-2026-142748 exploitation attempts and likely post-exploitation. Most network indicators are request-shape indicators of attack, not proof that code executed. No stable attacker IP address, domain, payload hash, or command-and-control infrastructure has been established by the referenced research.

## Highest-confidence network indicators

| Indicator | Interpretation and confidence |
|---|---|
| Encoded Unicode quote (`%E2%80%9C`, `%E2%80%9D`, or `%EF%BC%82`) and encoded line separator (`%E2%80%A8` or `%E2%80%A9`) in one request target | High-confidence VB CodeDOM compiler-breakout attempt, particularly when followed by encoded compiler syntax. |
| `#If`, `#Const`, `Shared Sub New`, `ExternalSource`, or `CreateObject` near a Unicode quote/line separator | High-confidence injection payload. Match both literal and percent-encoded forms. |
| Cookieless form such as `/(X(A))/` plus repeated `/.../` and `\..` or `%5C..` | High-confidence attempt to reach the stale-query/path-confusion chain when the elements occur together. A cookieless token by itself is not enough. |
| `Windows/WinSxS/(x86|amd64|arm64)_netfx4-aspnet_webadmin_.../default.aspx` | High-confidence stock-page carrier component when combined with traversal or compiler-breakout characters. |
| `..?` followed by repeated `\..` segments and a second `?` | High-confidence stale-query promotion shape. Search raw request targets because normal URL parsers may discard or reinterpret it. |
| Same client tries several `aspnet_webadmin` revisions and 8/12/16-multidot profiles | High-confidence universal-PoC enumeration. Typical response sequence is multiple 404s followed by a 200 on the matching component. |

## Useful detection patterns

Apply patterns to the raw URI, a once-decoded URI, and a twice-decoded URI. Keep the original value for evidence.

Generic compiler-breakout pattern:

```regex
(?i)(?:%e2%80%(?:9c|9d|a8|a9)|%ef%bc%82|[“”\u2028\u2029]).{0,160}(?:%23|#)(?:if|const|shared(?:%20|\s)+sub|externalsource|createobject)
```

Full-chain/stock carrier pattern:

```regex
(?i)(?:\(x\([^/)]{1,64}\)\)/).{0,350}(?:/\.{3,}){3,}.{0,350}(?:windows/(?:winsxs|microsoft\.net)|aspnet_webadmin).{0,200}\.aspx.{0,100}\.{2}\?.*(?:\\|%5c)\.{2}
```

Low-cost component patterns for SIEM correlation:

```regex
(?i)/\.{3,}/
(?i)(?:\\|%5c)\.\.(?:\\|%5c)
(?i)(?:%e2%80%(?:9c|9d|a8|a9)|%ef%bc%82)
(?i)(?:windows/(?:winsxs|microsoft\.net)|netfx4-aspnet_webadmin)
```

Do not alert at high severity on one low-cost component alone. Escalate when two or more appear in one request, or when one is followed by matching endpoint behavior.

## PoC-specific network fingerprints

These indicate copied use of known public tooling, not every possible exploit:

| Fingerprint | Tooling association |
|---|---|
| Request header `X-Cmd` | This PoC and public header-command variants. IIS does not log arbitrary request headers by default; inspect WAF, reverse-proxy, NDR, or packet telemetry. |
| Response header `X-Nemesiis` | The safe execution oracle in this repository. Capture response headers at the proxy/NDR layer. |
| Response header `X-Marker: hackedhacked` | Marker from the Searchlight Cyber public demonstration. |
| Command line `cmd /d /c (<command>) 2>&1` | Current synchronous command implementation in this repository. |
| Several requests with identical structure but different dummy procedure names | Retry/compiler-cache avoidance used by this and other public tools. |

The absence of these fingerprints does not lower confidence when the generic compiler-breakout and traversal indicators are present.

## Log locations and visibility assumptions

- Hunt IIS W3C logs under `%SystemDrive%\inetpub\logs\LogFiles`.
- Hunt HTTP.sys logs under `C:\Windows\System32\LogFiles\HTTPERR`. HTTP.sys-rejected attempts can appear only there.
- Hunt raw reverse-proxy, load-balancer, CDN/WAF, and NDR telemetry. IIS can normalize or strip important full-chain markers before writing W3C fields.
- Inspect `cs-uri-stem` and `cs-uri-query` together. The first raw `?` and promoted backslashes may otherwise be split across fields.
- Include successful 200 responses as well as 400/404/414/500. A successful static-constructor payload can terminate with HTTP 200.
- Network-based detection requires cleartext HTTP or decrypted TLS visibility at the inspection point.

## Host indicators of likely successful compromise

| Indicator | Confidence and caveat |
|---|---|
| `w3wp.exe` spawns `cmd.exe`, `powershell.exe`, `cscript.exe`, `wscript.exe`, `mshta.exe`, `rundll32.exe`, `regsvr32.exe`, `certutil.exe`, `bitsadmin.exe`, `curl.exe`, or reconnaissance/network tools | High when unexpected for the application pool. In-process .NET payloads may create no child process. |
| Child command line contains `/d /c (` and `) 2>&1` | High-confidence fingerprint for the current PoC when the parent is `w3wp.exe`. |
| New executable, script, web shell, scheduled task, service, autorun, or unexpected file owned by an IIS app-pool identity | High-confidence post-exploitation signal. Examine `%TEMP%`, web roots, and writable application directories. |
| Outbound connection from `w3wp.exe` or its child shortly after a suspicious request | High-confidence correlation signal, subject to the application's normal behavior. |
| `w3wp.exe` launches `vbc.exe`, or new assemblies appear under `Temporary ASP.NET Files` | Medium alone because normal ASP.NET runtime compilation does this. Escalate when correlated with a suspicious request or unusual process/file activity. |
| ASP.NET compiler/parser errors containing tainted paths, Unicode quote/line characters, or VB injected tokens | Medium/high depending on whether the original request can be recovered. Custom errors can hide these remotely. |

## Suggested correlation

Treat a case as likely successful exploitation when any high-confidence request-shape event is followed within a short window by one of:

1. A `w3wp.exe` child process outside the application's normal baseline.
2. A new or modified file under an app-pool-writable location.
3. An outbound connection from the IIS worker or its descendants.
4. A new dynamic ASP.NET assembly followed by process/file/network behavior.

A sequence of candidate 404s followed by a stock-carrier 200 and a `w3wp.exe` child process is especially high confidence.

## Limitations

- Attackers can change cookieless token values, WinSxS component names, VB source, response status, and command delivery headers.
- A payload can perform in-process .NET actions without spawning a shell.
- A WAF-only match shows an attempt; it does not prove the origin server received or executed it.
- IP addresses that submit this path should be retained as incident-specific indicators, but should not be treated as a universal blocklist without corroboration.

## References

- [Searchlight Cyber technical write-up](https://www.slcyber.io/research/nemesiis-writeup)
- [Microsoft Azure WAF patterns and upgrade guidance](https://techcommunity.microsoft.com/blog/azurenetworksecurityblog/addressing-cve-2026-142748-upgrade-guidance-and-azure-waf-mitigations/4580359)
- [Corelight network-detection guidance](https://corelight.com/blog/nemesiis-cve-2026-142748-iis-aspnet-detections)
- [NemesIIS exposure and log-hunting toolkit](https://github.com/offseq/nemesiis-check)
