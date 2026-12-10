# Microsoft Defender signatures for IISNemes / NemesIIS (CVE-2026-142748)

Decoded content of every Microsoft Defender signature named IISNemes, NemesIIS or Nemesiis, plus the
SharePoint signatures that ship alongside them. Intended for people writing WAF, IDS or EDR rules.

- **Source:** Microsoft Defender definition package (`mpam-fe.exe`, x64) downloaded 2026-12-10, with the AV and AS deltas applied to their base files.
- **Method:** records were located by name, Lua bytecode was disassembled and read by hand, obfuscated attribute expressions and hashed process names were decoded.
- **CVE:** the definitions themselves tie this family to CVE-2026-142748 (in signature names and in the proof-of-concept script they detect).

## Contents

1. [How the signatures fit together](#1-how-the-signatures-fit-together)
2. [Notation](#2-notation)
3. [Pattern building blocks](#3-pattern-building-blocks)
4. [Request detections with script logic](#4-request-detections-with-script-logic)
5. [Generic request classifiers](#5-generic-request-classifiers)
6. [Attribute-only detections](#6-attribute-only-detections)
7. [Network inspection](#7-network-inspection)
8. [Command-line signatures](#8-command-line-signatures)
9. [Proof-of-concept script detection](#9-proof-of-concept-script-detection)
10. [Related SharePoint signatures](#10-related-sharepoint-signatures)
11. [Notes for rule authors](#11-notes-for-rule-authors)
12. [Limits of this analysis](#12-limits-of-this-analysis)

## Signature index

| Signature                                               | Kind                 | Section |
| ------------------------------------------------------- | -------------------- | ------- |
| Exploit:Script/IISNemes.A!exchg                         | script               | 4       |
| Exploit:Script/IISNemes.BB                              | script               | 4       |
| Exploit:Script/IISNemes.BC                              | script               | 4       |
| Exploit:Script/IISNemes.BD                              | script               | 4       |
| Exploit:Script/IISNemes.BU                              | script               | 4       |
| Exploit:Script/IISNemes.BV                              | script               | 4       |
| Exploit:Script/IISNemes.BW                              | script               | 4       |
| Exploit:Script/NemesIISVbBreakout.A                     | script               | 4       |
| Exploit:Script/IISNemes.A!amsi                          | script (classifier)  | 5       |
| Exploit:Script/IISNemes.B!amsi                          | script (classifier)  | 5       |
| IISNemes.BT                                             | attribute expression | 6       |
| Exploit:Win32/IISNemes.BU!dha … BZ!dha                  | attribute expression | 6       |
| Behavior:Win32/IISNemes.BY!dha, BZ!dha                  | behavior             | 6       |
| NemesIISBlobArtifacts.A                                 | network inspection   | 7       |
| Trojan:Win32/IISNemes.A!cmd                             | command line         | 8       |
| Trojan:Win32/CVE-2026-142748.A!MTB, B!MTB               | command line         | 8       |
| Trojan:Win32/WebServerCmdProbe.A!MTB, A!cmd             | command line         | 8       |
| Trojan:Python/CVE-2026-142748.DH!MTB                    | script patterns      | 9       |
| SCPT:TwistetTin.*, ChrisNemesVbSink.A, Nemesiis.L1–L5   | patterns             | 3       |
| ClmAuthRCE, SuspSharePointInstance, SharePointLoadShell | related              | 10      |

`Exploit:Script/IISNemes.A!gen` is **not present** under that name in this definition set. The closest
matches are the two generic classifiers in section 5; that they are what surfaces as `A!gen` is an inference.

------

## 1. How the signatures fit together

1. **Patterns (`SCPT:*`)** are substring matches over scanned content. A hit sets an attribute with the pattern's name.
2. **Scripts and attribute expressions** each carry a boolean expression over those attributes. A script only runs when its expression is true; an attribute-only detection fires on the expression alone.
3. **`MpIsSharePointAmsiScan` / `MpIsExchangeAmsiScan`** mean the content is an HTTP request that SharePoint or Exchange handed to AMSI. Almost every detection here is gated on one of them.
4. **Classifiers** (section 5) inspect the request URL in more depth and tag it with a class name.

What is being detected, in short:

- **Compiler-injection breakout.** The path after `.aspx/` carries a Unicode character that the VB or C# compiler treats as a double quote or a newline, followed by source code. This breaks out of the file-path string in the generated page source and injects code.
- **Cookieless-session path traversal.** `/(x(a))/` style segments combined with `/..?` and backslash traversal in the query, reaching `webresource.axd`.
- **SharePoint copy APIs and Exchange EWS** used as the delivery endpoints.

## 2. Notation

```
X      = MpIsExchangeAmsiScan OR MpIsSharePointAmsiScan
s      = lowercase(headerpage)     -- headerpage is the start of the buffer, so the request line and URL
UNITOK = any one of the tokens below
```

**UNITOK — Unicode quote and line-terminator tokens**

| Character                  | Raw UTF-8  | Percent-encoded | `%u` form |
| -------------------------- | ---------- | --------------- | --------- |
| U+0085 next line           | `C2 85`    | `%c2%85`        | `%u0085`  |
| U+201C left double quote   | `E2 80 9C` | `%e2%80%9c`     | `%u201c`  |
| U+201D right double quote  | `E2 80 9D` | `%e2%80%9d`     | `%u201d`  |
| U+2028 line separator      | `E2 80 A8` | `%e2%80%a8`     | `%u2028`  |
| U+2029 paragraph separator | `E2 80 A9` | `%e2%80%a9`     | `%u2029`  |
| U+FF02 fullwidth quote     | `EF BC 82` | `%ef%bc%82`     | `%uff02`  |

**Lua patterns** are quoted exactly as they appear in the signatures. They are not PCRE:

| Lua                           | Meaning                                                      |
| ----------------------------- | ------------------------------------------------------------ |
| `%`                           | escape character (`%.` is a literal dot, `%(` a literal paren) |
| `%s` `%a` `%d` `%w` `%x` `%u` | whitespace, letter, digit, alphanumeric, hex digit, uppercase letter |
| `%z`                          | NUL byte                                                     |
| `.-`                          | lazy match, like `.*?`                                       |
| `%b()`                        | a balanced `( … )` group                                     |
| `\226\128\156`                | decimal byte escapes (here: the UTF-8 bytes of U+201C)       |

## 3. Pattern building blocks

These match after Defender normalises the content: lowercased, whitespace removed. That is why `shared sub new` appears as `sharedsubnew`.

| Name          | Pattern                                                    |
| ------------- | ---------------------------------------------------------- |
| TwistetTin.B1 | `/copyto(`                                                 |
| TwistetTin.B2 | `/copytousingpath(`                                        |
| TwistetTin.B3 | `/sp.movecopyutil.copyfile`                                |
| TwistetTin.C1 | `httpcontext.current.response`                             |
| TwistetTin.C2 | `windowsidentity.getcurrent`                               |
| TwistetTin.D2 | `/(x(a))/` then a gap then `/..?`                          |
| TwistetTin.D3 | `webresource.axd?`                                         |
| TwistetTin.E1 | `.aspx/(?`                                                 |
| TwistetTin.E2 | `))/..?`                                                   |
| TwistetTin.F2 | `sharedsubnew`                                             |
| TwistetTin.F3 | `.aspx/` then up to 255 bytes then `\..\..?`               |
| TwistetTin.F4 | `/(x(a))/`                                                 |
| TwistetTin.G1 | `/..?` then up to 255 bytes then `\..\..\webresource.axd?` |
| TwistetTin.G2 | `/secret/` then up to 224 bytes then `.ashx`               |

**ChrisNemesVbSink.A** — any of:

```
sharedsubnew
shared%20sub%20new
wscript.shell
vbcodeprovider
winmgmts:win32_process
winmgmts%3awin32_process
compileassemblyfromsource
```

**Nemesiis.L1–L5** — strings from the proof-of-concept tool's Python source (see section 9):

```
L1   found=re.search(rb"nemesiis-rce:
L2   vulnerablemarker=nemesiis-rce:"+found.group(1).decode("latin-1
L3   parser=argparse.argumentparser(description="cve-2026-142748(nemesiis)poc
L4   path=path_universal(name,nonce)
L5   stopped:400onthisname,theremainingnameswouldberejectedthesameway
```

## 4. Request detections with script logic

### Exploit:Script/IISNemes.BB

```
runs when: MpIsSharePointAmsiScan AND (B1 OR B2 OR B3)

p = lowercase( headerpage up to and including the first ":" )

    p contains "/_api/"
AND p contains any of  "/copyto("  "/copytousingpath("  "/sp.movecopyutil.copyfile"
AND p contains "aspx"
AND p contains UNITOK
```

### Exploit:Script/IISNemes.BC

```
runs when: MpIsSharePointAmsiScan AND (B1 OR B2 OR B3)

Identical to BB, but every test is against s (the whole lowercased headerpage) instead of p.
```

### Exploit:Script/IISNemes.BD

```
runs when: MpIsExchangeAmsiScan AND (C1 OR C2)

    s contains "post("
AND s contains "/ews/"
AND s contains "/...%20/...%20"
AND s contains "shared%20sub%20new"  OR  "shared sub new"
AND s contains "httpcontext.current.response"
AND s contains "windowsidentity.getcurrent%28%29"  OR  "windowsidentity.getcurrent()"
AND s contains UNITOK
```

### Exploit:Script/IISNemes.A!exchg

```
runs when: MpIsExchangeAmsiScan

AMSI content name (the request URL) matches:

    \226\128[\156\157]%s*,%s*%d+%)

i.e. U+201C or U+201D, then optional whitespace, a comma, optional whitespace, digits, ")"
```

### Exploit:Script/IISNemes.BU

```
runs when: X AND E1 AND E2

    s matches   /%([%a]%([^)]*%)%)/%.%.%?         -- e.g.  /(x(anything))/..?
AND s contains "powershell.exe"
AND s contains "encodedcommand"
```

### Exploit:Script/IISNemes.BV

```
runs when: X AND D3 AND D2

s contains all of these, in this order:

    "/(x(a))/"
    "/..?"
    "?\..\.."
    "webresource.axd?"
```

### Exploit:Script/IISNemes.BW

```
runs when: X AND D2

seg, query = s match   /%(x%(a%)%)/.-/([^/%s?]+)/%.%.%?([^%s#]*)

fires when both are captured AND length(seg) > length(query)
```

### Exploit:Script/NemesIISVbBreakout.A

```
runs when: X AND (C1 OR C2 OR ChrisNemesVbSink.A)

t = s, plus lowercase(footerpage) when the content is larger than 4096 bytes

shared = "shared sub new"  OR  "shared%20sub%20new"
endsub = "end sub"  OR  "end%20sub"

exec   = ("createobject" AND "wscript.shell")
      OR ("getobject" AND ("winmgmts" OR "win32_process"))
      OR ("vbcodeprovider" AND "compileassemblyfromsource")
      OR "processstartinfo"
      OR "system.diagnostics.process"

resp   = shared AND ( "httpcontext.current.response"
                   OR "windowsidentity.getcurrent"
                   OR "frombase64string" )

fires when   (exec OR resp)
         AND ( (shared AND endsub)  OR  UNITOK  OR  "aspnet_webadmin"  OR  "webfeed.aspx" )

exclusion (only when exec is false): the first 160 characters start with
    get | post | head     followed by " " or "("     followed by  /owa/auth/errorfe.aspx
```

## 5. Generic request classifiers

Both run whenever `X` is true. They extract the request URL, normalise it, and tag it with a class.

### Shared: where the URL comes from

```
1. The AMSI content name.
     - a leading "bodycontent;" is stripped
     - the form "UrlPath:<url>;" is accepted
2. Otherwise the first 262144 bytes of the buffer (UTF-16 is converted), first line matching one of:
     ^(%a+) ([^%s]+) HTTP/1%.[01]$
     ^[Ss][Pp][Aa][Mm][Ss][Ii]_[Rr][Ll]:[ \t]*%a+[ \t]+()     ... up to  SPAMSI_HD:
     ^(%a+)%((/.*)%)Host:                                      (method at most 16 characters)

The URL must match one of the following and be at most 131072 characters:
     ^/[^\r\n%z]*$
     ^https?://[^/?#%s]+/[^\r\n%z#]*$
```

### Shared: quote and newline mapping

```
“  ”  ＂     ->  "
，           ->  ,
（  ）       ->  (  )
U+0085  U+2028  U+2029   ->  newline
fullwidth digits ０-９   ->  0-9
```

### Exploit:Script/IISNemes.A!amsi

Sets `Lua:NemesIISCompilerInjection.<class>`.

```
Normalise the URL:
    decode %XX and %uXXXX, two rounds
    lowercase
    cut at the first "?"
    "\"  ->  "/"
    apply the quote and newline mapping

The path must contain ".aspx/" or end with ".aspx".
```

| Class                    | Condition                                                    |
| ------------------------ | ------------------------------------------------------------ |
| VbSharedSubNew           | Find `"[ \t]*,[ \t]*%d+[a-z]*[ \t]*%)%s*\n`. In the next 512 characters: `end%s+sub` AND `shared%s+sub%s+new` |
| VbSharedFieldInitializer | Same anchor. In the next 512 characters: `end%s+sub` AND `shared%s+[%a_][%w_]*%s*=` |
| VbInlineExecutable       | Same anchor. In the next 512 characters: `[%a_][%w_%.]*%s*%(` |
| CSharpSourceRepair       | Find `"[ \t]*\n`. In the next 1024 characters: `#line%s+%d+%s+"` AND (`httpcontext%.current` OR `system%.diagnostics%.process`) AND (`var%s+[%a_]` OR `response%s*;`) |

### Exploit:Script/IISNemes.B!amsi

Sets `Lua:NemesIISRequest.<class>`.

```
Also checks these request headers. A source-breakout class found in one is reported as "Header<class>":
    x-original-url
    x-rewrite-url
    urlscan-original-url

Split the URL at the first "?" into path and query.
    both:  decode %XX and %uXXXX two rounds, lowercase
    path:  "\"  ->  "/"

aspx = path contains ".aspx/" or ends with ".aspx"
dots = position in the path of   /%.%.%.[%. \t]*/        -- a "/... /" segment
```

| Class                   | Condition                                                    |
| ----------------------- | ------------------------------------------------------------ |
| VbSourceBreakout        | `aspx` AND `dots` AND the path (after the quote and newline mapping) matches `"[ \t]*,[ \t]*%d+[a-z]*[ \t]*%)[ \t]*[\r\n%z]` |
| VbInlineSourceBreakout  | `aspx`, same match, no `dots`, AND (`shared%s+sub%s+new` OR `system.net.dns.gethostaddresses`) |
| CSharpSourceBreakout    | `aspx` AND `dots` AND `"[ \t]*[\r\n]` AND `#line%s+%d+%s+"` AND (`httpcontext.current` OR `system.diagnostics.process`) |
| FormsAuthBypass         | *Traversal precondition* AND the query (with `\` → `/`) matches `/%.%.+[/?:]` or `/%.%.+$` AND the query contains `webresource.axd?` |
| PathQueryTraversal      | *Traversal precondition* AND the same query match, without `webresource.axd?` |
| PathQueryOversize       | *Traversal precondition* AND the query is 65536 or more UTF-16 code units |
| PathQueryOob            | *Traversal precondition* AND the path segment before the final `/..` is longer than the query |
| LegacyLongPathTraversal | `aspx` AND `dots` AND the `dots` position is greater than 240 |

*Traversal precondition:* the URL has a query string, the path ends in `/..`, and one path segment is a
cookieless-session group made up of `%a%b()` items, for example `(x(a))`.

## 6. Attribute-only detections

No script. Each fires as soon as its expression is true.

| Detection                     | Expression                                    |
| ----------------------------- | --------------------------------------------- |
| IISNemes.BT                   | `X AND F4 AND G1 AND G2`                      |
| Exploit:Win32/IISNemes.BU!dha | `X AND F2 AND F3`                             |
| Exploit:Win32/IISNemes.BV!dha | `X AND C1 AND F3`                             |
| Exploit:Win32/IISNemes.BW!dha | `X AND F3 AND F4`                             |
| Exploit:Win32/IISNemes.BX!dha | `X AND D2`                                    |
| Exploit:Win32/IISNemes.BY!dha | `MpIsExchangeAmsiScan AND (C1 OR C2)`         |
| Exploit:Win32/IISNemes.BZ!dha | `MpIsSharePointAmsiScan AND (B1 OR B2 OR B3)` |

The same, with the patterns written out:

```
BT   /(x(a))/
     AND  /..? ... \..\..\webresource.axd?
     AND  /secret/ ... .ashx

BU   sharedsubnew                   AND  .aspx/ ... \..\..?
BV   httpcontext.current.response   AND  .aspx/ ... \..\..?
BW   .aspx/ ... \..\..?             AND  /(x(a))/
BX   /(x(a))/ ... /..?

BY   (Exchange request)     httpcontext.current.response  OR  windowsidentity.getcurrent
BZ   (SharePoint request)   /copyto(  OR  /copytousingpath(  OR  /sp.movecopyutil.copyfile
```

**Behavior:Win32/IISNemes.BY!dha and BZ!dha** contain no text. Each is a 21-byte record with one hash
that was not resolved. They presumably key on the `Exploit:Win32` detections of the same name.

```
BY   0100010200024000001240001c1c795b3200000000
BZ   01000102000240000012400014b6fd083600000000
```

## 7. Network inspection

### NemesIISBlobArtifacts.A

Reported as `Behavior:Win32/NemesIISBlobArtifacts.A!nri`. Runs in Defender's network inspection layer, not AMSI.

```
20 sub-patterns across three request fields (field ids 0x0270, 0x1370, 0x1470)

every field is tested for:
    %e2%80%9c    %e2%80%9d    %e2%80%a8    %u201c    %u201d    %u2028

fields 0x1370 and 0x1470 are also tested for:
    aspnet_webadmin
```

Not decoded: which request field each id is (`0x0270` carries the URL path in a sibling signature), and how many sub-patterns must match.

## 8. Command-line signatures

Each substring has a weight. The signature fires when the weights of the matched substrings reach the threshold.
These match process command lines on the host, but the strings are what an attacker sends as the command, so they also work as request-body indicators.

| Signature                            | Threshold | Substrings (weight)                                          | Effective logic               |
| ------------------------------------ | --------- | ------------------------------------------------------------ | ----------------------------- |
| Trojan:Win32/IISNemes.A!cmd          | 1         | `nemesiis-end` (1)                                           | the string                    |
| Trojan:Win32/CVE-2026-142748.A!MTB   | 3         | `NEMESIIS` (1), `cmd` (1), ` /c` (1)                         | all three                     |
| Trojan:Win32/CVE-2026-142748.B!MTB   | 11        | `NEMESIIS` (10), `echo` (1), `whoami` (1), `reg query` (1), `ipconfig` (1), `base64` (1) | `NEMESIIS` plus any one other |
| Trojan:Win32/WebServerCmdProbe.A!MTB | 1         | `nemesiis`, `whoami`, `hello_`, `zz.txt`, `artx` (1 each)    | any one                       |
| Trojan:Win32/WebServerCmdProbe.A!cmd | 1         | see below (1 each)                                           | any one                       |

**WebServerCmdProbe.A!cmd substrings:**

```
whoami
echo
hello_
marker_
webhook.site
probe.txt
zz.txt
artx
-probe
.b64
JFByb2dyZXNzUHJlZmVyZW5jZT0nU2lsZW50bHlDb250aW51ZSc7ICRFcnJvckFjdGlvblByZWZlcmVuY2U9J0NvbnRpbnVlJwokc2IgPSB7
```

The last entry is base64 for the start of a PowerShell script:

```powershell
$ProgressPreference='SilentlyContinue'; $ErrorActionPreference='Continue'
$sb = {
```

The two `WebServerCmdProbe` signatures fire on a single common string such as `whoami`. They almost
certainly depend on a parent-process condition (a web server worker) defined elsewhere, which was not traced.

## 9. Proof-of-concept script detection

### Trojan:Python/CVE-2026-142748.DH!MTB

```
Nemesiis.L1 AND Nemesiis.L2 AND Nemesiis.L3 AND Nemesiis.L4 AND Nemesiis.L5
```

All five strings from section 3 must be present. This detects the exploit tool on disk, not the attack traffic.
The strings also reveal a marker the tool looks for in responses: `nemesiis-rce:`.

## 10. Related SharePoint signatures

Not named IISNemes, but they sit next to it in the definitions and cover the same servers.

### ClmAuthRCE (tagged CVE-2026-50522 in the definitions)

**Patterns**

| Name               | Pattern                           |
| ------------------ | --------------------------------- |
| WSFedRqstToken     | `requestedsecuritytoken`          |
| WSFedContextInfo.A | `/_api/contextinfo?access_token=` |
| WSFedVtiBin.A      | `/_vti_bin/sharedaccess.asmx`     |
| WSFedVtiBin.B      | `/_vti_bin/publiccdn.ashx`        |
| WSFedVtiBin.C      | `/_vti_bin/wopi.ashx`             |
| WSTrustCookie.A    | `/_trust/default.aspx`            |
| WSTrustCookie.B    | `/_windows/default.aspx`          |
| WSTrustCookie.C    | `/_forms/default.aspx`            |

**Exploit:Script/ClmAuthRCE.BZ**

```
runs when: MpIsSharePointAmsiScan AND WSFedRqstToken
           AND (WSFedContextInfo.A OR WSFedVtiBin.A/B/C OR WSTrustCookie.A/B/C)

lowercase(content name) contains one of:
    /_api/contextinfo
    /_vti_bin/sharedaccess.asmx
    /_vti_bin/publiccdn.ashx
    /_trust/default.aspx
    /_forms/default.aspx
    /_windows/default.aspx
    /_vti_bin/wopi.ashx/

body (at most 5,120,000 bytes):
    v = match  wresult=([^&]+)
    v = url-decode(v)                       -- "+" to space, then %XX
    c = v match  <[%w]*:?Cookie[^>]*>%s*(.-)%s*</[%w]*:?Cookie>

fires when c matches  ^[A-Za-z0-9+/]+[=]*$         -- the cookie value is pure base64
```

**SharePoint.ClmAuthRCE.A** (network inspection, reported as `Behavior:Win32/SharePointClmAuthRCE.A!nri`)

```
record strings:   /_trust/default.aspx     windowspowershell/     wresult=
                  (plus two hashed fields that were not resolved)

script:
    r = raw request, "+" to space, url-decoded, lowercased
    r contains "requestedsecuritytoken"
    AND r matches  <[%w]*:?cookie[^>]*>%s*([a-z0-9+/=]+)%s*</[%w]*:?cookie>
```

### Host behaviors

Process names are stored as hashes (inverted CRC32 of the lowercase UTF-16 path suffix) and were recovered by brute force.

| Behavior                         | Content                                                      |
| -------------------------------- | ------------------------------------------------------------ |
| SuspSharePointInstance.A, .D, .G | `\inetsrv\w3wp.exe` with a command line containing `-ap "sharepoint`, spawning `\mshta.exe`, `\powershell.exe`, `\certutil.exe` or `\cmd.exe` |
| SuspSharePointInstance.A!Ofn     | Same, with the child matched by original file name           |
| SuspSharePointInstance.B         | Same w3wp, with a file event under `\microsoft shared\web server extensions\` … `\template\layouts\`, or under `\inetpub\wwwroot\` |
| SuspSharePointInstance.H         | Same w3wp, with a file under `\microsoft shared\web server extensions\` … `\template\layouts\` ending `.asp`, `.ashx` or `.asmx` |
| SuspSharePointInstance.C, .I     | `\inetsrv\w3wp.exe` with a network event `destport=445;`     |
| SharePointLoadShell.A, .G        | `\inetsrv\w3wp.exe` (`-ap "sharepoint`) with `\powershell.exe` and `microsoft.sharepoint.powershell` |
| SharePointLoadShell.A!Ofn        | Same, with `powershell.exe` matched by original file name    |

The `.G`, `.H` and `.I` variants add one trailing condition (an unresolved hash) to `.A`, `.B` and `.C`.

## 11. Notes for rule authors

- **Normalise first.** The classifiers decode `%XX` and `%uXXXX` twice, lowercase, and convert `\` to `/` before matching. A rule that skips this will miss encoded variants. In ModSecurity terms: `t:urlDecodeUni` applied twice, `t:lowercase`, and backslash normalisation.
- **Whitespace is stripped for the pattern layer.** `sharedsubnew` in section 3 corresponds to `shared\s*sub\s*new` on the wire.
- **Translate Lua patterns, do not paste them.** `%s` becomes `\s`, `%d` becomes `\d`, `%.` becomes `\.`, `.-` becomes `.*?`. `%b()` has no direct PCRE equivalent; use a recursive group or an approximation.
- **Highest-signal indicators for a web tier:**
  - Any UNITOK token in the path of a request to an `.aspx` resource.
  - `.aspx/` followed by PATH_INFO containing a double quote (ASCII or Unicode), a comma, digits and `)`.
  - `/(x(a))/` or similar cookieless-session segments together with `/..?` or `\..\..`.
  - `webresource.axd?` appearing inside a query string.
  - `X-Original-URL`, `X-Rewrite-URL` or `URLScan-Original-URL` headers carrying any of the above.
- **Lower-signal on their own:** `/copyto(`, `/sp.movecopyutil.copyfile`, `httpcontext.current.response` and the command-line strings. Defender only uses these in combination; do the same.

## 12. Limits of this analysis

- The logic was read from bytecode disassembly by hand. The `IISNemes.B!amsi` class table condenses a function of about 285 instructions and is the part most likely to contain a mistake in an edge case.
- The gap operator in `TwistetTin.D2` uses an opcode whose exact bound was not confirmed.
- In the network inspection records, the field ids and the match-count logic were not decoded.
- In the behavior records, the strings and process names are reliable; event types and ordering are inferred from the record layout, not from a documented format.
- Several hashes were not resolved: one each in `Behavior:Win32/IISNemes.BY!dha` and `BZ!dha`, two in `SharePoint.ClmAuthRCE.A`, and one in each of the `.G/.H/.I` behavior variants.
- Signatures can change with any definition update. This reflects the package downloaded on 2026-12-10.
