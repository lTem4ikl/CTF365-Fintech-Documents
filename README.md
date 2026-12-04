## UraloBank .NET Single-File Bundle Analysis

### Sample Information

| Field    | Value                                                              |
| -------- | ------------------------------------------------------------------ |
| Filename | УралоБанк о Финт‮ xcod.exe                   |
| SHA256   | `FFC84D8C8529FAA5EA12A3360111DF205AB15A497CDA50582B4B6808A4C56F33` |
| Platform | Windows x64                                                        |
| Size     | 666.49 KB                                                          |

### Overview
<img width="775" height="513" alt="изображение" src="https://github.com/user-attachments/assets/34dc46b1-727c-4842-8fd0-4d4c0b858472" />

> In this write-up we solve an easy reverse-engineering challenge from the Codeby
CTF365 platform: a dropper disguised as a "leaked" UraloBank fintech document

### Identification: not C++, but a .NET single-file bundle

#### First-pass triage yielded the following:

<img width="775" height="444" alt="изображение" src="https://github.com/user-attachments/assets/4a667a49-0390-433f-96a7-50a6ddaf1fe9" />
<img width="775" height="503" alt="изображение" src="https://github.com/user-attachments/assets/1e496088-e7f4-46d0-a052-d5ecc3e630a3" />

&nbsp;

| Tool | Observation |
| --- | --- |
| DiE | PE64, MSVC 19.36 (VS2022 17.6), language: **C/C++**, overlay: Binary |
| pestudio | entropy **3.690** (not packed), EP `0x11AD0` inside `.text`, `.NET > module = n/a` |
| pestudio strings | `hostfxr.dll`, `single-file apps`, `UraloBank.dll`, `System.Net.Http`, three 64-hex values |

<br>

DiE's `C/C++` and pestudio's `.NET = n/a` are both **correct — about the wrapper**.
The outer PE64 is the native .NET **apphost** stub; the managed payload lives in the
overlay as a single-file bundle. Evidence:

1. **Debug directory (RSDS):** PDB path
   `D:\a\_work\1\s\artifacts\obj\win-x64.Release\corehost\apphost\standalone\apphost.pdb`

   > the CI build path of the .NET apphost, not of any user project
   
2. **.rdata strings:** `hostfxr.dll`, `hostfxr_main_bundle_startupinfo`, `The required library %s does not support single-file apps.`, `https://aka.ms/dotnet-core-applaunch?`
   
    > corehost bundle-resolution code
    
3. **Overlay strings:** `UraloBank.dll`, `Program`, `System.Net.Http`, `Start`,
   
   > plus three 64-hex SHA-256 values bundle manifest entries and metadata of the embedded assembly
   
4. **Version resource:** `OriginalFilename = UraloBank.dll`, version `1.3.3.7`
   
   > the apphost resource patched with the managed assembly's identity


<br>

> A regular .NET PE carries a CLR
header (COM Descriptor directory), but here the managed assembly is not part of the
PE at all — it is appended after it as a single-file bundle. The PE body holds only
the native apphost, so there is simply nothing for pestudio or DiE to flag as .NET
>
> <br>
>
> The same split is visible in pestudio's `location` column: `.rdata` strings
(`hostfxr.dll`, error messages) are Microsoft's apphost code — noise; overlay
strings (`UraloBank.dll`, `System.Net.Http`, the URL, the SHA-256 values) are the
embedded assembly — signal

<br>

Bonus observation: the original filename embeds **U+202E RIGHT-TO-LEFT OVERRIDE**
(MITRE ATT&CK T1036.002). The true name ends in `.exe`, but Explorer renders the
reversed tail as a `.docx`-looking name — the social-engineering layer of the lure



### Bundle extraction
The managed payload is not inside the PE body, so dnSpy cannot open the outer exe
directly. The bundle is unpacked statically:

    sfextract "sample.exe" -o out/

    out/UraloBank.dll                 262 KB   managed payload
    out/UraloBank.deps.json           1 KB
    out/UraloBank.runtimeconfig.json  1 KB

### Payload: two-layer crypto behind a dead drop

`UraloBank.dll` decompiles cleanly in dnSpy. `Program.Main()` is a four-step
pipeline with two independent crypto layers: AES-256-CBC over data fetched from
the network, and a single-byte XOR over a static buffer that holds the flag

**Step 1 — dead drop.**

```csharp
string text = "https://codeby.net/members/zerros.210797/";
using (HttpClientHandler _0x_hnd = new HttpClientHandler { AllowAutoRedirect = true })
using (HttpClient _0x_cli = new HttpClient(_0x_hnd))
{
    _0x_cli.DefaultRequestHeaders.Add("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ...");
    _0x_cli.DefaultRequestHeaders.Add("Accept", "text/html,application/xhtml+xml,...");
}
```

The "C2" is a member profile page on the Codeby forum — a dead drop: payload
data hidden in plain sight on a legitimate site. Browser-like headers mask the
automated client

**Step 2 — marker extraction.**

```csharp
Match match = Regex.Match(await _0x_cli.GetStringAsync(text),
    "R2GUL@RBYT2S###([0-9a-fA-F]+)###R2GUL@RBYT2S");
if (!match.Success) return;
byte[] array = Convert.FromHexString(match.Groups[1].Value);
if (!match.Success || array.Length < 16) return;
```

A hex blob is cut out of the page HTML between two literal markers and turned
into bytes. No blob — silent exit; the outer `try/catch (Exception)` swallows
every error, so a failed fetch leaves no trace

**Step 3 — AES-256-CBC (layer 1, network-dependent).**

```csharp
byte[] array2 = new byte[16];                  // IV
byte[] array3 = new byte[array.Length - 16];   // ciphertext
Buffer.BlockCopy(array, 0, array2, 0, 16);
Buffer.BlockCopy(array, 16, array3, 0, array3.Length);
byte[] array4 = Program._0xDF(array3, Program._0xCC_k, array2);
```

The blob splits into IV and ciphertext; `_0xDF` is a textbook AES-256-CBC/PKCS7
decryptor, and the key `_0xCC_k` is glued in the static constructor from two
hardcoded arrays (`_0xAA1 || _0xBB2`, 32 bytes). This layer only works with a
live fetch — and, as it turns out, is not needed for the flag at all

**Step 4 — single-byte XOR (layer 2, fully static).**

```csharp
byte[] array5 = new byte[] { 2, 21, 7, 114, 119, 116, 58, 7, 45, 1,
    38, 30, 4, 47, 34, 51, 24, 49, 53, 4, 37, 30, 54, 112, 53, 41,
    30, 37, 51, 113, 49, 49, 36, 19, 60 };
byte b = 65;                                   // 0x41
_0x7F2A._0x9C(array4, array5, b);              // prints array5 ^ b
```

The flag is not fetched — it is embedded, hidden under a one-byte XOR.
`array5 ^ 0x41` yields the answer; the AES plaintext `array4` is passed to the
same helper, but the flag does not depend on it. The network stage is theatre
for the task legend ("hidden network request"): the real answer never leaves
the file

### Flag recovery
<img width="1500" height="591" alt="изображение" src="https://github.com/user-attachments/assets/24103695-b5bf-4e2b-8cfd-1446c48ad696" />
The flag is recovered purely statically: no detonation, no network fetch, no
second stage. The AES layer would only matter if we wanted the decoy payload
the dropper downloads for show
