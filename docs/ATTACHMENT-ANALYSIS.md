# Attachment static analysis

MailHook inspects attachments statically: nothing is executed, no macro is
extracted to disk, and every parser read is bounded. Three scanners are
provided in `app/scanners/`:

| Scanner | File | Input |
| --- | --- | --- |
| `oleinspect` | `oleinspect.go`, `macro_extract.go` | OLE2 compound files (`.doc`, `.xls`, `.ppt`, `.msi`, …) and OOXML packages (`.docm`, `.xlsm`, `.pptm`, …) |
| `pdfinspect` | `pdfinspect.go`, `pdf_objects.go`, `pdf_js_extract.go` | PDF documents, raw byte inspection plus the pdfcpu object graph |
| `pdfqr` | `pdfqr.go` | PDF image XObjects, QR decoding with gozxing |

All implement the usual `Name`/`Scan`/`IsEnabled`/`SetEnabled` scanner shape
and return `pipeline.ScanResult` values with a JSON `Matches` payload. They are
disabled only via `SetEnabled(false)` or a persisted
`scanner_<name>_enabled` setting once wired into `allScanners`.

## OLE2 and OOXML (`oleinspect`)

### OLE2 compound files

A file starting with `D0 CF 11 E0 A1 B1 1A E1` is treated as an OLE2 compound
file. The whole buffer is searched (case-insensitively, ASCII and UTF-16LE, up
to 32 MiB) for:

- VBA project streams: `VBA`, `_VBA_PROJECT`, `Macros`;
- auto-exec triggers: `AutoOpen`, `AutoExec`, `Document_Open`,
  `Workbook_Open`;
- embedded PE executables: an `MZ` header whose `e_lfanew` points at a valid
  `PE\0\0` signature.

### VBA extraction (`macro_extract.go`)

When the CFB parses, the `VBA/dir` project stream is walked record by record
(`PROJECTCODEPAGE`, `PROJECTMODULES`, `MODULENAME`, `MODULESTREAMNAME`,
`MODULEOFFSET`, `MODULETERMINATOR`) with bounds checks on every record. Each
referenced module stream is decompressed with the MS-OVBA algorithm
(`0x01` container, 16-bit chunk headers, 4096-byte chunks, copy tokens
validated against the current output position) and decoded with `x/text` using
the declared code page (Windows-125x, DOS code pages, Shift-JIS, GBK,
GB18030, EUC-KR, Big5, UTF-8 and UTF-16LE; unknown pages fall back to 1252).
A module stream without the `0x01` container is treated as raw uncompressed
source. `vbaProject.bin` members of OOXML packages go through the same
extractor; a non-CFB `vbaProject.bin` is treated as one raw source module.

Limits: 8 MiB project, 256 modules, 8 MiB per module, 16 MiB decoded source in
total, 65536 compressed chunks per module.

### Bounded VBA interpreter (`vba/`)

The extracted source is interpreted abstractly, never executed:

- tokenizer: line continuation, `'`/`Rem` comments, `""`-escaped strings,
  hex/octal numbers, type suffixes, bracketed identifiers;
- permissive parser: declarations, assignment, `If`/`ElseIf`/`Else`,
  `For` (constant bounds) / `For Each`, `Do`/`While`/`Wend`, `With`,
  `Select Case`, calls (with and without parentheses), `Exit`, labels,
  `On Error Resume Next`; `GoTo` stops the procedure;
- value lattice: `Unknown` or at most four constants, plus bounded arrays;
- whitelisted intrinsics: `Chr`, `ChrW`, `StrReverse`, `Replace`, `Split`,
  `Join`, `Left`/`Right`/`Mid`, `InStr`, `Len`, `LCase`/`UCase`, `Trim`,
  `Space`, `String`, `CStr`/`CInt`/`CLng`/`Val`, `Hex`, `Oct`, `Asc`,
  `Array`, `UBound`/`LBound`, and base64/hex decoders when a function is
  explicitly named as one (`Base64Decode`, `HexToString`, …);
- user functions are followed with a call-depth cap; there is no file,
  network, process or registry access.

Hard limits per module: 200k tokens, 500k steps, 4096 produced strings,
64 KiB per string, 4 MiB of string data, 10k array elements, call depth 8,
10k loop iterations, 512 variables. Context cancellation is checked while
executing, and a panic is recovered at module boundaries so one malformed
module cannot stop the others.

### Behavioural tokens

| Token | Meaning | Severity |
| --- | --- | --- |
| `vba_autoexec` | auto-exec entry point (`AutoOpen`, `Workbook_Open`, …) | marker |
| `vba_shell` | command execution sink | high |
| `vba_powershell` / `vba_cmd` / `vba_mshta` / `vba_wscript` | specific command family | high |
| `vba_download` | network fetch (`XMLHTTP`, `URLDownloadToFile`, …) | high |
| `vba_file_write_startup` | file written to a Startup path | high |
| `vba_registry_run` | Run/RunOnce registry persistence | high |
| `vba_scheduled_task` | scheduled-task creation | high |
| `vba_wmi` | WMI process/startup access | high |
| `vba_credential_access` | credential/browser-secret access | critical |
| `vba_sandbox_evasion` | VM/sandbox/debugger checks | high |
| `vba_download_execute` | download **and** execute in one call graph | critical |
| `vba_encoded_execute` | base64/hex-derived data reaches an exec sink | critical |
| `vba_encoded` | base64/hex-looking origin data | weak |
| `vba_obfuscation` | `Chr`/`StrReverse`/`Replace`/decoder chains (≥4) | weak |
| `vba_environ` | `Environ()` access | weak |
| `vba_url` / `vba_ip` | recovered URL / IP address | weak |

Findings carry `module`, `line` and a bounded, escaped `evidence` string.
Composites are only emitted when both ends occur in the same execution trace
(the same entry point and its callees).

### Token vocabulary (non-interpreter)

| Token | Meaning | Typical verdict |
| --- | --- | --- |
| `ole_macro` | VBA project stream in an OLE2 file | suspicious |
| `ole_autoexec` | Auto-exec trigger in an OLE2 file | suspicious |
| `ole_embedded_executable` | PE image embedded in an OLE2 file | malicious |
| `ooxml_macro` | `vbaProject.bin` in an OOXML package | suspicious |
| `ooxml_autoexec` | Auto-exec trigger inside `vbaProject.bin` | suspicious |
| `ooxml_external_link` | External relationship / external workbook part | suspicious |
| `dde_field` | DDE field instruction | high |
| `xlm_macro` | Excel 4.0 macro or dialog sheet | high |
| `ooxml_embedded_executable` | PE image shipped as an OOXML member | malicious |
| `ooxml_archive_bomb` | OOXML package with more than 2000 members | suspicious |

Verdict rules: any critical VBA token → `malicious` (95); an embedded
executable → `malicious` (90); a high indicator plus an auto-exec marker →
`malicious` (90); a high indicator alone → `suspicious` (75); everything else
→ `suspicious` (55). No finding → `clean`. Findings are de-duplicated and
capped at 64 per email.

## PDF (`pdfinspect`)

`pdfinspect` has two layers. A cheap raw scan walks every `/Name` token,
decodes `#XX` escapes (`/J#61vaScript` is `/JavaScript`), and classifies the
result; it is intentionally tolerant of malformed files and handles
incremental updates because every name in the byte stream is visited. The
pdfcpu object graph then supplies names (and `/JS` payloads) hidden in object
streams and compressed streams, under strict parser limits.

### JavaScript analysis (`pdf_js_extract.go`, `pdfjs/`)

`/JS` values are collected from raw bytes (balanced literal strings with
escapes, hex strings, indirect references and their stream/string objects)
and from the object graph (string, hex, array and decoded JavaScript streams;
only `/JS` streams are decoded). Each blob is deobfuscated by a whitelisted,
non-executing JavaScript evaluator:

- `unescape`, `decodeURIComponent`, `atob`, `String.fromCharCode`,
  `parseInt(s, 16)`, string `replace`/`split`/`substring`/`slice`/`charAt`/
  `concat`/case methods, array `join`/`reverse`/`slice` and indexing;
- `eval(...)` is unwrapped textually up to depth 5; nothing is executed.

| Token | Meaning | Score |
| --- | --- | --- |
| `pdf_js_shellcode` | dense `\xNN`/`%uNNNN` buffer with NOP/int3, or a long hex buffer | +45 |
| `pdf_js_command` | `powershell`, `cmd.exe`, `mshta`, `certutil`, … | +35 |
| `pdf_js_exfil` | `XMLHttpRequest`, `sendBeacon`, `fetch`, `.send(` | +25 |
| `pdf_js_launch` | `app.launchURL`, `exportDataObject`, `submitForm` | +20 |
| `pdf_js_url` | recovered URL (or IP) | +10 once |
| `pdf_js_eval` | `eval` present | +10 |
| `pdf_js_obfuscated` | ≥2 decode/transform operations or nested eval | +10 |

The JS score is capped at 100 and added to the name-based score below.

### Name-based token vocabulary

| Token | PDF name(s) |
| --- | --- |
| `pdf_javascript` | `/JavaScript`, `/JS` |
| `pdf_openaction` | `/OpenAction` |
| `pdf_aa` | `/AA` (additional actions) |
| `pdf_launch` | `/Launch` |
| `pdf_embeddedfile` | `/EmbeddedFile` |
| `pdf_richmedia` | `/RichMedia` |
| `pdf_gotoe` | `/GoToE` |
| `pdf_submitform` | `/SubmitForm` |
| `pdf_importdata` | `/ImportData` |
| `pdf_uri` | `/URI` |
| `pdf_obfuscated_name` | any escaped name that decodes to a sensitive name |
| `pdf_incremental_update` | more than one `%%EOF` or any `/Prev` |

Scoring: `/Launch` 40, `/RichMedia` 35, `/EmbeddedFile` 30, `/JavaScript` 30,
`/AA` 20, `/OpenAction` 15, obfuscated name 15, `/GoToE`/`/SubmitForm`/
`/ImportData` 10, incremental update 5, `/URI` 1 (5 when more than 20), plus
the JavaScript weights above. Score ≥ 70 → `malicious`, ≥ 25 → `suspicious`,
otherwise `clean` (a PDF with only `/URI` links is clean but still reports the
`pdf_uri` count). `PDFFinding` carries an optional `evidence` field.

JavaScript bounds: 64 blobs, 256 KiB per blob, 1 MiB in total, 50k shared
deobfuscation steps, eval depth 5.

## QR codes in PDFs (`pdfqr`)

`pdfqr` walks `stream … endstream` pairs, keeps those whose object dictionary
declares `/Subtype /Image`, and rebuilds a Go image from:

- `DCTDecode` (JPEG) streams;
- `FlateDecode` and uncompressed 8-bit `DeviceGray` / `DeviceRGB` samples,
  including the PNG/TIFF predictors (`/Predictor 10–15`).

Each image is fed to `gozxing`'s QR reader. Only absolute `http(s)` URLs are
reported. When no image decodes, `/URI` values within 300 bytes of QR-like text
(`qr`, `scan`) are reported instead.

Limits: 32 images per PDF, 8 MiB per compressed image, 16 MiB inflated,
4096×4096 pixels, 32 URLs, 5 second context timeout. Matches are
`[{"url": "...", "source": "image|text"}]`; any hit yields `suspicious`
(score 55).

## Resource bounds

| Limit | Value |
| --- | --- |
| Attachment bytes inspected (OLE/PDF) | 32 MiB |
| OOXML members | 2000 |
| OOXML bytes read per member | 16 MiB |
| OOXML bytes read per package | 64 MiB |
| MZ candidates examined | 128 |
| Findings per email | 64 |
| VBA project / module / total source | 8 MiB / 8 MiB / 16 MiB |
| VBA modules / chunks | 256 / 65536 |
| VBA tokens / steps / loops | 200k / 500k / 10k |
| VBA strings / string bytes | 4096 / 4 MiB |
| VBA array / call depth / vars | 10k / 8 / 512 |
| PDF names counted per token | 1000 |
| PDF JS blobs / bytes / steps | 64 / 1 MiB / 50k |
| QR images per PDF | 32 |

Every index is bounds-checked before use, so truncated or hostile inputs
cannot panic. ZIP members are read through `io.LimitReader`, zlib output is
capped with `io.LimitReader` as well, and the VBA/JS interpreters enforce their
own step budgets.

## Wiring

These scanners are not yet registered in `main.go`; see the wiring report in
the change description. Registration follows the existing pattern:

```go
oleInspect := scanners.NewOLEInspect()
pdfInspect := scanners.NewPDFInspect()
pdfQR := scanners.NewPDFQR()
allScanners := []pipeline.Scanner{..., oleInspect, pdfInspect, pdfQR}
```

and a matching `stageTimeouts` entry (`oleinspect: 2s`, `pdfinspect: 3s`,
`pdfqr: 5s`) in `app/pipeline/pipeline.go`.
