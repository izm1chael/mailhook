# Attachment static analysis

MailHook inspects attachments statically: nothing is executed, no macro is
extracted to disk, and every parser read is bounded. Three scanners are
provided in `app/scanners/`:

| Scanner | File | Input |
| --- | --- | --- |
| `oleinspect` | `oleinspect.go` | OLE2 compound files (`.doc`, `.xls`, `.ppt`, `.msi`, …) and OOXML packages (`.docm`, `.xlsm`, `.pptm`, …) |
| `pdfinspect` | `pdfinspect.go` | PDF documents, raw byte inspection |
| `pdfqr` | `pdfqr.go` | PDF image XObjects, QR decoding with gozxing |

All three implement the usual `Name`/`Scan`/`IsEnabled`/`SetEnabled` scanner
shape and return `pipeline.ScanResult` values with a JSON `Matches` payload.
They are disabled only via `SetEnabled(false)` or a persisted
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

### OOXML packages

ZIP packages containing `[Content_Types].xml`, a `word/`, `xl/` or `ppt/`
tree, or a `vbaProject.bin` are inspected member by member. Ordinary ZIPs are
left to `archiveinspect`.

- `vbaProject.bin` → VBA macro; its content is also searched for auto-exec
  trigger names.
- `xl/macrosheets/*` and `xl/dialogsheets/*` → Excel 4.0 (XLM) macro sheets.
- `*externalLink*` parts and `.rels` relationships with
  `TargetMode="External"` → external resource fetch (remote template,
  external workbook).
- DDE instructions (`DDEAUTO`, `DDE `) in document, settings, workbook,
  worksheet or slide XML.
- Executable extensions (`.exe`, `.dll`, `.js`, `.vbs`, `.lnk`, …) whose first
  4 KiB contain a valid PE header.

### Token vocabulary

| Token | Meaning | Typical verdict |
| --- | --- | --- |
| `ole_macro` | VBA project stream in an OLE2 file | suspicious |
| `ole_autoexec` | Auto-exec trigger in an OLE2 file | suspicious |
| `ole_embedded_executable` | PE image embedded in an OLE2 file | malicious |
| `ooxml_macro` | `vbaProject.bin` in an OOXML package | suspicious |
| `ooxml_autoexec` | Auto-exec trigger inside `vbaProject.bin` | suspicious |
| `ooxml_external_link` | External relationship / external workbook part | suspicious |
| `dde_field` | DDE field instruction | suspicious |
| `xlm_macro` | Excel 4.0 macro or dialog sheet | suspicious |
| `ooxml_embedded_executable` | PE image shipped as an OOXML member | malicious |
| `ooxml_archive_bomb` | OOXML package with more than 2000 members | suspicious |

Verdict rules: macro **and** auto-exec trigger, or any embedded executable →
`malicious` (score 90). Any other finding → `suspicious` (score 55). No
finding → `clean`. Findings are de-duplicated and capped at 64 per email.

## PDF (`pdfinspect`)

`pdfinspect` does not use a full PDF parser. It walks every `/Name` token,
decodes `#XX` escapes (`/J#61vaScript` is `/JavaScript`), and classifies the
result. This is intentionally tolerant of malformed files and handles
incremental updates because every name in the byte stream is visited.

### Token vocabulary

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
`/ImportData` 10, incremental update 5, `/URI` 1 (5 when more than 20).
Score ≥ 70 → `malicious`, ≥ 25 → `suspicious`, otherwise `clean` (a PDF with
only `/URI` links is clean but still reports the `pdf_uri` count).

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
| PDF names counted per token | 1000 |
| QR images per PDF | 32 |

Every index is bounds-checked before use, so truncated or hostile inputs
cannot panic. ZIP members are read through `io.LimitReader`, and zlib output is
capped with `io.LimitReader` as well.

## Wiring

These scanners are not yet registered in `main.go`; see the wiring report in
the change description. Registration follows the existing pattern:

```go
oleInspect := scanners.NewOLEInspect()
pdfInspect := scanners.NewPDFInspect()
pdfQR := scanners.NewPDFQR()
allScanners := []pipeline.Scanner{..., oleInspect, pdfInspect, pdfQR}
```

and a matching `stageTimeouts` entry (`oleinspect: 2s`, `pdfinspect: 1s`,
`pdfqr: 5s`) in `app/pipeline/pipeline.go`.
