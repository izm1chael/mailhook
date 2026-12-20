# YARA rules

MailHook's YARA scanner loads every `.yar` file below this directory
recursively and hot-reloads when files change. `.keep` files keep the empty
directories in git; they are ignored by the scanner.

```
rules/
├── custom/    # MailHook-maintained starter rules (MIT)
├── macros/    # place third-party macro/document rules here
├── malware/   # place third-party malware-family rules here
└── phishing/  # place third-party phishing rules here
```

## Starter rules

`custom/*.yar` contains small, self-authored heuristics for common email
threats: executable and double-extension attachments, HTML smuggling,
macro-enabled documents and credential-phishing forms. They are deliberately
conservative and are **not** a replacement for ClamAV, the URL feeds or the
other MailHook scanners. Review matches before treating them as definitive,
and tune or disable individual rules for your environment.

## Adding third-party rulesets

Copy rule files into the matching subdirectory (or any subdirectory) and keep
their license and attribution files alongside them. The scanner only reads
`.yar` files, so a `LICENSE`/`README` in the same directory is safe.

Common sources and their license constraints:

| Source | License | Notes |
| --- | --- | --- |
| [YARA Forge](https://github.com/YARAHQ/yara-forge) | Mixed, per rule | Aggregate of many upstream rulesets. Check each rule's `meta.license` and the bundled license files; only ship rules whose license you can comply with. |
| [signature-base](https://github.com/Neo23x0/signature-base) | Detection Rule License (DRL) 1.1 | Free use and modification with attribution; redistribution of the rules must retain the DRL terms. Read the license text before bundling. |
| [ReversingLabs YARA rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | MIT | Keep the copyright and permission notice when redistributing. |
| [ESET YARA rules](https://github.com/eset/malware-ioc) | BSD-2-Clause | Keep the copyright notice, conditions and disclaimer when redistributing. |

Rules copied from a third party remain under their original license; the MIT
license of this repository only covers the rules in `custom/`.

## Compiling and testing rules

The scanner uses libyara 4.x. To check that the whole tree compiles:

```sh
yara -r rules/ path/to/sample.eml
```

`yarac` can compile the rules without scanning:

```sh
find rules -name '*.yar' -print0 | xargs -0 yarac /tmp/rules.compiled
```

A `make yara-check` target that runs `yarac` over `rules/` would be a useful
addition to the root Makefile; it is intentionally not added here because the
Makefile is maintained separately. Without the YARA CLI installed, the rules
can also be compiled through `go-yara` (used by `app/scanners`).
