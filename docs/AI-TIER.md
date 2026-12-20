# The AI scanner tier

MailHook's `ai` build tag adds two local ONNX models to the scan pipeline:
a DistilBERT **phishing-URL classifier** and a character-level CNN for
**algorithmically generated domains (DGA)**. Both run in-process through
ONNX Runtime; no message content leaves the host. Without the `ai` tag the
scanner is a no-op stub (`scanners/onnx_stub.go`).

This document covers the model cards, score semantics and calibration, how to
evaluate the models with `modeleval`, how to read the metrics for an email
gateway, known limitations, and the tuning workflow.

---

## 1. Model cards

### 1.1 DistilBERT phishing URL classifier

| | |
| --- | --- |
| Source | `cybersectony/phishing-email-detection-distilbert_v2.4.1` (Hugging Face) |
| File | `scanners/models/distilbert-phishing/{model.onnx,tokenizer.json}` |
| Input | One URL string (max 4000 characters, then WordPiece-tokenized). The sequence length is dynamic: the longest sequence in the batch, capped at 512, with a matching attention mask (no padding to 512). `input_ids` + `attention_mask` |
| Output | Logits over 2 or 4 classes (class count read from the ONNX output shape, fallback 4) |
| Score | Phishing probability: 2 classes → `P(class 1)`; 4 classes → `P(class 1) + P(class 3)` (`phishing_url` + `phishing_url_alt`); otherwise `P(class 1)` |
| Threshold | `0.92` by default (`MAILHOOK_ONNX_BERT_THRESHOLD`) |
| Verdict | `malicious` when the (calibrated) score is **strictly greater** than the threshold |
| Aggregation | Run per URL in the message; the highest score wins. The detail string names the URL. |

This is a **URL classifier, not an email-body classifier**: it does not read
the prose of the message, only the URLs the pipeline extracted. BEC/body
analysis is handled by the separate `bec` scanner.

### 1.2 DGA CNN

| | |
| --- | --- |
| Source | `Reynier/dga-cnn` (Hugging Face) |
| File | `scanners/models/dga-cnn/model.onnx` |
| Input | One registrable domain (eTLD+1), lowercased, encoded as characters: `a-z` → 1–26, `0-9` → 27–36, `-` → 37, `.` → 38, `_` → 39, anything else/padding → 0; fixed length 75 (the model's `MAXLEN`) |
| Output | Logits over 2+ classes (class count from the output shape, fallback 2) |
| Score | `P(class 1)` (softmax) |
| Threshold | `0.80` by default (`MAILHOOK_ONNX_DGA_THRESHOLD`) |
| Verdict | `suspicious` when the (calibrated) score is strictly greater than the threshold |
| Aggregation | Run once per unique registrable domain; the highest score wins. |

**Licensing:** the DGA model has **no license file**. Redistribution terms are
unclear until confirmed with the upstream author; see
`scanners/models/README.md`.

### 1.3 Tranco greylist

`scanners/models/tranco-top10k.txt` (Tranco top-10k, CRLF line endings) is a
skip-list, not a model. A hostname is skipped when it or its **registrable
domain** (public-suffix eTLD+1) is listed, so `accounts.google.com` is skipped
because `google.com` is listed. Using eTLD+1 rather than walking every parent
label matters for shared public suffixes: `foo.github.io` is a distinct
registrable domain and is *not* greylisted just because `github.io` is popular
(the old label walk did exactly that). This prevents the models from flagging
popular domains and their auth/CDN subdomains. In evaluation no greylisting is
applied (see §4), which makes measured false-positive rates an upper bound
for the deployed pipeline.

---

## 2. Score semantics and calibration

`ONNXScanner` exposes the raw model probabilities:

- `ScoreURL(rawURL) (float64, error)` – raw DistilBERT phishing probability.
- `ScoreDomain(domain) (float64, error)` – raw DGA probability.

Both run the same inference functions (`runBERT`, `runDGA`) as `Scan`, so an
evaluation cannot drift from production scoring. Before thresholding, `Scan`
applies a **Platt calibration**:

```
p' = sigmoid(A * logit(p) + B)        // p clamped to [1e-6, 1-1e-6]
```

- Identity is `A = 1, B = 0`; the zero value is also treated as identity, so an
  unconfigured scanner never changes a score.
- `SetCalibration(PlattCalibration{A, B})` / `Calibration()` configure it.
- `SetThresholds(bert, dga)` / `Thresholds()` configure the decision
  thresholds. Values outside `(0,1)` are ignored, so `0` keeps the current
  value. Defaults are unchanged: `0.92` (URL) and `0.80` (DGA).
- `FitPlatt(samples)` fits `A` and `B` from labelled scores with Newton's
  method (Platt's smoothed targets). `PlattCalibration.Inverse` undoes `Apply`.

Calibration only changes the probability scale; it does **not** change the
ranking of samples (for `A > 0`), so precision/recall at a given operating
point only change because the threshold is expressed on the calibrated scale.
Fit it when you want the threshold to mean "probability of phishing", or when
you want to compare scores across model versions.

---

## 3. Running `modeleval`

The harness lives in `cmd/modeleval` and is built with the `ai` tag. It needs
the embedded models (or `MAILHOOK_ONNX_MODELS_DIR`) and `libonnxruntime` at
runtime. The shared library is loaded from the system library path by default;
set `ONNXRUNTIME_LIB_PATH` to point at a specific `libonnxruntime.so`.

```sh
# From app/
go run -tags ai ./cmd/modeleval                       # bundled fixture, markdown
go run -tags ai ./cmd/modeleval -json                 # JSON
go run -tags ai ./cmd/modeleval -step 0.01 -pr -roc -ece
go run -tags ai ./cmd/modeleval -samples my.jsonl -split time -bootstrap 500
go run -tags ai ./cmd/modeleval -base-rate 0.01 -per-source -email-level
go run -tags ai ./cmd/modeleval -compare old.json new.json
```

### Flags

| Flag | Default | Meaning |
| --- | --- | --- |
| `-samples` | `scanners/testdata/ai_eval_samples.csv` | Labelled samples (`.csv` or `.jsonl`) |
| `-model` | `auto` | `auto` uses each sample's kind; `url` or `dga` forces one model |
| `-models-dir` | empty | Disk fallback for missing embedded models |
| `-fpr-cap` | `0.001` | Maximum FPR for the recommended threshold (0.1%, the quarantine budget) |
| `-min`, `-max`, `-step` | `0.05`, `0.95`, `0.05` | Threshold sweep |
| `-platt-a`, `-platt-b` | `0`, `0` | Calibration applied before the sweep (`0` = identity) |
| `-fit` | `false` | Fit and print Platt parameters per model |
| `-json` | `false` | Emit JSON instead of markdown |
| `-split` | `none` | Evaluate the held-out test split: `none`, `random`, `time` or `group` |
| `-seed` | `42` | Seed for splits and bootstrap (results are deterministic) |
| `-train-fraction` | `0.5` | Fraction of samples used for training when `-split` is set |
| `-bootstrap` | `200` | Bootstrap resamples for 95% confidence intervals (`0` disables) |
| `-base-rate` | `0` | Target positive prevalence for reweighting (`0` disables) |
| `-pr` | `false` | Print the precision-recall curve |
| `-roc` | `false` | Print the ROC curve |
| `-ece` | `false` | Print the calibration (reliability) bins |
| `-per-source` | `false` | Break metrics down by sample source |
| `-email-level` | `false` | Aggregate URL samples per email (message id) before metrics |
| `-compare` | empty | Compare saved JSON reports: `-compare old.json [new.json]` |

`-compare old.json new.json` compares two saved reports offline (no models
needed); `-compare old.json` compares the saved report against the current
run. The paired McNemar test needs the per-sample scores stored in the JSON
report, so both reports must be generated by this harness version from the
same sample file and order.

### Sample formats

```csv
value,label,kind,timestamp,source,campaign,sender,message_id
https://paypa1-secure.com/verify,1,url,2026-01-02T03:04:05Z,feed-a,camp-1,a@b.c,m1
google.com,0,domain,,feed-b,,,
```

```jsonl
{"value":"https://paypa1-secure.com/verify","label":true,"kind":"url","timestamp":"2026-01-02T03:04:05Z","source":"feed-a","campaign":"camp-1","sender":"a@b.c","message_id":"m1"}
{"value":"google.com","label":false,"kind":"domain"}
```

- `value` is required and non-empty.
- `label` accepts `1/0`, `true/false`, `malicious/benign` (and a few synonyms).
  A missing or unknown label is an error, reported with the line number.
- `kind` is optional: `url` (DistilBERT, default) or `domain` (DGA).
- `timestamp` (RFC3339 or `YYYY-MM-DD`) is needed for `-split time`;
  `source`, `campaign` and `sender` drive `-per-source` and `-split group`;
  `message_id` groups URL rows of one email for `-email-level`.
- CSV supports quoted fields (e.g. URLs containing commas), an optional
  header (columns are then matched by name, in any order), blank lines and `#`
  comments. JSONL ignores blank/comment lines.

### Behaviour when the AI tier is unavailable

- If ONNX Runtime cannot be initialised, the command prints
  `modeleval: skipped: ONNX Runtime unavailable: ...` and exits **0**.
- If neither model is loaded (embedded files absent and no
  `MAILHOOK_ONNX_MODELS_DIR`), it prints a skip message and exits **0**.
- Samples that need a missing model are counted as `skipped`; inference errors
  are counted as `errors` and reported per sample on stderr.
- Bad input (unreadable file, malformed row, invalid flag) exits **1**.

### Output

Markdown output is one section per model: a metadata header, the sweep table,
the summary metrics (AP, ROC-AUC, Brier, ECE, recall at fixed FPR, precision at
fixed recall), the bootstrap intervals, the recommendation and any optional
breakdowns.

```
| threshold | TP | FP | TN | FN | precision | recall | F1 | FPR | MCC |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.50 | ... |

- AP (PR-AUC): ...
- ROC-AUC: ...
- Brier score: ...
- ECE (10 bins): ...
- Recall @ FPR 0.1%: ...
- Recall @ FPR 1%: ...
- Precision @ recall 90%: ...
```

The JSON form contains the same rows plus per-model counts, summary metrics,
bootstrap intervals, the recommendation, optional per-source/email-level/base-rate
sections, and the per-sample scores (used by `-compare`):

```json
{
  "samples_file": "scanners/testdata/ai_eval_samples.csv",
  "samples": 100,
  "fpr_cap": 0.001,
  "sweep": {"min": 0.05, "max": 0.95, "step": 0.05},
  "calibration": {"a": 0, "b": 0},
  "bootstrap": 200,
  "models": [
    {
      "model": "url",
      "scored": 55,
      "positives": 30,
      "negatives": 25,
      "skipped": 0,
      "errors": 0,
      "rows": [{"threshold": 0.5, "tp": 0, "fp": 0, "tn": 0, "fn": 0,
                "precision": 0, "recall": 0, "f1": 0, "fpr": 0, "mcc": 0}],
      "recommended": {"threshold": 0.5, "...": "..."},
      "summary": {"ap": 0, "roc_auc": 0, "brier": 0, "ece": 0,
                  "recall_at_fpr_0_001": 0, "recall_at_fpr_0_01": 0,
                  "precision_at_recall_0_9": 0},
      "bootstrap": {"n": 200, "seed": 42, "ap": {"low": 0, "high": 0}},
      "samples": [{"score": 0.5, "label": true}]
    }
  ]
}
```

(Counts above are illustrative of the shape, not measured results.)

---

## 4. Reading the metrics as an email gateway

For samples labelled malicious (positive) at a threshold:

| Metric | Definition | Gateway meaning |
| --- | --- | --- |
| TP | malicious scored above threshold | phishing caught |
| FP | benign scored above threshold | legitimate mail flagged |
| TN | benign scored at/below threshold | legitimate mail passed |
| FN | malicious scored at/below threshold | phishing missed |
| Precision | `TP / (TP + FP)` | share of alerts that are real |
| Recall | `TP / (TP + FN)` | share of phishing caught |
| F1 | harmonic mean of precision and recall | single balanced summary |
| FPR | `FP / (FP + TN)` | share of legitimate mail flagged |
| MCC | Matthews correlation | balanced summary over all four cells |

Threshold-independent metrics summarise the whole ranking:

| Metric | Definition | Why it matters |
| --- | --- | --- |
| AP / PR-AUC | step-interpolated area under the precision-recall curve | ranking quality under class imbalance; far more informative than ROC-AUC when positives are rare |
| ROC-AUC | probability a positive outranks a negative | overall discrimination (insensitive to prevalence) |
| Recall @ FPR 0.1% / 1% | max recall with FPR at most the target | the operating question for a gateway: how much phishing can we catch at a given false-positive budget |
| Precision @ recall 90% | max precision with recall at least 90% | alert quality if you insist on catching 9 of 10 |
| Brier | mean squared error of the probability | calibration + discrimination, lower is better |
| ECE (10 bins) | count-weighted gap between confidence and accuracy | calibration error: do 0.9 scores mean 90%? |

Interpretation guidance:

- **Quarantine budget.** A gateway that quarantines mail should target
  **recall at 0.1% FPR**, not 5%: at a 5% FPR one in twenty legitimate
  messages is actioned. The default `-fpr-cap` is now `0.001`. Measure this on
  at least ~1000 benign samples - with 100 samples the smallest non-zero FPR is
  1%.
- **Recall first, then FPR.** `modeleval` recommends the threshold with the
  highest recall under the FPR cap (ties: lower FPR, then higher threshold).
  A missed phishing email costs more than a quarantined legitimate one, but
  every false positive is user-visible, so the cap is a hard budget.
- **Base rates.** Sample sets are usually close to balanced, while real mail
  has a prevalence of well under 1%. Precision and AP computed on a balanced
  set are wildly optimistic: use `-base-rate 0.01` (or your measured
  prevalence) to reweight them. Recall, FPR and ROC-AUC do not depend on
  prevalence; precision, F1 and AP do.
- **Per-email, not per-URL.** A message is actioned once, and it is malicious
  if *any* of its URLs is. `-email-level` aggregates URL scores per message
  (max) so FPR is measured per email, which is the number users experience;
  per-URL FPR understates it.
- **Confidence intervals.** With small corpora a single point estimate is
  noise. `-bootstrap 200` (default) gives percentile 95% intervals; widen the
  corpus until the interval around recall@0.1% is narrow enough to decide.
  Bootstrap resamples of a single-class draw score 0, which is honest but
  makes lower bounds pessimistic for very rare positives.
- **Paired comparisons.** To decide whether a model or calibration change
  helped, run both on the same samples and use `-compare old.json new.json`:
  the McNemar test looks at discordant pairs only (exact binomial below 25
  discordant pairs, chi-square with continuity correction above), which is far
  more powerful than comparing two independent intervals.
- **Splits.** A threshold picked on the same samples used to measure it is
  optimistic. `-split time` trains on the earliest fraction and tests on the
  latest (the honest simulation of deployment); `-split group` keeps whole
  campaigns/senders together to avoid near-duplicate leakage; `-split random`
  is the deterministic baseline. All splits are seeded and reproducible.

Notes:

- The sweep uses `score > threshold` (strict), matching `Scan`.
- Undefined ratios are reported as 0 (no predicted positives, no positives,
  or no negatives in the sample set).
- The fixture's benign domains are Tranco-listed, so production greylisting
  would skip them; the measured FPR is therefore pessimistic relative to the
  deployed pipeline. Conversely, the fixture is synthetic and does not
  represent your mail mix - re-run on samples from your own corpus (redacted)
  before changing a production threshold.

---

## 5. Tuning workflow

1. **Build the AI binary and the harness** (models embedded or on disk):
   `make models-bert models-dga build-ai`
   and `go run -tags ai ./cmd/modeleval`.
2. **Start from the fixture** to verify the models load and score:
   `go run -tags ai ./cmd/modeleval -json > eval.json`.
3. **Evaluate on your own labelled corpus** (CSV/JSONL, mixed `url` and
   `domain` rows, both classes represented, with `timestamp`/`source`/
   `message_id` where you have them):
   `go run -tags ai ./cmd/modeleval -samples corpus.csv -split time -step 0.01 -json > corpus.json`.
4. **Choose an operating point:** take the highest-recall row with FPR at or
   below your cap. For quarantine start at `0.001` (0.1%) - the default - and
   only relax it if review volume is acceptable. Read AP and recall@FPR from
   the summary rather than eyeballing F1.
5. **Check the uncertainty:** look at the bootstrap intervals. If recall@0.1%
   spans most of [0,1], the corpus is too small to justify a threshold change.
6. **(Optional) calibrate:** `go run -tags ai ./cmd/modeleval -samples corpus.csv -fit`
   prints `A`/`B`. Re-run with `-platt-a A -platt-b B` on a held-out split -
   fitting and evaluating on the same samples is optimistic.
7. **Compare before/after:** keep the JSON of the current model and run
   `go run -tags ai ./cmd/modeleval -compare old.json new.json` after a model
   or threshold change; a McNemar p-value above ~0.05 means the change is not
   demonstrated.
8. **Apply:** set the thresholds in the environment (see §6). Re-run
   `modeleval` after any model update: scores are not comparable across model
   versions.
9. **Monitor:** watch false positives (quarantine/review volume) and misses
   (user reports) after rollout; adjust the threshold rather than the model
   when the trade-off is wrong.

---

## 6. Configuration

Existing keys (already in `config/config.go`):

| Key | Default | Purpose |
| --- | --- | --- |
| `MAILHOOK_ONNX_MODELS_DIR` | empty | Disk fallback for model files |
| `MAILHOOK_ONNX_BERT_THRESHOLD` | `0.92` | URL classifier threshold |
| `MAILHOOK_ONNX_DGA_THRESHOLD` | `0.80` | DGA threshold |

Needed for calibration (not yet in `config.go`; wire in `main.go` after
`scanners.NewONNXScanner`):

| Proposed key | Purpose |
| --- | --- |
| `MAILHOOK_ONNX_PLATT_A` | Platt slope `A` (identity `1`, or `0` for disabled) |
| `MAILHOOK_ONNX_PLATT_B` | Platt intercept `B` (identity `0`) |

`modeleval -platt-a/-platt-b` already accepts these values, so you can validate
them before adding the config plumbing.

---

## 7. Known limitations

- **URL-only classifier.** DistilBERT sees URL strings, not the email body,
  sender, or headers. A phishing email with no URL, or with only a benign
  URL, is invisible to this tier. It is one signal among many.
- **DGA model licensing.** The upstream DGA model has no license file;
  redistribution in binaries/containers is legally unclear until resolved.
- **Models are build inputs, not source.** `model.onnx`/`tokenizer.json` are
  not committed; an `ai` build without `make models-*` silently runs with the
  affected sub-scanner disabled (warnings are logged).
- **Tranco greylist is a snapshot** and can be abused: an attacker hosting on
  a compromised popular parent domain bypasses URL/DGA inference entirely.
- **No ground truth at scale.** The bundled fixture is synthetic: labels are
  assigned by construction (known phishing patterns, DGA-like strings, Tranco
  domains) and were not verified against live traffic or a threat feed. It is
  a smoke test for the tooling and a rough sanity check - **not a benchmark**.
- **Class imbalance and small n.** Point estimates on 100 samples are noise;
  the bootstrap intervals make the width visible but cannot shrink it. DGA-like
  strings are also not representative of every DGA family.
- **No adversarial/evasion tests.** The harness scores the samples as given: it
  does not probe homoglyphs/confusables, URL shorteners, redirect chains,
  benign-looking phishing paths, dictionary-based DGA families, or inputs
  beyond the 512-token truncation. Robustness under an attacker who knows the
  model is unmeasured.
- **Single split, no cross-validation.** `-split` gives one deterministic
  train/test partition; repeated or k-fold splits would give a more stable
  estimate. Group keys are heuristic (campaign, sender, source, value).
- **No test for AUC differences.** McNemar compares two classifiers at one
  threshold; a DeLong-style test for correlated ROC-AUCs is not implemented.
- **Base-rate reweighting assumes the same calibration.** Weighting precision
  and AP to a target prevalence assumes TPR/FPR are stable across populations;
  a different sender mix can shift them.
- **Email-level aggregation is score-only.** It takes the maximum URL score
  per message; body, header and authentication signals are not combined, and
  messages without a `message_id` stay per-URL.
- **Calibration drift.** Platt parameters fitted for one model version (or
  time period) do not transfer to another; refit after model updates. Brier
  and ECE are measured on the sample distribution, not over time.
- **Punycode/Unicode.** The tokenizer sees the URL as extracted; confusable
  Unicode hosts are only caught if the URL extractor preserves them.

---

## 8. File map

| Path | Purpose |
| --- | --- |
| `scanners/onnx_ai.go` | ONNX scanner (ai tag): sessions, scoring, thresholds, calibration |
| `scanners/onnx_stub.go` | No-op scanner for non-ai builds |
| `scanners/ai_eval.go` | Sample parsing, metrics, sweep, recommendation, markdown table |
| `scanners/calibration.go` | Platt scaling and fitting |
| `scanners/testdata/ai_eval_samples.csv` | 100-row synthetic fixture |
| `cmd/modeleval/main.go` | Evaluation harness |
| `scanners/models/README.md` | Embedded model inventory and licensing |
