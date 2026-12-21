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

**Licensing:** the upstream model card declares MIT, but the repository
publishes **no LICENSE file**. Treat redistribution terms as unconfirmed until
the upstream author clarifies; see `scanners/models/README.md`.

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
applies a **Platt calibration**, independently per sub-scanner:

```
p' = sigmoid(A * logit(p) + B)        // p clamped to [1e-6, 1-1e-6]
```

- Identity is `A = 1, B = 0`; the zero value is also treated as identity, so an
  unconfigured scanner never changes a score.
- `SetCalibration(PlattCalibration{A, B})` sets the **same calibration for both
  sub-scanners** (the legacy default); `SetCalibrationFor("url"|"dga", cal)`
  sets one and returns an error for an unknown name or an invalid calibration;
  `CalibrationFor(scanner)` reads one, and `Calibration()` is the legacy URL
  accessor.
- `ValidateCalibration` rejects non-finite `A`/`B` and `A <= 0` (except the
  zero-value identity). A negative `A` inverts the ranking, which would flag
  benign URLs and clear malicious ones.
- `SetThresholds(bert, dga) error` / `Thresholds()` configure the decision
  thresholds. Both values must be in `(0,1)`; an out-of-range value returns an
  error and leaves both thresholds unchanged. Defaults are `0.92` (URL) and
  `0.80` (DGA).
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
| `-fit` | `false` | Fit Platt parameters on the training window and apply them to the reported (test) scores |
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
| `-conformal` | `false` | Choose the threshold by split-conformal calibration instead of the sweep |
| `-alpha` | `0.05` | Target false-positive rate for `-conformal` |
| `-require-models` | `false` | Exit non-zero when ONNX Runtime or the models are unavailable instead of skipping |
| `-golden` | empty | Compare this run against a golden JSON report |
| `-tolerance` | `1e-6` | Per-sample score tolerance for `-golden` |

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
- With `-require-models` both cases are errors: the command exits **1**, so CI
  fails instead of silently passing without having evaluated anything.
- Samples that need a missing model are counted as `skipped`; inference errors
  are counted as `errors` and reported per sample on stderr.
- Bad input (unreadable file, malformed row, invalid flag) exits **1**.

### Output

Markdown output is one section per model: a metadata header (schema, model
checksums, corpus digest), the sweep table, the summary metrics (AP, ROC-AUC,
Brier, ECE, adaptive ECE, calibration-in-the-large, recall at fixed FPR,
precision at fixed recall), the bootstrap intervals, the recommendation, the
conformal operating point (with `-conformal`), any optional breakdowns and the
equal-width/equal-mass reliability tables (`-ece`).

```
| threshold | TP | FP | TN | FN | precision | recall | F1 | FPR | MCC |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0.50 | ... |

- AP (PR-AUC): ...
- ROC-AUC: ...
- Brier score: ...
- ECE (10 bins): ...
- Adaptive ECE (10 equal-mass bins): ...
- Calibration-in-the-large: ...
- Recall @ FPR 0.1%: ...
- Recall @ FPR 1%: ...
- Precision @ recall 90%: ...
```

The JSON form contains the same rows plus per-model counts, summary metrics,
bootstrap intervals, the recommendation, optional per-source/email-level/base-rate
sections, the conformal result and the per-sample scores (used by `-compare`
and `-golden`):

```json
{
  "schema": "mailhook.ai.eval/v1",
  "model_checksums": {"url_model": "...", "dga_model": "..."},
  "corpus_digest": "...",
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
      "fitted_calibration": {"a": 1.2, "b": -0.3},
      "summary": {"ap": 0, "roc_auc": 0, "brier": 0, "ece": 0,
                  "adaptive_ece": 0, "calibration_in_the_large": 0,
                  "recall_at_fpr_0_001": 0, "recall_at_fpr_0_01": 0,
                  "precision_at_recall_0_9": 0},
      "bootstrap": {"n": 200, "seed": 42, "ap": {"low": 0, "high": 0}},
      "reliability": [{"low": 0, "high": 0.1, "count": 3, "confidence": 0.05, "accuracy": 0}],
      "adaptive_reliability": [{"low": 0, "high": 0.2, "count": 10, "confidence": 0.08, "accuracy": 0.1}],
      "conformal": {"alpha": 0.05, "n": 25, "rank": 25, "threshold": 0.71,
                    "recall": 0.8, "fpr": 0.04,
                    "fpr_wilson": {"low": 0.01, "high": 0.12},
                    "fpr_clopper_pearson": {"low": 0.005, "high": 0.14}},
      "samples": [{"score": 0.5, "label": true}]
    }
  ]
}
```

(Counts above are illustrative of the shape, not measured results.)

### Golden reports

A golden report is a JSON report checked into the repository (for example
`scanners/testdata/ai_golden_url.json`) and compared in CI:

```sh
go run -tags ai ./cmd/modeleval -model url -json > /tmp/current.json
go run -tags ai ./cmd/modeleval -model url -golden scanners/testdata/ai_golden_url.json
```

`-golden` checks the header first (schema, `model_checksums`, corpus digest),
then every per-sample score with `-tolerance`, and finally the aggregate
metrics **exactly**: a model change that keeps scores within tolerance but
moves AP/ECE fails, and so does a different model checksum. Like any other
model run it skips when the models are absent, unless `-require-models` is set.
A golden with no model entries is rejected, so a placeholder cannot make CI
pass. The committed goldens are placeholders until they are regenerated on a
machine with the models (the model files are not in git).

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
| Adaptive ECE | the same gap over equal-mass bins | robust when scores cluster near 0 or 1 (the usual case for a rare-positive corpus) |
| Calibration-in-the-large | mean predicted score − prevalence | signed miscalibration: positive = over-confident on average, negative = under-confident |
| Conformal threshold/FPR | `ceil((n+1)(1-alpha))`-th smallest benign score; FPR with Wilson and Clopper-Pearson intervals | a threshold with a finite-sample FPR guarantee instead of a point picked on the same data |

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
  `-fit` respects the split: Platt parameters are estimated on train and
  applied to test, and every reported calibration metric is computed on test.
- **Calibration beyond a single number.** ECE with equal-width bins hides
  miscalibration when almost every score falls in the first bin; the adaptive
  (equal-mass) ECE and the reliability tables show it. Calibration-in-the-large
  tells you the direction of the error. If you want a threshold with a
  guarantee rather than a sweep point, use `-conformal -alpha 0.01`: the
  threshold is the conformal quantile of the benign scores, and the printed
  Wilson/Clopper-Pearson intervals show how much the measured FPR could move on
  a different benign sample.
- **Regression checks.** Keep a golden report per model and run
  `-golden ... -tolerance 1e-6` in CI with `-require-models`: a model or
  tokenizer change then fails the build instead of silently moving scores.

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
6. **(Optional) calibrate:** `go run -tags ai ./cmd/modeleval -samples corpus.csv -split time -fit`
   fits `A`/`B` on the training window and reports the calibration metrics on
   the held-out test window. Use `-platt-a A -platt-b B` (or the per-scanner
   `SetCalibrationFor`) to apply them; never fit and evaluate on the same
   samples.
7. **Compare before/after:** keep the JSON of the current model and run
   `go run -tags ai ./cmd/modeleval -compare old.json new.json` after a model
   or threshold change; a McNemar p-value above ~0.05 means the change is not
   demonstrated.
8. **Apply:** set the thresholds in the environment (see §6). Re-run
   `modeleval` after any model update: scores are not comparable across model
   versions. Refresh the golden report and `models.lock.json`
   (`make models-lock`) in the same change.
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
| `MAILHOOK_ONNX_PLATT_A` / `_B` | `1` / `0` | Platt calibration applied to both sub-scanners (identity by default) |

Keys still to wire in `config/config.go` and `main.go` (not part of this change;
`config.go` is owned by another change):

| Proposed key | Purpose |
| --- | --- |
| `MAILHOOK_ONNX_PLATT_A_URL` / `MAILHOOK_ONNX_PLATT_B_URL` | URL-model Platt parameters (`SetCalibrationFor("url", ...)`) |
| `MAILHOOK_ONNX_PLATT_A_DGA` / `MAILHOOK_ONNX_PLATT_B_DGA` | DGA-model Platt parameters (`SetCalibrationFor("dga", ...)`) |
| `MAILHOOK_AI_REQUIRE_MODELS` | Fail closed when a model is missing (`scanners.WithRequireModels`) |

`modeleval -platt-a/-platt-b` already accepts these values, and
`SetCalibrationFor` validates them (`A > 0`, finite), so you can validate a
configuration before adding the plumbing.

---

## 7. Known limitations

- **URL-only classifier.** DistilBERT sees URL strings, not the email body,
  sender, or headers. A phishing email with no URL, or with only a benign
  URL, is invisible to this tier. It is one signal among many.
- **DGA model licensing.** The upstream DGA model repository has no LICENSE
  file (the model card declares MIT); redistribution in binaries/containers is
  legally unclear until resolved.
- **Models are build inputs, not source.** `model.onnx`/`tokenizer.json` are
  not committed; an `ai` build without `make models-*` silently runs with the
  affected sub-scanner disabled (warnings are logged). Use
  `WithRequireModels` (`MAILHOOK_AI_REQUIRE_MODELS`) to fail closed, and
  `make models-verify` to check the model files against the lock.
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
  Unicode hosts are only caught if the URL extractor preserves them. IDN and
  punycode hosts are counted (`mailhook_ai_idn_urls_total`) but not normalised
  or decoded before scoring.

---

## 8. Model lock, golden scores and preprocessing parity

### 8.1 `models.lock.json`

`app/models.lock.json` is a supply-chain pin with schema
`mailhook.ai.lock/v1`:

| Field | Pins |
| --- | --- |
| `harness.git_sha`, `harness.go_version` | the harness revision and toolchain |
| `runtime.{name,version,opset,ir_version}` | ONNX Runtime version, opset and IR version |
| `scanners.{url,dga}.upstream.{repo,revision}` | upstream model repository and 40-hex commit |
| `scanners.*.license` | upstream licence (`apache-2.0`, `mit`) |
| `scanners.*.files[]` | per-file `path`, `sha256` and `bytes` |
| `scanners.*.preprocess` | max chars/tokens (URL) or max domain length (DGA), truncation rule, class count and class mapping |
| `scanners.*.postprocess` | score space, Platt `A`/`B`, decision threshold |
| `eval.{report_sha256,corpus_sha256,metrics}` | evaluation report and corpus digests plus per-model metrics |
| `tranco.{snapshot,sha256}` | Tranco snapshot name and digest |
| `learning.{artifact_sha256,threshold,max_adjust}` | analyst-feedback artifact checksum and its bounds |

Generate and verify it from the repository root:

```sh
make models-lock     # regenerate after changing models/preprocessing
make models-verify   # fails on a checksum, revision or opset mismatch
```

Verification also accepts expected values (`modelock -verify -opset 15`,
`-ort-version ...`, `-url-revision ...`) so CI can pin the runtime it actually
uses. Missing model files are omitted from the lock (they are not in git); the
upstream revision and preprocessing contract are still pinned.

### 8.2 Golden score fixtures

`scanners/testdata/ai_golden_{url,dga}.json` are `modeleval -json` reports with
the model checksums in the header. Compare a run with:

```sh
go run -tags ai ./cmd/modeleval -model url -golden scanners/testdata/ai_golden_url.json -tolerance 1e-6 -require-models
```

The check is described in §3 ("Golden reports"). The committed files are
placeholders: they carry the schema and corpus digest but no model entries,
because no model files are committed. Regenerate them on a machine with the
models; a placeholder never passes the comparison.

### 8.3 Preprocessing parity vectors

`TestPreprocessURLParity` in `scanners/onnx_ai_test.go` pins
`extractDomain`/`RegistrableDomain` over 50 URLs (plain, IDN/punycode,
userinfo, ports, trailing dots, percent-encoding, IPv4/IPv6, malformed inputs),
and `TestEncodeDomainCharsParity`/`TestPadOrTruncateIntParity` pin the DGA
character mapping and the BERT 512-token padding/truncation rule. They need no
ONNX models. Long (>512-token) inputs and IDN handling have dedicated tests;
`ONNXScanner.Stats()` exposes truncated/IDN/greylisted/error counters, mirrored
by the `mailhook_ai_*` metrics.

---

## 9. File map

| Path | Purpose |
| --- | --- |
| `scanners/onnx_ai.go` | ONNX scanner (ai tag): sessions, scoring, per-scanner thresholds/calibration, counters |
| `scanners/onnx_stub.go` | No-op scanner for non-ai builds (same API surface) |
| `scanners/ai_eval.go` | Sample parsing, metrics (incl. adaptive ECE, CITL, conformal), sweep, recommendation, markdown table |
| `scanners/calibration.go` | Platt scaling, validation and fitting |
| `scanners/testdata/ai_eval_samples.csv` | 100-row synthetic fixture |
| `scanners/testdata/ai_golden_url.json`, `ai_golden_dga.json` | Golden report format (placeholders until regenerated with real models) |
| `cmd/modeleval/main.go` | Evaluation harness: splits, fit, conformal, golden comparison |
| `cmd/modelock/main.go` | `models.lock.json` generator and verifier |
| `models.lock.json` | AI-tier supply-chain lock (`mailhook.ai.lock/v1`) |
| `metrics/metrics.go` | `mailhook_ai_*` Prometheus metrics |
| `scanners/models/README.md` | Embedded model inventory and licensing |
