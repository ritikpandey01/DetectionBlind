# DetectionBlind

> **A layered detection-engineering harness that exposes blind spots in PowerShell `-EncodedCommand` Sigma rules, patches them, and backs them with CLI normalization and anomaly scoring.**

```text
  Synthetic Variants (19) ──┐
  Benign Baselines (16)   ──┼──▶ [ Layer 1: Sigma Rules (Zircolite) ] ──▶ Upstream vs Hardened Report
  Real Sysmon / EVTX      ──┘              │
                                  (missed?)▼
                            [ Layer 2: CLI Normalizer & UTF-16LE Decoder ]
                                           │
                                  (missed?)▼
                            [ Layer 3: Heuristic / Entropy Anomaly Scorer ]
                                           │
                                           ▼
                              Unified Verdict + Per-Layer Attribution
```

---

## About

SOC and blue-team detection pipelines rely heavily on Sigma rules to catch obfuscated PowerShell `-EncodedCommand` executions. In practice, PowerShell's argument parser is far more permissive than most static substring/regex rules assume — accepting abbreviated switches (`-e`, `-ec`, `-enco`), `/` or Unicode dash prefixes (`–`, `—`, `―`), quoted flags/payloads, extra arguments, and renamed binaries.

**DetectionBlind** is a reproducible lab built to measure those blind spots honestly and test a practical **3-layer defense**:

1. **Layer 1 — Sigma Rules (`Zircolite`)**: Benchmarks upstream [SigmaHQ](https://github.com/SigmaHQ/sigma) process-creation rules alongside hardened rules in `rules/fixed/` ([make_fixed.py](make_fixed.py)).
2. **Layer 2 — Canonical CLI Normalizer & Base64 Decoder** ([detector.py](detector.py)): Strips quotes, normalizes Unicode dashes and leading slashes, resolves any valid PowerShell `-EncodedCommand` prefix, decodes UTF-16LE Base64 payloads, and flags `Image != OriginalFileName` binary renames.
3. **Layer 3 — Heuristic / Entropy Anomaly Scorer** ([detector.py](detector.py)): Scores structural obfuscation signals (binary rename mismatch, Unicode dashes, long Base64 tokens, high Shannon entropy, `-nop -w hidden` flag combinations) so novel variants don't rely solely on static signatures.

---

## Results (Synthetic Events, Unverified on Windows)

Evaluated against **19 `-EncodedCommand` evasion variants** and **16 benign PowerShell admin commands** (`ruletest.py --hybrid`):

| Rule | Upstream Sigma Misses | Hardened (`rules/fixed/`) Misses | `--hybrid` (Sigma + L2 + L3) Misses | False Alarms (Benign) |
|---|---|---|---|---|
| `proc_creation_win_powershell_base64_encoded_cmd.yml` | 7 / 19 | **0 / 19** | **0 / 19** (`+7` L2, `+4` L3) | 0 / 16 |
| `proc_creation_win_powershell_base64_encoded_cmd_patterns.yml` | 7 / 19 | **0 / 19** | **0 / 19** (`+7` L2, `+3` L3) | 0 / 16 |
| `proc_creation_win_powershell_encode.yml` | 6 / 19 | **0 / 19** | **0 / 19** (`+6` L2, `+4` L3) | 0 / 16 |

### What Upstream Rules Missed

- **`base64_encoded_cmd.yml` (7/19 missed)**: `slash` (`/enc`), `en dash` (`–enc`), `em dash` (`—enc`), `bar` (`―enc`), `quoted switch` (`"-enc"`), `quoted payload`, `remotesigned`.
- **`base64_encoded_cmd_patterns.yml` (7/19 missed)**: `ec` (`-ec`), `slash`, `en dash`, `em dash`, `bar`, `quoted switch`, `quoted payload`.
- **`encode.yml` (6/19 missed)**: `slash`, `en dash`, `em dash`, `bar`, `quoted switch`, `renamed exe` (`notes.exe` with `OriginalFileName: PowerShell.EXE`).

### Real `.evtx` Dataset Validation (`EVTX-ATTACK-SAMPLES`)

Evaluated with [benchmark.py](benchmark.py) across **278 real `.evtx` captures** (**37,364 total records**, **1,533 process-creation events**):

- **Upstream SigmaHQ (union of 3 rules)**: `1` PowerShell `-EncodedCommand` hit
- **Hardened `rules/fixed/` (union of 3 rules)**: `1` hit (`0` false positives across 1,532 other process events)
- **Layer 2 Normalizer/Decoder**: `1` hit (`0` false positives across 1,532 other process events)
- **Layer 3 Anomaly Scorer**: `0` false positives across all 1,532 non-encoded process events (after filtering plain alphabetic CamelCase Windows identifiers in `looks_like_base64()`)

> **Important:** The 19 synthetic variants have not yet been verified on a live Windows host with `verify.ps1` (see [Limitations & Where Results Can Mislead](#limitations--where-results-can-mislead)).

---

## How the 3 Layers Work

| Layer | Module | What It Checks | Why It Exists |
|---|---|---|---|
| **Layer 1: Sigma** | `ruletest.py` + `Zircolite` | Evaluates upstream SigmaHQ & `rules/fixed/*.yml` against Sysmon Event ID 1 | Fast, deterministic baseline compatible with SIEM pipelines |
| **Layer 2: Normalizer & Decoder** | `detector.py` (`is_encoded_command_switch`, `decode_utf16le_b64`, `check_binary_mismatch`) | Normalizes quotes, Unicode dashes (`\u2010`–`\u2015`, `\u2212`), `/` prefixes; validates `-e`..`-encodedcommand` + `-ec`; decodes UTF-16LE Base64; checks `Image` vs `OriginalFileName` | Defeats CLI switch/dash/quote tricks without brittle regexes |
| **Layer 3: Anomaly Scorer** | `detector.py` (`analyze_event`, `shannon_entropy`) | Scores mismatch (`+35`), Unicode dash (`+25`), Base64 token `>=24` chars (`+30`), args entropy `>=4.5` (`+20`), `-nop` + `-w hidden` (`+20`); flags at score `>=45` | Catches obfuscated invocations even when no Sigma rule matches |

---

## Project Structure

| Path | Purpose |
|---|---|
| `ruletest.py` | CLI runner for Sigma evaluation, `--hybrid` layered scoring, `--verified`, `--normal`, and `--export` |
| `benchmark.py` | Streams real `.evtx` captures via `evtx` (`PyEvtxParser`) and benchmarks Sigma + Layers 2 & 3 |
| `detector.py` | Layer 2 CLI normalizer/UTF-16LE Base64 decoder and Layer 3 heuristic/entropy anomaly scorer |
| `variants.py` / `variants.json` | Single source of truth for the 19 `-EncodedCommand` variants and 16 benign admin commands |
| `make_fixed.py` | Generates the hardened Sigma rules in `rules/fixed/` from upstream SigmaHQ rules |
| `rules/fixed/*.yml` | Hardened Sigma rules closing the 19 tested command-line gaps |
| `tests/test_ruletest.py` | Unit + Zircolite integration tests verifying variants, upstream misses, and fixed rules |
| `tests/test_detector.py` | Unit tests for switch normalization, Base64 decoding, binary mismatch, and hybrid scoring |
| `setup.sh` | Clones pinned `Zircolite` & `sigma` commits, creates `.venv/`, and installs Zircolite |
| `verify.ps1` | Windows VM script that executes each harmless variant in `variants.json` and writes `verified.json` |
| `collect.ps1` | Windows VM script (run as Administrator) to export real Sysmon Event ID 1 logs to `normal.jsonl` |

---

## Quick Start (Arch Linux)

```bash
sudo pacman -S --needed git python
bash setup.sh
```

`setup.sh` clones pinned commits of [Zircolite](https://github.com/wagga40/Zircolite) and [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma), creates `.venv/`, and installs Zircolite into it.

### Run Rule + Hybrid Comparison

```bash
R=sigma/rules/windows/process_creation/proc_creation_win_powershell
.venv/bin/python ruletest.py --hybrid \
  ${R}_base64_encoded_cmd.yml \
  ${R}_base64_encoded_cmd_patterns.yml \
  ${R}_encode.yml \
  rules/fixed/*.yml
```

### Run Automated Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

### Run Real `.evtx` Benchmark (`EVTX-ATTACK-SAMPLES`)

```bash
git clone --depth 1 https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES.git datasets/EVTX-ATTACK-SAMPLES
.venv/bin/python benchmark.py
```

---

## Windows VM Verification (Required Before Trusting Results)

1. Copy this repository to an isolated **Windows test VM** and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File verify.ps1
   ```
2. Copy `verified.json` back to your analysis machine and pass `--verified verified.json` to `ruletest.py` so only variants that actually execute on Windows are counted:
   ```bash
   .venv/bin/python ruletest.py --hybrid --verified verified.json rules/fixed/*.yml
   ```
3. To test false-positive rates against real benign host activity, run `collect.ps1` as Administrator on a clean Windows VM with Sysmon installed, then pass `--normal normal.jsonl`:
   ```bash
   .venv/bin/python ruletest.py --hybrid --normal normal.jsonl rules/fixed/*.yml
   ```

---

## Limitations & Where Results Can Mislead

- **Synthetic vs real execution**: Synthetic misses are not confirmed gaps until `verify.ps1` proves PowerShell actually executes that variant (for example, Unicode dashes or `/enc` may behave differently depending on host/parser).
- **Tokenization & encoding assumptions**: `detector.py` splits arguments on whitespace and decodes **UTF-16LE Base64**; caret/backtick insertion (`-e` + `` `n`c ``), `cmd /c` wrapping, string concatenation, or non-UTF-16LE encodings inside `-Command` are harder to normalize.
- **Enterprise false positives**: The `0/16` benign false-alarm rate is measured against 16 hand-written admin commands. Real enterprise tools (Intune, SCCM, Chocolatey, CI agents) sometimes invoke `-nop -w hidden -enc <base64>` legitimately.
- **Overfitting to known test cases**: The hardened rules in `rules/fixed/` were built against these 19 variants; `0/19` misses does not guarantee resilience against new obfuscation techniques. Removing the upstream `remotesigned` filter in `base64_encoded_cmd` may also add false positives in some environments.

---

## Credits & License

- Hardened rules in `rules/fixed/` are derived from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) under the **Detection Rule License 1.1** (original authors preserved in each rule file).
- Detection engine: [Zircolite](https://github.com/wagga40/Zircolite).
- Repository code is licensed under [LICENSE](LICENSE). Built with AI assistance.
