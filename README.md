# DetectionBlind

> **Detection engineering harness for finding and closing blind spots in PowerShell `-EncodedCommand` SIEM/Sysmon rules.**

## About

SOC and blue-team detection pipelines rely on Sigma rules to catch obfuscated PowerShell `-EncodedCommand` executions. In real environments, PowerShell accepts abbreviated switches (`-e`, `-ec`, `-enco`), slash or Unicode dash prefixes (`/enc`, en/em/horizontal-bar dashes), quoted arguments, extra flags, and renamed executables — causing legitimate alerts to be silently missed.

**DetectionBlind** gives detection engineers a repeatable workflow to audit, harden, and layer beyond static rules:
1. **Layer 1 — Sigma Rules (Zircolite)**: Evaluates upstream [SigmaHQ](https://github.com/SigmaHQ/sigma) rules and hardened rules in `rules/fixed/` against **19 PowerShell `-EncodedCommand` invocation patterns** and **16 benign admin commands** ([variants.py](variants.py)).
2. **Layer 2 — Canonical CLI Normalizer & Base64 Decoder** ([detector.py](detector.py)): Strips quotes, normalizes Unicode dashes and `/` prefixes, resolves any valid PowerShell `-EncodedCommand` abbreviation, decodes UTF-16LE Base64 payloads, and flags `Image != OriginalFileName` binary renames.
3. **Layer 3 — Heuristic / Entropy Anomaly Scorer** ([detector.py](detector.py)): Scores unseen obfuscation signals (Shannon entropy, long Base64 tokens, Unicode dashes, renamed binaries, `-nop -w hidden` combos) so novel variants don't slip through even when static rules miss.
4. **Windows VM verification**: Includes [verify.ps1](verify.ps1) and [collect.ps1](collect.ps1) to confirm which command patterns actually execute on Windows and benchmark against real Sysmon telemetry.

---

## Results (Synthetic Events, Unverified on Windows)

| Rule | Upstream Misses | Hardened (`rules/fixed/`) Misses | False Alarms (Benign) |
|---|---|---|---|
| `proc_creation_win_powershell_base64_encoded_cmd.yml` | 7 / 19 | **0 / 19** | 0 / 16 |
| `proc_creation_win_powershell_base64_encoded_cmd_patterns.yml` | 7 / 19 | **0 / 19** | 0 / 16 |
| `proc_creation_win_powershell_encode.yml` | 6 / 19 | **0 / 19** | 0 / 16 |

---

## Project Structure

| Path | Purpose |
|---|---|
| `ruletest.py` | CLI runner that evaluates Sigma rules (and optional `--hybrid` layers) via Zircolite |
| `detector.py` | Layer 2 CLI normalizer/UTF-16LE decoder + Layer 3 heuristic/entropy anomaly scorer |
| `variants.py` / `variants.json` | 19 PowerShell `-EncodedCommand` test cases + 16 benign baseline commands |
| `make_fixed.py` | Builds the hardened Sigma rules under `rules/fixed/` from upstream SigmaHQ rules |
| `rules/fixed/*.yml` | Hardened Sigma rules closing the tested detection gaps |
| `tests/test_ruletest.py` | Unit and Zircolite integration tests (`unittest`) |
| `setup.sh` | Clones pinned `Zircolite` & `sigma` commits and installs Zircolite into `.venv/` |
| `verify.ps1` / `collect.ps1` | Windows test VM scripts to verify command execution and export real Sysmon events |

---

## Quick Start (Arch Linux)

```bash
sudo pacman -S --needed git python
bash setup.sh
```

Compare upstream SigmaHQ rules against `rules/fixed/` and the `--hybrid` layered detector:

```bash
R=sigma/rules/windows/process_creation/proc_creation_win_powershell
.venv/bin/python ruletest.py --hybrid \
  ${R}_base64_encoded_cmd.yml \
  ${R}_base64_encoded_cmd_patterns.yml \
  ${R}_encode.yml \
  rules/fixed/*.yml
```

## Automated Tests

```bash
.venv/bin/python -m unittest discover -s tests -v
```

---

## Verify on Windows (Required Before Trusting Results)

1. Copy this directory to a **Windows test VM** and run:
   ```powershell
   powershell -ExecutionPolicy Bypass -File verify.ps1
   ```
2. Copy the generated `verified.json` back and pass `--verified verified.json` to `ruletest.py` so only variants that actually execute on Windows are counted.
3. To benchmark against real benign activity, run `collect.ps1` as Administrator on a clean Windows VM with Sysmon, then pass `--normal normal.jsonl` to `ruletest.py`.

---

## Limitations

- The hardened rules in `rules/fixed/` were built against these 19 test cases; `0/19` misses does not guarantee coverage against unseen command-line tricks.
- Removing the upstream `remotesigned` filter in `base64_encoded_cmd` may increase false positives in some environments.
- A pattern missed by one SigmaHQ rule may still be caught by another rule in the SigmaHQ repository.
- Synthetic misses are not confirmed real-world gaps until verified on Windows with `verify.ps1`.

---

## Credits & License

- Modified rules in `rules/fixed/` are derived from [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) under the **Detection Rule License 1.1** (original authors preserved in each rule file).
- Detection engine: [Zircolite](https://github.com/wagga40/Zircolite).
- Repository code licensed under the terms in [LICENSE](LICENSE). Built with AI assistance.
