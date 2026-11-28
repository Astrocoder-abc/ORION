# Orion

Native Python desktop app for **authorized** security assessments, with offline voice.
Run `python main.py`. Everything optional degrades gracefully; nothing needs the internet or an AI model.

## Install

    pip install -r requirements.txt          # vosk, sounddevice, pyttsx3, psutil (all optional)
    # Linux: sudo apt install python3-tk libportaudio2 espeak-ng
    # Voice: unzip a Vosk model (e.g. vosk-model-small-en-us-0.15) into models/
    python main.py              # desktop app
    python main.py status       # component health, no window

## First assessment (typed; voice works for everything except authorization)

    new assessment audit my project for exposed secrets
    scope add C:\code\myapp          (or a folder, IP, CIDR, hostname, *.domain)
    scope exclude C:\code\myapp\vendor
    confirm authorization            (typed or UI button only; voice is refused)
    simulate audit                   (preview; nothing touched)   ->  go ahead
    audit                            (read-only local repository audit)
    findings / explain finding 1 / generate report / retest

Network discovery (`discover 10.0.0.0/28 ports 22,80`) needs Nmap installed and always asks for your
approval (`approve` / `deny`). `stop the current task` cancels tasks; `emergency stop` blocks all new
actions until `resume operations`.

## Voice

- Listen button / Ctrl+L, Esc stops. "Orion, report system status", "show the latest findings", "stop the current task".
- Replies to typed commands are spoken too (turn off: Speech button / Ctrl+M or `mute`). `stop` interrupts, `repeat that` repeats.
- `wake word on` makes Orion ignore speech that doesn't contain "Orion".
- Recognition: Vosk, offline. Whisper.cpp is not integrated yet.

## Wordlists and local analysis

Open **Wordlist Studio** from the Tools tab, or run `python main.py wordlist-gui`.
Enter one seed per line, choose case/leet variants, suffixes and an optional year range,
then preview and save a UTF-8, one-candidate-per-line file for John the Ripper. Wordlist
voice input is optional Vosk recognition: select an unzipped model folder and review the
transcription before saving. It does not execute speech as commands. Avoid listening in
both the main app and Wordlist Studio at once. Check dependencies with `python main.py voice-check`.

    python main.py wordlist --seed example --leet --suffix 123 --years 2020:2025 -o words.txt
    john --wordlist=words.txt hashes.txt

`--seed` and `--suffix` can be repeated; `--seed-file` reads UTF-8 seeds, one per line.
`--no-case` disables case variants; `--max-words` caps output (default 100,000, maximum
1,000,000). The generator deduplicates, writes atomically, and replaces an existing output
file (the GUI asks before replacing). Suffixes and years are appended separately, not combined.

### Offline workbench

Open **Workbench** for a resizable input/results workspace. Select a tool, paste input or
open a UTF-8 file, and press **Analyze** (or Ctrl+Enter). Search and severity filters are
also available in the Findings tab. The workbench does not log or save its input; it stays
visible in the window until replaced, cleared, or closed. Selecting another tool retains the input and
clears the previous result. These utilities operate on explicitly supplied data, outside the
assessment scope/approval workflow; they do not produce assessment findings or contact a host.

The same tools are available in the CLI; each takes a file, not the sensitive value itself:

    python main.py inspect-headers response-headers.txt
    python main.py identify-hash single-hash.txt
    python main.py inspect-jwt token.txt
    python main.py inspect-url url.txt
    python main.py inspect-cidr network.txt

- **HTTP headers**: checks a single saved response header block and cookie flags (256 KiB maximum).
- **Hash format**: suggests possible formats, not proof of an algorithm (4 KiB maximum).
- **JWT metadata**: reviews algorithm and date-claim presence/timing (16 KiB maximum). It does
  **not** verify signatures, issuers, audiences, or token validity; never trust its decoded data.
- **URL structure**: flags items such as HTTP, embedded credentials, and query data without
  DNS lookups or connections (8 KiB maximum).
- **CIDR summary**: calculates IPv4/IPv6 address ranges and totals without enumerating or
  scanning hosts (128 bytes maximum). Totals include potentially unusable addresses.

Results are heuristics, not confirmed vulnerabilities. Header, cookie, JWT, hash and URL values
are not echoed in the result; CIDR results include the network and address range. Files and pasted
inputs may contain secrets, so use only data you are authorized to inspect and handle them
appropriately. Generated wordlists may be sensitive too.

## Improvement and practice plan

Type or say `improvement plan` (or click it in Tools) for a read-only plan based on the
current assessment's recorded checks and finding states. It suggests triage, validation,
retesting and local-lab practice as applicable. The plan is deterministic: it does not train
an AI, change Orion's code, contact targets, or execute its own recommendations. Review and
approve all assessment work through the normal scope and authorization workflow.

## Safety model (enforced in the backend, not the UI)

- One authorization engine (`orion/security/authorization.py`) decides every assessment action from any source (typed, voice, UI, AI). Offline workbench utilities are separate, explicitly user-invoked operations.
- Unknown actions are refused: there is no "run this command" action and no shell.
- Out-of-scope or excluded targets are refused; exclusions win; hostnames are never resolved; scope changes revoke authorization.
- Active actions need approval, which only a human source can grant. Authorization itself cannot be given by voice.
- Every action is re-checked at execution time. Emergency stop blocks new work and reports which tasks really stopped.
- Audit trail (`audit.jsonl`), secret redaction in logs/evidence/reports, tool args validated, output and time capped.

## Honest results

Validation states are kept distinct (confirmed / potential / inconclusive / not tested / tested no issue / not reproduced /
remediated / retested verified). Pattern matches are *potential*. Reports list what was not tested
(for example known-vulnerable package versions, git history) and mark partial runs as partial.

## Layout

    main.py                    entry point
    orion/core/                config, logging, events, health, Application
    orion/security/            scope, authorization, approvals, audit, redaction, emergency stop
    orion/assessment/          lifecycle, tasks, rules knowledge
    orion/tools/               registry, subprocess adapter, nmap adapter, repository audit
    orion/evidence/            models, SQLite store
    orion/reporting/           Markdown + JSON generator
    orion/ai/                  optional advisory provider (rules; local OpenAI-compatible server)
    orion/voice/               microphone + Vosk, pyttsx3, wake word / speech text helpers
    orion/ui/app.py            Tkinter command centre
    tests/                     pytest (python -m pytest)

Data lives in `%APPDATA%\orion` / `~/.config/orion` (database, evidence, reports, audit trail, logs).

## Not built yet

Remote agents, cloud/AD/web/API domains, automated password cracking and exploit validation, Whisper.cpp, wake-word
model, offline installer bundles. Nmap and the Windows/microphone paths are untested in the build environment.
Voice-spoken paths are impractical, so give targets by typing; spoken `audit` uses the single path in scope.
