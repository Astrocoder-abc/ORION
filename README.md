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

## Safety model (enforced in the backend, not the UI)

- One authorization engine (`orion/security/authorization.py`) decides every action from any source (typed, voice, UI, AI).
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

Remote agents, cloud/AD/web/API domains, password auditing and exploit validation, Whisper.cpp, wake-word
model, offline installer bundles. Nmap and the Windows/microphone paths are untested in the build environment.
Voice-spoken paths are impractical, so give targets by typing; spoken `audit` uses the single path in scope.
