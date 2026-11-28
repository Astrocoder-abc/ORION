# Orion · Wordlist Studio

Orion is a native Python desktop app and command-line tool for creating **John the Ripper-compatible wordlists** for authorized password audits. It writes UTF-8 text with one candidate per line. Generation is local; Orion does not run John or access hashes.

> This checkout previously described a larger assessment platform, but its implementation was not present. The functionality documented below is what is actually included.

## Get started

Python 3.9 or later is required. The generator uses only the Python standard library; the desktop app also needs Tkinter (`python3-tk` on Debian/Ubuntu).

```sh
python main.py                 # open the desktop app
python main.py --help          # CLI options
python main.py status          # basic status and voice setup
```

Enter one seed word or phrase per line, select variations, optionally preview, and choose **Generate & save**. Output is not saved until you choose a file. The save dialog confirms before replacing an existing file. Preview shows the first 12 candidates, not the entire list.

Use the resulting file with John, for example:

```sh
john --wordlist=orion-words.txt hashes.txt
```

Only use wordlists and password-auditing tools on systems and data you are authorized to assess. Treat wordlists as potentially sensitive; they may contain information you supplied.

## Command line

```sh
python main.py wordlist --seed Example --seed project --leet \
  --suffix 1 --suffix '!' --years 2020:2025 --max-words 10000 \
  --output orion-words.txt
python main.py wordlist --seed-file seeds.txt --no-case -o words.txt
```

`--seed` and `--suffix` can be repeated. The optional UTF-8 seed file contains one seed per line; it can be combined with `--seed`. CLI output **replaces** the destination if it already exists. Files are written to a temporary file in the destination directory and replaced only after generation succeeds.

For each seed, Orion writes the original plus optional lower, upper and capitalized forms. Optional leet variants substitute `a/e/i/o/s/t` with `4/3/1/0/5/7`. Each variant is emitted alone and with each suffix or year appended; suffixes and years are not combined with each other. Candidates are deduplicated and produced in deterministic order. The cap is a hard limit (default 100,000, maximum 1,000,000), so increasing it may yield additional candidates. Inputs are limited to 500 unique seeds, 200 suffixes and a 100-year range. These constraints keep generation bounded; this is not an exhaustive password generator.

## Offline voice input

Voice is optional. Install `vosk` and `sounddevice` (`pip install vosk sounddevice`), plus PortAudio where required (e.g. `sudo apt install libportaudio2` on Linux). Download and unzip a compatible Vosk speech model separately. Put its model folder inside `models/`, or use **Choose model** in the app to select it. A model folder normally contains `am/` and `conf/` directories. `python main.py voice-check` checks package and model availability; microphone access is checked when you start listening.

Click **Start voice input**, speak, and click **Stop voice input**. Recognized phrases are added as seed lines for review and editing. Speech processing is local, and transcripts never execute commands. Accuracy depends on the model and microphone; the app reports errors if dependencies, the model or the microphone are unavailable.

## Development

```sh
pip install -r requirements-dev.txt
python -m pytest
```

The source is in `orion/wordlist.py`, `orion/voice.py`, and `orion/ui.py`. The wordlist generator can also be imported without optional voice packages or a graphical desktop.
