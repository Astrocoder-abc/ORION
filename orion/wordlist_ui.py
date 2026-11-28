"""Native desktop interface for the wordlist generator."""
import itertools
import queue
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from orion.wordlist_voice import VoiceListener, find_model, voice_status
from orion.wordlist import WordlistOptions, candidates, validate, write_wordlist

BG = '#0b1120'
PANEL = '#151f32'
INPUT = '#0c1627'
TEXT = '#e8eef9'
MUTED = '#94a5bd'
ACCENT = '#75dcc7'


class OrionWindow:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.voice = VoiceListener(self.events)
        self.generating = False
        root.title('Orion — Wordlist Studio')
        root.configure(bg=BG)
        root.geometry('1080x780')
        root.minsize(760, 650)
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.setup_styles()
        self.build()
        self.root.after(100, self.poll)

    def setup_styles(self):
        style = ttk.Style(self.root)
        style.theme_use('clam')
        style.configure('TFrame', background=BG)
        style.configure('Panel.TFrame', background=PANEL)
        style.configure('TLabel', background=BG, foreground=TEXT, font=('Helvetica', 10))
        style.configure('Panel.TLabel', background=PANEL, foreground=TEXT, font=('Helvetica', 10))
        style.configure('Muted.TLabel', background=BG, foreground=MUTED, font=('Helvetica', 10))
        style.configure('PanelMuted.TLabel', background=PANEL, foreground=MUTED, font=('Helvetica', 10))
        style.configure('Title.TLabel', background=BG, foreground=TEXT, font=('Helvetica', 23, 'bold'))
        style.configure('Heading.TLabel', background=PANEL, foreground=TEXT, font=('Helvetica', 13, 'bold'))
        style.configure('Eyebrow.TLabel', background=BG, foreground=ACCENT, font=('Helvetica', 10, 'bold'))
        style.configure('TButton', padding=(14, 9), background='#27354d', foreground=TEXT, borderwidth=0, font=('Helvetica', 10, 'bold'))
        style.map('TButton', background=[('active', '#344862'), ('disabled', '#202c3d')], foreground=[('disabled', MUTED)])
        style.configure('Primary.TButton', background=ACCENT, foreground='#10271f')
        style.map('Primary.TButton', background=[('active', '#a0ecdc'), ('disabled', '#365b55')], foreground=[('disabled', '#a1b6b0')])
        style.configure('TCheckbutton', background=PANEL, foreground=TEXT, font=('Helvetica', 10))
        style.map('TCheckbutton', background=[('active', PANEL)], foreground=[('active', TEXT)])
        style.configure('TEntry', fieldbackground=INPUT, foreground=TEXT, insertcolor=TEXT, bordercolor='#35465e', padding=7)

    def build(self):
        shell = ttk.Frame(self.root, padding=(28, 22))
        shell.pack(fill='both', expand=True)
        ttk.Label(shell, text='✦  ORION  /  SECURITY TOOLKIT', style='Eyebrow.TLabel').pack(anchor='w')
        ttk.Label(shell, text='Wordlist Studio', style='Title.TLabel').pack(anchor='w', pady=(8, 2))
        ttk.Label(shell, text='Build focused, John the Ripper-ready lists for authorized password audits.', style='Muted.TLabel').pack(anchor='w', pady=(0, 18))

        body = ttk.Frame(shell)
        body.pack(fill='both', expand=True)
        body.columnconfigure(0, weight=3, uniform='columns')
        body.columnconfigure(1, weight=2, uniform='columns')
        body.rowconfigure(0, weight=1)
        left = ttk.Frame(body, padding=18, style='Panel.TFrame')
        right = ttk.Frame(body, padding=18, style='Panel.TFrame')
        left.grid(row=0, column=0, sticky='nsew', padx=(0, 8))
        right.grid(row=0, column=1, sticky='nsew', padx=(8, 0))

        ttk.Label(left, text='01  Seed words', style='Heading.TLabel').pack(anchor='w')
        ttk.Label(left, text='One word or phrase per line. Voice adds text here for review.', style='PanelMuted.TLabel', wraplength=500).pack(anchor='w', pady=(5, 10))
        self.seeds = tk.Text(left, height=7, bg=INPUT, fg=TEXT, insertbackground=TEXT, relief='flat', padx=10, pady=10, font=('Helvetica', 11), undo=True)
        self.seeds.pack(fill='both', expand=True)
        controls = ttk.Frame(left, style='Panel.TFrame')
        controls.pack(fill='x', pady=(10, 0))
        self.listen_button = ttk.Button(controls, text='●  Start voice input', command=self.toggle_voice)
        self.listen_button.pack(side='left')
        ttk.Button(controls, text='Choose model', command=self.choose_model).pack(side='left', padx=8)
        self.model = tk.StringVar(value=find_model())
        self.voice_text = tk.StringVar(value='Microphone off · Offline Vosk recognition')
        ttk.Label(left, textvariable=self.voice_text, style='PanelMuted.TLabel', wraplength=470).pack(anchor='w', pady=(9, 0))
        ttk.Button(left, text='Voice setup help', command=self.show_voice_help).pack(anchor='w', pady=(8, 0))

        ttk.Label(right, text='02  Build options', style='Heading.TLabel').pack(anchor='w')
        ttk.Label(right, text='Add predictable variations without duplicates.', style='PanelMuted.TLabel', wraplength=340).pack(anchor='w', pady=(5, 12))
        self.case = tk.BooleanVar(value=True)
        self.leet = tk.BooleanVar(value=False)
        ttk.Checkbutton(right, text='Case variants', variable=self.case).pack(anchor='w', pady=3)
        ttk.Checkbutton(right, text='Common leet substitutions', variable=self.leet).pack(anchor='w', pady=3)
        ttk.Label(right, text='SUFFIXES  ·  comma separated', style='PanelMuted.TLabel').pack(anchor='w', pady=(14, 5))
        self.suffixes = ttk.Entry(right)
        self.suffixes.pack(fill='x')
        self.suffixes.insert(0, '1, 123, !')
        ttk.Label(right, text='YEAR RANGE  ·  optional, inclusive', style='PanelMuted.TLabel').pack(anchor='w', pady=(14, 5))
        years = ttk.Frame(right, style='Panel.TFrame')
        years.pack(fill='x')
        self.year_start = ttk.Entry(years, width=9)
        self.year_start.pack(side='left', fill='x', expand=True)
        ttk.Label(years, text='  to  ', style='PanelMuted.TLabel').pack(side='left')
        self.year_end = ttk.Entry(years, width=9)
        self.year_end.pack(side='left', fill='x', expand=True)
        ttk.Label(right, text='MAXIMUM CANDIDATES  ·  up to 1,000,000', style='PanelMuted.TLabel').pack(anchor='w', pady=(14, 5))
        self.limit = ttk.Entry(right)
        self.limit.insert(0, '100000')
        self.limit.pack(fill='x')
        ttk.Label(right, text='Preview', style='Heading.TLabel').pack(anchor='w', pady=(18, 6))
        self.preview = tk.Text(right, height=5, bg=INPUT, fg=ACCENT, relief='flat', padx=10, pady=8, font=('Courier', 10), state='disabled')
        self.preview.pack(fill='both', expand=True)
        ttk.Button(right, text='Refresh preview', command=self.refresh_preview).pack(anchor='w', pady=(8, 0))

        footer = ttk.Frame(shell)
        footer.pack(fill='x', pady=(16, 0))
        self.status = tk.StringVar(value='Ready  ·  UTF-8, one candidate per line')
        ttk.Label(footer, textvariable=self.status, style='Muted.TLabel', wraplength=600).pack(side='left', fill='x', expand=True)
        self.save_button = ttk.Button(footer, text='Generate & save  →', style='Primary.TButton', command=self.save)
        self.save_button.pack(side='right')

    def inputs(self):
        seeds = self.seeds.get('1.0', 'end-1c').splitlines()
        suffixes = tuple(s.strip() for s in self.suffixes.get().split(',') if s.strip())
        start, end = self.year_start.get().strip(), self.year_end.get().strip()
        if bool(start) != bool(end):
            raise ValueError('Enter both the start and end year, or leave both blank.')
        try:
            years = (int(start), int(end)) if start else None
            limit = int(self.limit.get().strip())
        except ValueError:
            raise ValueError('Years and maximum candidates must be whole numbers.')
        options = WordlistOptions(self.case.get(), self.leet.get(), suffixes, years, limit)
        return validate(seeds, options), options

    def refresh_preview(self):
        try:
            seeds, options = self.inputs()
            sample = list(itertools.islice(candidates(seeds, options), 12))
            self.preview.configure(state='normal')
            self.preview.delete('1.0', 'end')
            self.preview.insert('1.0', '\n'.join(sample))
            self.preview.configure(state='disabled')
            self.status.set('Preview shows the first candidates, not the entire list.')
        except ValueError as exc:
            messagebox.showerror('Check your inputs', str(exc), parent=self.root)

    def save(self):
        if self.generating:
            return
        try:
            seeds, options = self.inputs()
        except ValueError as exc:
            messagebox.showerror('Check your inputs', str(exc), parent=self.root)
            return
        path = filedialog.asksaveasfilename(parent=self.root, title='Save John wordlist', defaultextension='.txt', filetypes=[('Text files', '*.txt'), ('All files', '*')])
        if not path:
            return
        self.generating = True
        self.save_button.configure(state='disabled')
        self.status.set('Generating wordlist…')
        def worker():
            try:
                count = write_wordlist(path, seeds, options)
                self.events.put(('saved', (path, count)))
            except (OSError, ValueError, UnicodeError) as exc:
                self.events.put(('save_error', str(exc)))
        threading.Thread(target=worker, daemon=True).start()

    def toggle_voice(self):
        if self.voice.running:
            self.voice.stop()
            self.voice_text.set('Stopping microphone…')
            return
        path = self.model.get() or find_model()
        if not path:
            messagebox.showinfo('Voice setup', 'Choose an unzipped Vosk model folder first. Use Voice setup help for instructions.', parent=self.root)
            return
        self.model.set(path)
        if self.voice.start(path):
            self.listen_button.configure(text='■  Stop voice input')
            self.voice_text.set('Starting microphone…')

    def choose_model(self):
        path = filedialog.askdirectory(parent=self.root, title='Select unzipped Vosk model folder')
        if path:
            self.model.set(path)
            self.voice_text.set('Model selected · ' + path)

    def show_voice_help(self):
        messagebox.showinfo('Offline voice setup', voice_status(self.model.get()) + '\n\nInstall vosk and sounddevice, plus PortAudio on Linux. Download and unzip a Vosk speech model into models/ or select it with Choose model. Speech is transcribed locally and added as seed text; it never executes commands.', parent=self.root)

    def poll(self):
        try:
            while True:
                kind, data = self.events.get_nowait()
                if kind == 'transcript':
                    if self.seeds.get('1.0', 'end-1c').strip():
                        self.seeds.insert('end', '\n')
                    self.seeds.insert('end', data)
                    self.status.set('Voice transcript added. Review and edit before generating.')
                elif kind == 'voice_status':
                    self.voice_text.set(data)
                elif kind == 'voice_error':
                    self.voice_text.set('Voice error: ' + data)
                elif kind == 'voice_stopped':
                    self.listen_button.configure(text='●  Start voice input')
                    if not self.voice_text.get().startswith('Voice error:'):
                        self.voice_text.set(data)
                elif kind in ('saved', 'save_error'):
                    self.generating = False
                    self.save_button.configure(state='normal')
                    if kind == 'saved':
                        path, count = data
                        self.status.set(f'Saved {count:,} candidates to {path}')
                    else:
                        self.status.set('Could not save wordlist.')
                        messagebox.showerror('Save failed', data, parent=self.root)
        except queue.Empty:
            pass
        self.root.after(100, self.poll)

    def close(self):
        if self.generating:
            messagebox.showinfo('Generating', 'Please wait for the wordlist to finish saving.', parent=self.root)
            return
        self.voice.stop()
        self.root.destroy()


def run():
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        raise RuntimeError(f'{exc}. A graphical desktop is required; use the wordlist command for headless use.') from exc
    OrionWindow(root)
    root.mainloop()
    return 0
