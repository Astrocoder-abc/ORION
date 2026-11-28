import time

import pytest

from orion.assessment.tasks import CancelToken, Cancelled, TaskManager
from orion.core.events import EventBus
from orion.tools import nmap_adapter as nm
from orion.tools.adapter import run_process
from orion.voice.speech_text import chunk_sentences, clean_for_speech, find_wake_word


def test_nmap_args_are_validated():
    args = nm.build_args("/usr/bin/nmap", ["10.0.0.1", "example.com"], "22,80,8000-8010")
    assert args[0] == "/usr/bin/nmap" and "-sT" in args and args[-2:] == ["10.0.0.1", "example.com"]
    assert "--top-ports" in nm.build_args("nmap", ["10.0.0.1"])
    for bad_host in ("-oN/tmp/x", "10.0.0.1; rm -rf /", "a b", ""):
        with pytest.raises(nm.NmapError):
            nm.build_args("nmap", [bad_host])
    for bad_ports in ("22; id", "1-70000", "0", "1-5000"):
        with pytest.raises(nm.NmapError):
            nm.validate_ports(bad_ports)
    with pytest.raises(nm.NmapError):
        nm.build_args("nmap", [f"10.0.0.{i % 250}" for i in range(300)])


def test_nmap_xml_parsing():
    xml = """<nmaprun><host><status state="up"/><address addr="10.0.0.5"/>
    <hostnames><hostname name="box.lan"/></hostnames><ports>
    <port protocol="tcp" portid="22"><state state="open"/><service name="ssh"/></port>
    <port protocol="tcp" portid="23"><state state="closed"/></port></ports></host></nmaprun>"""
    hosts = nm.parse_xml(xml)
    assert hosts[0].address == "10.0.0.5" and hosts[0].hostname == "box.lan"
    assert [(p.port, p.state, p.service) for p in hosts[0].ports] == [(22, "open", "ssh"), (23, "closed", "")]
    with pytest.raises(nm.NmapError):
        nm.parse_xml("<broken")


def test_run_process_timeout_cancel_and_cap():
    import sys
    py = sys.executable
    res = run_process([py, "-c", "import time; time.sleep(30)"], timeout=0.5)
    assert res.timed_out and not res.ok
    tok = CancelToken()
    tok.cancel()
    assert run_process([py, "-c", "import time; time.sleep(30)"], timeout=30, token=tok).cancelled
    big = run_process([py, "-c", "print('x'*5000000)"], timeout=20, max_output=10000)
    assert big.truncated and len(big.stdout) <= 10000
    assert not run_process(["definitely-not-a-real-binary-xyz"], timeout=1).started
    with pytest.raises(ValueError):
        run_process("echo hi; rm -rf /", timeout=1)   # strings are not accepted


def test_task_cancellation_states():
    tm = TaskManager(EventBus(), workers=2)

    def cooperative(tok, prog):
        for _ in range(200):
            tok.check()
            time.sleep(0.01)
        return "done"

    def stubborn(tok, prog):
        time.sleep(0.5)
        return "finished anyway"

    t1, t2 = tm.submit("coop", cooperative), tm.submit("stubborn", stubborn)
    time.sleep(0.1)
    active = tm.cancel_all()
    stopped, running = tm.wait_for(active, 3)
    assert t1.state == "cancelled"
    assert running == [t2] or t2.state == "completed"    # honest: stubborn work may outlive the request
    tm.wait_for([t2], 3)
    assert t2.state == "completed" and "despite cancellation" in t2.message
    tm.shutdown()


def test_wake_word_and_speech_cleaning():
    assert find_wake_word("orion show findings") == (True, "show findings")
    assert find_wake_word("hey or ion report status")[0]
    assert find_wake_word("open the pod bay doors") == (False, None)
    assert clean_for_speech("**Bold** `code` and [link](http://x.y)") == "Bold code and link"
    assert "the path" in clean_for_speech(r"Report at C:\Users\me\AppData\orion\reports\x.md")
    parts = chunk_sentences("First sentence here is long enough. Short. Another longer sentence follows now.")
    assert len(parts) >= 2 and "".join(parts).replace(" ", "")[:10] == "Firstsente"
    assert all(len(p) <= 220 for p in chunk_sentences("word " * 500))
