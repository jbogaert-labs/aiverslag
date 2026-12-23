"""The English interface: no Dutch text stays behind, and the check looks at the text as it appears on screen."""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "gui2", "app", "taal.py")


def _python(code):
    r = subprocess.run([sys.executable, "-c", f"import sys; sys.path.insert(0, {os.path.dirname(SCRIPT)!r}); import taal; {code}"],
                       capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr[-800:]
    return r.stdout.strip()


def test_no_interface_text_stays_dutch():
    r = subprocess.run([sys.executable, SCRIPT, "--ontbreekt"], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stdout + r.stderr


def test_joined_strings_are_one_text():
    uit = _python("print(taal._ketens(taal._tokens(\"h('p', 'Elke ' + n + ' min, ' + (a ? 'aan' : 'uit') + '.', `x ${b} y`)\")))")
    assert "'Elke \\x00 min, \\x00.'" in uit and "'aan'" in uit and "'x \\x00 y'" in uit


def test_capital_letter_follows_the_place_in_the_sentence():
    assert _python("print(taal.servertaal.vt('4 bewaard'), taal.servertaal.vt('Bewaard'))") == "4 kept Saved"


def test_labels_that_look_like_code_are_checked():
    """'modus: ' + x looks like CSS, and a lone word like a key: both can be on screen."""
    code = ("import os, tempfile; d = tempfile.mkdtemp(); [os.mkdir(d + '/' + m) for m in ('core', 'panels', 'ui')]; "
            "open(d + '/main.js', 'w').write(\"a = { k: 'x_ms', l: 'duur' }; h('span', h('i', { style: 'color: red' }), 'detectie'); "
            "f('modus: ' + r.naam, 'geb:' + r.id); m = { x: 'DNS-omzeiling', y: 'gem_ms' };\"); taal.SRC = d; print(sorted(taal.teksten()))")
    assert _python(code) == "['DNS-omzeiling', 'detectie', 'duur', 'modus: {0}']"


def test_a_tip_is_translated_behind_its_arrow():
    """The self-test shows '→ ' + tip; without a set INZ_OPN_VERIFY that tip ends with the line to add."""
    tip = ("→ Vergelijk de vingerafdruk met het certificaat op dat toestel (OPNsense: System › Trust › Certificates) en zet in "
           "/etc/aiverslag.env: INZ_OPN_VERIFY=1")
    assert _python(f"print(taal.servertaal.vt({tip!r}))").startswith("→ Compare the fingerprint with the certificate on that device")
