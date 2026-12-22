"""How threats are judged: what the AI text may claim, old list contacts and the destination of an upload peak.

Run from the repository root:  python -m pytest tests -q
"""
import os
import sqlite3
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "aiverslag"))

from kern import taal  # noqa: E402
from v2 import feeds, kern  # noqa: E402
from v3 import bewijs, contact, incident, oordeel, patroon  # noqa: E402

PC = "192.168.1.9"
LIJST_IP, DOEL, OUD_DOEL = "203.0.113.24", "198.51.100.10", "198.51.100.99"
DAG = 86400


@pytest.fixture
def c(monkeypatch):
    c = sqlite3.connect(":memory:")
    c.row_factory = sqlite3.Row
    c.executescript(kern.SCHEMA)
    # documentation addresses play the part of the internet
    monkeypatch.setattr(kern, "privaat", lambda ip: ip.startswith("192.168."))
    monkeypatch.setattr(kern, "publiek", lambda ip: not ip.startswith("192.168."))
    monkeypatch.setattr(kern, "v1_items", lambda c1: [])
    monkeypatch.setattr(bewijs, "_v4_ip", lambda ip: [])
    monkeypatch.setattr(bewijs, "_v4_dom", lambda dom: [])
    monkeypatch.setattr(feeds, "zoek", lambda ip: [])
    yield c
    c.close()


def lijstcontact(c, lijst, dagen):
    ts = int(time.time()) - dagen * DAG
    c.execute("INSERT INTO dreiging_contact(dev, ip, lijst, richting, poort, land, eerst, laatst, n) VALUES(?,?,?,'uit',51413,'',?,?,3)",
              (PC, LIJST_IP, lijst, ts, ts))
    c.execute("INSERT INTO contact(dev, ip, poort, proto, richting, eerst, laatst, n, up, down) VALUES(?,?,51413,'udp','uit',?,?,3,5000,5000)",
              (PC, LIJST_IP, ts, ts))


def item(uitleg, key="risico:" + PC, titel=f"Risico-apparaat {PC}"):
    return {"key": key, "cat": "dreiging", "titel": titel, "uitleg": uitleg, "severity": "hoog"}


# --------------------------------------------------------------------------- the AI text is not evidence
def test_ai_tekst_alleen_geeft_geen_malware(c):
    o = oordeel.beoordeel(item("Dit toestel is een besmette springplank."), bewijs.Bron(c))
    assert o["ai_claim"] == "malware" and o["claim"] == "blocklist"
    assert "geen eigen bewijs" in o["regel"]
    assert "no evidence of its own" in taal.vt(o["regel"]) and "Insight: high" in taal.vt(o["regel"])


def test_reputatielijst_draagt_geen_malware_of_c2(c):
    lijstcontact(c, "drop", 1)
    for tekst in ("Dit toestel is besmet.", f"C2-verkeer naar {LIJST_IP}."):
        assert oordeel.beoordeel(item(tekst), bewijs.Bron(c))["claim"] == "blocklist"


def test_ai_tekst_met_echt_bewijs_blijft_staan(c):
    lijstcontact(c, "feodo", 20)
    o = oordeel.beoordeel(item(f"C2-verkeer naar {LIJST_IP}."), bewijs.Bron(c))
    assert o["claim"] == "c2" and any(b["hard"] for b in o["bewijs"])


def test_virusvondst_blijft_malware(c):
    o = oordeel.beoordeel(item("Besmet bestand gevonden.", "av:x", "ClamAV vond een virus"), bewijs.Bron(c))
    assert o["claim"] == "malware" and o["vertrouwen"] >= 8


def test_item_zonder_eigen_claim_wordt_getoetst_maar_geen_signaal(c):
    o = oordeel.beoordeel(item(f"{PC} is gecompromitteerd en besmet met malware.", "x:1", "Opvallend gedrag"), bewijs.Bron(c))
    assert o["claim_item"] == "ruis" and o["sev_nieuw"] != "hoog"
    o.update(ernst=9, vertrouwen=9.0)
    assert incident.signalen(c, None, bewijs.Bron(c), [o]) == []
    o["bewijs"] = [bewijs.plus("maltrail", 2.5, "trail", hard=True)]
    assert len(incident.signalen(c, None, bewijs.Bron(c), [o])) == 1


# --------------------------------------------------------------------------- old contacts with a reputation list
@pytest.mark.parametrize("lijst, dagen, telt", [("drop", 27, False), ("et", 10, False), ("drop", 2, True), ("feodo", 27, True)])
def test_oud_contact_met_reputatielijst(c, lijst, dagen, telt):
    lijstcontact(c, lijst, dagen)
    B = [b for b in bewijs.Bron(c).toestel(PC, "c2") if b["ref"] == f"lijst:{LIJST_IP}"]
    assert [b["teken"] for b in B] == ["+" if telt else "i"]


def test_zwaar_contact_valt_niet_weg_achter_reputatie(c):
    nu = int(time.time())
    for i in range(1, 6):
        c.execute("INSERT INTO dreiging_contact(dev, ip, lijst, richting, poort, land, eerst, laatst, n) VALUES(?,?,'drop','uit',443,'',?,?,1)",
                  (PC, f"192.0.2.{i}", nu, nu))
    lijstcontact(c, "feodo", 5)
    assert any(b["ref"] == f"lijst:{LIJST_IP}" and b["fam"] == "abusech" for b in bewijs.Bron(c).toestel(PC, "c2"))


# --------------------------------------------------------------------------- where an upload peak went
def uploadpiek(c, monkeypatch, uur_doelen):
    ts = int(time.time())
    for i in range(1, 48):
        t = ts - i * 3600
        c.execute("INSERT OR IGNORE INTO dev_uur(dev, dag, uur, up) VALUES(?,?,?,?)", (PC, kern.dag(t), kern.uur(t), 5e6))
    c.execute("INSERT OR REPLACE INTO dev_uur(dev, dag, uur, up) VALUES(?,?,?,?)", (PC, kern.dag(ts), kern.uur(ts), 544e6))
    # the largest destination ever, also in touch today, but not the one of this hour
    c.execute("INSERT INTO contact(dev, ip, poort, proto, richting, eerst, laatst, n, up, down) VALUES(?,?,443,'tcp','uit',?,?,90,9000000000,1)",
              (PC, OUD_DOEL, ts - 9 * DAG, ts))
    flows = {("tcp", PC, 40000 + i, ip, 443): [PC, 40000 + i, ip, 443, "tcp", False, up, 100, None] for i, (ip, up) in enumerate(uur_doelen)}
    contact.verwerk(c, ts, flows, set())
    d = patroon.Detector(c, None, ts)
    d.exfiltratie()
    return d.gevonden


def test_upload_noemt_de_bestemming_van_dat_uur(c, monkeypatch):
    (d,) = uploadpiek(c, monkeypatch, [(OUD_DOEL, 2e6), (DOEL, 317e6)])
    assert d["doel"] == DOEL and DOEL in d["uitleg"] and OUD_DOEL not in d["uitleg"]
    en = taal.vt(d["uitleg"])
    assert "Largest destination in that hour" in en and "bestemming" not in en


def test_upload_zonder_gemeten_bestemming(c, monkeypatch):
    (d,) = uploadpiek(c, monkeypatch, [])
    assert d["doel"] == "" and "niet gemeten" in d["uitleg"]
    assert "was not measured" in taal.vt(d["uitleg"])


def test_upload_naar_eigen_server_is_geen_melding(c, monkeypatch):
    c.execute("INSERT INTO eigen(waarde, label) VALUES(?, 'backup')", (DOEL,))
    assert uploadpiek(c, monkeypatch, [(DOEL, 540e6)]) == []
