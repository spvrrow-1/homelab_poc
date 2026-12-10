# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Luca Knaak
"""Claude-Zusammenfassung des Sicherheitsberichts mit eigenem Monatsbudget (2 $).

Budget-Buchhaltung über book / month_cost / budget_left (SQLite). Kein Websuch-Tool.
Claude bekommt nur die Rohdaten; die Antwort wird geprüft (Ampel, Befehle, CVE-Nummern müssen aus den
Daten stammen). Schlägt die Prüfung fehl, gilt der Bericht ohne KI-Text.
Schlüssel: ANTHROPIC_API_KEY aus ~/.config/homelab/ai.env.
"""
import json, os, re, sqlite3, time, urllib.error, urllib.request
from pathlib import Path

MODELS = [os.environ.get("SEC_MODEL", "claude-sonnet-5-5"), "claude-sonnet-5"]
PRICE_IN, PRICE_OUT = 3.0, 15.0          # $ je 1 Mio Tokens (Schätzung Sonnet)
BUDGET = float(os.environ.get("SEC_AI_BUDGET_USD", "2.00"))
NEED = 0.06                               # Reserve je Aufruf
MAX_CHARS = 1500
# Sonnet 5.5 kann vor dem Text intern „denken“ (thinking-Blöcke); diese Tokens zählen zu max_tokens.
# 700 reichten am 29.11. nicht (Antwort ohne Text, 0,018 $) -> Luft lassen. Obergrenze je Aufruf ~0,04 $.
MAX_TOKENS = 2500

RULES = """Du schreibst den Kern eines wöchentlichen Sicherheitsberichts für den Besitzer (lernt Blue Team) als Telegram-Text.
Regeln (strikt):
1. Nutze NUR die JSON-Daten unten. Erfinde nichts: keine Zahlen, Pakete, CVE-Nummern oder Dienste, die nicht drinstehen.
2. Erste Zeile: genau das Ampel-Symbol aus "ampel" + " Gesamtlage: " + ein Satz.
3. Dann "Top-3:" mit höchstens 3 nummerierten Maßnahmen aus "befunde" (wichtigste zuerst). Jede Maßnahme endet mit dem
   Befehl aus dem Feld "fix" in Backticks – Zeichen für Zeichen kopiert. Hat ein Befund kein "fix", keinen Befehl nennen.
4. Dann "📚 Lern-Happen:" mit 3 kurzen Sätzen zum wichtigsten Befund: was er bedeutet, wie ein Angreifer ihn nutzen
   würde, wie man ihn behebt. Danach "(TryHackMe: …)" mit dem Raum aus "lern_hinweis".
5. Gibt es keine Befunde, sag das in einem Satz und mach den Lern-Happen zu "lern_hinweis".
6. Deutsch, du-Form, sachlich, kein Füllstoff, kein Markdown außer Backticks, höchstens 900 Zeichen."""


def _tbl(c):
    c.execute("create table if not exists ai_usage(ts int, usd real)")


def db(path):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(path, timeout=30)
    _tbl(c)
    return c


def book(c, usd):
    _tbl(c); c.execute("insert into ai_usage values(?, ?)", (int(time.time()), usd)); c.commit()


def month_cost(c):
    _tbl(c)
    start = int(time.mktime(time.strptime(time.strftime("%Y-%m-01"), "%Y-%m-%d")))
    return round(c.execute("select coalesce(sum(usd), 0) from ai_usage where ts >= ?", (start,)).fetchone()[0], 4)


def budget_left(c, need=NEED):
    return month_cost(c) + need <= BUDGET


def cost(resp):
    u = resp.get("usage", {})
    return u.get("input_tokens", 0) / 1e6 * PRICE_IN + u.get("output_tokens", 0) / 1e6 * PRICE_OUT


def build_prompt(payload):
    return RULES + "\n\nDaten (JSON):\n" + json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


def request(prompt, key, model):
    req = urllib.request.Request(
        "https://api.anthropic.com/v1/messages",
        data=json.dumps({"model": model, "max_tokens": MAX_TOKENS,   # kein temperature (Sonnet 5.5: HTTP 400)
                         "messages": [{"role": "user", "content": prompt}]}).encode(),
        headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=120))


def ask(prompt, key, req=None):
    req = req or request
    last = ""
    for model in MODELS:
        try:
            return req(prompt, key, model)
        except urllib.error.HTTPError as e:
            last = f"{model}: HTTP {e.code}"
            if e.code not in (400, 404):
                break
        except Exception as e:
            last = f"{model}: {type(e).__name__}"
            break
    raise RuntimeError(last or "Claude nicht erreichbar")


def text_of(resp):
    t = "".join(b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text").strip()
    return re.sub(r"^```\w*\n?|\n?```$", "", t).strip()     # versehentlicher Code-Block um den ganzen Text


def shape(resp):
    """Kurzinfo zur Antwortform für das Log: 'stop=max_tokens, thinking+text, 2500 Tok.'"""
    kinds = "+".join(dict.fromkeys(b.get("type", "?") for b in resp.get("content", []))) or "keine Blöcke"
    return f"stop={resp.get('stop_reason')}, {kinds}, {(resp.get('usage') or {}).get('output_tokens', '?')} Tok."


def verify(text, payload):
    """KI-Text gegen die Daten prüfen. -> Liste der Probleme (leer = ok)."""
    probs = []
    if not text:
        return ["leer"]
    if len(text) > MAX_CHARS:
        probs.append("zu lang")
    if not text.lstrip("🤖 *_").startswith(payload.get("ampel", "?")):
        probs.append("Ampel weicht ab")
    fixes = [f.get("fix") or "" for f in payload.get("befunde", [])]
    for code in re.findall(r"`([^`]+)`", text):
        if not any(code.strip() and code.strip() in f for f in fixes):
            probs.append(f"Befehl nicht aus den Daten: {code[:40]}")
    blob = json.dumps(payload, ensure_ascii=False)
    for cve in set(re.findall(r"(?:CVE|GHSA)-[\w-]+", text)):
        if cve not in blob:
            probs.append(f"unbekannte Kennung {cve}")
    return probs


def summarize(payload, key, conn, req=None):
    """-> (text|None, info). Bucht die Kosten. Ohne Key/Budget oder bei Prüffehlern: None."""
    if not key:
        return None, "kein API-Key"
    if not budget_left(conn):
        return None, f"Budget aufgebraucht ({month_cost(conn):.2f}/{BUDGET:.2f} $)"
    try:
        resp = ask(build_prompt(payload), key, req)
    except RuntimeError as e:
        return None, f"Claude-Fehler: {e}"
    usd = cost(resp)
    book(conn, usd)
    text = text_of(resp)
    probs = verify(text, payload)
    info = f"{usd:.3f} $, Monat {month_cost(conn):.2f}/{BUDGET:.2f} $"
    if probs:
        extra = f"; {shape(resp)}" if probs == ["leer"] else ""
        return None, f"KI-Text verworfen ({'; '.join(probs[:3])}{extra}), {info}"
    return text.lstrip("🤖 "), info
