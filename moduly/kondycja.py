"""Kondycja Active Directory: kazdy kontroler domeny (DNS, porty, LDAP, czas,
SYSVOL/NETLOGON) i replikacja. Tylko odczyt, bez RSAT (klasy .NET w PowerShell)."""
import base64
import datetime
import json
import os
import re
import subprocess
import sys
import threading

from .audyt_ad import koniec_wsparcia
from .stanowisko import APP_DIR, lista
from . import pola_ad

KOLUMNY = ["Kontroler", "Sprawdzenie", "Wynik", "Ocena", "Zalecenie"]
PORTY = {53: "DNS", 88: "Kerberos", 135: "RPC", 389: "LDAP", 445: "SMB (SYSVOL, zasady)"}
ROK_PRZED_KONCEM = 365  # dni przed koncem wsparcia, od ktorych ostrzegamy
MAX_ROZNICA_S = 300  # domyslna tolerancja Kerberos
MAX_GODZIN_REPLIKACJI = 24
KOLEJNOSC = {"UWAGA": 0, "OK": 1, "INFO": 2}

# haslo idzie przez zmienna srodowiskowa - nie widac go w wierszu polecen
SKRYPT_PS = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}  # bez konsoli (WinRM) rzuca blad
function Blad($e) { $x = $e.Exception; while ($x.InnerException) { $x = $x.InnerException }; $x.Message.Trim() }
try {
    Add-Type -AssemblyName System.DirectoryServices
    $typ = 'System.DirectoryServices.ActiveDirectory'
    $argumenty = @('Domain')
    if ($env:CA_DOMENA) { $argumenty += $env:CA_DOMENA }
    if ($env:CA_LOGIN) { $argumenty += $env:CA_LOGIN; $argumenty += $env:CA_HASLO }
    $ctx = New-Object "$typ.DirectoryContext" -ArgumentList $argumenty
    $domena = [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx)
    # getter jako metoda: przez wlasciwosc PowerShell polyka blad i oddaje pusta liste
    $dcs = @(foreach ($dc in $domena.get_DomainControllers()) {
        $n = $dc.Name
        $w = @{ nazwa = $n; lokacja = $null; ip = $null; system = $null; gc = $null; porty = @{}; partnerzy = @() }
        try { $w.lokacja = $dc.SiteName } catch {}
        try { $w.system = $dc.OSVersion } catch {}
        try { $w.gc = $dc.IsGlobalCatalog() } catch {}
        try { $w.ip = @([Net.Dns]::GetHostAddresses($n) | ForEach-Object { $_.IPAddressToString }) -join ', ' }
        catch { $w.dns_blad = Blad $_ }
        foreach ($port in 53,88,135,389,445) {
            $k = New-Object Net.Sockets.TcpClient
            try { $w.porty["$port"] = [bool]($k.ConnectAsync($n, $port).Wait(2000) -and $k.Connected) }
            catch { $w.porty["$port"] = $false }
            finally { $k.Close() }
        }
        try {
            $sciezka = "LDAP://$n/RootDSE"
            $root = if ($env:CA_LOGIN) { New-Object DirectoryServices.DirectoryEntry($sciezka, $env:CA_LOGIN, $env:CA_HASLO) }
                    else { New-Object DirectoryServices.DirectoryEntry($sciezka) }
            $czas = [string]$root.Properties['currentTime'].Value
            $utc = [datetime]::ParseExact($czas.Substring(0,14), 'yyyyMMddHHmmss', [cultureinfo]::InvariantCulture)
            $w.roznica_s = [int]($utc - [datetime]::UtcNow).TotalSeconds
        } catch { $w.ldap_blad = Blad $_ }
        $w.udzialy = @{}
        foreach ($udzial in 'SYSVOL','NETLOGON') {
            try { $w.udzialy[$udzial] = [bool](Test-Path -LiteralPath "\\$n\$udzial") }
            catch { $w.udzialy[$udzial] = $false }
        }
        try {
            $w.partnerzy = @(foreach ($s in $dc.GetAllReplicationNeighbors()) {
                @{ partner = $s.SourceServer; partycja = $s.PartitionName; kod = $s.LastSyncResult
                   komunikat = $s.LastSyncMessage; bledy = $s.ConsecutiveFailureCount
                   proba = $s.LastAttemptedSync.ToString('s'); sukces = $s.LastSuccessfulSync.ToString('s') }
            })
        } catch { $w.replikacja_blad = Blad $_ }
        $w
    })
    $wynik = @{ domena = $domena.Name; kontrolery = $dcs; z_loginem = [bool]$env:CA_LOGIN }
} catch {
    $wynik = @{ blad = (Blad $_) }
}
ConvertTo-Json $wynik -Depth 6 -Compress
"""


def zbierz(domena="", login="", haslo=""):
    """Uruchamia SKRYPT_PS i zwraca fakty; {'blad': ...} gdy brak domeny."""
    kod = base64.b64encode(SKRYPT_PS.encode("utf-16-le")).decode()
    srodowisko = dict(os.environ, CA_DOMENA=domena, CA_LOGIN=login, CA_HASLO=haslo)
    r = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", kod],
        capture_output=True, timeout=600, env=srodowisko, creationflags=0x08000000)  # CREATE_NO_WINDOW
    wyjscie = r.stdout.decode("utf-8", "replace").lstrip("﻿").strip()
    if not wyjscie.startswith("{"):
        raise RuntimeError("PowerShell nie zwrocil danych: %s" % (
            r.stderr.decode("utf-8", "replace").strip()[:300] or wyjscie[:300]))
    return json.loads(wyjscie.splitlines()[-1])


def wersja_dc(system, dzis):
    """(wynik, czy OK, zalecenie) dla systemu kontrolera; None = nie rozpoznano."""
    koniec = koniec_wsparcia(system, "")
    if not koniec:
        return system or "nie odczytano", None, ""
    dni = (koniec - dzis).days
    if dni > ROK_PRZED_KONCEM:
        return "%s – wsparcie do %s" % (system, koniec), True, ""
    if dni >= 0:
        return ("%s – wsparcie kończy się %s (za %d dni)" % (system, koniec, dni), False,
                "Zaplanuj wymianę kontrolera na nowszy Windows Server.")
    zalecenie = "Brak bezpłatnych poprawek bezpieczeństwa. Wymień kontroler na nowszy Windows Server."
    if "2003" in system:
        zalecenie += (" Na tej wersji zakładki logowań, hasła wygasające i Zasady grupy "
                      "mogą pokazywać niepełne wyniki albo błąd.")
    elif "2008" in system or "2012" in system:
        zalecenie += " Program nie był testowany na tej wersji."
    return "%s – po wsparciu od %s" % (system, koniec), False, zalecenie


def analizuj(f, teraz):
    """Fakty -> wiersze [kontroler, sprawdzenie, wynik, ocena, zalecenie], UWAGA na gorze."""
    W = []
    kontrolery = lista(f.get("kontrolery"))

    def dodaj(dc, co, wynik, ok, zalecenie=""):
        ocena = "INFO" if ok is None else "OK" if ok else "UWAGA"
        W.append([dc, co, str(wynik), ocena, zalecenie if ocena != "OK" else ""])

    for k in kontrolery:
        n = k.get("nazwa") or "?"
        opis = ", ".join(x for x in (k.get("lokacja"), k.get("system"),
                                     "katalog globalny" if k.get("gc") else "") if x)
        dodaj(n, "Kontroler", opis or "-", None)
        dodaj(n, "Wersja systemu", *wersja_dc(k.get("system") or "", teraz.date()))
        dodaj(n, "Nazwa w DNS", k.get("dns_blad") or k.get("ip") or "brak adresu",
              bool(k.get("ip")) and not k.get("dns_blad"), "Sprawdź rekordy DNS kontrolera.")
        porty = k.get("porty") or {}
        zamkniete = ["%d %s" % (p, o) for p, o in PORTY.items() if not porty.get(str(p))]
        dodaj(n, "Porty usług", "brak odpowiedzi: " + ", ".join(zamkniete) if zamkniete else "odpowiadają",
              not zamkniete, "Sprawdź, czy serwer działa, usługi są uruchomione i zapora przepuszcza porty.")
        dodaj(n, "Odczyt LDAP", k.get("ldap_blad") or "działa", not k.get("ldap_blad"),
              "Sprawdź usługę Active Directory i uprawnienia konta.")
        r = k.get("roznica_s")
        if r is not None:
            dodaj(n, "Zegar (różnica do tego komputera)", "%d s" % abs(r), abs(r) <= MAX_ROZNICA_S,
                  "Ponad 5 minut psuje logowanie Kerberos. Sprawdź w32time i źródło czasu (emulator PDC).")
        for u, jest in sorted((k.get("udzialy") or {}).items()):
            # udzialy sprawdzane biezacym kontem Windows, nie podanym loginem
            ok = True if jest else None if f.get("z_loginem") else False
            dodaj(n, "Udział " + u, "dostępny" if jest else "niedostępny", ok,
                  "Udział sprawdzany bieżącym kontem Windows - uruchom program na koncie domenowym."
                  if f.get("z_loginem") else "Sprawdź usługi Netlogon i DFSR oraz zdarzenia replikacji SYSVOL.")
        partnerzy = lista(k.get("partnerzy"))
        if k.get("replikacja_blad"):
            dodaj(n, "Replikacja", k["replikacja_blad"], False if len(kontrolery) > 1 else None,
                  "Nie udało się odczytać stanu replikacji: sprawdź uprawnienia i RPC.")
        elif len(kontrolery) == 1:
            dodaj(n, "Replikacja", "jedyny kontroler w domenie - nie ma z czym replikować", None,
                  "Drugi kontroler chroni przed utratą domeny po awarii.")
        elif not partnerzy:
            dodaj(n, "Replikacja", "brak partnerów replikacji", False,
                  "Sprawdź topologię (repadmin /showrepl).")
        for p in partnerzy:
            co = "Replikacja %s" % (p.get("partycja") or "?").split(",")[0]
            partner = (p.get("partner") or "?").split(".")[0]
            sukces = _czas(p.get("sukces"))
            if p.get("kod") or p.get("bledy"):
                dodaj(n, co, "z %s: błąd %s (%s), kolejnych: %s, ostatni sukces: %s" % (
                    partner, p.get("kod"), (p.get("komunikat") or "").strip(), p.get("bledy"),
                    sukces.strftime("%Y-%m-%d %H:%M") if sukces else "nigdy"), False,
                    "repadmin /showrepl i dcdiag na tym kontrolerze; sprawdź DNS i łączność z partnerem.")
            elif not sukces or teraz - sukces > datetime.timedelta(hours=MAX_GODZIN_REPLIKACJI):
                dodaj(n, co, "z %s: brak sukcesu od ponad %d h" % (partner, MAX_GODZIN_REPLIKACJI), False,
                      "Sprawdź harmonogram łącza lokacji i dostępność partnera.")
            else:
                dodaj(n, co, "z %s: %s" % (partner, sukces.strftime("%Y-%m-%d %H:%M")), True)
    return sorted(W, key=lambda w: KOLEJNOSC[w[3]])  # sortowanie stabilne: kontrolery zostaja razem


def _czas(s):
    """'2026-12-23T10:00:00' -> datetime; None dla braku i daty zerowej (nigdy)."""
    try:
        d = datetime.datetime.fromisoformat(s or "")
    except ValueError:
        return None
    return d if d.year > 1900 else None


def podsumowanie(wiersze):
    return "  ".join("%s: %d" % (o, sum(1 for w in wiersze if w[3] == o)) for o in KOLEJNOSC)


def zapisz_xlsx(wiersze, sciezka):
    import openpyxl
    from openpyxl.styles import Alignment, Font, PatternFill
    kolory = {"UWAGA": "FFC7CE", "OK": "C6EFCE"}
    wb = openpyxl.Workbook()
    ws = wb.active
    ws.title = "Kondycja AD"
    ws.append(KOLUMNY)
    for w in wiersze:
        ws.append([re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", x) for x in w])
        for c in ws[ws.max_row]:
            c.data_type = "s"  # tekst z AD nie moze stac sie formula
            c.alignment = Alignment(wrap_text=True, vertical="top")
        if w[3] in kolory:
            ws.cell(ws.max_row, 4).fill = PatternFill("solid", fgColor=kolory[w[3]])
    for litera, szer in zip("ABCDE", (28, 34, 60, 9, 70)):
        ws.column_dimensions[litera].width = szer
    for c in ws[1]:
        c.font = Font(bold=True)
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions
    wb.save(sciezka)


def run(out_dir, log, zrodlo=None, teraz=None):
    """Sprawdzenie i raport XLSX. Zwraca (wiersze, plik albo None)."""
    log("Sprawdzanie kontrolerow domeny ...")
    f = (zrodlo or zbierz)()
    if f.get("blad"):
        raise RuntimeError("Nie mozna polaczyc z domena: %s"
                           " Zaloguj sie na konto domenowe albo wpisz login i haslo." % f["blad"])
    teraz = teraz or datetime.datetime.now()
    wiersze = analizuj(f, teraz)
    if not wiersze:
        raise RuntimeError("Nie wykryto kontrolerow domeny.")
    log("Domena %s: %s" % (f.get("domena"), podsumowanie(wiersze)))
    os.makedirs(out_dir, exist_ok=True)
    plik = os.path.join(out_dir, "kondycja_%s.xlsx" % teraz.strftime("%Y-%m-%d_%H%M%S"))
    try:
        zapisz_xlsx(wiersze, plik)
    except PermissionError:
        log("BLAD: nie mozna zapisac %s (plik otwarty?)" % plik)
        return wiersze, None
    log("Raport: " + plik)
    return wiersze, plik


def gui(root):
    """Buduje okno modulu w zakladce `root` (moduly.Karta)."""
    import tkinter as tk
    from tkinter import messagebox, scrolledtext, ttk

    pad = dict(padx=6, pady=3)
    v_dom, v_login, v_haslo = pola_ad(root)
    v_out = tk.StringVar(value=os.path.join(APP_DIR, "OUTPUT", "Kondycja AD"))
    stan = {"plik": None}

    f = ttk.Frame(root)
    f.pack(fill="x", **pad)
    for i, (napis, zmienna, szer, kropki) in enumerate((("Domena:", v_dom, 28, ""), ("Login:", v_login, 24, ""),
                                                         ("Hasło:", v_haslo, 18, "*"))):
        ttk.Label(f, text=napis).grid(row=0, column=2 * i, sticky="e", **pad)
        ttk.Entry(f, textvariable=zmienna, width=szer, show=kropki).grid(row=0, column=2 * i + 1, **pad)
    ttk.Label(f, text="Folder wyjściowy:").grid(row=1, column=0, sticky="e", **pad)
    ttk.Entry(f, textvariable=v_out).grid(row=1, column=1, columnspan=5, sticky="we", **pad)
    ttk.Label(root, text="Puste pola = bieżąca domena i zalogowany użytkownik Windows. Program tylko czyta.",
              foreground="gray").pack(anchor="w", padx=12)

    h = ttk.Frame(root)
    h.pack(fill="x", **pad)
    btn = ttk.Button(h, text="Sprawdź")
    btn.pack(side="left", padx=6)
    b_xlsx = ttk.Button(h, text="Otwórz raport", state="disabled", command=lambda: os.startfile(stan["plik"]))
    b_xlsx.pack(side="left", padx=6)
    suma = ttk.Label(h, font=("Segoe UI", 11, "bold"))
    suma.pack(side="left", padx=18)

    ramka = ttk.Frame(root)
    ramka.pack(fill="both", expand=True, **pad)
    t = ttk.Treeview(ramka, columns=KOLUMNY, show="headings")
    for k, szer in zip(KOLUMNY, (200, 250, 360, 70, 360)):
        t.heading(k, text=k)
        t.column(k, width=szer, anchor="w")
    for o, kolor in (("UWAGA", "#FFD7D7"), ("OK", "#DFF2DF"), ("INFO", "#EEF1F6")):
        t.tag_configure(o, background=kolor)
    t.bind("<Double-1>", lambda ev: t.focus() and messagebox.showinfo(
        "Szczegóły", "\n\n".join("%s: %s" % kv for kv in zip(KOLUMNY, t.item(t.focus(), "values")) if kv[1])))
    sb = ttk.Scrollbar(ramka, orient="vertical", command=t.yview)
    t.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    t.pack(side="left", fill="both", expand=True)

    log_box = scrolledtext.ScrolledText(root, height=4)
    log_box.pack(fill="x", **pad)

    def log(msg):
        root.after(0, lambda: (log_box.insert("end", str(msg) + "\n"), log_box.see("end")))

    def pokaz(wiersze, plik):
        for w in wiersze:
            t.insert("", "end", values=w, tags=(w[3],))
        suma.config(text=podsumowanie(wiersze))
        stan["plik"] = plik
        b_xlsx.config(state="normal" if plik else "disabled")

    def start(*_):
        if str(btn["state"]) == "disabled":
            return
        log_box.delete("1.0", "end")
        t.delete(*t.get_children())
        suma.config(text="")
        b_xlsx.config(state="disabled")
        btn.config(state="disabled")
        dane = (v_dom.get().strip(), v_login.get().strip(), v_haslo.get())  # zmienne Tk czytac w watku okna
        out = v_out.get().strip('" ')

        def work():
            try:
                wiersze, plik = run(out, log, zrodlo=lambda: zbierz(*dane))
                root.after(0, lambda: pokaz(wiersze, plik))
            except Exception as e:
                log("BLAD: %s" % e)
            finally:
                root.after(0, lambda: btn.config(state="normal"))

        threading.Thread(target=work, daemon=True).start()

    btn.config(command=start)
    root.bind("<Return>", start)


def selftest():
    import tempfile
    import openpyxl

    teraz = datetime.datetime(2026, 12, 23, 12, 0)
    partner = {"partner": "dc2.firma.test", "partycja": "DC=firma,DC=test", "kod": 0, "bledy": 0,
               "komunikat": "", "proba": "2026-12-23T11:00:00", "sukces": "2026-12-23T11:00:00"}
    dobry = {"nazwa": "dc1.firma.test", "lokacja": "Centrala", "system": "Windows Server 2025", "gc": True,
             "ip": "10.0.0.1", "porty": {str(p): True for p in PORTY}, "roznica_s": -3,
             "udzialy": {"SYSVOL": True, "NETLOGON": True}, "partnerzy": partner}  # 1 element = obiekt
    dwa = {"domena": "firma.test", "kontrolery": [dobry, dict(dobry, nazwa="dc2.firma.test")]}
    W = analizuj(dwa, teraz)
    assert not [w for w in W if w[3] == "UWAGA"], W
    assert all(len(w) == 5 and (w[3] != "OK" or not w[4]) for w in W)

    zly = dict(dobry, nazwa="=dc2\x01", ip=None, dns_blad="Nie ma takiego hosta", ldap_blad="Serwer nie działa",
               porty={"53": True, "88": False}, roznica_s=-301, udzialy={"SYSVOL": False, "NETLOGON": True},
               partnerzy=[dict(partner, kod=1722, bledy=7, komunikat="RPC niedostępne\r\n",
                               sukces="0001-01-01T00:00:00"),
                          dict(partner, partycja="CN=Configuration,DC=firma", sukces="2026-12-22T11:59:00")])
    W = analizuj({"kontrolery": [zly, dobry]}, teraz)
    uw = {(w[1], w[0]) for w in W if w[3] == "UWAGA"}
    assert {c for c, _ in uw} == {"Nazwa w DNS", "Porty usług", "Odczyt LDAP", "Zegar (różnica do tego komputera)",
                                  "Udział SYSVOL", "Replikacja DC=firma", "Replikacja CN=Configuration"}, uw
    assert all(dc == "=dc2\x01" for _, dc in uw) and W[0][3] == "UWAGA"
    tekst = " | ".join(w[2] for w in W)
    assert "1722" in tekst and "ostatni sukces: nigdy" in tekst and "88 Kerberos" in tekst and "301 s" in tekst

    # wersja kontrolera: po wsparciu, przed koncem, wspierana, nieznana
    d = datetime.date
    for system, ok, fraza in (("Windows Server 2003 R2", False, "Zasady grupy"),
                              ("Windows Server 2008 R2 Standard", False, "nie był testowany"),
                              ("Windows Server 2012 R2 Datacenter", False, "nie był testowany"),
                              ("Windows Server 2016 Standard", False, "Zaplanuj"),
                              ("Windows Server 2025 Standard", True, ""),
                              ("Samba 4.19", None, ""), ("", None, "")):
        wynik, ocena, rada = wersja_dc(system, d(2026, 12, 23))
        assert ocena is ok and fraza in rada and wynik, (system, wynik, ocena, rada)
    assert wersja_dc("Windows Server 2016", d(2027, 1, 12))[1] is False  # ostatni dzien wsparcia
    assert "po wsparciu" in wersja_dc("Windows Server 2016", d(2027, 1, 13))[0]
    assert wersja_dc("Windows Server 2019", d(2028, 1, 9))[1] is True  # 366 dni przed koncem
    assert wersja_dc("Windows Server 2019", d(2028, 1, 10))[1] is False
    stary = analizuj({"kontrolery": [dict(dobry, system="Windows Server 2012 R2"), dobry]}, teraz)
    assert [w[3] for w in stary if w[1] == "Wersja systemu"] == ["UWAGA", "OK"] and stary[0][1] == "Wersja systemu"

    # granice: 300 s i rowno 24 h sa jeszcze dobre
    graniczny = dict(dobry, roznica_s=300, partnerzy=[dict(partner, sukces="2026-12-22T12:00:00")])
    assert not [w for w in analizuj({"kontrolery": [graniczny, dobry]}, teraz) if w[3] == "UWAGA"]
    # jeden kontroler: brak replikacji to informacja, nie alarm
    jeden = analizuj({"kontrolery": dict(dobry, partnerzy=[])}, teraz)
    assert [w[3] for w in jeden if w[1] == "Replikacja"] == ["INFO"]
    brak = analizuj({"kontrolery": [dict(dobry, partnerzy=[]), dobry]}, teraz)
    assert any(w[2] == "brak partnerów replikacji" and w[3] == "UWAGA" for w in brak)
    odmowa = analizuj({"kontrolery": [dict(dobry, replikacja_blad="Odmowa dostępu"), dobry]}, teraz)
    assert any(w[2] == "Odmowa dostępu" and w[3] == "UWAGA" for w in odmowa)
    # podany login: udzialy sprawdzane innym kontem, wiec brak dostepu to INFO
    z_loginem = analizuj({"kontrolery": [dict(dobry, udzialy={"SYSVOL": False})], "z_loginem": True}, teraz)
    assert [w[3] for w in z_loginem if w[1] == "Udział SYSVOL"] == ["INFO"]

    tmp = tempfile.mkdtemp()
    linie = []
    wiersze, plik = run(tmp, linie.append, zrodlo=lambda: {"kontrolery": [zly, dobry]}, teraz=teraz)
    ws = openpyxl.load_workbook(plik).active
    assert ws.max_row == len(wiersze) + 1 and ws["A2"].value == "=dc2" and ws["A2"].data_type == "s"
    for zle in ({"blad": "Brak domeny"}, {"kontrolery": []}):
        try:
            run(tmp, linie.append, zrodlo=lambda: zle)
        except RuntimeError:
            pass
        else:
            raise AssertionError(zle)

    assert "get_DomainControllers()" in SKRYPT_PS  # inaczej brak uprawnien = "brak kontrolerow"
    # prawdziwy skrypt: w domenie lista kontrolerow, poza domena czytelny blad
    if sys.platform == "win32":
        f = zbierz()
        assert f.get("blad") or lista(f.get("kontrolery")), f
        assert zbierz("nie-ma-takiej-domeny.test").get("blad")
    print("selftest OK")


def bez_okna():
    """--bez-okna [folder]: raport bez okna (np. codzienne zadanie na serwerze)."""
    i = sys.argv.index("--bez-okna")
    out = sys.argv[i + 1] if len(sys.argv) > i + 1 else os.path.join(APP_DIR, "OUTPUT", "Kondycja AD")
    run(out, print)
