"""Wspolne dla zakladek "Logowania adminow" i "Zasady grupy": uruchomienie PowerShell
z polaczeniem do domeny, zapis XLSX i okno z tabelami."""
import base64
import json
import os
import subprocess
import threading

from . import pola_ad
from .stanowisko import APP_DIR

# poczatek kazdego skryptu; haslo idzie przez zmienna srodowiskowa - nie widac go w wierszu polecen
PRELUDIUM = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}  # bez konsoli (WinRM) rzuca blad
function Blad($e) { $x = $e.Exception; while ($x.InnerException) { $x = $x.InnerException }; $x.Message.Trim() }
# '/' w nazwie OU rozdzielalby sciezke ADSI
function Wpis($serwer, $dn) {
    $sciezka = "LDAP://$serwer/" + $dn.Replace('/', '\/')
    if ($env:CA_LOGIN) { New-Object DirectoryServices.DirectoryEntry($sciezka, $env:CA_LOGIN, $env:CA_HASLO) }
    else { New-Object DirectoryServices.DirectoryEntry($sciezka) }
}
function Szukaj($serwer, $dn, $filtr, $atrybuty, $zakres = 'Subtree') {
    $s = New-Object DirectoryServices.DirectorySearcher((Wpis $serwer $dn), $filtr, [string[]]$atrybuty)
    $s.SearchScope = $zakres
    $s.PageSize = 1000
    $wyniki = $s.FindAll()
    try { foreach ($r in $wyniki) { $r } } finally { $wyniki.Dispose() }
}
function Atr($r, $nazwa) { if ($r.Properties[$nazwa].Count) { $r.Properties[$nazwa][0] } }
function Domena {
    Add-Type -AssemblyName System.DirectoryServices
    $typ = 'System.DirectoryServices.ActiveDirectory'
    $argumenty = @('Domain')
    if ($env:CA_DOMENA) { $argumenty += $env:CA_DOMENA }
    if ($env:CA_LOGIN) { $argumenty += $env:CA_LOGIN; $argumenty += $env:CA_HASLO }
    $ctx = New-Object "$typ.DirectoryContext" -ArgumentList $argumenty
    [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx)
}
"""


def uruchom_ps(skrypt, domena="", login="", haslo="", timeout=600, **zmienne):
    """Uruchamia PRELUDIUM + skrypt (ma wypisac JSON) i zwraca slownik."""
    kod = base64.b64encode((PRELUDIUM + skrypt).encode("utf-16-le")).decode()
    srodowisko = dict(os.environ, CA_DOMENA=domena, CA_LOGIN=login, CA_HASLO=haslo,
                      **{k: str(v) for k, v in zmienne.items()})
    try:
        r = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", kod],
                           capture_output=True, timeout=timeout, env=srodowisko, creationflags=0x08000000)
    except subprocess.TimeoutExpired:  # sam wyjatek wkleilby do logu caly zakodowany skrypt
        raise RuntimeError("Przekroczono czas %d min - zmniejsz liczbe dni lub limit." % (timeout // 60)) from None
    wyjscie = r.stdout.decode("utf-8", "replace").lstrip("﻿").strip()
    linia = wyjscie.splitlines()[-1] if wyjscie else ""
    if not linia.startswith("{"):
        raise RuntimeError("PowerShell nie zwrocil danych: %s" % (
            r.stderr.decode("utf-8", "replace").strip()[:300] or wyjscie[:300]))
    return json.loads(linia)


def zapisz_xlsx(kolumny, tabele, sciezka):
    """{arkusz: wiersze} -> XLSX. Kazda wartosc zostaje tekstem albo liczba, nigdy formula."""
    import openpyxl
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Alignment, Font, PatternFill
    czerwony = PatternFill("solid", fgColor="FFC7CE")
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for nazwa, wiersze in tabele.items():
        ws = wb.create_sheet(nazwa)
        ws.append(kolumny[nazwa])
        for c in ws[1]:
            c.font = Font(bold=True)
        ocena = kolumny[nazwa].index("Ocena")
        for w in wiersze:
            ws.append([ILLEGAL_CHARACTERS_RE.sub("", x)[:32000] if isinstance(x, str) else x for x in w])
            for c in ws[ws.max_row]:
                if isinstance(c.value, str):
                    c.data_type = "s"  # tekst z dziennika i AD nie moze stac sie formula
                c.alignment = Alignment(vertical="top")
                if w[ocena] in ("UWAGA", "BŁĄD"):
                    c.fill = czerwony
        for i, kol in enumerate(ws.columns):
            szer = max(len(str(c.value if c.value is not None else "")) for c in kol)
            ws.column_dimensions[kol[0].column_letter].width = min(max(szer + 2, 10), 80)
        ws.freeze_panes = "A2"
        ws.auto_filter.ref = ws.dimensions
    wb.save(sciezka)


def okno(root, folder, kolumny, opis, przycisk, licznik, wykonaj, opcje=()):
    """Zakladka: pola AD, folder, `opcje` (napis, domyslna, min, max; min None = pole tekstowe),
    przycisk i tabele.

    wykonaj(out, log, domena, login, haslo, *opcje) -> (tabele, plik albo None).
    licznik(tabele) -> napis obok przycisku.
    """
    import tkinter as tk
    from tkinter import messagebox, scrolledtext, ttk

    pad = dict(padx=6, pady=3)
    v_dom, v_login, v_haslo = pola_ad(root)
    v_out = tk.StringVar(value=os.path.join(APP_DIR, "OUTPUT", folder))
    v_opcje = [tk.StringVar(value=str(o[1])) for o in opcje]
    stan = {"plik": None}

    f = ttk.Frame(root)
    f.pack(fill="x", **pad)
    for i, (napis, zmienna, szer, kropki) in enumerate((("Domena:", v_dom, 28, ""), ("Login:", v_login, 24, ""),
                                                         ("Hasło:", v_haslo, 18, "*"))):
        ttk.Label(f, text=napis).grid(row=0, column=2 * i, sticky="e", **pad)
        ttk.Entry(f, textvariable=zmienna, width=szer, show=kropki).grid(row=0, column=2 * i + 1, **pad)
    ttk.Label(f, text="Folder wyjściowy:").grid(row=1, column=0, sticky="e", **pad)
    ttk.Entry(f, textvariable=v_out).grid(row=1, column=1, columnspan=5, sticky="we", **pad)
    if opcje:
        g = ttk.Frame(f)
        g.grid(row=2, column=0, columnspan=6, sticky="w")
        for (napis, _, od, do), v in zip(opcje, v_opcje):
            ttk.Label(g, text=napis).pack(side="left", **pad)
            (ttk.Entry(g, textvariable=v, width=do or 12) if od is None
             else ttk.Spinbox(g, textvariable=v, from_=od, to=do, width=7)).pack(side="left")
    ttk.Label(root, text=opis, foreground="gray").pack(anchor="w", padx=12)

    h = ttk.Frame(root)
    h.pack(fill="x", **pad)
    btn = ttk.Button(h, text=przycisk)
    btn.pack(side="left", padx=6)
    b_xlsx = ttk.Button(h, text="Otwórz raport", state="disabled", command=lambda: os.startfile(stan["plik"]))
    b_xlsx.pack(side="left", padx=6)
    suma = ttk.Label(h, font=("Segoe UI", 11, "bold"))
    suma.pack(side="left", padx=18)

    log_box = scrolledtext.ScrolledText(root, height=4)
    log_box.pack(side="bottom", fill="x", **pad)
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, **pad)
    drzewa = {}

    def sortuj(t, kol, odwrotnie):
        klucz = lambda s: (0, int(s), "") if s.isdigit() else (1, 0, s.lower())
        for i, k in enumerate(sorted(t.get_children(), key=lambda k: klucz(t.set(k, kol)), reverse=odwrotnie)):
            t.move(k, "", i)
        t.heading(kol, command=lambda: sortuj(t, kol, not odwrotnie))

    for nazwa, kols in kolumny.items():
        ramka = ttk.Frame(nb)
        nb.add(ramka, text=nazwa)
        t = ttk.Treeview(ramka, columns=kols, show="headings")
        for k in kols:
            t.heading(k, text=k, command=lambda t=t, k=k: sortuj(t, k, False))
            t.column(k, width=300 if k in ("Uwagi", "Zasada", "Miejsce", "Grupy") else 130, anchor="w")
        for o in ("UWAGA", "BŁĄD"):
            t.tag_configure(o, background="#FFD7D7")
        t.bind("<Double-1>", lambda ev, t=t, kols=kols: t.focus() and messagebox.showinfo(
            "Szczegóły", "\n\n".join("%s: %s" % kv for kv in zip(kols, t.item(t.focus(), "values")) if kv[1])))
        sb = ttk.Scrollbar(ramka, orient="vertical", command=t.yview)
        sx = ttk.Scrollbar(ramka, orient="horizontal", command=t.xview)
        t.configure(yscrollcommand=sb.set, xscrollcommand=sx.set)
        sx.pack(side="bottom", fill="x")
        sb.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        drzewa[nazwa] = t

    def log(msg):
        root.after(0, lambda: (log_box.insert("end", str(msg) + "\n"), log_box.see("end")))

    def pokaz(tabele, plik):
        for nazwa, wiersze in tabele.items():
            t = drzewa[nazwa]
            ocena = kolumny[nazwa].index("Ocena")
            for w in wiersze:
                t.insert("", "end", values=[str(x) for x in w], tags=(w[ocena],))
            nb.tab(t.master, text="%s (%d)" % (nazwa, len(wiersze)))
        suma.config(text=licznik(tabele))
        stan["plik"] = plik
        b_xlsx.config(state="normal" if plik else "disabled")

    def start(*_):
        if str(btn["state"]) == "disabled":
            return
        try:  # zmienne Tk czytac w watku okna
            liczby = [v.get().strip() if o[2] is None else min(max(int(v.get()), o[2]), o[3])
                      for o, v in zip(opcje, v_opcje)]
        except ValueError:
            messagebox.showwarning("Ustawienia", "W polach z liczbami wpisz liczby całkowite.")
            return
        for v, x in zip(v_opcje, liczby):
            v.set(str(x))
        log_box.delete("1.0", "end")
        for nazwa, t in drzewa.items():
            t.delete(*t.get_children())
            nb.tab(t.master, text=nazwa)
        suma.config(text="")
        b_xlsx.config(state="disabled")
        btn.config(state="disabled")
        dane = (v_dom.get().strip(), v_login.get().strip(), v_haslo.get())
        out = v_out.get().strip('" ')

        def work():
            try:
                tabele, plik = wykonaj(out, log, *dane, *liczby)
                root.after(0, lambda: pokaz(tabele, plik))
            except Exception as e:
                log("BLAD: %s" % e)
            finally:
                root.after(0, lambda: btn.config(state="normal"))

        threading.Thread(target=work, daemon=True).start()

    btn.config(command=start)
    root.bind("<Return>", start)


def zapisz_raport(kolumny, tabele, out_dir, przedrostek, teraz, log):
    os.makedirs(out_dir, exist_ok=True)
    plik = os.path.join(out_dir, "%s_%s.xlsx" % (przedrostek, teraz.strftime("%Y-%m-%d_%H%M%S")))
    try:
        zapisz_xlsx(kolumny, tabele, plik)
    except PermissionError:
        log("BLAD: nie mozna zapisac %s (plik otwarty?)" % plik)
        return None
    log("Raport: " + plik)
    return plik
