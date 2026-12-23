"""Uzytkownicy: karta konta AD i lista czlonkow grupy (tylko odczyt).

Szukanie po loginie albo nazwisku -> stan konta, blokada, waznosc hasla (AD
sam liczy ja z uwzglednieniem PSO), ostatnie logowanie i grupy takze przez
zagniezdzenia. Niczego w AD nie zmienia.
"""
import datetime
import os
import sys
import threading

from moduly import audyt_ad as ad

WYNIKI = os.path.join(ad.APP_DIR, "OUTPUT", "Uzytkownicy")
LIMIT = 200  # wiecej wynikow = za malo dokladna fraza
ATR = ad.ATR_KONT + ["memberOf", "primaryGroupID", "mail", "telephoneNumber", "title",
                     "department", "description"]
ATR_GRUP = ["name", "objectSid", "distinguishedName", "description"]
IN_CHAIN = "1.2.840.113556.1.4.1941"


def filtr_kont(fraza):
    f = ad.ldap_esc(fraza.strip())
    return "(&%s(|(sAMAccountName=*%s*)(displayName=*%s*)))" % (ad.FILTR_KONT, f, f)


def szukaj(q, domena, fraza):
    if len(fraza.strip()) < 2:
        raise ValueError("Wpisz co najmniej 2 znaki loginu albo nazwiska.")
    wiersze = q(ad.baza(domena), filtr_kont(fraza), ATR)
    wiersze.sort(key=lambda r: (r.get("sAMAccountName") or "").lower())
    return wiersze


def tekst_atr(v):
    """Atrybut tekstowy z ADO bywa krotka (np. description) albo None."""
    if isinstance(v, (tuple, list)):
        v = ", ".join(str(x) for x in v)
    return "" if v is None else str(v)


def data(d):
    return d.strftime("%Y-%m-%d %H:%M") if d else ""


def stan_hasla(k, teraz):
    """(opis, czy_uwaga) dla rekordu z ad.konto()."""
    if k["uac"] & 0x10000:
        return "nigdy nie wygasa", True
    if k["haslo"] is None and not k["uac"] & 0x20:
        return "musi zmienić przy następnym logowaniu", True
    do = k["haslo_do"]
    if do is None:
        return "brak terminu (polityka bez wygasania)", False
    if do <= teraz:
        return "WYGASŁO %s" % data(do), True
    dni = (do - teraz).days
    return "ważne do %s (za %d dni)" % (data(do), dni), dni <= ad.DNI_WYGASANIA


def karta(r, teraz):
    """Wiersz AD -> [(pole, wartosc, czy_uwaga)]."""
    k = ad.konto(r)
    zabl = bool((k["obliczone"] or 0) & ad.UAC_ZABLOKOWANE)
    wygaslo = bool(k["wygasa"] and k["wygasa"] < teraz)
    haslo, uwaga_h = stan_hasla(k, teraz)
    pola = [
        ("Login", k["nazwa"], False),
        ("Imię i nazwisko", k["opis"], False),
        ("Stanowisko", tekst_atr(r.get("title")), False),
        ("Dział", tekst_atr(r.get("department")), False),
        ("E-mail", tekst_atr(r.get("mail")), False),
        ("Telefon", tekst_atr(r.get("telephoneNumber")), False),
        ("Opis", tekst_atr(r.get("description")), False),
        ("Jednostka (OU)", k["ou"], False),
        ("Konto włączone", "NIE" if k["wylaczone"] else "tak", k["wylaczone"]),
        ("Zablokowane teraz", "TAK (od %s)" % (data(k["blokada"]) or "?") if zabl else "nie", zabl),
        ("Konto ważne do", (data(k["wygasa"]) + (" – WYGASŁO" if wygaslo else "")) or "bezterminowo", wygaslo),
        ("Hasło", haslo, uwaga_h),
        ("Hasło zmienione", data(k["haslo"]) or "brak danych", False),
        # lastLogonTimestamp replikuje sie z opoznieniem do 14 dni
        ("Ostatnie logowanie (±14 dni)", data(k["ostatnie"]) or "nigdy", False),
        ("Utworzone", data(k["utworzone"]), False),
        ("Konto administracyjne", "tak (adminCount)" if k["admincount"] else "nie", k["admincount"]),
    ]
    for bit, opis in ad.FLAGI_KONT:
        if k["uac"] & bit and bit != 0x10000:
            pola.append(("Ryzyko", opis, True))
    return pola


def grupy(q, domena, r):
    """[(nazwa, sposob, jednostka)] - bezposrednie, podstawowa i przez zagniezdzenia."""
    baza = ad.baza(domena)
    dn = r["distinguishedName"]
    bezposrednie = r.get("memberOf") or ()
    bezposrednie = {bezposrednie} if isinstance(bezposrednie, str) else set(bezposrednie)
    wynik = {g["distinguishedName"]: g for g in q(
        baza, "(&(objectCategory=group)(member:%s:=%s))" % (IN_CHAIN, ad.ldap_esc(dn)), ATR_GRUP)}
    podstawowa = None
    sid = ad.sid_tekst(r.get("objectSid"))
    if sid and r.get("primaryGroupID"):
        sid_g = "%s-%d" % (sid.rsplit("-", 1)[0], r["primaryGroupID"])
        for g in q(baza, "(objectSid=%s)" % sid_g, ATR_GRUP):
            podstawowa = g["distinguishedName"]
            wynik[podstawowa] = g
    out = [(g["name"], "podstawowa" if d == podstawowa else
            "bezpośrednio" if d in bezposrednie else "przez inną grupę", ad.jednostka(d))
           for d, g in wynik.items()]
    return sorted(out, key=lambda w: w[0].lower())


def szukaj_grup(q, domena, fraza):
    if len(fraza.strip()) < 2:
        raise ValueError("Wpisz co najmniej 2 znaki nazwy grupy.")
    wiersze = q(ad.baza(domena), "(&(objectCategory=group)(name=*%s*))" % ad.ldap_esc(fraza.strip()), ATR_GRUP)
    return sorted(wiersze, key=lambda g: (g["name"] or "").lower())


def czlonkowie(q, domena, grupa, teraz):
    """Konta w grupie (takze przez zagniezdzenia i jako grupa podstawowa)."""
    sid = ad.sid_tekst(grupa.get("objectSid"))
    filtr = "(memberOf:%s:=%s)" % (IN_CHAIN, ad.ldap_esc(grupa["distinguishedName"]))
    if sid:  # memberOf nie obejmuje grupy podstawowej (np. Domain Users)
        filtr = "(|%s(primaryGroupID=%s))" % (filtr, sid.rsplit("-", 1)[1])
    out = []
    for r in q(ad.baza(domena), "(&%s%s)" % (ad.FILTR_KONT, filtr), ad.ATR_KONT):
        k = ad.konto(r)
        stan = ["wyłączone"] if k["wylaczone"] else []
        if (k["obliczone"] or 0) & ad.UAC_ZABLOKOWANE:
            stan.append("zablokowane")
        if k["wygasa"] and k["wygasa"] < teraz:
            stan.append("wygasłe")
        out.append((k["nazwa"], k["opis"], ", ".join(stan) or "aktywne", data(k["ostatnie"]) or "nigdy", k["ou"]))
    return sorted(out, key=lambda w: w[0].lower())


NAGLOWKI_GRUP = ("Grupa", "Skąd", "Jednostka (OU)")
NAGLOWKI_CZLONKOW = ("Login", "Imię i nazwisko", "Stan", "Ostatnie logowanie", "Jednostka (OU)")


def zapisz_xlsx(arkusze, sciezka):
    """arkusze: [(nazwa, naglowki, wiersze)]. Teksty zawsze jako tekst, nie formula."""
    import openpyxl
    from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE
    from openpyxl.styles import Font
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    for nazwa, naglowki, wiersze in arkusze:
        ws = wb.create_sheet(nazwa)
        for w in [naglowki] + list(wiersze):
            ws.append([ILLEGAL_CHARACTERS_RE.sub("", str(x)) for x in w])
            for c in ws[ws.max_row]:
                c.data_type = "s"
        for c in ws[1]:
            c.font = Font(bold=True)
        for kol in ws.columns:
            szer = max(len(str(c.value or "")) for c in kol)
            ws.column_dimensions[kol[0].column_letter].width = min(max(szer + 2, 10), 70)
        ws.freeze_panes = "A2"
    os.makedirs(os.path.dirname(sciezka), exist_ok=True)
    wb.save(sciezka)


def nazwa_pliku(prefiks, nazwa, teraz):
    bezpieczna = "".join(c if c.isalnum() or c in "-_. " else "_" for c in nazwa).strip(". ") or "bez_nazwy"
    return os.path.join(WYNIKI, "%s_%s_%s.xlsx" % (prefiks, bezpieczna[:60], teraz.strftime("%Y%m%d_%H%M%S")))


def opis_bledu(e):
    info = getattr(e, "excepinfo", None)
    if info and info[2]:
        return info[2].strip()
    return str(e)


def gui(root):
    import tkinter as tk
    from tkinter import scrolledtext, ttk

    pad = dict(padx=6, pady=3)
    v_dom = tk.StringVar(value=os.environ.get("USERDNSDOMAIN", "").lower())
    v_login, v_haslo, v_fraza = tk.StringVar(), tk.StringVar(), tk.StringVar()
    stan = {"wyniki": {}, "raport": None, "tryb": "konto", "nr": 0}

    f = ttk.Frame(root)
    f.pack(fill="x", **pad)
    for napis, zmienna, szer, znak in (("Domena:", v_dom, 24, ""), ("Login (opcjonalnie):", v_login, 24, ""),
                                       ("Hasło:", v_haslo, 20, "*")):
        ttk.Label(f, text=napis).pack(side="left", **pad)
        ttk.Entry(f, textvariable=zmienna, width=szer, show=znak).pack(side="left")

    h = ttk.Frame(root)
    h.pack(fill="x", **pad)
    ttk.Label(h, text="Login, nazwisko albo grupa:").pack(side="left", **pad)
    pole = ttk.Entry(h, textvariable=v_fraza, width=36)
    pole.pack(side="left", **pad)
    b_konto = ttk.Button(h, text="Szukaj konta", command=lambda: start("konto"))
    b_konto.pack(side="left", padx=6)
    b_grupa = ttk.Button(h, text="Szukaj grupy", command=lambda: start("grupa"))
    b_grupa.pack(side="left", padx=6)
    b_xlsx = ttk.Button(h, text="Zapisz XLSX", state="disabled", command=lambda: zapisz())
    b_xlsx.pack(side="left", padx=6)

    log_box = scrolledtext.ScrolledText(root, height=4)
    log_box.pack(side="bottom", fill="x", **pad)

    srodek = ttk.PanedWindow(root, orient="horizontal")
    srodek.pack(fill="both", expand=True, **pad)

    def tabela(rodzic, kolumny, szerokosci, waga):
        ramka = ttk.Frame(rodzic)
        t = ttk.Treeview(ramka, columns=kolumny, show="headings", selectmode="browse")
        for k, szer in zip(kolumny, szerokosci):
            t.heading(k, text=k)
            t.column(k, width=szer, anchor="w")
        t.tag_configure("uwaga", background="#FFD7D7")
        sb = ttk.Scrollbar(ramka, orient="vertical", command=t.yview)
        t.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        t.pack(side="left", fill="both", expand=True)
        rodzic.add(ramka, weight=waga)
        return t

    lista = tabela(srodek, ("Znalezione", "Opis"), (130, 170), 1)
    prawa = ttk.PanedWindow(srodek, orient="vertical")
    srodek.add(prawa, weight=3)
    t_karta = tabela(prawa, ("Pole", "Wartość"), (210, 480), 2)
    t_dol = tabela(prawa, NAGLOWKI_CZLONKOW, (160, 180, 130, 130, 180), 2)

    def log(msg):
        def put():
            log_box.insert("end", str(msg) + "\n")
            log_box.see("end")
        root.after(0, put)

    def naglowki(kolumny):
        t_dol.configure(columns=kolumny)
        for k in kolumny:
            t_dol.heading(k, text=k)
            t_dol.column(k, width=170, anchor="w")

    def czysc():
        for t in (t_karta, t_dol):
            t.delete(*t.get_children())
        stan["raport"] = None
        b_xlsx.config(state="disabled")

    def w_tle(praca, po):
        """Zapytanie do AD poza watkiem okna; `praca(q)` -> wynik, `po(wynik)` w oknie."""
        stan["nr"] += 1  # starsze odpowiedzi nie nadpisza nowszego wyboru
        nr, dom = stan["nr"], v_dom.get().strip()
        if not dom or "." not in dom:
            return log("Podaj nazwe domeny, np. urzad.local")
        login, haslo = v_login.get().strip(), v_haslo.get()

        def gotowe(wynik):
            if nr == stan["nr"]:
                po(wynik)

        def work():
            try:
                conn, q = ad.polacz(dom, login, haslo)
                try:
                    wynik = praca(q, dom)
                finally:
                    conn.Close()
                root.after(0, gotowe, wynik)
            except ValueError as e:
                log(e)
            except Exception as e:  # com_error, brak sieci, bledne haslo
                log("BLAD: nie udalo sie odczytac AD (%s). Czy komputer widzi kontroler domeny, "
                    "a login i haslo sa poprawne?" % opis_bledu(e))

        threading.Thread(target=work, daemon=True).start()

    def start(tryb):
        fraza = v_fraza.get()
        log_box.delete("1.0", "end")
        lista.delete(*lista.get_children())
        stan.update(wyniki={}, tryb=tryb)
        czysc()

        def po(wiersze):
            if not wiersze:
                return log("Nic nie znaleziono.")
            if len(wiersze) > LIMIT:
                log("Znaleziono %d, pokazuje pierwsze %d - wpisz dokladniejsza fraze." % (len(wiersze), LIMIT))
            for r in wiersze[:LIMIT]:
                if tryb == "konto":
                    wart = (r.get("sAMAccountName") or "", tekst_atr(r.get("displayName")))
                else:
                    wart = (r["name"], tekst_atr(r.get("description")))
                stan["wyniki"][lista.insert("", "end", values=wart)] = r
            if len(wiersze) == 1:
                pierwszy = lista.get_children()[0]
                lista.selection_set(pierwszy)

        funkcja = szukaj if tryb == "konto" else szukaj_grup
        w_tle(lambda q, dom: funkcja(q, dom, fraza), po)

    def wybrano(_):
        zazn = lista.selection()
        r = stan["wyniki"].get(zazn[0]) if zazn else None
        if r is None:
            return
        czysc()
        teraz = datetime.datetime.now()
        if stan["tryb"] == "konto":
            def po(gr):
                pola = karta(r, teraz)
                naglowki(NAGLOWKI_GRUP)
                for pole_, wartosc, uwaga in pola:
                    t_karta.insert("", "end", values=(pole_, wartosc), tags=("uwaga",) if uwaga else ())
                for w in gr:
                    t_dol.insert("", "end", values=w)
                login = r.get("sAMAccountName") or ""
                stan["raport"] = (nazwa_pliku("konto", login, teraz),
                                  [("Konto", ("Pole", "Wartość"), [p[:2] for p in pola]),
                                   ("Grupy", NAGLOWKI_GRUP, gr)])
                b_xlsx.config(state="normal")
            w_tle(lambda q, dom: grupy(q, dom, r), po)
        else:
            def po(cz):
                naglowki(NAGLOWKI_CZLONKOW)
                pola = [("Grupa", r["name"]), ("Opis", tekst_atr(r.get("description"))),
                        ("Jednostka (OU)", ad.jednostka(r["distinguishedName"])), ("Liczba kont", len(cz))]
                for w in pola:
                    t_karta.insert("", "end", values=w)
                for w in cz:
                    t_dol.insert("", "end", values=w, tags=() if w[2] == "aktywne" else ("uwaga",))
                stan["raport"] = (nazwa_pliku("grupa", r["name"], teraz),
                                  [("Grupa", ("Pole", "Wartość"), pola), ("Członkowie", NAGLOWKI_CZLONKOW, cz)])
                b_xlsx.config(state="normal")
            w_tle(lambda q, dom: czlonkowie(q, dom, r, teraz), po)

    def zapisz():
        plik, arkusze = stan["raport"]
        try:
            zapisz_xlsx(arkusze, plik)
            log("Zapisano: %s" % plik)
            os.startfile(plik)
        except OSError as e:
            log("Nie mozna zapisac albo otworzyc %s: %s" % (plik, e))

    lista.bind("<<TreeviewSelect>>", wybrano)
    root.bind("<Return>", lambda _=None: start("konto"))


def selftest():
    import tempfile

    teraz = datetime.datetime(2026, 12, 23, 12, 0)

    class LI:  # IADsLargeInteger
        def __init__(self, d):
            n = 0x7FFFFFFFFFFFFFFF if d == "nigdy" else 0 if d is None else \
                int(d.timestamp() * 1e7) + ad.FILETIME_1970
            self.HighPart, self.LowPart = n >> 32, n & 0xFFFFFFFF

    def sid(rid):
        return bytes([1, 5]) + (5).to_bytes(6, "big") + b"".join(
            x.to_bytes(4, "little") for x in (21, 1, 2, 3, rid))

    dni = lambda n: teraz + datetime.timedelta(days=n)
    baza_r = {
        "sAMAccountName": "j.przyklad", "displayName": "Jan Przykład", "userAccountControl": 0x200,
        "objectSid": sid(1104), "primaryGroupID": 513, "memberOf": "CN=Kadry,OU=G,DC=t,DC=local",
        "distinguishedName": "CN=Jan (kadry),OU=Kadry,DC=t,DC=local", "pwdLastSet": LI(dni(-10)),
        "msDS-UserPasswordExpiryTimeComputed": LI(dni(30)), "accountExpires": LI("nigdy"),
        "lastLogonTimestamp": LI(None), "msDS-User-Account-Control-Computed": 0,
        "description": ("opis =1+1",),
    }

    def pola(**zmiany):
        return {p: (w, u) for p, w, u in karta(dict(baza_r, **zmiany), teraz)}

    p = pola()
    assert p["Konto włączone"] == ("tak", False) and p["Zablokowane teraz"] == ("nie", False)
    assert p["Konto ważne do"] == ("bezterminowo", False), p["Konto ważne do"]
    assert p["Hasło"][0].endswith("(za 30 dni)") and not p["Hasło"][1]
    assert p["Ostatnie logowanie (±14 dni)"][0] == "nigdy" and p["Opis"][0] == "opis =1+1"
    assert p["E-mail"] == ("", False) and "Ryzyko" not in p
    p = pola(userAccountControl=0x202, lockoutTime=LI(dni(-1)), accountExpires=LI(dni(-1)),
             **{"msDS-User-Account-Control-Computed": 0x10})
    assert p["Konto włączone"] == ("NIE", True) and p["Zablokowane teraz"][0].startswith("TAK (od 2026-12-22")
    assert p["Konto ważne do"][0].endswith("WYGASŁO") and p["Konto ważne do"][1]
    # stary lockoutTime po wygasnieciu blokady nie oznacza zablokowania
    assert pola(lockoutTime=LI(dni(-1)))["Zablokowane teraz"] == ("nie", False)

    def haslo(do=30, **zmiany):
        return pola(**{"msDS-UserPasswordExpiryTimeComputed": LI(do if do in (None, "nigdy") else dni(do))},
                    **zmiany)["Hasło"]

    assert haslo(14)[1] and not haslo(16)[1]  # prog DNI_WYGASANIA
    assert haslo(0)[0].startswith("WYGASŁO") and haslo(-5)[1]
    assert haslo("nigdy") == ("brak terminu (polityka bez wygasania)", False)
    assert haslo("nigdy", userAccountControl=0x10200) == ("nigdy nie wygasa", True)
    assert haslo(None, pwdLastSet=LI(None))[0].startswith("musi zmienić")

    assert filtr_kont(" a*)(x ") .count("\\2a\\29\\28x") == 2  # znaki filtra LDAP sa uciekane
    for zla in ("", " a ", "*"):
        try:
            szukaj(None, "t.local", zla)
            raise AssertionError(zla)
        except ValueError:
            pass

    zapytania = []

    def g(nazwa, rid=1):
        return {"name": nazwa, "distinguishedName": "CN=%s,OU=G,DC=t,DC=local" % nazwa, "objectSid": sid(rid)}

    def q(base, filtr, atrybuty, zakres="subtree"):
        zapytania.append(filtr)
        if filtr.startswith("(&(objectCategory=group)(member:"):
            return [g("Wszyscy"), g("Kadry")]
        if filtr.startswith("(objectSid="):
            return [g("Domain Users", 513)]
        if "memberOf:" in filtr:
            return [dict(baza_r, userAccountControl=0x202), dict(baza_r, sAMAccountName="a.testowa")]
        return []

    gr = grupy(q, "t.local", baza_r)
    assert [(w[0], w[1]) for w in gr] == [("Domain Users", "podstawowa"), ("Kadry", "bezpośrednio"),
                                          ("Wszyscy", "przez inną grupę")], gr
    assert "CN=Jan \\28kadry\\29" in zapytania[0] and zapytania[1] == "(objectSid=S-1-5-21-1-2-3-513)"
    cz = czlonkowie(q, "t.local", g("Domain Users", 513), teraz)
    assert [(w[0], w[2]) for w in cz] == [("a.testowa", "aktywne"), ("j.przyklad", "wyłączone")], cz
    assert "(primaryGroupID=513)" in zapytania[-1]
    assert czlonkowie(lambda *a: [], "t.local", g("Pusta"), teraz) == []

    d = tempfile.mkdtemp()
    plik = os.path.join(d, "x.xlsx")
    zapisz_xlsx([("Konto", ("Pole", "Wartość"), [("=1+1", "a\x01b"), ("n", 3)])], plik)
    import openpyxl
    ws = openpyxl.load_workbook(plik)["Konto"]
    assert ws["A2"].data_type == "s" and ws["A2"].value == "=1+1" and ws["B2"].value == "ab"
    assert ":" not in os.path.basename(nazwa_pliku("grupa", 'a/b\\c:*?"<>|', teraz))
    assert os.path.basename(nazwa_pliku("konto", "..", teraz)).startswith("konto_bez_nazwy_")

    # prawdziwe okno na podstawionym AD: szukanie, wybor, grupy, bledna domena
    import time
    import tkinter as tk
    from moduly import Karta

    class Conn:
        def Close(self):
            pass

    bledy, stare = [], ad.polacz

    def q_okno(base, filtr, atrybuty, zakres="subtree"):
        if filtr == filtr_kont("jan"):
            return [dict(baza_r)]
        if "(name=*" in filtr:
            return [g("Kadry")]
        return q(base, filtr, atrybuty)

    ad.polacz = lambda *a: (Conn(), q_okno)
    try:
        okno = tk.Tk()
        k = Karta(okno)
        k.pack(fill="both", expand=True)
        gui(k)

        def wszystkie(w):
            yield w
            for c in w.winfo_children():
                yield from wszystkie(c)

        wid = list(wszystkie(k))
        wpisy = [w for w in wid if w.winfo_class() == "TEntry"]
        lista, t_karta, t_dol = [w for w in wid if w.winfo_class() == "Treeview"]
        btn = {str(w.cget("text")): w for w in wid if w.winfo_class() == "TButton"}

        def czekaj(warunek):
            koniec = time.time() + 10
            while not warunek() and time.time() < koniec:
                yield
            assert warunek()

        def kroki():
            for wpis, wartosc in ((wpisy[0], "t.local"), (wpisy[3], "jan")):
                wpis.delete(0, "end")
                wpis.insert(0, wartosc)
            k.enter()
            yield from czekaj(lambda: t_dol.get_children())
            assert len(lista.get_children()) == 1 and len(t_dol.get_children()) == 3
            assert str(btn["Zapisz XLSX"].cget("state")) == "normal"
            btn["Szukaj grupy"].invoke()
            yield from czekaj(lambda: len(t_dol.get_children()) == 2)
            assert t_karta.get_children()
            wpisy[0].delete(0, "end")
            btn["Szukaj konta"].invoke()  # bez domeny: tylko komunikat
            yield
            assert not lista.get_children() and str(btn["Zapisz XLSX"].cget("state")) == "disabled"

        gen = kroki()

        def dalej():
            try:
                next(gen)
                okno.after(30, dalej)
            except StopIteration:
                okno.destroy()
            except BaseException as e:
                bledy.append(e)
                okno.destroy()

        okno.after(100, dalej)
        okno.mainloop()
    finally:
        ad.polacz = stare
    assert not bledy, bledy
    print("Uzytkownicy: OK")


if __name__ == "__main__":
    sys.exit("Uruchom przez centrum.py")
