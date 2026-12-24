"""Czy wybrany uzytkownik logowal sie w danym dniu / przedziale: dzienniki Security
wszystkich kontrolerow. Brak sladu przy niepelnych danych to "nie da sie stwierdzic"."""
import datetime
import os
import sys

from . import logowania, wspolne_ad
from .stanowisko import APP_DIR, lista

MAX_DNI, LIMIT = 366, 20000
TAK, NIE, NIEWIADOMO = "TAK – logował się", "NIE ZNALEZIONO logowań", "NIE DA SIĘ STWIERDZIĆ"
KOLUMNY = {
    "Odpowiedź": ["Okres", "Odpowiedź", "Pierwsze", "Ostatnie", "Udane", "Nieudane", "Skąd", "Kontrolery",
                  "Ocena", "Uwagi"],
    "Zdarzenia": logowania.KOLUMNY["Zdarzenia"],
    "Kontrolery": logowania.KOLUMNY["Kontrolery"],
}


def data(tekst):
    try:
        return datetime.datetime.strptime(tekst.strip(), "%d.%m.%Y").date()
    except ValueError:
        raise ValueError("Zla data \"%s\" - wpisz DD.MM.RRRR, np. 20.11.2026." % tekst) from None


def zakres(od, do, dzis):
    """Teksty z pol -> (pierwszy dzien, ostatni dzien)."""
    a = data(od)
    b = data(do) if do.strip() else a
    if b < a:
        raise ValueError("Data \"do\" jest wczesniejsza niz \"od\".")
    if a > dzis:
        raise ValueError("Data \"od\" jest z przyszlosci.")
    b = min(b, dzis)
    if (b - a).days >= MAX_DNI:
        raise ValueError("Zakres moze miec najwyzej %d dni." % MAX_DNI)
    return a, b


def polnoc(dzien):
    return datetime.datetime.combine(dzien, datetime.time())


def utc(d):
    """Czas lokalny -> napis UTC dla XPath (uwzglednia czas letni w tym dniu)."""
    return d.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def zbierz(domena, login, haslo, uzytkownik, a, b, limit=LIMIT):
    return wspolne_ad.uruchom_ps(
        logowania.SKRYPT_PS, domena, login, haslo, timeout=1800, CA_UZYTKOWNIK=uzytkownik,
        CA_OD=utc(polnoc(a)), CA_DO=utc(polnoc(b + datetime.timedelta(days=1))), CA_DNI=1, CA_LIMIT=limit)


def braki(k, od, do):
    """Dlaczego z tego kontrolera moze brakowac zdarzen z czasu [od, do)."""
    if k.get("blad"):
        return ["nie odczytano dziennika: %s" % k["blad"]]
    w = []
    najstarszy = logowania._data(k.get("najstarszy"))
    if not najstarszy:
        w.append("nie wiadomo, od kiedy sięga dziennik")
    elif najstarszy > od:
        w.append("dziennik sięga tylko od %s" % najstarszy.strftime("%d.%m.%Y %H:%M"))
    if not najstarszy or najstarszy < do:  # inaczej brak zdarzen wynika z wieku dziennika
        if not k.get("jest4624"):
            w.append("brak zdarzeń 4624 - inspekcja logowania może być wyłączona")
        if not k.get("jest4768"):
            w.append("brak zdarzeń 4768 - inspekcja Kerberos może być wyłączona")
    if lista(k.get("obciete")):
        w.append("osiągnięty limit zdarzeń (%s)" % "; ".join(lista(k["obciete"])))
    return w


def analizuj(f, a, b, teraz):
    konta = lista(f.get("admini"))
    konto = konta[0]
    nazwy = {n.lower() for n in (konto.get("login"), konto.get("upn")) if n}
    kontrolery = lista(f.get("kontrolery"))
    zdarzenia, K, widziane = [], [], set()
    koniec = polnoc(b + datetime.timedelta(days=1))
    for k in kontrolery:
        n = k.get("nazwa") or "?"
        krotko = n.split(".")[0]
        ile = 0
        for z in lista(k.get("zdarzenia")):
            czas = logowania._data(z.get("czas"))
            if not czas or not polnoc(a) <= czas < koniec:
                continue
            if z.get("sid") != konto["sid"] and (z.get("login") or "").lower() not in nazwy:
                continue
            nazwa, wynik, udane = logowania.opis(z)
            skad = logowania.skad(z)
            klucz = (n, z.get("czas"), z.get("id"), z.get("typ"), skad, z.get("kod"))
            if klucz not in widziane:
                widziane.add(klucz)
                ile += 1
                zdarzenia.append((czas, krotko, nazwa, skad, wynik, udane))
        uw = braki(k, polnoc(a), min(koniec, teraz))
        K.append([n, (k.get("najstarszy") or "").replace("T", " ")[:16], ile,
                  "BŁĄD" if k.get("blad") else "UWAGA" if uw else "OK", "; ".join(uw)])
    zdarzenia.sort()

    def wiersz(okres, od, do, zawsze=""):
        w = [z for z in zdarzenia if od <= z[0] < do]
        udane = [z for z in w if z[5]]
        uw = ["%s: %s" % ((k.get("nazwa") or "?").split(".")[0], x)
              for k in kontrolery for x in braki(k, od, min(do, teraz))]
        if not kontrolery:
            uw.append("nie wykryto kontrolerów")
        odpowiedz = TAK if udane else NIEWIADOMO if uw else NIE
        if udane and uw:
            uw.insert(0, "lista może być niepełna")
        if do > teraz:
            uw.append("dzień jeszcze trwa - stan na %s" % teraz.strftime("%H:%M"))
        if not udane and len(w):
            uw.append("były tylko nieudane próby")
        if zawsze:
            uw.append(zawsze)
        fmt = lambda z: z[0].strftime("%d.%m.%Y %H:%M:%S")
        zrodla = list(dict.fromkeys(z[3] for z in udane if z[3]))
        return [okres, odpowiedz, fmt(udane[0]) if udane else "", fmt(udane[-1]) if udane else "",
                len(udane), len(w) - len(udane), ", ".join(zrodla[:8]) + (" …" if len(zrodla) > 8 else ""),
                ", ".join(sorted({z[1] for z in udane})),
                {TAK: "OK", NIE: "INFO", NIEWIADOMO: "UWAGA"}[odpowiedz], "; ".join(uw)]

    d = lambda x: x.strftime("%d.%m.%Y")
    kto = "%s (%s)" % (konto.get("nazwa") or konto["login"], konto["login"])
    okres = d(a) if a == b else "%s – %s" % (d(a), d(b))
    O = [wiersz("%s: %s" % (okres, kto), polnoc(a), koniec,
                "nie widać logowań bez kontaktu z kontrolerem (z pamięci podręcznej)")]
    if a != b:
        for i in range((b - a).days + 1):
            dzien = a + datetime.timedelta(days=i)
            O.append(wiersz(d(dzien), polnoc(dzien), polnoc(dzien + datetime.timedelta(days=1))))
    Z = [[c.strftime("%Y-%m-%d %H:%M:%S"), dc, konto["login"], nazwa, skad, wynik, "OK" if ok else "UWAGA"]
         for c, dc, nazwa, skad, wynik, ok in reversed(zdarzenia)]
    return {"Odpowiedź": O, "Zdarzenia": Z, "Kontrolery": K}


def licznik(T):
    w = T["Odpowiedź"][0]
    return "%s   |   %s   |   udane: %s, nieudane: %s" % (w[1], w[0], w[4], w[5])


def run(out_dir, log, domena="", login="", haslo="", uzytkownik="", od="", do="", limit=LIMIT,
        zrodlo=None, teraz=None):
    """Odczyt, analiza, XLSX. Zwraca (tabele, plik albo None)."""
    teraz = teraz or datetime.datetime.now()
    uzytkownik = uzytkownik.strip()
    if len(uzytkownik.split("\\")[-1]) < 2:
        raise ValueError("Wpisz login albo nazwisko (co najmniej 2 znaki).")
    a, b = zakres(od, do, teraz.date())
    log("Szukanie logowan: %s, %s - %s ..." % (uzytkownik, a.strftime("%d.%m.%Y"), b.strftime("%d.%m.%Y")))
    f = (zrodlo or zbierz)(domena, login, haslo, uzytkownik, a, b, limit)
    if f.get("blad"):
        raise RuntimeError("Nie mozna polaczyc z domena: %s" % f["blad"])
    konta = lista(f.get("admini"))
    if not konta:
        raise RuntimeError("Nie znaleziono konta \"%s\" w AD (moglo zostac usuniete)." % uzytkownik)
    if len(konta) > 1:
        raise RuntimeError("Pasuje kilka kont - wpisz login: " + ", ".join(sorted(k["login"] for k in konta)[:20]))
    T = analizuj(f, a, b, teraz)
    log(licznik(T))
    for w in T["Kontrolery"]:
        if w[3] != "OK":
            log("%s %s: %s" % (w[3], w[0], w[4]))
    return T, wspolne_ad.zapisz_raport(KOLUMNY, T, out_dir, "weryfikacja_logowan", teraz, log)


def gui(root):
    wspolne_ad.okno(
        root, "Weryfikacja logowan", KOLUMNY,
        "Daty DD.MM.RRRR; puste „Do” = jeden dzień. Potrzebne prawo czytania dziennika Security na "
        "kontrolerach.", "Sprawdź", licznik,
        lambda out, log, d, u, h, kto, od, do, limit: run(out, log, d, u, h, kto, od, do, limit),
        opcje=(("Użytkownik (login lub nazwisko):", "", None, 24),
               ("Od:", datetime.date.today().strftime("%d.%m.%Y"), None, 11), ("Do:", "", None, 11),
               ("Limit zdarzeń na zapytanie:", LIMIT, 100, 100000)))


def bez_okna():
    """--bez-okna <login> <od> [do]: odpowiedz i raport XLSX."""
    args = sys.argv[sys.argv.index("--bez-okna") + 1:]
    if len(args) < 2:
        sys.exit("Uzycie: centrum.py weryfikacja --bez-okna <login> <DD.MM.RRRR> [DD.MM.RRRR]")
    run(os.path.join(APP_DIR, "OUTPUT", "Weryfikacja logowan"), print, uzytkownik=args[0], od=args[1],
        do=args[2] if len(args) > 2 else "")


def selftest():
    import tempfile
    import openpyxl

    teraz = datetime.datetime(2026, 12, 24, 12, 0)
    dzis = teraz.date()
    D = datetime.date
    assert zakres("20.11.2026", "", dzis) == (D(2026, 11, 20),) * 2
    assert zakres(" 20.11.2026", "22.11.2026 ", dzis) == (D(2026, 11, 20), D(2026, 11, 22))
    assert zakres("23.12.2026", "31.12.2026", dzis)[1] == dzis
    for zle in (("", ""), ("31.11.2026", ""), ("2026-11-20", ""), ("20.11", ""), ("22.11.2026", "20.11.2026"),
                ("25.12.2026", ""), ("01.01.2024", "24.12.2026"), ("20.11.2026", "x")):
        try:
            zakres(*zle, dzis)
        except ValueError:
            pass
        else:
            raise AssertionError(zle)
    # polnoc lokalna zima i latem -> UTC z wlasciwym przesunieciem
    for d in (D(2026, 1, 15), D(2026, 7, 15)):
        u = datetime.datetime.strptime(utc(polnoc(d)), "%Y-%m-%dT%H:%M:%S.000Z")
        assert u.replace(tzinfo=datetime.timezone.utc).astimezone().replace(tzinfo=None) == polnoc(d)

    konto = {"sid": "S-1-5-21-1-1100", "login": "z.łódź", "upn": "z.lodz@firma.test", "nazwa": "=Zła Łódź"}

    def z(czas, nr=4768, **kw):
        return dict({"id": nr, "sid": konto["sid"], "czas": czas, "login": "z.łódź", "typ": None,
                     "ip": "::ffff:10.0.0.7", "stacja": "", "kod": "0x0"}, **kw)

    dc = {"nazwa": "dc1.firma.test", "najstarszy": "2026-11-01T00:00:00", "jest4624": True, "jest4768": True,
          "zdarzenia": [z("2026-11-19T23:59:59"), z("2026-11-20T00:00:00"), z("2026-11-20T23:59:59"),
                        z("2026-11-21T08:00:00", 4776, sid=None, login="Z.ŁÓDŹ", kod="0xc000006a",
                          ip=None, stacja="PC-1"),
                        z("2026-11-23T00:00:00"),
                        z("2026-11-20T10:00:00", sid="S-1-5-21-1-9", login="inny")]}
    a, b = D(2026, 11, 20), D(2026, 11, 22)
    f = {"admini": konto, "kontrolery": dc}
    T = analizuj(f, a, b, teraz)
    O = T["Odpowiedź"]
    assert [w[1] for w in O] == [TAK, TAK, NIE, NIE], O
    assert O[0][2:8] == ["20.11.2026 00:00:00", "20.11.2026 23:59:59", 2, 1, "10.0.0.7", "dc1"]
    assert O[2][5] == 1 and "nieudane" in O[2][9] and len(T["Zdarzenia"]) == 3
    assert T["Zdarzenia"][0][3:6] == ["NTLM: odmowa", "PC-1", "złe hasło"]
    assert logowania.opis(z("x", 4776))[2]

    # kazda dziura w danych: brak sladu to "nie da sie stwierdzic", nigdy "nie logowal sie"
    pusty = dict(dc, zdarzenia=[])
    assert analizuj({"admini": konto, "kontrolery": pusty}, a, a, teraz)["Odpowiedź"][0][1] == NIE
    for zepsuty in (dict(pusty, blad="Odmowa"), dict(pusty, najstarszy="2026-11-20T00:00:01"),
                    dict(pusty, najstarszy=None), dict(pusty, jest4624=False), dict(pusty, jest4768=False),
                    dict(pusty, obciete="4776: tylko od X")):
        T2 = analizuj({"admini": konto, "kontrolery": [pusty, zepsuty]}, a, a, teraz)
        assert T2["Odpowiedź"][0][1] == NIEWIADOMO and T2["Odpowiedź"][0][8] == "UWAGA", zepsuty
    assert analizuj({"admini": konto, "kontrolery": []}, a, a, teraz)["Odpowiedź"][0][1] == NIEWIADOMO
    # dziennik od 21.11: 20.11 nieznany, 22.11 juz pewny
    T3 = analizuj({"admini": konto, "kontrolery": dict(pusty, najstarszy="2026-11-21T12:00:00")}, a, b, teraz)
    assert [w[1] for w in T3["Odpowiedź"]] == [NIEWIADOMO, NIEWIADOMO, NIEWIADOMO, NIE]
    # znaleziony mimo niedostepnego drugiego DC: tak, ale z ostrzezeniem
    T4 = analizuj({"admini": konto, "kontrolery": [dc, {"nazwa": "dc2", "blad": "RPC"}]}, a, a, teraz)
    assert T4["Odpowiedź"][0][1] == TAK and "niepełna" in T4["Odpowiedź"][0][9]
    assert "trwa" in analizuj({"admini": konto, "kontrolery": pusty}, dzis, dzis, teraz)["Odpowiedź"][0][9]

    tmp = tempfile.mkdtemp()
    linie = []
    T, plik = run(tmp, linie.append, uzytkownik="z.łódź", od="20.11.2026", do="22.11.2026",
                  zrodlo=lambda *x: f, teraz=teraz)
    ws = openpyxl.load_workbook(plik)["Odpowiedź"]
    assert ws["A2"].value == "20.11.2026 – 22.11.2026: =Zła Łódź (z.łódź)" and ws["A2"].data_type == "s"
    assert licznik(T).startswith(TAK)
    for kto, wynik in (("x", f), ("ktos", {"blad": "brak"}), ("ktos", {"admini": []}),
                       ("Nowak", {"admini": [konto, dict(konto, login="a.nowak")]})):
        try:
            run(tmp, linie.append, uzytkownik=kto, od="20.11.2026", zrodlo=lambda *x: wynik, teraz=teraz)
        except (RuntimeError, ValueError):
            pass
        else:
            raise AssertionError(kto)

    if sys.platform == "win32":
        assert zbierz("nie-ma-takiej-domeny.test", "", "", "ktos", dzis, dzis).get("blad")
    print("selftest OK")
