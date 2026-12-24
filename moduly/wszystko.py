"""Przycisk "Sprawdz wszystko": klika po kolei przyciski zakladek i sklada jeden raport HTML."""
import datetime
import os
import tkinter as tk
from tkinter import ttk

from . import pola_ad, raport
from .stanowisko import APP_DIR

# (napis zakladki, przycisk, czy potrzebuje domeny) - tylko kontrole, ktorym nie trzeba nic wpisywac
KONTROLE = (
    ("Audyt AD", "Skanuj", True),
    ("Kondycja AD", "Sprawdź", True),
    ("Logowania adminów", "Sprawdź", True),
    ("Zasady grupy", "Sprawdź", True),
    ("Dziennik zdarzeń", "Analizuj", False),
    ("Kontrola stanowiska", "Sprawdz", False),
)
KOLORY = {"OK": "#DFF3DF", "BŁĄD": "#FFD7D7", "POMINIĘTE": "#FFF1C2"}


def widgety(w):
    yield w
    for d in w.winfo_children():
        yield from widgety(d)


def przycisk(karta, napis):
    return next(w for w in widgety(karta) if isinstance(w, ttk.Button) and str(w.cget("text")) == napis)


def komunikaty(karta):
    """Wiersze z pol tekstowych zakladki (dziennik)."""
    return [x.strip() for w in widgety(karta) if isinstance(w, tk.Text)
            for x in w.get("1.0", "end").splitlines() if x.strip()]


def sprawdz(root, karty, out_dir, postep, koniec, co_ile=300):
    """karty = {napis: zakladka}. postep(napis) przed kazda kontrola, koniec(plik albo None, blad).

    Kontrole ida po kolei. Po pierwszym bledzie AD pozostale AD sa pomijane:
    kazda proba ze zlym haslem przybliza blokade konta.
    """
    kolejka = list(KONTROLE)
    stan, sekcje = [], []
    powod_ad = [] if pola_ad(root)[0].get().strip() else ["nie podano domeny"]

    def dalej():
        if not kolejka:
            return zapisz()
        napis, tekst, ad = kolejka.pop(0)
        if ad and powod_ad:
            stan.append((napis, "POMINIĘTE", powod_ad[0]))
            return dalej()
        karta = karty[napis]
        btn = przycisk(karta, tekst)
        postep(napis)
        if str(btn["state"]) != "disabled":  # juz trwa (klikniete recznie) - tylko poczekaj
            for w in widgety(karta):  # stare wyniki nie moga trafic do raportu po nieudanym odczycie
                if isinstance(w, ttk.Treeview):
                    w.delete(*w.get_children())
            btn.invoke()
        root.after(co_ile, czekaj, napis, karta, btn, ad)

    def czekaj(napis, karta, btn, ad):
        if str(btn["state"]) == "disabled":
            return root.after(co_ile, czekaj, napis, karta, btn, ad)
        lista = raport.tabele(karta)
        log = komunikaty(karta)
        bledy = [x for x in log if x.startswith("BLAD")]
        if bledy or not lista:
            uwaga = " ".join(bledy) or " ".join(log[-2:]) or "brak wyników"
            stan.append((napis, "BŁĄD", uwaga))
            if ad:
                powod_ad.append("wcześniej nie udało się: " + napis)
        else:
            stan.append((napis, "OK", ""))
        for nazwa, naglowki, wiersze in lista:
            sekcje.append((napis + (" – " + nazwa if nazwa else ""), naglowki, wiersze))
        dalej()

    def zapisz():
        teraz = datetime.datetime.now()
        spis = ("Wykonane sprawdzenia", ["Sprawdzenie", "Status", "Uwagi"],
                [(list(w), KOLORY[w[1]]) for w in stan])
        plik = os.path.join(out_dir, "wszystko_%s.html" % teraz.strftime("%Y-%m-%d_%H%M%S"))
        try:
            os.makedirs(out_dir, exist_ok=True)
            with open(plik, "w", encoding="utf-8", errors="replace") as f:
                f.write(raport.buduj_html("Sprawdź wszystko", [spis] + sekcje, teraz))
        except OSError as e:
            return koniec(None, str(e))
        koniec(plik, "")

    dalej()


def pasek(root, karty):
    """Gorny pasek okna z przyciskiem."""
    f = ttk.Frame(root)
    btn = ttk.Button(f, text="Sprawdź wszystko")
    btn.pack(side="left", padx=(6, 10))
    opis = ttk.Label(f, foreground="#44506a",
                     text="Kontrole AD oraz dziennik i zabezpieczenia tego komputera – jeden raport HTML.")
    opis.pack(side="left")

    def koniec(plik, blad):
        btn.config(state="normal")
        opis.config(text="Raport: " + plik if plik else "Nie można zapisać raportu: " + blad)
        if plik:
            os.startfile(plik)

    def start():
        btn.config(state="disabled")
        sprawdz(root, karty, os.path.join(APP_DIR, "OUTPUT", "Wszystko"),
                lambda napis: opis.config(text="Trwa: %s …" % napis), koniec)

    btn.config(command=start)
    return f


def selftest():
    import tempfile

    try:
        root = tk.Tk()
    except tk.TclError:
        print("wszystko: brak ekranu, pominiete")
        return
    root.withdraw()
    plan, uruchomione = {}, []

    def karta(napis, tekst):
        k = ttk.Frame(root)
        t = ttk.Treeview(k, columns=("a",))
        t.heading("a", text="Wynik")
        t.insert("", "end", values=("STARE",))
        log = tk.Text(k)

        def klik():
            uruchomione.append(napis)
            co = plan.get(napis, "ok")
            if co == "nie rusza":  # zla wartosc w polu: komunikat bez blokady przycisku
                return log.insert("end", "Podaj nazwe domeny\n")
            b.config(state="disabled")

            def gotowe():
                if co == "ok":
                    t.insert("", "end", values=("NOWE " + napis,))
                else:
                    log.insert("end", "BLAD: złe hasło <x>\n")
                b.config(state="normal")
            root.after(30, gotowe)

        b = ttk.Button(k, text=tekst, command=klik)
        return k

    out = tempfile.mkdtemp()

    def bieg(domena, **kw):
        plan.clear()
        plan.update(kw.get("plan", {}))
        del uruchomione[:]
        karty = {n: karta(n, t) for n, t, _ in KONTROLE}
        pola_ad(root)[0].set(domena)
        wynik = []
        sprawdz(root, karty, kw.get("out", out), lambda n: None,
                lambda *a: (wynik.append(a), root.quit()), co_ile=10)
        if not wynik:
            root.after(5000, root.quit)
            tk.Misc.mainloop(root)
        plik, blad = wynik[0]
        if not plik:
            return blad
        with open(plik, encoding="utf-8") as f:
            s = f.read()
        os.remove(plik)
        return s

    s = bieg("firma.test")
    assert len(uruchomione) == 6 and "NOWE Zasady grupy" in s and "STARE" not in s and "OK: 6" in s
    s = bieg("firma.test", plan={"Kondycja AD": "blad"})
    assert uruchomione == ["Audyt AD", "Kondycja AD", "Dziennik zdarzeń", "Kontrola stanowiska"], uruchomione
    assert "złe hasło &lt;x&gt;" in s and "POMINIĘTE: 2" in s and "BŁĄD: 1" in s
    s = bieg("firma.test", plan={"Audyt AD": "nie rusza"})
    assert "Podaj nazwe domeny" in s and "POMINIĘTE: 3" in s and len(uruchomione) == 3
    s = bieg("  ")
    assert uruchomione == ["Dziennik zdarzeń", "Kontrola stanowiska"] and "nie podano domeny" in s
    s = bieg("", plan={"Dziennik zdarzeń": "blad"})  # blad poza AD nie zatrzymuje reszty
    assert len(uruchomione) == 2 and "BŁĄD: 1" in s and "OK: 1" in s
    zajete = os.path.join(out, "plik")
    open(zajete, "w").close()
    assert bieg("", out=zajete), "zapis do zlej sciezki ma zwrocic blad"
    root.destroy()
    print("wszystko: OK")
