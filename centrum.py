"""Centrum Administratora - jedno okno na narzedzia administratora Windows i AD.

  pythonw centrum.py                           okno
  python centrum.py --selftest [--gui]         testy wszystkich modulow (i okna)
  python centrum.py kondycja --bez-okna [folder]           stan kontrolerow domeny
  python centrum.py logowania --bez-okna [folder]          logowania administratorow (7 dni)
  python centrum.py weryfikacja --bez-okna login od [do]    czy logowal sie w dniach DD.MM.RRRR
  python centrum.py gpo --bez-okna [folder]                przeglad zasad grupy
  python centrum.py zdarzenia --bez-okna [folder]          raport bez okna
  python centrum.py stanowisko --bez-okna [folder]         (np. z harmonogramu zadan)
  python centrum.py inwentaryzacja --bez-okna [folder]
  python centrum.py certyfikaty [plik|folder] [--prog N]
"""
import os
import sys
from unittest import mock

import aktualizacja
from moduly import Karta, domena, pola_ad, audyt_ad, certyfikaty, dymki, gpo, inwentaryzacja, kondycja, logowania, raport, stanowisko, tryb, uzytkownicy, weryfikacja, wszystko, zdarzenia

REPO = "DawidBochno/Centrum-Administratora"
MODULY = (  # nazwa w wierszu polecen, napis zakladki, modul
    ("audyt", "Audyt AD", audyt_ad),
    ("kondycja", "Kondycja AD", kondycja),
    ("uzytkownicy", "Użytkownicy", uzytkownicy),
    ("logowania", "Logowania adminów", logowania),
    ("weryfikacja", "Weryfikacja logowań", weryfikacja),
    ("gpo", "Zasady grupy", gpo),
    ("zdarzenia", "Dziennik zdarzeń", zdarzenia),
    ("stanowisko", "Kontrola stanowiska", stanowisko),
    ("inwentaryzacja", "Inwentaryzacja", inwentaryzacja),
    ("certyfikaty", "Certyfikaty SSL", certyfikaty),
)


AD = " Domenę, login i hasło wpisujesz raz dla wszystkich zakładek AD."
OPISY = {
    "audyt": "Przegląd całej domeny: konta, hasła, uprawnienia, komputery. Kliknij „Skanuj”." + AD,
    "kondycja": "Czy kontrolery domeny działają i replikują się. Kliknij „Sprawdź”." + AD,
    "uzytkownicy": "Wpisz nazwisko, login albo nazwę grupy i naciśnij Enter." + AD,
    "logowania": "Kto z administratorów logował się, skąd i na którym kontrolerze. Kliknij „Sprawdź”." + AD,
    "weryfikacja": "Czy wybrana osoba logowała się w danym dniu. Wpisz login i datę, kliknij „Sprawdź”." + AD,
    "gpo": "Zasady grupy: linki, niepodlinkowane, puste, zgodność AD i SYSVOL. Kliknij „Sprawdź”." + AD,
    "zdarzenia": "Błędy i nieudane logowania z dziennika tego komputera. Pełny odczyt wymaga praw administratora.",
    "stanowisko": "Zabezpieczenia tego komputera. Wystarczy kliknąć „Sprawdz”.",
    "inwentaryzacja": "Sprzęt, system i programy tego komputera.",
    "certyfikaty": "Wpisz adresy stron lub serwerów, po jednym w wierszu, i kliknij „Sprawdź”.",
}


def buduj():
    """Okno z zakladkami. Zwraca (root, notebook, karty)."""
    import ctypes
    import tkinter as tk
    from tkinter import ttk

    try:  # ostry tekst na ekranach ze skalowaniem
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.title("Centrum Administratora")
    skala = root.winfo_fpixels("1i") / 96
    px = lambda n: int(n * skala)
    root.geometry("%dx%d" % (min(px(1200), root.winfo_screenwidth() - 40),
                             min(px(780), root.winfo_screenheight() - 80)))
    root.minsize(min(px(1060), root.winfo_screenwidth() - 40), px(560))  # wezej ucina nazwy zakladek
    styl = ttk.Style()
    styl.configure("Treeview", rowheight=px(22))
    styl.configure("Moduly.TNotebook.Tab", padding=(px(5), px(6)), font=("Segoe UI", 9))

    nb = ttk.Notebook(root, style="Moduly.TNotebook")
    karty = []
    for nazwa, napis, modul in MODULY:
        karta = Karta(nb, padding=4)
        nb.add(karta, text=napis)
        ttk.Label(karta, text=OPISY[nazwa], foreground="#44506a").pack(anchor="w", padx=8, pady=(2, 4))
        modul.gui(karta)
        karty.append(karta)

    gora = wszystko.pasek(root, {napis: k for (_, napis, _), k in zip(MODULY, karty)})
    gora.pack(fill="x", pady=(4, 0))
    root.bez_opisu = dymki.dodaj("", gora)
    for (_, napis, _), k in zip(MODULY, karty):
        root.bez_opisu += dymki.dodaj(napis, k)
    nb.pack(fill="both", expand=True, padx=4, pady=4)

    def enter(zdarzenie):
        karta = root.nametowidget(nb.select())
        if karta.enter:
            karta.enter(zdarzenie)

    root.bind("<Return>", enter)
    for klawisz in ("<Control-c>", "<Control-C>"):  # takze przy wlaczonym CapsLock
        root.bind_class("Treeview", klawisz, raport.kopiuj)
    return root, nb, karty


def selftest_okno():
    """Okno z wszystkimi modulami: kazda zakladka sie rysuje i nic nie rzuca bledu."""
    root, nb, karty = buduj()
    bledy = []
    pierwsze = pola_ad(karty[0])
    assert all(pola_ad(k) is pierwsze for k in karty), "pola AD maja byc wspolne dla zakladek"
    with mock.patch.dict(os.environ, {"USERDNSDOMAIN": "FIRMA.TEST"}):
        assert domena() == "firma.test"
    assert domena() == domena().lower()
    root.report_callback_exception = lambda *a: bledy.append(a)
    for karta in karty:
        nb.select(karta)
        root.update()
        assert len(karta.winfo_children()) > 2, "pusta zakladka"
    for napis, tekst, _ in wszystko.KONTROLE:  # zmiana napisu na przycisku nie moze zepsuc "Sprawdz wszystko"
        wszystko.przycisk(karty[[n for _, n, _ in MODULY].index(napis)], tekst)
    assert not root.bez_opisu, "przyciski bez opisu w dymki.py: %s" % root.bez_opisu
    # dymek pokazuje sie po najechaniu i znika po odjechaniu
    nb.select(karty[1])
    root.update()
    b = wszystko.przycisk(karty[1], "Sprawdź")
    b.event_generate("<Enter>")
    root.after(700, root.quit)
    root.mainloop()
    okna = lambda: [w for w in b.winfo_children() if w.winfo_class() == "Toplevel"]
    assert okna() and "kontroler" in okna()[0].winfo_children()[0].cget("text")
    b.event_generate("<Leave>")
    root.update()
    assert not okna()
    # Ctrl+C na zaznaczonym wierszu tabeli trafia do schowka
    nb.select(karty[1])
    t = next(w for w in wszystko.widgety(karty[1]) if w.winfo_class() == "Treeview")
    wiersz = t.insert("", "end", values=("dc1",))
    t.selection_set(wiersz)
    t.focus_force()
    root.update()
    t.event_generate("<Control-c>")
    root.update()
    assert root.clipboard_get().startswith("dc1"), repr(root.clipboard_get())
    root.destroy()
    assert not bledy, bledy
    print("Okno: OK (%d zakladek)" % len(karty))


def selftest():
    aktualizacja.selftest()
    raport.selftest()
    wszystko.selftest()
    tryb.selftest()
    for _, napis, modul in MODULY:
        print("=== %s ===" % napis)
        modul.selftest()


def main(argv):
    # konsola albo plik w cp1250/cp1252 nie moze wysypac programu na polskim znaku
    for strumien in (sys.stdout, sys.stderr):  # pod pythonw sa None
        if strumien is not None:
            strumien.reconfigure(errors="replace")
    modul = next((m for n, _, m in MODULY if len(argv) > 1 and argv[1] == n), None)
    if "--selftest" in argv:
        selftest()
        if "--gui" in argv:
            selftest_okno()
        print("WSZYSTKIE TESTY OK")
    elif modul is certyfikaty:
        sys.argv = [argv[0]] + argv[2:]
        if len(sys.argv) == 1:
            sys.argv.append("--bez-okna")
        certyfikaty.main()
    elif modul and "--bez-okna" in argv and hasattr(modul, "bez_okna"):
        modul.bez_okna()
    elif len(argv) > 1:
        sys.exit(__doc__)
    else:
        wybrany = tryb.wybierz((aktualizacja.DIR / "NIE_AKTUALIZUJ").exists())
        if wybrany is None:
            return
        root = buduj()[0]
        if wybrany == tryb.STANDARDOWY:
            aktualizacja.start(root, REPO, "main", "centrum.py")
        else:
            root.title(root.title() + " – tryb produkcyjny (bez aktualizacji)")
        root.mainloop()


if __name__ == "__main__":
    main(sys.argv)
