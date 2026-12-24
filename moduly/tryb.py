"""Pytanie przy starcie: tryb standardowy (z aktualizacjami) czy produkcyjny (bez)."""
import ctypes
import os
import tkinter as tk
from tkinter import ttk

PRODUKCYJNY, STANDARDOWY = "produkcyjny", "standardowy"


def wybierz(zablokowane, po_otwarciu=None):
    """Zwraca wybrany tryb albo None (okno zamkniete). zablokowane = jest plik NIE_AKTUALIZUJ."""
    try:  # przed pierwszym oknem, inaczej tekst jest nieostry
        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except (AttributeError, OSError):
        pass
    root = tk.Tk()
    root.title("Centrum Administratora – wybór trybu")
    root.resizable(False, False)
    wynik = []

    def ustaw(tryb):
        wynik.append(tryb)
        root.destroy()

    ttk.Label(root, text="W jakim trybie uruchomić program?", font=("Segoe UI", 12, "bold")).pack(padx=20, pady=(16, 8))
    opisy = (
        (PRODUKCYJNY, "Produkcyjny (bezpieczny)",
         "Dla instytucji. Program nie sprawdza i nie pobiera aktualizacji."),
        (STANDARDOWY, "Standardowy (z aktualizacjami)",
         "Sprawdza na GitHubie, czy jest nowa wersja, i pyta przed pobraniem."),
    )
    for tryb, napis, opis in opisy:
        b = ttk.Button(root, text=napis, command=lambda t=tryb: ustaw(t))
        b.pack(fill="x", padx=20, pady=(8, 0), ipady=4)
        if tryb == PRODUKCYJNY:
            b.focus_set()
        elif zablokowane:
            b.state(["disabled"])
            opis = "Zablokowany: obok programu jest plik NIE_AKTUALIZUJ."
        ttk.Label(root, text=opis, foreground="#44506a").pack(padx=20)
    ttk.Frame(root, height=16).pack()

    # Enter = przycisk z fokusem (domyslnie bezpieczny), Esc = wyjscie
    root.bind("<Return>", lambda e: getattr(root.focus_get(), "invoke", lambda: None)())
    root.bind("<Escape>", lambda e: root.destroy())
    root.update_idletasks()
    root.geometry("+%d+%d" % ((root.winfo_screenwidth() - root.winfo_reqwidth()) // 2,
                              (root.winfo_screenheight() - root.winfo_reqheight()) // 3))
    root.lift()
    root.focus_force()
    if po_otwarciu:
        root.after(100, po_otwarciu, root)
    root.mainloop()
    return wynik[0] if wynik else None


def selftest():
    try:
        tk.Tk().destroy()
    except tk.TclError:
        print("tryb: brak ekranu, pominiete")
        return

    def klik(poczatek):
        def zrob(root):
            b = next(w for w in root.winfo_children()
                     if isinstance(w, ttk.Button) and str(w.cget("text")).startswith(poczatek))
            b.invoke()
            try:  # przycisk zablokowany nic nie robi - okno trzeba zamknac
                root.destroy()
            except tk.TclError:
                pass  # klikniecie juz je zamknelo
        return zrob

    assert wybierz(False, klik("Produkcyjny")) == PRODUKCYJNY
    assert wybierz(False, klik("Standardowy")) == STANDARDOWY
    assert wybierz(True, klik("Standardowy")) is None, "plik NIE_AKTUALIZUJ ma blokowac aktualizacje"
    assert wybierz(True, klik("Produkcyjny")) == PRODUKCYJNY
    assert wybierz(False, lambda root: root.destroy()) is None
    print("tryb: OK")
