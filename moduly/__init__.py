"""Moduly Centrum Administratora. Kazdy ma gui(karta), selftest() i logike bez okna."""
import ctypes
import os
import tkinter as tk
from tkinter import ttk

from . import raport


def domena():
    """Domena zalogowanego uzytkownika, a gdy to konto lokalne - domena komputera. '' poza domena."""
    d = os.environ.get("USERDNSDOMAIN", "")
    if not d and os.name == "nt":
        bufor, ile = ctypes.create_unicode_buffer(256), ctypes.c_ulong(256)
        ctypes.windll.kernel32.GetComputerNameExW(2, bufor, ctypes.byref(ile))  # ComputerNameDnsDomain
        d = bufor.value
    return d.lower()


def pola_ad(widget):
    """(domena, login, haslo) wspolne dla wszystkich zakladek okna - wpisuje sie je raz."""
    okno = widget.winfo_toplevel()
    if not hasattr(okno, "_pola_ad"):
        okno._pola_ad = (tk.StringVar(okno, value=domena()), tk.StringVar(okno), tk.StringVar(okno))
    return okno._pola_ad


class Karta(ttk.Frame):
    """Zakladka, w ktorej modul buduje swoje okno jak w osobnym programie.

    Tytul i rozmiar ustawia okno glowne. Enter trafia do aktywnej zakladki (self.enter).
    """
    enter = None

    def __init__(self, *args, **kw):
        super().__init__(*args, **kw)
        pasek = ttk.Frame(self)  # pierwszy, zeby przy malym oknie nie zniknal
        pasek.pack(side="bottom", fill="x", pady=(4, 0))
        ttk.Button(pasek, text="Zapisz raport HTML…",
                   command=lambda: raport.zapisz(self, self.master.tab(self, "text"))).pack(side="right", padx=6)

    def title(self, *_):
        pass

    def geometry(self, *_):
        pass

    def minsize(self, *_):
        pass

    def bind(self, sequence=None, func=None, add=None):
        if sequence == "<Return>":
            self.enter = func
        else:
            return super().bind(sequence, func, add)
