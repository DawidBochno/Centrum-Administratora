"""Moduly Centrum Administratora. Kazdy ma gui(karta), selftest() i logike bez okna."""
from tkinter import ttk

from . import raport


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
