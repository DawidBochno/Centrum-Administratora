"""Moduly Centrum Administratora. Kazdy ma gui(karta), selftest() i logike bez okna."""
from tkinter import ttk


class Karta(ttk.Frame):
    """Zakladka, w ktorej modul buduje swoje okno jak w osobnym programie.

    Tytul i rozmiar ustawia okno glowne. Enter trafia do aktywnej zakladki (self.enter).
    """
    enter = None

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
