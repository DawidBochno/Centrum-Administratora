"""Opis przycisku w dymku po najechaniu mysza."""
import tkinter as tk
from tkinter import ttk

from .wszystko import widgety

SPRAWDZ_ADRESY = "Łączy się z każdym adresem z listy i odczytuje datę ważności certyfikatu."

# napis na przycisku -> opis; (zakladka, napis) ma pierwszenstwo
OPISY = {
    "Sprawdź wszystko": "Uruchamia po kolei kontrole AD, dziennik i zabezpieczenia tego komputera "
                        "i zapisuje jeden raport HTML.",
    "Zapisz raport HTML…": "Zapisuje do wybranego pliku to, co widać w tabelach tej zakładki, i otwiera go.",
    "Otwórz raport": "Otwiera plik z wynikami ostatniego sprawdzenia.",
    "Otworz raport": "Otwiera raport HTML z ostatniego sprawdzenia.",
    "Otworz zestawienie": "Otwiera wspólny arkusz XLSX ze wszystkimi sprawdzonymi komputerami.",
    "Uruchom jako administrator": "Zamyka program i uruchamia go ponownie z prawami administratora "
                                  "(więcej danych o tym komputerze).",
    "Skanuj": "Czyta konta i komputery z domeny, ocenia je i zapisuje raport XLSX. Niczego nie zmienia.",
    "Wykluczenia...": "Otwiera listę kont i komputerów pomijanych w audycie (można ją edytować).",
    "Pokaz tez wylaczone": "Zaznacz, żeby w wynikach były też konta i komputery wyłączone.",
    "Szukaj konta": "Pokazuje kartę użytkownika: stan konta, blokadę, ważność hasła i grupy.",
    "Szukaj grupy": "Pokazuje członków grupy, także przez grupy zagnieżdżone.",
    "Zapisz XLSX": "Zapisuje znalezioną kartę albo listę członków do arkusza XLSX.",
    "Wybierz…": "Wybór folderu, do którego trafią raporty.",
    "Ukryj INFO": "Zostawia w tabeli tylko ostrzeżenia i błędy.",
    "Także raport HTML": "Oprócz XLSX zapisuje raport HTML.",
    "Analizuj": "Czyta dziennik zdarzeń tego komputera i wypisuje ważne błędy i logowania.",
    "Otwórz folder": "Otwiera folder z raportami.",
    "Inwentaryzuj": "Spisuje sprzęt, system i programy tego komputera do arkusza XLSX.",
    "Otworz karte": "Otwiera kartę XLSX tego komputera z ostatniej inwentaryzacji.",
    "Wczytaj z pliku…": "Dopisuje do listy adresy z pliku TXT lub CSV.",
    "Wyczyść": "Usuwa wszystkie adresy z pola (plików nie rusza).",
    ("Kondycja AD", "Sprawdź"): "Sprawdza każdy kontroler domeny: DNS, porty, LDAP, zegar, udziały i replikację.",
    ("Logowania adminów", "Sprawdź"): "Czyta dzienniki kontrolerów i pokazuje logowania kont administratorów.",
    ("Weryfikacja logowań", "Sprawdź"): "Szuka logowań wskazanego użytkownika w podanym dniu lub okresie.",
    ("Zasady grupy", "Sprawdź"): "Przegląda zasady grupy: linki, niepodlinkowane, puste, zgodność AD i SYSVOL.",
    ("Certyfikaty SSL", "Sprawdź"): SPRAWDZ_ADRESY,
    ("Kontrola stanowiska", "Sprawdz"): "Sprawdza zabezpieczenia tego komputera: antywirus, zapora, "
                                        "aktualizacje, BitLocker i inne.",
}


def opis(zakladka, napis):
    return OPISY.get((zakladka, napis)) or OPISY.get(napis)


def dymek(widget, tekst, po=400):
    """Pokazuje `tekst` pod widgetem po `po` ms od najechania; znika po odjechaniu i kliknieciu."""
    stan = {"id": None, "okno": None}

    def schowaj(*_):
        if stan["id"]:
            widget.after_cancel(stan["id"])
        if stan["okno"]:
            stan["okno"].destroy()
        stan.update(id=None, okno=None)

    def pokaz():
        stan["id"] = None
        o = stan["okno"] = tk.Toplevel(widget)
        o.wm_overrideredirect(True)
        tk.Label(o, text=tekst, background="#FFFFE1", relief="solid", borderwidth=1,
                 wraplength=360, justify="left", padx=8, pady=4).pack()
        o.update_idletasks()
        # przy prawej i dolnej krawedzi ekranu dymek nie moze wyjsc poza ekran
        x = min(widget.winfo_rootx(), widget.winfo_screenwidth() - o.winfo_reqwidth() - 4)
        y = widget.winfo_rooty() + widget.winfo_height() + 4
        if y + o.winfo_reqheight() > widget.winfo_screenheight() - 48:
            y = widget.winfo_rooty() - o.winfo_reqheight() - 4
        o.wm_geometry("+%d+%d" % (max(x, 0), y))

    def zaplanuj(*_):
        schowaj()
        stan["id"] = widget.after(po, pokaz)

    widget.bind("<Enter>", zaplanuj, add="+")
    widget.bind("<Leave>", schowaj, add="+")
    widget.bind("<ButtonPress>", schowaj, add="+")


def przyciski(okno):
    return [w for w in widgety(okno) if isinstance(w, (ttk.Button, ttk.Checkbutton))]


def dodaj(zakladka, okno):
    """Dymki do wszystkich przyciskow w `okno`. Zwraca napisy przyciskow bez opisu."""
    brak = []
    for w in przyciski(okno):
        napis = str(w.cget("text"))
        tekst = opis(zakladka, napis)
        if tekst:
            dymek(w, tekst)
        else:
            brak.append((zakladka, napis))
    return brak
