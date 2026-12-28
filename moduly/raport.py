"""Raport HTML z tego, co widac w zakladce: wszystkie tabele, z kolorami wierszy."""
import collections
import datetime
import html
import os
import re
from tkinter import ttk

HTML = """<!doctype html>
<html lang="pl"><meta charset="utf-8"><title>{tytul}</title>
<style>
body{{font:14px "Segoe UI",Arial,sans-serif;margin:24px;color:#1d2330}}
h1{{margin:0 0 4px}} h2{{margin:28px 0 6px;font-size:16px}} p{{margin:2px 0;color:#5a6275}}
table{{border-collapse:collapse;width:100%}}
th,td{{border:1px solid #c9ced9;padding:4px 8px;text-align:left;vertical-align:top;overflow-wrap:break-word}}
th{{background:#24324a;color:#fff}}
@media print{{@page{{size:A4 landscape;margin:10mm}} body{{margin:0;font-size:11px}}
*{{-webkit-print-color-adjust:exact;print-color-adjust:exact}} thead{{display:table-header-group}}}}
</style>
<h1>{tytul}</h1>
<p>Wygenerowano {data} · komputer {komputer}</p>
{tresc}
</html>
"""


def tabele(widget, nazwa=""):
    """[(nazwa, naglowki, [(wartosci, kolor)])] dla wszystkich niepustych tabel pod widgetem."""
    if isinstance(widget, ttk.Treeview):
        kolumny = widget["columns"]
        wiersze = []
        for i in widget.get_children():
            tagi = widget.item(i, "tags")  # pusty napis albo krotka
            kolor = str(widget.tag_configure(tagi[0], "background")) if tagi else ""
            wiersze.append(([str(widget.set(i, k)) for k in kolumny], kolor))
        return [(nazwa, [widget.heading(k, "text") for k in kolumny], wiersze)] if wiersze else []
    wynik = []
    for dziecko in widget.winfo_children():
        rodzic = dziecko.master
        podpis = rodzic.tab(dziecko, "text") if isinstance(rodzic, ttk.Notebook) else nazwa
        wynik += tabele(dziecko, podpis)
    return wynik


def kopiuj(zdarzenie):
    """Ctrl+C w tabeli: zaznaczone wiersze do schowka, kolumny rozdzielone tabulatorem (wklejaja sie do Excela)."""
    t = zdarzenie.widget

    def pole(v):
        v = " ".join(str(v).split("\t")).replace("\r", " ").replace("\n", " ")
        # nazwa konta z dziennika moze udawac formule po wklejeniu do Excela
        return "'" + v if v[:1] in ("=", "+", "@", '"') or (v[:1] == "-" and not re.fullmatch("-[0-9 ,.]*", v)) else v

    wiersze = ["\t".join(pole(t.set(i, k)) for k in t["columns"]) for i in t.selection()]
    if wiersze:  # puste zaznaczenie nie kasuje schowka
        t.clipboard_clear()
        t.clipboard_append("\n".join(wiersze))


def buduj_html(tytul, lista, teraz=None):
    e = lambda x: html.escape(str(x))
    czesci = []
    for nazwa, naglowki, wiersze in lista:
        licznik = "Pozycji: %d" % len(wiersze)
        for i, n in enumerate(naglowki):
            if n in ("Ocena", "Status"):
                ile = collections.Counter(w[i] for w, _ in wiersze)
                licznik += " · " + ", ".join("%s: %d" % p for p in sorted(ile.items()))
        czesci.append("<h2>%s</h2><p>%s</p><table><thead><tr>%s</tr></thead><tbody>" % (
            e(nazwa or "Wyniki"), e(licznik), "".join("<th>%s</th>" % e(n) for n in naglowki)))
        for wartosci, kolor in wiersze:
            styl = ' style="background:%s"' % e(kolor) if kolor else ""
            czesci.append("<tr%s>%s</tr>" % (styl, "".join("<td>%s</td>" % e(v) for v in wartosci)))
        czesci.append("</tbody></table>")
    return HTML.format(tytul=e(tytul), data=(teraz or datetime.datetime.now()).strftime("%Y-%m-%d %H:%M"),
                       komputer=e(os.environ.get("COMPUTERNAME", "-")), tresc="\n".join(czesci))


def zapisz(karta, tytul):
    """Przycisk w zakladce: pyta o plik, zapisuje i otwiera raport."""
    from tkinter import filedialog, messagebox

    lista = tabele(karta)
    if not lista:
        messagebox.showinfo("Raport HTML", "Nie ma jeszcze wyników. Najpierw uruchom sprawdzenie.")
        return
    plik = filedialog.asksaveasfilename(
        title="Zapisz raport", defaultextension=".html", filetypes=[("Raport HTML", "*.html")],
        initialfile="%s_%s.html" % (tytul, datetime.datetime.now().strftime("%Y-%m-%d_%H%M")))
    if not plik:
        return
    try:
        with open(plik, "w", encoding="utf-8", errors="replace") as f:
            f.write(buduj_html(tytul, lista))
    except OSError as e:
        messagebox.showerror("Raport HTML", "Nie można zapisać pliku:\n%s" % e)
        return
    os.startfile(plik)


def selftest():
    import tkinter as tk
    from unittest import mock

    try:
        root = tk.Tk()
    except tk.TclError:
        print("raport: brak ekranu, pominiete")
        return
    root.withdraw()
    karta = ttk.Frame(root)
    nb = ttk.Notebook(karta)
    nb.pack()
    t = ttk.Treeview(nb, columns=("a", "b"))
    nb.add(t, text="Konta")
    ttk.Treeview(karta, columns=("x",))  # pusta tabela nie trafia do raportu
    assert tabele(karta) == []
    t.heading("a", text="Login")
    t.heading("b", text="Ocena")
    t.tag_configure("zle", background="#FFD7D7")
    t.insert("", "end", values=("007 =<b>", "UWAGA"), tags=("zle",))
    t.insert("", "end", values=("Żółć {x} \\", "OK"))
    lista = tabele(karta)
    assert lista == [("Konta", ["Login", "Ocena"],
                      [(["007 =<b>", "UWAGA"], "#FFD7D7"), (["Żółć {x} \\", "OK"], "")])], lista
    class Z:
        widget = t
    root.clipboard_clear()
    root.clipboard_append("bez zmian")
    kopiuj(Z)  # nic nie zaznaczone
    assert root.clipboard_get() == "bez zmian"
    t.insert("", "end", values=("=cmd|x", "-a\tb\nc"))
    t.insert("", "end", values=("-5,5", "-"))
    t.insert("", "end", values=('"a', "-2+3+cmd"))
    t.selection_set(t.get_children()[1:])
    kopiuj(Z)
    assert root.clipboard_get() == "Żółć {x} \\\tOK\n'=cmd|x\t'-a b c\n-5,5\t-\n'\"a\t'-2+3+cmd", repr(root.clipboard_get())
    t.delete(*t.get_children()[2:])

    s = buduj_html("Audyt <AD>", lista)
    assert "007 =&lt;b&gt;" in s and "<b>" not in s and "Audyt &lt;AD&gt;" in s
    assert 'style="background:#FFD7D7"' in s and "OK: 1, UWAGA: 1" in s and "Pozycji: 2" in s

    import tempfile
    plik = os.path.join(tempfile.mkdtemp(), "r.html")
    with mock.patch("tkinter.filedialog.asksaveasfilename", return_value=plik), \
         mock.patch("os.startfile", create=True) as otworz:
        zapisz(karta, "Test")
        with open(plik, encoding="utf-8") as f:
            assert "Żółć" in f.read()
        assert otworz.called
    for cel in ("", os.path.dirname(plik)):  # anulowanie i sciezka, ktorej nie da sie zapisac
        with mock.patch("tkinter.filedialog.asksaveasfilename", return_value=cel), \
             mock.patch("tkinter.messagebox.showerror") as blad, mock.patch("os.startfile", create=True) as otworz:
            zapisz(karta, "Test")
            assert blad.called == bool(cel) and not otworz.called
    with mock.patch("tkinter.messagebox.showinfo") as info:
        zapisz(ttk.Frame(root), "Pusta")
        assert info.called
    root.destroy()
    print("raport: OK")
