# Analizator dziennika zdarzeń

> Zakładka **Dziennik zdarzeń** w [Centrum Administratora](../README.md).

Program dla administratora IT. Czyta dzienniki zdarzeń **jednego komputera
z Windows** z ostatnich N dni (domyślnie 7) i pokazuje po polsku, **co się
stało i co sprawdzić**, z oceną **KRYTYCZNE / WAŻNE / INFO**. Powtórzenia są
łączone w jeden wiersz (źródło + ID, liczba, pierwsze i ostatnie wystąpienie).

Program **tylko czyta** dzienniki. Niczego w nich nie zmienia, nie czyści
i nie wysyła poza komputer.

*(na zrzucie dane fikcyjne)*

## Co wykrywa

| Obszar | Zdarzenia |
|--------|-----------|
| Logowania (dziennik Zabezpieczeń) | 4625 i 4771 (Kerberos na kontrolerze domeny) nieudane logowanie (konto, adres IP lub stacja, typ logowania, powód po polsku), **serie prób** (zgadywanie hasła), 4740 blokada konta |
| Konta i grupy | 4720/4726 utworzenie i usunięcie konta, 4723/4724 zmiana i reset hasła, 4728/4732/4756 dodanie do grupy (grupy administratorów: KRYTYCZNE) |
| Ślady włamania | 1102/104 wyczyszczenie dziennika, 7045/4697 nowa usługa, 4698 nowe zadanie harmonogramu |
| Dyski i system | disk 7/11/15/51/153, NTFS 55/98/137, stornvme/storahci, volmgr, Kernel-Power 41, EventLog 6008, BugCheck 1001, WHEA, 2013 (mało miejsca) |
| Programy i usługi | Application Error 1000, zawieszenie 1002, .NET Runtime, usługi 7000/7001/7023/7031/7034 |
| Aktualizacje i sterowniki | Windows Update 20/25, sterowniki 219/7026 |
| Pozostałe | każde inne zdarzenie o poziomie krytycznym (KRYTYCZNE), błędu (WAŻNE) lub ostrzeżenia (INFO) |

Częsty, niegroźny „szum” DCOM (10010, 10016) ma ocenę INFO.

## Ustawienia w oknie

- **Ostatnie dni** – zakres analizy.
- **Seria: prób / w minut** – seria to co najmniej tyle nieudanych logowań
  w takim czasie na to samo konto albo z tego samego adresu (domyślnie 5 w 10 minut). Gdy seria konta i seria adresu to te same próby, jest pokazana raz.
- **Szukaj frazy** – pokazuje tylko zdarzenia zawierające frazę (komunikat,
  źródło, ID, nazwa konta, adres). Przeszukiwane są wtedy także zdarzenia
  informacyjne z dzienników System i Aplikacja.
- **Ukryj INFO** (domyślnie włączone) – w oknie i raporcie HTML zostają KRYTYCZNE i WAŻNE.
- **Także raport HTML** – obok XLSX powstaje strona do wydruku.

**Kliknięcie wiersza** pokazuje pod tabelą szczegóły i to, co sprawdzić (tekst można skopiować).
**Enter** uruchamia analizę.

## Raport

`OUTPUT\Dziennik zdarzen\zdarzenia_<KOMPUTER>_<data_godzina>.xlsx`, z kolorami ocen:

| Arkusz | Zawartość |
|--------|-----------|
| Podsumowanie | liczby, serie prób, nieodczytane dzienniki, informacja o niepełnym wyniku |
| Krytyczne | grupy KRYTYCZNE i WAŻNE z zaleceniami |
| Logowania | serie prób oraz nieudane logowania wg konta, źródła, typu i powodu |
| Dyski i system | wszystko o dyskach, restartach i sprzęcie |
| Wszystkie zgrupowane | wszystkie odczytane zdarzenia, także INFO |

Bez okna (np. zadanie harmonogramu, jako administrator albo SYSTEM):

```bat
pyw -3 centrum.py zdarzenia --bez-okna \\serwer\IT\zdarzenia
```

## Uprawnienia

Dzienniki **System** i **Aplikacja** czyta zwykły użytkownik. Dziennik
**Zabezpieczeń** wymaga administratora (albo grupy „Czytelnicy dzienników
zdarzeń”). Bez tego program działa dalej i informuje, że logowania i zmiany
kont nie zostały sprawdzone.

## Ograniczenia

- Sprawdza **komputer, na którym jest uruchomiony**. Logowania domenowe
  i zmiany w AD zapisują się na **kontrolerze domeny** – tam trzeba uruchomić program.
- To, czy zdarzenia 4625/4728/4698 w ogóle są zapisywane, zależy od zasad
  inspekcji. Pusty wynik nie dowodzi, że nic się nie działo.
- Na jedno zapytanie czytane jest najwyżej 3000 najnowszych zdarzeń, a cały
  odczyt trwa do 3 minut. Gdy limit zostanie osiągnięty, raport to zaznacza.
- Komunikaty zdarzeń są w języku systemu Windows.
- Folder `INPUT` nie jest na razie używany (program czyta dzienniki, nie pliki).

## Czy antywirus to zablokuje?

Zwykle nie. Program uruchamia PowerShell z `Get-WinEvent` (tylko odczyt).
Skrypt jest przekazywany jako `-EncodedCommand`, co niektóre systemy EDR
oznaczają jako podejrzane. Kod jest jawny w `moduly/zdarzenia.py` (`SKRYPT_PS`).

## Prywatność

Raport zawiera nazwy kont, adresy IP i treść zdarzeń – to dokument
wewnętrzny. Folder `OUTPUT` nie trafia do repozytorium. Program nie wysyła
danych poza komputer.
