# Centrum Administratora

Jedno okno na codzienne zadania administratora Windows i Active Directory.
Wszystkie moduły **tylko czytają** – niczego nie zmieniają w domenie ani na komputerze.

![Okno programu – zakładka Kondycja AD](docs/okno.png)

*Zakładka Kondycja AD, dane przykładowe (fikcyjne).*

## Moduły

| Zakładka | Do czego służy | Opis |
|---|---|---|
| **Audyt AD** | przegląd domeny: nieaktywne i zablokowane konta, wygasające hasła, uprzywilejowani, ryzyka, komputery | [audyt-ad.md](docs/audyt-ad.md), [instrukcja](docs/INSTRUKCJA-audyt-AD.md) |
| **Kondycja AD** | każdy kontroler domeny (DNS, porty, LDAP, zegar, SYSVOL/NETLOGON) i replikacja | [niżej](#kondycja-ad) |
| **Użytkownicy** | karta konta (stan, blokada, ważność hasła, grupy) i członkowie grupy | [niżej](#użytkownicy) |
| **Logowania adminów** | kto z administratorów logował się, skąd i na którym kontrolerze | [niżej](#logowania-adminów) |
| **Weryfikacja logowań** | czy wybrana osoba logowała się w danym dniu lub zakresie dat | [niżej](#weryfikacja-logowań) |
| **Zasady grupy** | linki GPO, zasady niepodlinkowane i puste, zgodność AD i SYSVOL | [niżej](#zasady-grupy) |
| **Dziennik zdarzeń** | nieudane logowania, blokady, błędy dysków, restarty | [dziennik-zdarzen.md](docs/dziennik-zdarzen.md) |
| **Kontrola stanowiska** | zabezpieczenia komputera: antywirus, zapora, aktualizacje, BitLocker… | [kontrola-stanowiska.md](docs/kontrola-stanowiska.md) |
| **Inwentaryzacja** | sprzęt, system i programy, zestawienie wielu komputerów | [inwentaryzacja.md](docs/inwentaryzacja.md) |
| **Certyfikaty SSL** | daty ważności certyfikatów serwerów | [certyfikaty-ssl.md](docs/certyfikaty-ssl.md) |

## Plik EXE (bez Pythona na komputerze docelowym)

Dwuklik w `zbuduj_exe.bat` tworzy `OUTPUT\Centrum-Administratora-exe.zip`: jeden plik
`CentrumAdministratora.exe` (ok. 15 MB), `NIE_AKTUALIZUJ` i instrukcję dla instytucji.
Python 3.11+ i PyInstaller są potrzebne tylko na komputerze, na którym budujesz.

Plik nie jest podpisany, więc antywirus może go blokować. Nie aktualizuje się sam – po zmianach
zbuduj go ponownie.

## Sprawdź wszystko

![Przykładowy raport – Sprawdź wszystko](docs/raport-wszystko.png)

*Fragment przykładowego raportu (dane fikcyjne).*

Przycisk nad zakładkami uruchamia po kolei: Audyt AD, Kondycję AD, Logowania adminów, Zasady grupy,
Dziennik zdarzeń i Kontrolę stanowiska, a potem zapisuje jeden raport HTML w `OUTPUT\Wszystko` i otwiera go.
Na początku raportu jest lista kontroli ze statusem **OK**, **BŁĄD** albo **POMINIĘTE**.

Bez domeny wykonują się tylko dwie kontrole tego komputera. Po pierwszym błędzie w kontroli AD pozostałe
kontrole AD są pomijane, żeby błędne hasło nie zablokowało konta.

## Kopiowanie z tabel

Zaznacz wiersze (klik, z **Shift** lub **Ctrl** kilka) i naciśnij **Ctrl+C** – wkleją się do Excela albo do zgłoszenia.
W tabelach z pojedynczym wyborem (Użytkownicy, Dziennik zdarzeń) kopiuje się jeden wiersz.
Tekst zaczynający się jak formuła (np. `=…`, `+48 …`) dostaje na początku widoczny apostrof, żeby Excel go nie obliczył.
Excel przy wklejaniu gubi zera na początku liczb (`007` → `7`); aby je zachować, ustaw kolumny jako „Tekst” przed wklejeniem.

## Instalacja

1. Zainstaluj [Pythona](https://www.python.org/downloads/windows/) 3.11 lub nowszego
   (zaznacz **„Add python.exe to PATH”**).
2. Pobierz repozytorium (**Code → Download ZIP**) i rozpakuj np. do `C:\Programy\`.
3. Uruchom raz **`install.bat`**. Na końcu musi pojawić się „WSZYSTKIE TESTY OK”.
4. Program uruchamia się plikiem **`uruchom.bat`**.

Domena jest wykrywana sama (z konta użytkownika albo komputera). Domenę, login i hasło wpisuje się
raz – są wspólne dla zakładek AD. Na komputerze spoza domeny trzeba je podać ręcznie.

Po najechaniu myszą na przycisk pojawia się opis, co on robi.

Przy każdym uruchomieniu program pyta o tryb: **Produkcyjny (bezpieczny)** bez aktualizacji albo
**Standardowy (z aktualizacjami)**. Wdrożenie w instytucji i potrzebne uprawnienia: [INSTYTUCJA.md](docs/INSTYTUCJA.md).

Raporty trafiają do `OUTPUT\`, każdy moduł do własnego podfolderu.

W każdej zakładce przycisk **Zapisz raport HTML…** zapisuje we wskazanym miejscu to, co widać w tabelach
(z kolorami ostrzeżeń i licznikami), i otwiera plik w przeglądarce. Z niej można wydrukować albo zapisać PDF.

## Kondycja AD

**Sprawdź** przy pustych polach bada bieżącą domenę kontem zalogowanego użytkownika. Dla każdego
kontrolera: nazwa w DNS, porty 53/88/135/389/445, odczyt LDAP, różnica zegara (próg 5 min),
udziały SYSVOL i NETLOGON oraz replikacja przychodząca (błąd lub brak sukcesu od 24 h = UWAGA).
Sprawdzana jest też **wersja systemu** kontrolera: UWAGA, gdy wsparcie Microsoft się skończyło albo skończy
się w ciągu roku (płatne aktualizacje ESU nie są uwzględniane).
Nie wymaga RSAT, niczego nie naprawia i nie wymusza replikacji. Wynik trafia do `OUTPUT\Kondycja AD\`.
Udziały są sprawdzane kontem Windows, także gdy podano inny login.

## Użytkownicy

1. Wpisz domenę (na komputerze w domenie jest już wpisana). Login i hasło zostaw puste,
   żeby czytać jako zalogowany użytkownik Windows.
2. Wpisz co najmniej 2 znaki loginu albo nazwiska i **Szukaj konta** (lub Enter).
   Po wybraniu osoby widać: czy konto jest włączone i **teraz** zablokowane, do kiedy
   ważne jest hasło (z uwzględnieniem PSO), ostatnie logowanie i **wszystkie grupy** –
   bezpośrednie, podstawową i te przez zagnieżdżenia.
3. **Szukaj grupy** pokazuje, kto do niej należy (także przez inne grupy).
4. **Zapisz XLSX** zapisuje to, co widać, do `OUTPUT\Uzytkownicy\`.

Data ostatniego logowania (`lastLogonTimestamp`) może być spóźniona do 14 dni.

## Logowania adminów

Czyta dzienniki Security **wszystkich kontrolerów domeny** dla członków grup uprzywilejowanych
(`adminCount=1`, także przez zagnieżdżenia i grupę podstawową):

- 4624 – udane logowania przy konsoli, sieciowe i przez pulpit zdalny (kto, skąd, kiedy, na którym DC),
- 4625 – nieudane logowania, 4768 / 4771 – bilety i odmowy Kerberos.

Wybiera się liczbę dni i limit zdarzeń na jedno zapytanie. Zakładka **Kontrolery** mówi, czego w
wynikach może brakować: kontroler bez odczytu (**BŁĄD**), dziennik sięgający krócej niż wybrany okres,
wyłączona inspekcja, osiągnięty limit. Pusta lista przy takim ostrzeżeniu **nie oznacza braku logowań**.

Wymagania: konto z prawem czytania dziennika Security na kontrolerach (Domain Admins lub Event Log
Readers), a z innego komputera także reguła zapory „Zdalne zarządzanie dziennikiem zdarzeń” na DC.

## Weryfikacja logowań

![Weryfikacja logowań](docs/weryfikacja.png)

Wpisz **login** (albo nazwisko) oraz datę `DD.MM.RRRR` w polu **Od**; puste **Do** oznacza jeden dzień,
a podany dzień końcowy liczy się w całości. Godziny są w czasie komputera, na którym działa program.
Przy nazwisku pasującym do kilku kont program wypisze ich loginy.

Pierwsza tabela odpowiada wprost, dla całego okresu i dla każdego dnia:

- **TAK – logował się** – z godziną pierwszego i ostatniego zdarzenia, adresem i kontrolerem,
- **NIE ZNALEZIONO** – wszystkie kontrolery odczytane w całości i nic w nich nie ma,
- **NIE DA SIĘ STWIERDZIĆ** – dziennik nie sięga tak daleko, kontroler niedostępny, brak uprawnień,
  wyłączona inspekcja albo osiągnięty limit. To **nie** znaczy, że nie było logowania.

Źródłem są dzienniki Security kontrolerów: 4624, 4768, 4776 (NTLM) i nieudane 4625 / 4771. Logowanie
bez kontaktu z kontrolerem (z pamięci podręcznej, poza siecią firmową) oraz praca w sesji otwartej
wcześniej nie zostawiają tam śladu logowania. Data ostatniego logowania z AD nie jest używana.

## Zasady grupy

Lista zasad z linkami na domenie, jednostkach organizacyjnych i lokacjach (włączone, wyłączone,
wymuszone, kolejność, blokada dziedziczenia). **UWAGA** dostają zasady niepodlinkowane, puste,
z wyłączonymi częściami, w których coś było zmieniane, oraz z inną wersją w AD i w SYSVOL
(lub bez plików w SYSVOL). Czyta LDAP i SYSVOL tego samego kontrolera, bez RSAT, niczego nie zmienia.
Zwykłe konto nie zobaczy zasad, do których nie ma prawa odczytu.
Politykę haseł i PSO pokazuje zakładka Audyt AD.

## Z wiersza poleceń

```powershell
pyw -3 centrum.py zdarzenia --bez-okna \\serwer\IT\zdarzenia
```

Tak samo `logowania`, `gpo`, `kondycja`, `stanowisko` i `inwentaryzacja` (np. w harmonogramie zadań). Certyfikaty:
`python centrum.py certyfikaty lista.txt --prog 14`.

## Prywatność i aktualizacje

Raporty zawierają nazwy kont i komputerów – to dokumenty wewnętrzne; `OUTPUT`, `INPUT`
i `wykluczenia.txt` nie trafiają do repozytorium. Hasła nie są nigdzie zapisywane.
Program po starcie sprawdza, czy na GitHubie jest nowsza wersja, i pyta przed pobraniem
(wyłączenie: pusty plik `NIE_AKTUALIZUJ`).

## Testy

```powershell
python centrum.py --selftest --gui
```

Program zastępuje osobne: Audyt AD, Analizator dziennika zdarzeń, Kontrolę stanowiska,
Inwentaryzację komputera i Monitor certyfikatów SSL.
