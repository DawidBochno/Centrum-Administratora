# Inwentaryzacja komputera

> Zakładka **Inwentaryzacja** w [Centrum Administratora](../README.md).

Program dla administratora IT. W kilkanaście sekund spisuje **jeden komputer
z Windows**: sprzęt z numerami seryjnymi, dyski i ich stan, Windows i jego
aktywację, sieć, drukarki oraz zainstalowane programy. Tworzy:

- **kartę komputera** (Excel, osobny arkusz na każdą kategorię) do ewidencji
  sprzętu lub protokołu przekazania stanowiska,
- **zbiorcze zestawienie Excela**: arkusz *Komputery*, w którym każdy komputer
  to jeden wiersz, i arkusz *Programy* z programami wszystkich komputerów.
  Po obejściu biura z pendrive'em masz w nim cały park komputerowy, a filtrem
  w Excelu sprawdzisz, na ilu komputerach jest dany program (licencje).

Program **tylko odczytuje** dane. Niczego nie zmienia i nie instaluje.
Działa **bez uprawnień administratora**.

*(na zrzucie dane fikcyjne)*

## Co spisuje

| Arkusz | Zawartość |
|--------|-----------|
| **Komputer** | nazwa, domena, zalogowany użytkownik, typ (stacjonarny / laptop / all-in-one / serwer), producent, model, **numer seryjny**, płyta główna, BIOS, procesor, **pamięć RAM** (kości, typ DDR, zajęte gniazda), karta graficzna, dyski, monitory, Windows (wersja, kompilacja, data instalacji), **aktywacja Windows** (stan, kanał licencji OEM/Retail/Volume, ostatnie 5 znaków klucza), **ostatnia aktualizacja**, ostatnie uruchomienie, adres IP i MAC, liczba drukarek i programów, **uwagi** |
| **Programy** | nazwa, wersja, wydawca, data instalacji |
| **Dyski** | model, SSD/HDD, magistrala (NVMe/SATA/USB), rozmiar, numer seryjny, **stan SMART**; jako administrator także temperatura, zużycie SSD w % i godziny pracy |
| **Woluminy** | litera, etykieta, system plików, rozmiar, wolne miejsce |
| **Sieć** | karta, MAC, adresy IP, brama, DNS, DHCP |
| **Drukarki** | nazwa, sterownik, port (np. adres IP drukarki), domyślna, sieciowa |
| **Monitory** | producent, model, **numer seryjny**, rok produkcji |

**Uwagi** (na czerwono w zestawieniu) pojawiają się, gdy: Windows nie jest
aktywowany, dysk ma stan SMART inny niż dobry, na woluminie jest mniej niż
10% wolnego miejsca albo ostatnia aktualizacja Windows była ponad 35 dni temu.
Pełną kontrolę bezpieczeństwa robi program
[Kontrola stanowiska](https://github.com/DawidBochno/Kontrola-stanowiska).

## Karta i zestawienie

- **`OUTPUT\Inwentaryzacja\inwentaryzacja_<KOMPUTER>_<data>.xlsx`** otwiera przycisk **Otworz karte**.
- **`OUTPUT\Inwentaryzacja\zestawienie.xlsx`** otwiera przycisk **Otworz zestawienie**.
  Ponowna inwentaryzacja tego samego komputera **zastępuje** jego wiersz
  i jego programy.

### Inwentaryzacja wielu komputerów

**Z pendrive'a:** skopiuj folder programu na pendrive (Python musi być na
każdym komputerze), uruchom na każdym stanowisku i kliknij **Inwentaryzuj**.
Wszystkie wyniki trafią do jednego `zestawienie.xlsx` na pendrivie.

**Bez okna** (np. zadanie harmonogramu albo skrypt logowania):

```bat
pyw -3 centrum.py inwentaryzacja --bez-okna \\serwer\IT\inwentaryzacja
```

Jeśli w tej samej chwili zestawienie zapisuje inny komputer albo plik jest
otwarty w Excelu, wiersz nie zostanie dopisany. Karta komputera zapisze się
mimo to, a w logu będzie komunikat.

## Uprawnienia administratora

Nie są potrzebne. Przycisk **Uruchom jako administrator** uruchamia program
ponownie z uprawnieniami. Wtedy w arkuszu *Dyski* są dodatkowo temperatura,
zużycie SSD i godziny pracy (liczniki SMART, `Get-StorageReliabilityCounter`).
Zalogowany użytkownik i programy instalowane „tylko dla mnie” dotyczą konta,
które uruchomiło program.

## Czy program zostanie zablokowany przez antywirusa?

Zwykle nie. Uruchamia PowerShell z poleceniami **tylko do odczytu**
(`Get-CimInstance`, `Get-PhysicalDisk`, rejestr). Skrypt jest przekazywany
jako `-EncodedCommand`, co niektóre systemy EDR oznaczają jako podejrzane.
Jeśli taki alert się pojawi, kod skryptu jest jawny w `moduly/inwentaryzacja.py`
(`SKRYPT_PS`) i można go pokazać zespołowi bezpieczeństwa.

## Prywatność

Karta zawiera nazwę komputera, nazwę konta i adresy sieciowe. Traktuj ją jak
dokument wewnętrzny. Folder `OUTPUT` nie trafia do repozytorium. Program nie
wysyła danych poza Twój komputer. Pełny klucz produktu Windows **nie jest**
odczytywany, tylko jego ostatnie 5 znaków.

## Ograniczenia

- Spisuje **komputer, na którym jest uruchomiony**. Zdalna inwentaryzacja
  wielu komputerów z jednego miejsca jest na liście pomysłów.
- Programy pochodzą z listy „Aplikacje i funkcje” (rejestr). Aplikacje ze
  Sklepu Microsoft (MSIX) i programy przenośne nie są widoczne.
- Komputery składane często mają w BIOS-ie numer seryjny „Default string”
  albo „To be filled by O.E.M.” — program pokazuje to, co zapisał producent.
- Monitory: numer seryjny pochodzi z EDID monitora. Przez stację dokującą
  lub przejściówkę bywa pusty.
- Stan SMART to ocena systemu Windows (dobry / ostrzeżenie / zły), a nie
  pełna analiza atrybutów jak w CrystalDiskInfo.
