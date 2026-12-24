# Wdrożenie w instytucji – tryb produkcyjny i uprawnienia

## Tryb produkcyjny

Przy każdym uruchomieniu program pyta o tryb:

![Wybór trybu przy starcie](tryb.png)

| Tryb | Co robi |
|---|---|
| **Produkcyjny (bezpieczny)** – domyślny | nie łączy się z GitHubem, niczego nie pobiera; w tytule okna jest „tryb produkcyjny” |
| **Standardowy (z aktualizacjami)** | sprawdza, czy jest nowa wersja, i pyta przed pobraniem |

Żeby użytkownik **nie mógł** włączyć aktualizacji, połóż obok `centrum.py` pusty plik **`NIE_AKTUALIZUJ`**
(przycisk trybu standardowego jest wtedy wyłączony). Folder programu powinien być dla operatorów tylko
do odczytu, poza `OUTPUT\`.

Tryb dotyczy tylko aktualizacji programu. W obu trybach zakładki łączą się z domeną, a **Certyfikaty SSL**
z adresami, które wpiszesz. `install.bat` pobiera biblioteki z internetu (PyPI) – uruchom go raz, przy instalacji.

Nową wersję wgrywaj ręcznie, po przejrzeniu zmian na GitHubie i próbie na komputerze testowym.

## Uprawnienia

Załóż **osobne konto do audytu** i nie uruchamiaj programu z konta Domain Admin.

| Zakładka | Potrzebne uprawnienia |
|---|---|
| Audyt AD, Użytkownicy | zwykłe konto domenowe (odczyt katalogu) |
| Zasady grupy | zwykłe konto domenowe (odczyt katalogu i SYSVOL) |
| Kondycja AD | zwykłe konto domenowe; odczyt stanu replikacji może wymagać dodatkowego prawa |
| Logowania adminów, Weryfikacja logowań | grupa **Czytelnicy dzienników zdarzeń** (Event Log Readers) w domenie; na kontrolerach reguła zapory **Zdalne zarządzanie dziennikiem zdarzeń** |
| Dziennik zdarzeń | dziennik Zabezpieczeń: administrator tego komputera albo Czytelnicy dzienników zdarzeń |
| Kontrola stanowiska, Inwentaryzacja | zwykły użytkownik; administrator tylko dla dodatkowych pól (BitLocker, temperatura i zużycie dysków) |
| Certyfikaty SSL | brak |

> Tabela opisuje uprawnienia przewidywane. **Nie została sprawdzona kontem o ograniczonych prawach w dużej
> domenie** – potwierdź ją w pilotażu. Gdy kontrola nie ma dostępu, nadaj tylko brakujące prawo.

## Przed uruchomieniem na produkcji

1. Przegląd kodu przez dział bezpieczeństwa. Moduły AD tylko czytają.
2. Uprzedzenie o skanie – antywirus lub EDR może oflagować PowerShell z parametrem `-EncodedCommand`.
3. Pilotaż poza godzinami szczytu; najpierw **Audyt AD** na jednej jednostce organizacyjnej.
   Porównaj wyniki z konsolą AD.
4. Raporty z `OUTPUT\` zawierają dane osobowe i słabe punkty domeny. Trzymaj je w miejscu z ograniczonym
   dostępem i usuwaj, gdy nie są już potrzebne.
5. Sprawdzanie logowań konkretnych osób to monitoring pracowników – uzgodnij je z inspektorem ochrony danych.

Hasło wpisane w oknie nie jest zapisywane na dysku. Na czas odczytu trafia do procesu PowerShell
przez zmienną środowiskową.
