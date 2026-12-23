#!/usr/bin/env python3
"""Analizator dziennika zdarzen Windows - co sie stalo w ostatnich N dniach:
nieudane logowania i serie prob, blokady kont, zmiany kont i grup, wyczyszczenie
dziennika, nowe uslugi i zadania, bledy dyskow i systemu, awarie programow.
Tylko odczyt - niczego nie zmienia w systemie ani w dziennikach.

Wynik: raport XLSX (opcjonalnie tez HTML) w folderze OUTPUT.

Uruchomienie: python analizator_zdarzen.py                       (GUI)
              python analizator_zdarzen.py --bez-okna [folder]   (bez okna)
              python analizator_zdarzen.py --selftest            (test)
"""
import base64
import datetime
import html
import json
import os
import re
import subprocess
import sys
import tempfile
import threading

if getattr(sys, "frozen", False):
    APP_DIR = os.path.dirname(sys.executable)
else:
    APP_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))  # folder programu

DNI = 7
PROG_PROB = 5  # tyle nieudanych logowan ...
PROG_MINUT = 10  # ... w tylu minutach = seria (zgadywanie hasla)
LIMIT = 3000  # zdarzen na jedno zapytanie
LIMIT_FRAZY = 20000  # przy szukaniu frazy przegladane sa tez zdarzenia informacyjne
LIMIT_SEKUND = 180
RANGA = {"KRYTYCZNE": 0, "WAŻNE": 1, "INFO": 2}
KOLORY = {"KRYTYCZNE": "FFC7CE", "WAŻNE": "FFEB9C", "INFO": "EEF1F6"}
K, W, I = "KRYTYCZNE", "WAŻNE", "INFO"

KONTA, SYSTEM, APKI, AKT, INNE = ("Logowania i konta", "Dyski i system", "Programy i usługi",
                                  "Aktualizacje i sterowniki", "Inne")

SEC = r"microsoft-windows-security-auditing"
SCM = r"service control manager"

# (dostawca (regex, caly), ID albo None = dowolne, ocena, kategoria, co sie stalo, co sprawdzic)
REGULY = [
    (SEC, {4625, 4771}, W, KONTA, "Nieudane logowanie",
     "Czy to pomyłka użytkownika? Sprawdź konto, adres źródłowy i powód; powtarzające się próby blokuj."),
    (SEC, {4720}, W, KONTA, "Utworzono konto",
     "Potwierdź, że nowe konto było zamówione; nieznane konto wyłącz i sprawdź, kto je założył."),
    (SEC, {4726}, W, KONTA, "Usunięto konto",
     "Potwierdź, że usunięcie było zamówione i wykonała je uprawniona osoba."),
    (SEC, {4740}, W, KONTA, "Zablokowane konto",
     "Sprawdź komputer źródłowy: stare hasło w telefonie, mapowanym dysku lub zadaniu albo zgadywanie hasła."),
    (SEC, {4723}, W, KONTA, "Próba zmiany hasła",
     "Potwierdź z użytkownikiem, że sam zmieniał hasło."),
    (SEC, {4724}, W, KONTA, "Reset hasła przez inną osobę",
     "Potwierdź, że reset był zamówiony i wykonała go uprawniona osoba."),
    (SEC, {4728, 4732, 4756}, W, KONTA, "Dodanie do grupy zabezpieczeń",
     "Potwierdź, że to uprawniona zmiana (wniosek, akceptacja). Grupy administracyjne sprawdź od razu."),
    (SEC, {4697}, W, KONTA, "Zainstalowano usługę (Security)",
     "Sprawdź nazwę i ścieżkę usługi oraz kto ją zainstalował."),
    (SEC, {4698}, W, KONTA, "Utworzono zadanie harmonogramu",
     "Sprawdź w Harmonogramie zadań, co zadanie uruchamia i kto je utworzył."),
    (r"microsoft-windows-eventlog", {1102, 104}, K, KONTA, "Wyczyszczono dziennik zdarzeń",
     "Ustal, kto i dlaczego. Czyszczenie dziennika bywa zacieraniem śladów po włamaniu."),
    (SCM, {7045}, W, KONTA, "Zainstalowano nową usługę",
     "Czy to znany program lub sterownik? Usługa z folderu Temp/AppData jest podejrzana."),
    (r"disk", {7}, K, SYSTEM, "Uszkodzony blok na dysku",
     "Zrób kopię zapasową, sprawdź SMART i zaplanuj wymianę dysku."),
    (r"disk", {11}, K, SYSTEM, "Błąd kontrolera dysku",
     "Sprawdź kable, zasilanie, sterownik i SMART; zrób kopię zapasową."),
    (r"disk", {15}, W, SYSTEM, "Dysk nie był gotowy",
     "Sprawdź, czy to dysk wymienny; dla wewnętrznego sprawdź kable i SMART."),
    (r"disk", {51}, W, SYSTEM, "Błąd stronicowania na dysku",
     "Sprawdź SMART i połączenie dysku; zrób kopię zapasową."),
    (r"disk", {153}, W, SYSTEM, "Operacja dyskowa została ponowiona",
     "Pojedyncze są niegroźne; powtarzające się oznaczają problem z dyskiem, kablem lub sterownikiem."),
    (r"(microsoft-windows-)?ntfs", {55}, K, SYSTEM, "Uszkodzona struktura systemu plików NTFS",
     "Zrób kopię i uruchom chkdsk /f na wskazanym woluminie; sprawdź dysk."),
    (r"(microsoft-windows-)?ntfs", {137}, W, SYSTEM, "Błąd menedżera transakcji NTFS",
     "Sprawdź wolumin (chkdsk /scan) i stan dysku."),
    (r"(microsoft-windows-)?ntfs", {98}, "poziom", SYSTEM, "Stan woluminu NTFS",
     "Jeśli Windows prosi o sprawdzenie woluminu, uruchom chkdsk."),
    (r"stornvme|storahci", None, "poziom", SYSTEM, "Problem ze sterownikiem dysku (NVMe/SATA)",
     "Zaktualizuj sterownik i firmware dysku, sprawdź SMART."),
    (r"volmgr", None, "poziom", SYSTEM, "Błąd menedżera woluminów (np. zapis zrzutu pamięci)",
     "Sprawdź plik stronicowania, miejsce na dysku systemowym i stan dysku."),
    (r"microsoft-windows-kernel-power", {41}, K, SYSTEM, "Komputer wyłączył się bez zamknięcia systemu",
     "Zanik zasilania, zawieszenie albo przegrzanie: sprawdź zasilacz, UPS, temperatury, BugCheck."),
    (r"eventlog", {6008}, K, SYSTEM, "Poprzednie zamknięcie systemu było nieoczekiwane",
     "Zestaw z Kernel-Power 41 i BugCheck z tego samego czasu."),
    (r"bugcheck|microsoft-windows-wer-systemerrorreporting", {1001}, K, SYSTEM, "Niebieski ekran (BugCheck)",
     "Zapisz kod błędu, sprawdź sterowniki i pamięć RAM; zrzut: C:\\Windows\\Minidump."),
    (r"microsoft-windows-whea-logger", None, "poziom++", SYSTEM, "Błąd sprzętowy (WHEA)",
     "Sprawdź procesor, pamięć, płytę główną i temperatury; zaktualizuj BIOS."),
    (r"srv", {2013}, W, SYSTEM, "Mało miejsca na dysku",
     "Zwolnij miejsce na wskazanym dysku."),
    (r"application error", {1000}, W, APKI, "Awaria programu",
     "Zaktualizuj lub zainstaluj ponownie program wskazany w komunikacie."),
    (r"application hang", {1002}, W, APKI, "Program przestał odpowiadać",
     "Jeśli się powtarza, zaktualizuj program; sprawdź dysk i pamięć."),
    (r"\.net runtime", None, "poziom", APKI, "Błąd programu .NET",
     "Sprawdź, który program zgłosił wyjątek; zaktualizuj go i .NET."),
    (SCM, {7031, 7034}, W, APKI, "Usługa nieoczekiwanie zakończyła działanie",
     "Sprawdź dziennik tej usługi/programu; jeśli to ważna usługa, uruchom ją i obserwuj."),
    (SCM, {7000, 7001, 7023}, W, APKI, "Usługa nie uruchomiła się lub zakończyła z błędem",
     "Sprawdź w services.msc konto i ścieżkę usługi oraz usługi, od których zależy."),
    (SCM, {7026}, W, AKT, "Sterownik startowy nie załadował się",
     "Zaktualizuj albo usuń sterownik wskazany w komunikacie."),
    (r"microsoft-windows-kernel-pnp", {219}, W, AKT, "Sterownik urządzenia nie załadował się",
     "Sprawdź urządzenie w Menedżerze urządzeń i zaktualizuj sterownik."),
    (r"microsoft-windows-windowsupdateclient", {20, 25}, W, AKT, "Błąd Windows Update",
     "Uruchom Windows Update ponownie; sprawdź kod błędu, miejsce na dysku i serwer WSUS."),
    (r"microsoft-windows-distributedcom|dcom", {10010, 10016}, I, INNE, "DCOM: uprawnienia lub limit czasu (znany szum Windows)",
     "Zwykle nie wymaga działania."),
]

POWODY = {  # Status / SubStatus zdarzenia 4625
    0xC0000064: "nie ma takiego konta", 0xC000006A: "błędne hasło", 0xC000006D: "błędna nazwa lub hasło",
    0xC000006E: "ograniczenie konta", 0xC000006F: "logowanie poza dozwolonymi godzinami",
    0xC0000070: "niedozwolona stacja robocza", 0xC0000071: "hasło wygasło", 0xC0000072: "konto wyłączone",
    0xC0000193: "konto wygasło", 0xC0000224: "wymagana zmiana hasła", 0xC0000234: "konto zablokowane",
    0xC0000133: "rozjechany zegar (czas)", 0xC000015B: "brak prawa do tego typu logowania",
    0xC000005E: "brak dostępnego serwera logowania", 0xC0000022: "odmowa dostępu",
}
KERBEROS = {  # Status zdarzenia 4771 (na DC: bledne haslo domenowe przez Kerberos)
    0x6: "nie ma takiego konta", 0x12: "konto wyłączone, wygasłe lub zablokowane", 0x17: "hasło wygasło",
    0x18: "błędne hasło", 0x25: "rozjechany zegar (czas)",
}
TYPY = {"2": "interaktywne (konsola)", "3": "sieciowe", "4": "zadanie wsadowe", "5": "usługa",
        "7": "odblokowanie ekranu", "8": "sieciowe z hasłem jawnym", "9": "nowe poświadczenia",
        "10": "Pulpit zdalny (RDP)", "11": "z pamięci podręcznej"}
# S-1-5-32-544 = lokalni Administratorzy; -512/-518/-519 = administratorzy domeny/schematu/przedsiebiorstwa
ADMIN_SID = re.compile(r"^S-1-5-32-544$|^S-1-5-21-[\d-]+-(512|518|519)$")

# PowerShell 5.1. Zmienne $dni, $limit, $limitFrazy, $maxSek, $fraza64 dodaje zbierz().
SKRYPT_PS = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$fraza = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($fraza64))
$od = (Get-Date).AddDays(-$dni)
$sw = [Diagnostics.Stopwatch]::StartNew()
$lista = New-Object System.Collections.Generic.List[object]
$widziane = @{}
$bledy = @{}
$obciete = @{}
$zPolami = 104,1102,4625,4697,4698,4720,4723,4724,4726,4728,4732,4740,4756,4771,7045
function Pola($e) {
  $h = @{}
  try {
    $x = [xml]$e.ToXml()
    $n = $x.Event.EventData.Data
    if (-not $n) { $n = $x.Event.UserData.FirstChild.ChildNodes }
    foreach ($p in $n) {
      if ($p -is [string]) { continue }
      $k = if ($p.HasAttribute('Name')) { $p.GetAttribute('Name') } else { $p.LocalName }
      $h[$k] = $p.InnerText
    }
  } catch {}
  # grupy lokalne podaja czlonka tylko jako SID
  if ($h['MemberSid'] -and $h['MemberName'] -in $null,'','-') {
    try { $h['MemberName'] = (New-Object Security.Principal.SecurityIdentifier($h['MemberSid'])).Translate([Security.Principal.NTAccount]).Value } catch {}
  }
  $h
}
function Pobierz($dziennik, $filtr, $ile, $szukaj) {
  if ($sw.Elapsed.TotalSeconds -gt $maxSek) { $obciete["przekroczony limit czasu ($maxSek s)"] = 1; return }
  $filtr['LogName'] = $dziennik
  $filtr['StartTime'] = $od
  try { $ev = @(Get-WinEvent -FilterHashtable $filtr -MaxEvents $ile) }
  catch {
    if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $bledy[$dziennik] = $_.Exception.Message }
    return
  }
  if ($ev.Count -ge $ile) { $obciete["${dziennik}: tylko $ile najnowszych z jednego zapytania"] = 1 }
  foreach ($e in $ev) {
    if ($sw.Elapsed.TotalSeconds -gt $maxSek) { $obciete["przekroczony limit czasu ($maxSek s)"] = 1; break }
    $klucz = "$dziennik/$($e.RecordId)"
    if ($widziane[$klucz]) { continue }
    $m = ''
    if ($dziennik -ne 'Security') {
      try { $m = "$($e.Message)" } catch {}
      if (-not $m) { $m = @($e.Properties | ForEach-Object { "$($_.Value)" }) -join ' ' }
    }
    # trafienie frazy liczone na calym komunikacie, przed jego skroceniem
    $tr = [bool]($fraza -and "$m $($e.ProviderName) $($e.Id)".IndexOf($fraza, [StringComparison]::OrdinalIgnoreCase) -ge 0)
    if ($szukaj -and -not $tr) { continue }
    if ($m.Length -gt 500) { $m = $m.Substring(0, 500) }
    $pola = $null
    if ($zPolami -contains $e.Id) { $pola = Pola $e }
    $widziane[$klucz] = 1
    $lista.Add([ordered]@{ d = $dziennik; p = $e.ProviderName; id = $e.Id; lv = [int]$e.Level
      t = $e.TimeCreated.ToString('s'); m = $m; x = $pola; tr = $tr })
  }
}
foreach ($dz in 'System','Application') {
  Pobierz $dz @{ Level = 1,2 } $limit
  Pobierz $dz @{ Level = 3 } $limit
}
# dyski, restarty, czyszczenie dziennika, uslugi: osobno, zeby zalew innych bledow nie wypchnal ich z limitu
Pobierz 'System' @{ Id = 7,11,15,41,51,55,98,137,153,1001,2013,6008,104,7045 } $limit
# Security: bez uprawnien FilterHashtable potrafi udawac "brak zdarzen" - najpierw proba dostepu
$security = $true
try { $null = Get-WinEvent -LogName Security -MaxEvents 1 }
catch {
  if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { $bledy['Security'] = $_.Exception.Message; $security = $false }
}
if ($security) {
  Pobierz 'Security' @{ Id = 4740,1102,4697,4698,4720,4723,4724,4726,4728,4732,4756 } $limit
  Pobierz 'Security' @{ Id = 4625,4771 } $limit
}
if ($fraza) {
  foreach ($dz in 'System','Application') { Pobierz $dz @{} $limitFrazy $true }
}
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
[ordered]@{
  komputer = $env:COMPUTERNAME
  admin = ([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
  zdarzenia = $lista.ToArray()
  bledy = $bledy
  obciete = @($obciete.Keys)
} | ConvertTo-Json -Depth 5 -Compress
"""

# ---------------------------------------------------------- zbieranie ----


def zbierz(dni=DNI, fraza=""):
    """Uruchamia SKRYPT_PS i zwraca fakty (slownik)."""
    f64 = base64.b64encode(fraza.encode("utf-8")).decode()
    naglowek = "$dni=%d; $limit=%d; $limitFrazy=%d; $maxSek=%d; $fraza64='%s'\n" % (
        int(dni), LIMIT, LIMIT_FRAZY, LIMIT_SEKUND, f64)
    kod = base64.b64encode((naglowek + SKRYPT_PS).encode("utf-16-le")).decode()
    try:
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-EncodedCommand", kod],
            capture_output=True, timeout=LIMIT_SEKUND + 180, creationflags=0x08000000)  # CREATE_NO_WINDOW
    except subprocess.TimeoutExpired:
        raise RuntimeError("Odczyt dziennikow trwal za dlugo - zmniejsz liczbe dni i sprobuj ponownie.") from None
    wyjscie = r.stdout.decode("utf-8", "replace").lstrip("\ufeff").strip()
    ostatnia = wyjscie.splitlines()[-1] if wyjscie else ""
    if not ostatnia.startswith("{"):
        raise RuntimeError("PowerShell nie zwrocil danych: %s" % (
            r.stderr.decode("utf-8", "replace").strip()[:300] or wyjscie[:300]))
    return json.loads(ostatnia)

# ------------------------------------------------------------- ocena ----


def lista(v):
    """ConvertTo-Json zwraca obiekt zamiast listy przy 1 elemencie, null przy 0."""
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


def czytelny_powod(status, substatus):
    for s in (substatus, status):
        try:
            kod = int(str(s), 16)
        except ValueError:
            continue
        if kod:
            return POWODY.get(kod, "kod %s" % s)
    return "nieznany"


def logowanie(z):
    """4625/4771 -> (konto, adres, typ, powod). Puste konto = '', brak adresu = '-'."""
    x = z.get("x") or {}
    konto = x.get("TargetUserName") or ""
    adres = next((str(x[k]) for k in ("IpAddress", "WorkstationName") if x.get(k) not in (None, "", "-")), "-")
    if z.get("id") == 4771:
        try:
            kod = int(str(x.get("Status")), 16)
        except ValueError:
            kod = None
        typ, powod = "Kerberos", KERBEROS.get(kod, "kod %s" % x.get("Status"))
    else:
        typ = TYPY.get(x.get("LogonType"), "typ %s" % (x.get("LogonType") or "?"))
        powod = czytelny_powod(x.get("Status"), x.get("SubStatus"))
    return "" if konto == "-" else konto, adres.removeprefix("::ffff:"), typ, powod


def regula(z):
    """Zdarzenie -> (ocena, kategoria, co sie stalo, co sprawdzic)."""
    dostawca, nr, poziom = (z.get("p") or "").lower(), z.get("id"), z.get("lv") or 4
    # poziom Windows: 1 krytyczny, 2 blad, 3 ostrzezenie, 0/4 informacja
    wg_poziomu = K if poziom == 1 else W if poziom == 2 else I
    for rx, ids, ocena, kat, co, spr in REGULY:
        if (ids is None or nr in ids) and re.fullmatch(rx, dostawca):
            if ocena == "poziom":
                ocena = W if 1 <= poziom <= 3 else I
            elif ocena == "poziom++":
                ocena = K if 1 <= poziom <= 2 else W
            return ocena, kat, co, spr
    return (wg_poziomu, INNE, {K: "Błąd krytyczny", W: "Błąd", I: "Ostrzeżenie / informacja"}[wg_poziomu],
            "Przeczytaj komunikat; jeśli się powtarza, wyszukaj źródło i ID zdarzenia." if wg_poziomu != I else "")


def szczegoly(z):
    """Jedno zdanie o zdarzeniu: pola dla kont/uslug, inaczej poczatek komunikatu."""
    x, nr, p = z.get("x") or {}, z.get("id"), (z.get("p") or "").lower()
    g = lambda *n: next((str(x[k]) for k in n if x.get(k) not in (None, "", "-")), "?")
    if p == SEC:
        if nr in (4625, 4771):
            konto, adres, typ, powod = logowanie(z)
            return "konto %s z %s, %s, %s" % (konto or "?", adres if adres != "-" else "?", typ, powod)
        if nr == 4740:  # w 4740 TargetDomainName to komputer, z ktorego przyszly proby
            return "konto %s, źródło: %s" % (g("TargetUserName"), g("TargetDomainName"))
        if nr in (4720, 4723, 4724, 4726):
            return "konto %s, wykonał: %s" % (g("TargetUserName"), g("SubjectUserName"))
        if nr in (4728, 4732, 4756):
            return "%s dodano do grupy %s, wykonał: %s" % (
                g("MemberName", "MemberSid"), g("TargetUserName"), g("SubjectUserName"))
        if nr == 4698:
            return "zadanie %s, utworzył: %s" % (g("TaskName"), g("SubjectUserName"))
    if (p, nr) in ((SEC, 4697), (SCM, 7045)):
        return "usługa %s: %s" % (g("ServiceName"), g("ServiceFileName", "ImagePath"))
    if nr in (1102, 104) and p == "microsoft-windows-eventlog":
        return "dziennik %s wyczyścił: %s" % (x.get("Channel") or z.get("d"), g("SubjectUserName"))
    return " ".join((z.get("m") or "").split())[:300]


def serie(proby, prog, minuty):
    """Serie nieudanych logowan: >= prog prob w oknie 'minuty' na to samo konto
    albo z tego samego adresu. proby = [(czas, konto, adres)]."""
    okno = datetime.timedelta(minutes=minuty)
    grupy = {}
    for nr, (t, konto, adres) in enumerate(proby):
        if konto:
            grupy.setdefault(("konto", konto.lower()), []).append((t, konto, adres, nr))
        if adres not in ("", "-", "127.0.0.1", "::1"):
            grupy.setdefault(("adres", adres.lower()), []).append((t, konto, adres, nr))
    wynik, pokazane = [], set()
    # najpierw konta: seria adresu z dokladnie tymi samymi probami to to samo zdarzenie
    for (rodzaj, _), ev in sorted(grupy.items(), key=lambda g: g[0][0] != "konto"):
        ev.sort(key=lambda e: e[0])
        start, w_serii = 0, set()
        for koniec in range(len(ev)):
            while ev[koniec][0] - ev[start][0] > okno:
                start += 1
            if koniec - start + 1 >= prog:
                w_serii.update(range(start, koniec + 1))
        czesci = []
        for i in sorted(w_serii):
            if czesci and ev[i][0] - czesci[-1][-1][0] <= okno:
                czesci[-1].append(ev[i])
            else:
                czesci.append([ev[i]])
        for c in czesci:
            proby_serii = frozenset(e[3] for e in c)
            if proby_serii in pokazane:
                continue
            pokazane.add(proby_serii)
            wynik.append({"rodzaj": rodzaj, "kto": c[0][1] if rodzaj == "konto" else c[0][2],
                          "liczba": len(c), "od": c[0][0], "do": c[-1][0],
                          "konta": sorted({e[1] for e in c if e[1]}),
                          "adresy": sorted({e[2] for e in c if e[2] not in ("", "-")})})
    return sorted(wynik, key=lambda s: -s["liczba"])


def analizuj(f, prog=PROG_PROB, minuty=PROG_MINUT, fraza=""):
    """Fakty -> {grupy, logowania, serie, bledy, obciete}. Czysta funkcja."""
    fraza = fraza.strip().lower()
    grupy, logowania, proby = {}, {}, []
    for z in lista(f.get("zdarzenia")):
        x = z.get("x") or {}
        opis = szczegoly(z)
        if fraza and not z.get("tr") and fraza not in " ".join(
                [opis, z.get("m") or "", z.get("p") or "", str(z.get("id"))] + [str(v) for v in x.values()]).lower():
            continue
        ocena, kat, co, spr = regula(z)
        t = datetime.datetime.fromisoformat(z["t"])
        if (z.get("p") or "").lower() == SEC:
            if z.get("id") in (4625, 4771):
                konto, adres, typ, powod = logowanie(z)
                proby.append((t, konto, adres))
                klucz = (konto or "?", adres, typ, powod)
                n, od, do = logowania.get(klucz, (0, t, t))
                logowania[klucz] = (n + 1, min(od, t), max(do, t))
            elif z.get("id") in (4728, 4732, 4756) and ADMIN_SID.match(x.get("TargetSid") or ""):
                ocena, co = K, "Dodanie do grupy ADMINISTRATORÓW"
        # zrodlo + ID (+ ocena, zeby ostrzezenie nie schowalo sie w informacjach i odwrotnie)
        k = (z.get("d"), z.get("p"), z.get("id"), ocena, co)
        g = grupy.get(k)
        if g is None:
            g = grupy[k] = {"ocena": ocena, "kategoria": kat, "dziennik": z.get("d"), "zrodlo": z.get("p"),
                            "id": z.get("id"), "liczba": 0, "pierwsze": t, "ostatnie": t, "co": co,
                            "sprawdz": spr, "przyklad": opis}
        g["liczba"] += 1
        g["pierwsze"] = min(g["pierwsze"], t)
        if t >= g["ostatnie"]:
            g["ostatnie"], g["przyklad"] = t, opis  # przyklad = najnowsze zdarzenie
    s = serie(proby, prog, minuty)
    for x in s:
        grupy[("seria", x["rodzaj"], x["kto"], x["od"])] = {
            "ocena": K, "kategoria": KONTA, "dziennik": "Security", "zrodlo": "seria logowań", "id": 4625,
            "liczba": x["liczba"], "pierwsze": x["od"], "ostatnie": x["do"],
            "co": "Seria nieudanych logowań (%s %s)" % (x["rodzaj"], x["kto"]),
            "sprawdz": "Możliwe zgadywanie hasła: sprawdź adres źródłowy, zablokuj go, zmień hasło konta "
                       "i sprawdź, czy potem nie było udanego logowania.",
            "przyklad": "konta: %s; adresy: %s" % (", ".join(x["konta"])[:150], ", ".join(x["adresy"])[:100])}
    wiersze = sorted(grupy.values(), key=lambda g: (RANGA[g["ocena"]], -g["ostatnie"].timestamp()))
    log = sorted(([*k, *v] for k, v in logowania.items()), key=lambda w: -w[4])
    bledy = dict(f.get("bledy") or {})
    if "Security" in bledy and not f.get("admin"):
        bledy["Security"] = "brak dostępu – uruchom program jako administrator"
    return {"grupy": wiersze, "logowania": log, "serie": s, "bledy": bledy, "obciete": lista(f.get("obciete"))}


def widoczne(wynik, tylko_krytyczne):
    return [g for g in wynik["grupy"] if not tylko_krytyczne or g["ocena"] != I]


def krotkie(zrodlo):
    """Nazwa dostawcy do okna i HTML bez powtarzalnego przedrostka."""
    return re.sub(r"^Microsoft-Windows-", "", str(zrodlo))


def podsumowanie(wynik):
    ile = [sum(1 for g in wynik["grupy"] if g["ocena"] == o) for o in RANGA]
    return "Krytyczne: %d · Ważne: %d · Info: %d · Serie logowań: %d" % (*ile, len(wynik["serie"]))

# ------------------------------------------------------------- raporty ----


NAGLOWKI = ["Ocena", "Źródło", "ID", "Liczba", "Pierwsze", "Ostatnie", "Co się stało", "Co sprawdzić",
            "Przykład (najnowsze)", "Dziennik"]


def wiersz(g):
    return [g["ocena"], g["zrodlo"], g["id"], g["liczba"], g["pierwsze"], g["ostatnie"], g["co"],
            g["sprawdz"], g["przyklad"], g["dziennik"]]


def czysty(v):
    """Komorka XLSX: bez znakow sterujacych (openpyxl je odrzuca)."""
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\ud800-\udfff\ufffe\uffff]", " ", v) if isinstance(v, str) else v


def arkusz(wb, nazwa, naglowki, wiersze, szerokosci):
    from openpyxl.styles import Alignment, Font, PatternFill
    ws = wb.create_sheet(nazwa)
    ws.append(naglowki)
    for c in ws[1]:
        c.font = Font(bold=True)
    for nr, w in enumerate(wiersze, 2):
        kolor = KOLORY.get(w[0])
        for i, v in enumerate(w, 1):
            c = ws.cell(nr, i, czysty(v))
            if isinstance(v, str):
                c.data_type = "s"  # tekst z dziennika (np. nazwa konta "=...") to nigdy formula
            if isinstance(v, datetime.datetime):
                c.number_format = "yyyy-mm-dd hh:mm:ss"
            c.alignment = Alignment(vertical="top", wrap_text=True)
            if kolor:
                c.fill = PatternFill("solid", fgColor=kolor)
    for i, sz in enumerate(szerokosci, 1):
        ws.column_dimensions[ws.cell(1, i).column_letter].width = sz
    ws.freeze_panes = "A2"
    ws.auto_filter.ref = ws.dimensions


def zapisz_xlsx(wynik, info, sciezka):
    import openpyxl
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    gr = wynik["grupy"]
    pods = [["", "Komputer", info["komputer"]], ["", "Okres", "ostatnie %d dni" % info["dni"]],
            ["", "Data raportu", info["teraz"].replace(microsecond=0)]]
    if info["fraza"]:
        pods.append(["", "Szukana fraza", info["fraza"]])
    for o in RANGA:
        pods.append([o, "Grupy zdarzeń: " + o, sum(1 for g in gr if g["ocena"] == o)])
    pods.append(["", "Nieudane logowania (4625, 4771)", sum(w[4] for w in wynik["logowania"])])
    pods.append([K if wynik["serie"] else "", "Serie prób logowania", len(wynik["serie"])])
    pods += [[W, "Dziennik %s nieodczytany" % d, t] for d, t in wynik["bledy"].items()]
    pods += [[W, "Wynik niepełny", t] for t in wynik["obciete"]]
    arkusz(wb, "Podsumowanie", ["Ocena", "Pozycja", "Wartość"], pods, (12, 42, 60))
    szer = (12, 34, 7, 8, 19, 19, 40, 60, 70, 12)
    arkusz(wb, "Krytyczne", NAGLOWKI, [wiersz(g) for g in gr if g["ocena"] != I], szer)
    logi = [[K, "seria: " + x["kto"], ", ".join(x["adresy"]), "seria prób", "konta: " + ", ".join(x["konta"]),
             x["liczba"], x["od"], x["do"]] for x in wynik["serie"]]
    logi += [["", *w] for w in wynik["logowania"]]
    arkusz(wb, "Logowania", ["Ocena", "Konto", "Źródło", "Typ logowania", "Powód", "Liczba", "Pierwsze",
                             "Ostatnie"], logi, (12, 30, 24, 26, 36, 8, 19, 19))
    arkusz(wb, "Dyski i system", NAGLOWKI, [wiersz(g) for g in gr if g["kategoria"] == SYSTEM], szer)
    arkusz(wb, "Wszystkie zgrupowane", NAGLOWKI, [wiersz(g) for g in gr], szer)
    wb.save(sciezka)


HTML = """<!doctype html>
<html lang="pl"><head><meta charset="utf-8"><title>Dziennik zdarzeń %(komputer)s</title>
<style>
body{font:14px/1.45 Segoe UI,Arial,sans-serif;color:#1d1d1f;margin:24px;}
h1{font-size:22px;margin:0 0 4px}.meta{color:#555;margin-bottom:12px}
table{border-collapse:collapse;width:100%%}
th,td{border-bottom:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}
th{background:#f3f3f3;white-space:nowrap}
td:nth-child(1),td:nth-child(3),td:nth-child(4){white-space:nowrap}
.KRYTYCZNE{background:#ffc7ce}.WAŻNE{background:#ffeb9c}.INFO{background:#eef1f6}
@media print{body{margin:0}tr{break-inside:avoid}}
</style></head><body>
<h1>Analiza dziennika zdarzeń</h1>
<div class="meta">Komputer: <b>%(komputer)s</b> · ostatnie %(dni)d dni · %(data)s<br><b>%(suma)s</b><br>%(uwagi)s</div>
<table><tr><th>Ocena</th><th>Źródło / ID</th><th>Liczba</th><th>Ostatnie</th><th>Co się stało</th>
<th>Co sprawdzić</th></tr>
%(wiersze)s
</table></body></html>
"""


def zapisz_html(wynik, info, sciezka):
    e = lambda v: html.escape(str(v))
    tr = "\n".join(
        '<tr class="%s"><td>%s</td><td>%s %s</td><td>%d</td><td>%s</td><td><b>%s</b><br>%s</td><td>%s</td></tr>' % (
            g["ocena"], g["ocena"], e(krotkie(g["zrodlo"])), g["id"], g["liczba"], g["ostatnie"].strftime("%Y-%m-%d %H:%M"),
            e(g["co"]), e(g["przyklad"]), e(g["sprawdz"])) for g in widoczne(wynik, info["tylko_krytyczne"]))
    tr = tr or '<tr><td colspan="6">Brak zdarzeń do pokazania w tym okresie.</td></tr>'
    uwagi = ["Szukana fraza: %s" % info["fraza"]] if info["fraza"] else []
    uwagi += ["Dziennik %s nieodczytany: %s" % kv for kv in wynik["bledy"].items()]
    uwagi += ["Wynik niepełny: %s" % t for t in wynik["obciete"]]
    with open(sciezka, "w", encoding="utf-8", errors="replace") as fh:
        fh.write(HTML % dict(komputer=e(info["komputer"]), dni=info["dni"],
                             data=info["teraz"].strftime("%Y-%m-%d %H:%M"),
                             suma=e(podsumowanie(wynik)), uwagi="<br>".join(map(e, uwagi)), wiersze=tr))


def run(out_dir, log, dni=DNI, prog=PROG_PROB, minuty=PROG_MINUT, fraza="", tylko_krytyczne=True,
        z_html=False, zrodlo=None, teraz=None):
    """Odczyt, ocena, raport. Zwraca (wynik, plik_xlsx, plik_html albo None)."""
    try:
        os.makedirs(out_dir, exist_ok=True)
        with tempfile.TemporaryFile(dir=out_dir):
            pass
    except OSError as e:
        raise RuntimeError("Nie mozna zapisywac w folderze raportow '%s': %s" % (out_dir, e.strerror)) from None
    log("Czytanie dziennikow z ostatnich %d dni ..." % dni)
    f = (zrodlo or zbierz)(dni, fraza.strip())
    teraz = teraz or datetime.datetime.now()
    wynik = analizuj(f, prog, minuty, fraza)
    for d in wynik["bledy"]:
        log("Nie odczytano dziennika %s%s" % (d, "" if f.get("admin") else " (uruchom jako administrator)"))
    if wynik["obciete"]:
        log("UWAGA: wynik niepelny (limit zdarzen lub czasu) - zmniejsz liczbe dni.")
    ile = {o: sum(1 for g in wynik["grupy"] if g["ocena"] == o) for o in RANGA}
    log("Zdarzen: %d, grupy: %d krytyczne, %d wazne, %d info; serie logowan: %d" % (
        len(lista(f.get("zdarzenia"))), ile[K], ile[W], ile[I], len(wynik["serie"])))
    komputer = f.get("komputer") or "komputer"
    baza = os.path.join(out_dir, "zdarzenia_%s_%s" % (komputer, teraz.strftime("%Y-%m-%d_%H%M%S")))
    info = dict(komputer=komputer, dni=dni, teraz=teraz, fraza=fraza.strip(), tylko_krytyczne=tylko_krytyczne)
    zapisz_xlsx(wynik, info, baza + ".xlsx")
    log("Raport: " + baza + ".xlsx")
    if z_html:
        zapisz_html(wynik, info, baza + ".html")
        log("Raport: " + baza + ".html")
    return wynik, baza + ".xlsx", baza + ".html" if z_html else None

# ---------------------------------------------------------------- GUI ----


def gui(root):
    """Buduje okno modulu w zakladce `root` (moduly.Karta)."""
    import ctypes
    import tkinter as tk
    from tkinter import filedialog, scrolledtext, ttk

    root.title("Analizator dziennika zdarzeń")
    skala = root.winfo_fpixels("1i") / 96
    px = lambda n: int(n * skala)
    root.geometry("%dx%d" % (min(px(1150), root.winfo_screenwidth() - 40),
                             min(px(720), root.winfo_screenheight() - 80)))
    root.minsize(px(900), px(520))
    ttk.Style().configure("Treeview", rowheight=px(22))
    pad = dict(padx=6, pady=3)
    v_out = tk.StringVar(value=os.path.join(APP_DIR, "OUTPUT", "Dziennik zdarzen"))
    v_dni, v_prog, v_min = tk.StringVar(value=str(DNI)), tk.StringVar(value=str(PROG_PROB)), tk.StringVar(
        value=str(PROG_MINUT))
    v_fraza, v_kryt, v_html = tk.StringVar(), tk.BooleanVar(value=True), tk.BooleanVar(value=False)
    stan = {"wynik": None, "plik": None, "wiersze": {}, "trwa": False}

    f = ttk.Frame(root)
    f.pack(fill="x", **pad)
    ttk.Label(f, text="Folder raportów:").pack(side="left", **pad)
    ttk.Entry(f, textvariable=v_out).pack(side="left", fill="x", expand=True, **pad)

    def wybierz():
        d = filedialog.askdirectory(initialdir=v_out.get() or APP_DIR)
        if d:
            v_out.set(os.path.normpath(d))

    ttk.Button(f, text="Wybierz…", command=wybierz).pack(side="left", **pad)

    o = ttk.Frame(root)
    o.pack(fill="x", **pad)
    for napis, zmienna, szer in (("Ostatnie dni:", v_dni, 5), ("Seria: prób", v_prog, 4), ("w minut", v_min, 4),
                                 ("Szukaj frazy:", v_fraza, 28)):
        ttk.Label(o, text=napis).pack(side="left", **pad)
        ttk.Entry(o, textvariable=zmienna, width=szer).pack(side="left")
    ttk.Checkbutton(o, text="Ukryj INFO", variable=v_kryt, command=lambda: pokaz()).pack(side="left", padx=12)
    ttk.Checkbutton(o, text="Także raport HTML", variable=v_html).pack(side="left")

    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    ttk.Label(root, text="Uprawnienia: administrator" if admin else
              "Uprawnienia: zwykły użytkownik – dziennik Zabezpieczeń (logowania, konta) wymaga administratora",
              foreground="#555").pack(anchor="w", padx=12)

    h = ttk.Frame(root)
    h.pack(fill="x", **pad)
    btn = ttk.Button(h, text="Analizuj")
    btn.pack(side="left", padx=6)

    def otworz(sciezka):
        try:
            os.startfile(sciezka)
        except OSError as e:  # np. brak programu do XLSX, brak folderu
            log("Nie można otworzyć %s: %s" % (sciezka, e))

    b_plik = ttk.Button(h, text="Otwórz raport", state="disabled", command=lambda: otworz(stan["plik"]))
    b_plik.pack(side="left", padx=6)
    ttk.Button(h, text="Otwórz folder", command=lambda: otworz(v_out.get().strip('" '))).pack(side="left", padx=6)

    def jako_admin():
        skrypt = os.path.abspath(sys.argv[0])
        if ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, '"%s"' % skrypt, APP_DIR, 1) > 32:
            root.winfo_toplevel().destroy()

    if not admin:
        ttk.Button(h, text="Uruchom jako administrator", command=jako_admin).pack(side="left", padx=6)

    postep = ttk.Progressbar(h, mode="indeterminate", length=px(140))
    l_suma = ttk.Label(h, text="Kliknij Analizuj (albo Enter).")
    l_suma.pack(side="right", padx=12)

    # od dolu, zeby przy malym oknie kurczyla sie tabela, a nie szczegoly
    log_box = scrolledtext.ScrolledText(root, height=4)
    log_box.pack(side="bottom", fill="x", **pad)
    szczegol = scrolledtext.ScrolledText(root, height=6, wrap="word", font="TkDefaultFont", state="disabled")
    szczegol.tag_configure("tytul", font=("Segoe UI", 10, "bold"))
    szczegol.pack(side="bottom", fill="x", **pad)

    ramka = ttk.Frame(root)
    ramka.pack(fill="both", expand=True, **pad)
    kolumny = ("Ocena", "Źródło", "ID", "Liczba", "Ostatnie", "Co się stało", "Przykład")
    t = ttk.Treeview(ramka, columns=kolumny, show="headings", selectmode="browse")
    for k, szer in zip(kolumny, (90, 200, 50, 55, 125, 290, 320)):
        t.heading(k, text=k)
        t.column(k, width=px(szer), anchor="w", stretch=k in ("Co się stało", "Przykład"))
    for ocena, kolor in KOLORY.items():
        t.tag_configure(ocena, background="#" + kolor)
    sb = ttk.Scrollbar(ramka, orient="vertical", command=t.yview)
    t.configure(yscrollcommand=sb.set)
    sb.pack(side="right", fill="y")
    t.pack(side="left", fill="both", expand=True)

    def opisz(tytul, tresc):
        szczegol.config(state="normal")  # tylko do odczytu, ale tekst mozna skopiowac
        szczegol.delete("1.0", "end")
        szczegol.insert("end", tytul + "\n", "tytul")
        szczegol.insert("end", tresc)
        szczegol.config(state="disabled")

    def wybrano(_):
        g = stan["wiersze"].get(t.focus())
        if g:
            opisz(g["co"], "%s · ID %s · dziennik %s · liczba %d · od %s do %s\n%s%s" % (
                g["zrodlo"], g["id"], g["dziennik"], g["liczba"], g["pierwsze"], g["ostatnie"],
                czysty(g["przyklad"]), "\nCo sprawdzić: " + g["sprawdz"] if g["sprawdz"] else ""))

    t.bind("<<TreeviewSelect>>", wybrano)

    def log(msg):
        def put():
            log_box.insert("end", str(msg) + "\n")
            log_box.see("end")
        root.after(0, put)

    def pokaz():
        t.delete(*t.get_children())
        stan["wiersze"] = {}
        opisz("", "")
        if not stan["wynik"]:
            return
        for g in widoczne(stan["wynik"], v_kryt.get()):
            i = t.insert("", "end", tags=(g["ocena"],), values=(
                g["ocena"], czysty(krotkie(g["zrodlo"])), g["id"], g["liczba"],
                g["ostatnie"].strftime("%Y-%m-%d %H:%M"), g["co"], czysty(g["przyklad"])))
            stan["wiersze"][i] = g
        if stan["wiersze"]:
            pierwszy = t.get_children()[0]
            t.focus(pierwszy)
            t.selection_set(pierwszy)
        else:
            opisz("Nic do pokazania", "W tym okresie nie znaleziono zdarzeń pasujących do ustawień. "
                  "Zwiększ liczbę dni, usuń frazę albo odznacz „Ukryj INFO”.")

    def gotowe(wynik, plik):
        stan.update(wynik=wynik, plik=plik)
        pokaz()
        l_suma.config(text=podsumowanie(wynik) + ("  (wynik niepełny)" if wynik["bledy"] or wynik["obciete"] else ""))
        b_plik.config(state="normal")

    def koniec():
        stan["trwa"] = False
        postep.stop()
        postep.pack_forget()
        btn.config(state="normal")
        if not stan["wynik"]:
            l_suma.config(text="Brak wyników – zobacz komunikat na dole.")

    def start(_=None):
        if stan["trwa"]:
            return
        log_box.delete("1.0", "end")
        try:
            dni, prog, minuty = (int(v.get()) for v in (v_dni, v_prog, v_min))
            if min(dni, prog, minuty) < 1 or dni > 3650:
                raise ValueError
        except ValueError:
            log("Dni: od 1 do 3650; próby i minuty: liczby większe od zera.")
            return
        arg = dict(dni=dni, prog=prog, minuty=minuty, fraza=v_fraza.get(), tylko_krytyczne=v_kryt.get(),
                   z_html=v_html.get())
        out = v_out.get().strip('" ')
        btn.config(state="disabled")
        b_plik.config(state="disabled")
        stan.update(wynik=None, trwa=True)  # stare wyniki nie moga udawac nowych
        pokaz()
        l_suma.config(text="Czytanie dzienników – to może potrwać do 3 minut…")
        postep.pack(side="left", padx=6)
        postep.start(12)

        def work():
            try:
                wynik, xlsx, _ = run(out, log, **arg)
                root.after(0, lambda: gotowe(wynik, xlsx))
            except Exception as e:
                log("BLAD: %s" % e)
            finally:
                root.after(0, koniec)

        threading.Thread(target=work, daemon=True).start()

    btn.config(command=start)
    root.bind("<Return>", start)

# ------------------------------------------------------------- selftest ----


def selftest():
    import openpyxl

    teraz = datetime.datetime(2026, 12, 20, 12, 0)

    def zd(d, p, nr, lv=4, minut=0, m="", **x):
        return {"d": d, "p": p, "id": nr, "lv": lv, "m": m, "x": x or None,
                "t": (teraz - datetime.timedelta(minutes=minut)).isoformat()}

    sa = "Microsoft-Windows-Security-Auditing"
    zle = lambda minut, konto, ip: zd("Security", sa, 4625, 0, minut, TargetUserName=konto, IpAddress=ip,
                                      LogonType="10", Status="0xc000006d", SubStatus="0xc000006a")
    ev = [zle(100 - i, "jkowalska", "10.0.0.9") for i in range(6)]  # seria: konto i adres
    ev += [zle(1000, "anowak", "-"), zle(500, "anowak", "-")]  # pojedyncze - bez serii
    ev += [
        zd("Security", sa, 4728, 0, 5, TargetUserName="Domain Admins", TargetSid="S-1-5-21-1-2-3-512",
           MemberName="CN=test", SubjectUserName="admin"),
        zd("Security", sa, 4732, 0, 6, TargetUserName="Użytkownicy", TargetSid="S-1-5-32-545",
           MemberSid="S-1-5-21-1", SubjectUserName="admin"),
        zd("Security", "Microsoft-Windows-Eventlog", 1102, 4, 7, SubjectUserName="admin"),
        zd("Security", sa, 4720, 0, 8, TargetUserName="nowy", SubjectUserName="admin"),
        zd("System", "disk", 7, 2, 30, "Blok uszkodzony"),
        zd("System", "disk", 7, 2, 20, "Blok uszkodzony nowszy"),
        zd("System", "disk", 153, 3, 21, "IO ponowione"),
        zd("System", "Microsoft-Windows-Ntfs", 98, 4, 22, "Volume is healthy"),
        zd("System", "Microsoft-Windows-Kernel-Power", 41, 1, 23),
        zd("System", "Service Control Manager", 7045, 4, 24, ServiceName="X", ImagePath="C:\\x.exe"),
        zd("System", "Microsoft-Windows-DistributedCOM", 10016, 2, 25),
        zd("Application", "Application Error", 1000, 2, 26, "Faulting application =cmd\x07.exe"),
        zd("Application", "Cos", 5, 2, 27, "jakis blad"),
        zd("Application", "Cos", 6, 3, 28, "ostrzezenie"),
        zle(1, '=HYPERLINK("http://x")<b>', "-"),
    ]
    fakty = {"komputer": "UG-PC-001", "admin": True, "zdarzenia": ev, "bledy": {}, "obciete": []}
    w = analizuj(fakty)
    # 4771 (Kerberos na DC): liczy sie jak nieudane logowanie, adres bez ::ffff:
    kr = [zd("Security", sa, 4771, 0, i, TargetUserName="jan", IpAddress="::ffff:10.0.0.7", Status="0x18")
          for i in range(5)]
    wk = analizuj(dict(fakty, zdarzenia=kr))
    assert wk["logowania"][0][:5] == ["jan", "10.0.0.7", "Kerberos", "błędne hasło", 5], wk["logowania"]
    assert wk["serie"] and "konto jan z 10.0.0.7, Kerberos" in szczegoly(kr[0])
    g = {(x["zrodlo"], x["id"], x["ocena"]): x for x in w["grupy"]}
    assert g[("disk", 7, K)]["liczba"] == 2 and g[("disk", 7, K)]["przyklad"].endswith("nowszy")
    assert g[("disk", 7, K)]["pierwsze"] < g[("disk", 7, K)]["ostatnie"]
    assert ("disk", 153, W) in g and ("Microsoft-Windows-Ntfs", 98, I) in g
    assert ("Microsoft-Windows-Kernel-Power", 41, K) in g and ("Microsoft-Windows-DistributedCOM", 10016, I) in g
    assert ("Cos", 5, W) in g and ("Cos", 6, I) in g and ("Application Error", 1000, W) in g
    assert (sa, 4728, K) in g and (sa, 4732, W) in g and ("Microsoft-Windows-Eventlog", 1102, K) in g
    assert g[(sa, 4720, W)]["przyklad"] == "konto nowy, wykonał: admin"
    assert krotkie(sa) == "Security-Auditing" and "Serie logowań: 1" in podsumowanie(w)
    assert g[("Service Control Manager", 7045, W)]["przyklad"] == "usługa X: C:\\x.exe"
    # te same proby na koncie i z adresu = jedna seria
    assert [(x["rodzaj"], x["kto"], x["liczba"], x["adresy"]) for x in w["serie"]] == [
        ("konto", "jkowalska", 6, ["10.0.0.9"])]
    assert [x for x in w["logowania"] if x[0] == "jkowalska"][0][1:5] == [
        "10.0.0.9", "Pulpit zdalny (RDP)", "błędne hasło", 6]
    assert RANGA[w["grupy"][0]["ocena"]] == 0 and len(widoczne(w, False)) > len(widoczne(w, True))
    assert not [x for x in widoczne(w, True) if x["ocena"] == I]
    # progi: 7 prob = brak serii; proby rozciagniete poza okno = brak serii
    assert not analizuj(fakty, prog=7)["serie"]
    assert not serie([(teraz + datetime.timedelta(minutes=11 * i), "a", "-") for i in range(9)], 3, 10)
    # fraza: po komunikacie, polach i ID
    assert [x["zrodlo"] for x in analizuj(fakty, fraza="NOWSZY")["grupy"]] == ["disk"]
    assert any(x["id"] == 7045 for x in analizuj(fakty, fraza="x.exe")["grupy"])
    daleko = dict(zd("System", "Cos", 9, 2, 1, "poczatek"), tr=True)  # fraza w ucietej czesci komunikatu
    assert analizuj({"zdarzenia": [daleko]}, fraza="koniec")["grupy"]
    assert czytelny_powod("0xc0000234", "0x0") == "konto zablokowane" and czytelny_powod("", None) == "nieznany"
    # brak admina: czytelny komunikat; 1 element i null z ConvertTo-Json
    w1 = analizuj({"zdarzenia": ev[-1], "bledy": {"Security": "unauthorized"}, "admin": False, "obciete": "limit"})
    assert "administrator" in w1["bledy"]["Security"] and len(w1["grupy"]) == 1 and w1["obciete"] == ["limit"]
    assert analizuj({"zdarzenia": None})["grupy"] == []

    tmp = tempfile.mkdtemp()
    lines = []
    _, xlsx, strona = run(tmp, lines.append, z_html=True, teraz=teraz,
                          zrodlo=lambda dni, fraza: dict(fakty, bledy={"Security": "x"}, admin=False))
    assert all(ord(ch) < 128 for line in lines for ch in line), lines
    wb = openpyxl.load_workbook(xlsx)
    assert wb.sheetnames == ["Podsumowanie", "Krytyczne", "Logowania", "Dyski i system", "Wszystkie zgrupowane"]
    assert not [c for ws in wb for r in ws.iter_rows() for c in r if c.data_type == "f"]
    kr = wb["Krytyczne"]
    assert kr["A2"].value == K and kr["A2"].fill.fgColor.rgb.endswith("FFC7CE")
    assert not [r for r in kr.iter_rows(min_row=2, values_only=True) if r[0] == I]
    assert {r[1] for r in wb["Dyski i system"].iter_rows(min_row=2, values_only=True)} >= {"disk"}
    assert any(str(c.value).startswith('=HYPERLINK') for r in wb["Logowania"].iter_rows() for c in r)
    assert any(r[3] == "seria prób" and r[4].startswith("konta: ")
               for r in wb["Logowania"].iter_rows(min_row=2, values_only=True))
    tresc = open(strona, encoding="utf-8").read()
    assert "UG-PC-001" in tresc and "<b>\"" not in tresc and "&lt;b&gt;" in tresc and 'class="INFO"' not in tresc

    # prawdziwy odczyt (w CI: czysty Windows Server) - nie zakladamy, ze cos w dzienniku jest
    if sys.platform == "win32":
        for fraza in ("", "Windows"):
            f = zbierz(2, fraza)
            assert f.get("komputer") and isinstance(f.get("admin"), bool), f
            assert not {"System", "Application"} & set(f.get("bledy") or {}), f["bledy"]
            for z in lista(f.get("zdarzenia")):
                assert z["d"] in ("System", "Application", "Security") and z["t"] and isinstance(z["id"], int), z
            r = analizuj(f, fraza=fraza)
            print("ten komputer (fraza %r): %d zdarzen, %d grup" % (
                fraza, len(lista(f.get("zdarzenia"))), len(r["grupy"])))
        # odczyt pol XML (Pola) na prawdziwym zdarzeniu, gdy jakies jest
        for z in lista(f.get("zdarzenia")):
            if z["id"] == 7045:
                assert z["x"].get("ServiceName"), z

    selftest_brzegi()
    selftest_okno()
    import aktualizacja
    aktualizacja.selftest()
    print("selftest OK")


def selftest_brzegi():
    import openpyxl

    t0 = datetime.datetime(2026, 12, 31, 23, 59)  # serie przechodza przez polnoc i nowy rok
    sek = lambda n: t0 + datetime.timedelta(seconds=n)
    # progi: dokladnie prog i prog-1, dokladnie okno i okno + 1 s
    assert serie([(sek(i), "a", "-") for i in range(5)], 5, 10)[0]["liczba"] == 5
    assert not serie([(sek(i), "a", "-") for i in range(4)], 5, 10)
    assert serie([(sek(i * 150), "a", "-") for i in range(5)], 5, 10)[0]["do"].year == 2027
    assert not serie([(sek(i * 150 + (i == 4)), "a", "-") for i in range(5)], 5, 10)
    # jeden adres na wiele kont / jedno konto z wielu adresow / rozne zbiory prob = obie serie
    assert [x["rodzaj"] for x in serie([(sek(i), "u%d" % i, "h") for i in range(5)], 5, 10)] == ["adres"]
    assert [x["rodzaj"] for x in serie([(sek(i), "a", "h%d" % i) for i in range(5)], 5, 10)] == ["konto"]
    mieszane = [(sek(i), "a", "h") for i in range(5)] + [(sek(9), "b", "h")]
    assert sorted((x["rodzaj"], x["liczba"]) for x in serie(mieszane, 5, 10)) == [("adres", 6), ("konto", 5)]

    # brakujace i dziwne pola
    t = t0.isoformat()
    dziwne = [{"t": t}, {"t": t, "p": None, "id": None, "lv": None, "m": None, "x": None, "d": None},
              {"t": t, "p": "Microsoft-Windows-Security-Auditing", "id": 4625},
              {"t": t, "p": "Microsoft-Windows-Security-Auditing", "id": 4625,
               "x": {"TargetUserName": None, "IpAddress": None, "LogonType": "99", "Status": "xyz"}},
              {"t": t, "p": "Microsoft-Windows-Security-Auditing", "id": 4728, "x": {}},
              {"t": t, "p": "=cmd|' /C calc'!A0", "id": 1, "lv": 2, "m": "=1+1 zażółć <script> \x00\ud800"}]

    tmp = tempfile.mkdtemp()
    cicho = lambda m: None
    for nazwa, fakty in (("pusty", {}), ("dziwne", {"zdarzenia": dziwne, "komputer": "PC-ŁÓDŹ"})):
        _, xlsx, strona = run(os.path.join(tmp, nazwa), cicho, fraza="", tylko_krytyczne=False, z_html=True,
                              zrodlo=lambda d, f: fakty)
        wb = openpyxl.load_workbook(xlsx)
        assert not [c for ws in wb for r in ws.iter_rows() for c in r if c.data_type == "f"]
        tresc = open(strona, encoding="utf-8").read()
        assert "<script>" not in tresc
        assert ("Brak zdarzeń" in tresc) == (nazwa == "pusty")
    assert any("zażółć" in str(c.value) for r in wb["Wszystkie zgrupowane"].iter_rows() for c in r)
    # fraza zaczynajaca sie od "=" tez nie staje sie formula
    _, xlsx, _ = run(tmp, cicho, fraza="=1+1", zrodlo=lambda d, f: {"zdarzenia": dziwne})
    assert not [c for ws in openpyxl.load_workbook(xlsx) for r in ws.iter_rows() for c in r if c.data_type == "f"]

    # bardzo duzo zdarzen i obciety wynik
    duzo = [{"t": sek(i % 600).isoformat(), "d": "Security", "p": "Microsoft-Windows-Security-Auditing",
             "id": 4625, "x": {"TargetUserName": "u%d" % (i % 50), "IpAddress": "10.0.0.1"}} for i in range(20000)]
    start = datetime.datetime.now()
    linie = []
    w, xlsx, strona = run(tmp, linie.append, z_html=True, teraz=t0 + datetime.timedelta(days=1),
                          zrodlo=lambda d, f: {"zdarzenia": duzo, "obciete": ["limit testowy"]})
    assert (datetime.datetime.now() - start).total_seconds() < 120
    assert max(x["liczba"] for x in w["serie"]) == 20000 and any("niepelny" in m for m in linie)
    assert "limit testowy" in open(strona, encoding="utf-8").read()
    assert any(r[2] == "limit testowy" for r in openpyxl.load_workbook(xlsx)["Podsumowanie"].iter_rows(values_only=True))

    # folder, w ktorym nie da sie zapisac: blad od razu, bez czytania dziennikow
    plik = os.path.join(tmp, "plik")
    open(plik, "w").close()
    for zly in (plik, ""):
        try:
            run(zly, cicho, zrodlo=lambda d, f: 1 / 0)
        except RuntimeError as e:
            assert "folderze raportow" in str(e)
        else:
            raise AssertionError("brak bledu dla %r" % zly)

    # przekroczony czas PowerShella: krotki komunikat bez zakodowanego polecenia
    prawdziwy = subprocess.run

    def za_dlugo(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)

    subprocess.run = za_dlugo
    try:
        zbierz(1)
    except RuntimeError as e:
        assert len(str(e)) < 200
    finally:
        subprocess.run = prawdziwy


def selftest_okno():
    """Prawdziwe okno na sztucznych danych: ponowne klikniecie w trakcie, Enter, blad, pusty wynik."""
    import time
    import tkinter as tk
    from moduly import Karta

    wywolania, bledy = [], []
    fakty = [{"zdarzenia": [{"t": "2026-12-01T10:00:00", "d": "System", "p": "disk", "id": 7, "lv": 2}]}]

    def zrodlo(dni, fraza):
        wywolania.append(dni)
        time.sleep(0.3)
        if not fakty[0]:
            raise RuntimeError("test bledu")
        return fakty[0]

    def scenariusz(root):
        def wszystkie(w):
            yield w
            for c in w.winfo_children():
                yield from wszystkie(c)

        k = list(wszystkie(root))
        btn = next(w for w in k if w.winfo_class() == "TButton" and str(w.cget("text")) == "Analizuj")
        tabela = next(w for w in k if w.winfo_class() == "Treeview")
        wpisy = [w for w in k if w.winfo_class() == "TEntry"]
        wpisy[0].delete(0, "end")
        wpisy[0].insert(0, tempfile.mkdtemp())

        def czekaj():
            koniec = time.time() + 10
            while str(btn.cget("state")) == "disabled" and time.time() < koniec:
                yield
            yield

        def kroki():
            btn.invoke()
            btn.invoke()
            root.event_generate("<Return>")  # w trakcie: nic nie uruchamia
            yield from czekaj()
            assert len(wywolania) == 1 and len(tabela.get_children()) == 1, wywolania
            fakty[0] = {"zdarzenia": []}
            btn.invoke()
            yield from czekaj()
            assert not tabela.get_children()
            fakty[0] = None  # blad odczytu: przycisk wraca, stare wyniki znikaja
            btn.invoke()
            yield from czekaj()
            assert str(btn.cget("state")) != "disabled" and not tabela.get_children()
            wpisy[1].delete(0, "end")
            wpisy[1].insert(0, "abc")  # zla liczba dni: bez odczytu
            btn.invoke()
            assert len(wywolania) == 3, wywolania

        g = kroki()

        def dalej():
            try:
                next(g)
                root.after(50, dalej)
            except StopIteration:
                root.update()  # zalegle wpisy do logu przed zamknieciem
                root.destroy()
            except BaseException as e:
                bledy.append(e)
                root.destroy()

        root.after(100, dalej)
        root.mainloop()

    stare = globals()["zbierz"]
    globals()["zbierz"] = zrodlo
    try:
        okno = tk.Tk()
        karta = Karta(okno)
        karta.pack(fill="both", expand=True)
        gui(karta)
        okno.bind("<Return>", karta.enter)
        scenariusz(okno)
    finally:
        globals()["zbierz"] = stare
    assert not bledy, bledy


def bez_okna():
    """--bez-okna [folder]: raport bez okna (np. zadanie harmonogramu)."""
    i = sys.argv.index("--bez-okna")
    out = sys.argv[i + 1] if len(sys.argv) > i + 1 else os.path.join(APP_DIR, "OUTPUT", "Dziennik zdarzen")
    run(out, print)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    elif "--bez-okna" in sys.argv:
        bez_okna()
