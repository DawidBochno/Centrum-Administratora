"""Logowania administratorow z dziennikow Security wszystkich kontrolerow domeny.
Tylko odczyt. Administrator = czlonek (takze posredni) grupy z adminCount=1."""
import collections
import datetime
import os
import sys

from . import wspolne_ad
from .stanowisko import APP_DIR, lista

DNI, LIMIT = 7, 5000
KOLUMNY = {
    "Podsumowanie": ["Konto", "Grupy", "Udane", "Nieudane", "Ostatnie udane", "Skąd", "Ocena", "Uwagi"],
    "Zdarzenia": ["Czas", "Kontroler", "Konto", "Zdarzenie", "Skąd", "Wynik", "Ocena"],
    "Kontrolery": ["Kontroler", "Dziennik od", "Zdarzenia", "Ocena", "Uwagi"],
}
MIN_NIEUDANYCH = 5  # od tylu nieudanych prob konto dostaje UWAGA
TYPY = {"2": "przy konsoli", "3": "sieciowe", "4": "zadanie wsadowe", "5": "usługa", "7": "odblokowanie",
        "8": "sieciowe, hasło jawne", "10": "pulpit zdalny", "11": "z pamięci podręcznej"}
KODY = {  # 4625 (NTSTATUS) i 4768/4771 (Kerberos)
    "0xc000006a": "złe hasło", "0xc0000064": "nie ma takiego konta", "0xc000006d": "zły login lub hasło",
    "0xc0000234": "konto zablokowane", "0xc0000072": "konto wyłączone", "0xc0000193": "konto wygasło",
    "0xc0000071": "hasło wygasło", "0xc0000224": "wymagana zmiana hasła", "0xc000006f": "poza godzinami logowania",
    "0xc0000070": "niedozwolona stacja", "0xc000015b": "brak prawa do tego typu logowania",
    "0x6": "nie ma takiego konta", "0x12": "konto wyłączone, zablokowane lub wygasłe", "0x17": "hasło wygasło",
    "0x18": "złe hasło", "0x25": "zbyt duża różnica zegarów",
}

SKRYPT_PS = r"""
function Ldap($s) { $s.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29') }
try {
    $domena = Domena
    $dni = [int]$env:CA_DNI
    $limit = [int]$env:CA_LIMIT
    $serwer = $domena.FindDomainController().Name
    $dn = [string](Wpis $serwer 'RootDSE').Properties['defaultNamingContext'].Value

    # czlonkowie grup uprzywilejowanych, takze przez zagniezdzenia i grupe podstawowa
    $admini = @{}
    $kto = "$env:CA_UZYTKOWNIK"
    if ($kto) {
        $kto = $kto.Split('\')[-1]
        $rodzaj = if ($kto.EndsWith('$')) { '(objectCategory=computer)' } else { '(objectCategory=person)' }
        $x = Ldap $kto
        $atr = 'sAMAccountName','userPrincipalName','objectSid','displayName'
        # najpierw dokladnie, dopiero potem po poczatku nazwiska
        foreach ($warunek in "(|(sAMAccountName=$x)(userPrincipalName=$x))", "(|(displayName=$x)(sn=$x)(cn=$x))", "(|(displayName=$x*)(sn=$x*))") {
            $znalezione = @(Szukaj $serwer $dn "(&(objectClass=user)$rodzaj$warunek)" $atr)
            if ($znalezione.Count) { break }
        }
        foreach ($u in $znalezione) {
            $sid = ([Security.Principal.SecurityIdentifier]::new([byte[]](Atr $u 'objectsid'), 0)).Value
            $admini[$sid] = @{ sid = $sid; login = [string](Atr $u 'samaccountname'); upn = [string](Atr $u 'userprincipalname')
                               nazwa = [string](Atr $u 'displayname'); grupy = @() }
        }
        if ($admini.Count -ne 1) {  # nie ma albo kilka: bez czytania dziennikow
            ConvertTo-Json @{ domena = $domena.Name; admini = @($admini.Values); kontrolery = @() } -Depth 4 -Compress
            return
        }
    } else { foreach ($g in @(Szukaj $serwer $dn '(&(objectCategory=group)(adminCount=1))' 'name','distinguishedName','objectSid')) {
        $rid = ([Security.Principal.SecurityIdentifier]::new([byte[]](Atr $g 'objectsid'), 0)).Value.Split('-')[-1]
        $filtr = "(&(objectClass=user)(|(objectCategory=person)(objectCategory=msDS-GroupManagedServiceAccount))" +
                 "(|(memberOf:1.2.840.113556.1.4.1941:=$(Ldap ([string](Atr $g 'distinguishedname'))))(primaryGroupID=$rid)))"
        foreach ($u in @(Szukaj $serwer $dn $filtr 'sAMAccountName','userPrincipalName','objectSid')) {
            $sid = ([Security.Principal.SecurityIdentifier]::new([byte[]](Atr $u 'objectsid'), 0)).Value
            if (-not $admini[$sid]) {
                $admini[$sid] = @{ sid = $sid; login = [string](Atr $u 'samaccountname')
                                   upn = [string](Atr $u 'userprincipalname'); grupy = @() }
            }
            $admini[$sid].grupy += [string](Atr $g 'name')
        }
    } }
    $nazwy = @{}
    foreach ($a in $admini.Values) { $nazwy[$a.login] = 1; if ($a.upn) { $nazwy[$a.upn] = 1 } }
    $sidy = @($admini.Keys)

    $czas = "TimeCreated[timediff(@SystemTime) <= $([long]$dni * 86400000)]"
    if ($env:CA_OD) { $czas = "TimeCreated[@SystemTime>='$env:CA_OD' and @SystemTime<'$env:CA_DO']" }
    $typy = if ($kto) { '2','3','7','10','11' } else { '2','3','10' }
    $typy = @($typy | ForEach-Object { "Data[@Name='LogonType']='$_'" }) -join ' or '
    $kontrolery = @(foreach ($dc in $domena.DomainControllers) {
        $n = $dc.Name
        $w = @{ nazwa = $n; obciete = @(); zdarzenia = New-Object Collections.ArrayList }
        $p = @{ ComputerName = $n }
        if ($env:CA_LOGIN) {
            $haslo = New-Object Security.SecureString
            foreach ($c in "$env:CA_HASLO".ToCharArray()) { $haslo.AppendChar($c) }
            $p.Credential = New-Object Management.Automation.PSCredential($env:CA_LOGIN, $haslo)
        }
        function Pytaj($xpath, $ile) {
            try { Get-WinEvent @p -LogName Security -FilterXPath $xpath -MaxEvents $ile }
            catch { if ($_.FullyQualifiedErrorId -notlike 'NoMatchingEventsFound*') { throw } }
        }
        try {
            # dziennik Security kontrolera nigdy nie jest pusty: "brak zdarzen" tutaj to brak uprawnien
            if (-not @(Get-WinEvent @p -LogName Security -MaxEvents 1)) { throw 'brak dostepu do dziennika Security' }
            $w.najstarszy = @(Get-WinEvent @p -LogName Security -MaxEvents 1 -Oldest)[0].TimeCreated.ToString('s')
            $w.jest4624 = [bool]@(Pytaj "*[System[EventID=4624 and $czas]]" 1).Count
            $w.jest4768 = [bool]@(Pytaj "*[System[EventID=4768 and $czas]]" 1).Count

            $zapytania = @()
            for ($i = 0; $i -lt $sidy.Count; $i += 16) {  # limit ok. 30 warunkow w jednym XPath
                $kawalek = $sidy[$i..([Math]::Min($i + 15, $sidy.Count - 1))]
                $a = @($kawalek | ForEach-Object { "Data[@Name='TargetUserSid']='$_'" }) -join ' or '
                $b = @($kawalek | ForEach-Object { "Data[@Name='TargetSid']='$_'" }) -join ' or '
                $zapytania += ,@('4624', "*[System[EventID=4624 and $czas] and EventData[$typy] and EventData[$a]]", $false)
                $zapytania += ,@('4768', "*[System[EventID=4768 and $czas] and EventData[Data[@Name='Status']='0x0'] and EventData[$b]]", $false)
            }
            $zapytania += ,@('4625', "*[System[EventID=4625 and $czas]]", $true)
            $zapytania += ,@('Kerberos (nieudane)', "*[System[(EventID=4768 or EventID=4771) and $czas] and EventData[Data[@Name='Status']!='0x0']]", $true)
            # NTLM: logowanie na stacji bez Kerberosa widac na DC tylko tutaj
            if ($kto) { $zapytania += ,@('4776', "*[System[EventID=4776 and $czas]]", $true) }

            foreach ($z in $zapytania) {
                $ev = @(Pytaj $z[1] $limit)
                if ($ev.Count -ge $limit) { $w.obciete += "$($z[0]): tylko od $($ev[-1].TimeCreated.ToString('yyyy-MM-dd HH:mm'))" }
                foreach ($e in $ev) {
                    $d = @{}
                    foreach ($x in ([xml]$e.ToXml()).Event.EventData.Data) { $d[$x.Name] = [string]$x.'#text' }
                    $sid = if ($d.TargetSid) { $d.TargetSid } else { $d.TargetUserSid }
                    # przy nieudanych probach SID bywa pusty (S-1-0-0): wtedy po nazwie
                    if ($z[2] -and -not ($sid -and $admini[$sid]) -and -not $nazwy["$($d.TargetUserName)"]) { continue }
                    $kod = if ($d.SubStatus -and $d.SubStatus -ne '0x0') { $d.SubStatus } else { $d.Status }
                    $null = $w.zdarzenia.Add(@{ czas = $e.TimeCreated.ToString('s'); id = $e.Id; sid = $sid
                        login = $d.TargetUserName; typ = $d.LogonType; ip = $d.IpAddress
                        stacja = "$($d.WorkstationName)$($d.Workstation)"; kod = $kod })
                }
            }
        } catch { $w.blad = Blad $_ }
        $w
    })
    $wynik = @{ domena = $domena.Name; admini = @($admini.Values); kontrolery = $kontrolery }
} catch {
    $wynik = @{ blad = (Blad $_) }
}
ConvertTo-Json $wynik -Depth 6 -Compress
"""


def zbierz(domena="", login="", haslo="", dni=DNI, limit=LIMIT):
    return wspolne_ad.uruchom_ps(SKRYPT_PS, domena, login, haslo, timeout=1800, CA_DNI=dni, CA_LIMIT=limit,
                                 CA_UZYTKOWNIK="", CA_OD="", CA_DO="")


def _data(s):
    try:
        return datetime.datetime.fromisoformat(s or "")
    except ValueError:
        return None


def skad(z):
    ip = (z.get("ip") or "").replace("::ffff:", "")
    if ip in ("::1", "127.0.0.1"):
        ip = "lokalnie"
    stacja = z.get("stacja") or ""
    return " ".join(x for x in (stacja if stacja != "-" else "", ip if ip != "-" else "") if x)


def opis(z):
    """(nazwa zdarzenia, wynik, czy udane)."""
    nr, kod = int(z.get("id") or 0), (z.get("kod") or "").lower()
    typ = TYPY.get(z.get("typ") or "", "typ %s" % z.get("typ"))
    if nr == 4624:
        return "logowanie: " + typ, "udane", True
    if nr == 4768 and kod in ("", "0x0"):
        return "bilet Kerberos (TGT)", "udane", True
    if nr == 4776 and kod in ("", "0x0"):
        return "weryfikacja hasła NTLM", "udane", True
    powod = KODY.get(kod, "kod " + kod)
    nazwa = ("nieudane logowanie: " + typ if nr == 4625 else "NTLM: odmowa" if nr == 4776
             else "Kerberos: odmowa (%d)" % nr)
    return nazwa, powod, False


def analizuj(f, teraz, dni=DNI):
    """Fakty -> {tabela: wiersze}."""
    fmt = lambda d: d.strftime("%Y-%m-%d %H:%M:%S") if d else ""
    admini = lista(f.get("admini"))
    po_sid = {a["sid"]: a for a in admini}
    po_nazwie = {n.lower(): a for a in admini for n in (a.get("login"), a.get("upn")) if n}
    K, Z, braki, widziane = [], [], [], set()
    licz = collections.defaultdict(lambda: {"ok": 0, "zle": 0, "ostatnie": None, "skad": []})

    for k in lista(f.get("kontrolery")):
        n = k.get("nazwa") or "?"
        krotko = n.split(".")[0]
        if k.get("blad"):
            braki.append(krotko)
            K.append([n, "", "", "BŁĄD", "Nie odczytano dziennika: %s. Potrzebne prawa do dziennika Security "
                      "(Domain Admins / Event Log Readers) i reguła zapory „Zdalne zarządzanie dziennikiem "
                      "zdarzeń”." % k["blad"]])
            continue
        uwagi = []
        od = _data(k.get("najstarszy"))
        if od and od > teraz - datetime.timedelta(days=dni):
            uwagi.append("dziennik sięga tylko od %s - krócej niż wybrane %d dni (powiększ dziennik Security)"
                         % (od.strftime("%Y-%m-%d %H:%M"), dni))
        if not k.get("jest4624"):
            uwagi.append("brak jakichkolwiek zdarzeń 4624 - inspekcja logowania może być wyłączona")
        if not k.get("jest4768"):
            uwagi.append("brak zdarzeń 4768 - inspekcja uwierzytelniania Kerberos może być wyłączona")
        if lista(k.get("obciete")):
            uwagi.append("osiągnięty limit zdarzeń (%s) - zwiększ limit lub skróć okres"
                         % "; ".join(lista(k["obciete"])))
        ile = 0
        for z in lista(k.get("zdarzenia")):
            a = po_sid.get(z.get("sid")) or po_nazwie.get((z.get("login") or "").lower())
            if not a:
                continue
            nazwa, wynik, udane = opis(z)
            skad_ = skad(z)
            # UAC zapisuje dwa 4624 dla jednego logowania
            klucz = (n, a["sid"], z.get("czas"), z.get("id"), z.get("typ"), skad_, z.get("kod"))
            if klucz in widziane:
                continue
            widziane.add(klucz)
            ile += 1
            czas = _data(z.get("czas"))
            Z.append([fmt(czas), krotko, a["login"], nazwa, skad_, wynik, "OK" if udane else "UWAGA"])
            s = licz[a["sid"]]
            if udane:
                s["ok"] += 1
                if czas and (not s["ostatnie"] or czas > s["ostatnie"]):
                    s["ostatnie"] = czas
            else:
                s["zle"] += 1
            if skad_ and skad_ not in s["skad"]:
                s["skad"].append(skad_)
        K.append([n, od.strftime("%Y-%m-%d %H:%M") if od else "", ile, "UWAGA" if uwagi else "OK",
                  "; ".join(uwagi)])

    P = []
    nic = K and len(braki) == len(K)
    niepelne = any(w[3] != "OK" for w in K)
    for a in admini:
        s = licz[a["sid"]]
        uwagi = []
        if braki:
            uwagi.append("brak danych z: " + ", ".join(braki))
        elif niepelne:
            uwagi.append("dane mogą być niepełne (zakładka Kontrolery)")
        ocena = "UWAGA" if s["zle"] >= MIN_NIEUDANYCH or nic else "OK" if s["ok"] or s["zle"] else "INFO"
        P.append([a["login"], ", ".join(sorted(set(lista(a.get("grupy"))))),
                  "?" if nic else s["ok"], "?" if nic else s["zle"], fmt(s["ostatnie"]),
                  ", ".join(s["skad"][:8]) + (" …" if len(s["skad"]) > 8 else ""), ocena, "; ".join(uwagi)])
    P.sort(key=lambda w: (w[6] != "UWAGA", w[4] == "", w[0].lower()))
    Z.sort(key=lambda w: w[0], reverse=True)
    K.sort(key=lambda w: w[3] == "OK")
    return {"Podsumowanie": P, "Zdarzenia": Z, "Kontrolery": K}


def licznik(T):
    bledy = sum(1 for w in T["Kontrolery"] if w[3] == "BŁĄD")
    return "Administratorzy: %d  Zdarzenia: %d  Nieudane: %d  Kontrolery bez odczytu: %d z %d" % (
        len(T["Podsumowanie"]), len(T["Zdarzenia"]), sum(1 for w in T["Zdarzenia"] if w[6] == "UWAGA"),
        bledy, len(T["Kontrolery"]))


def run(out_dir, log, domena="", login="", haslo="", dni=DNI, limit=LIMIT, zrodlo=None, teraz=None):
    """Odczyt, analiza, XLSX. Zwraca (tabele, plik albo None)."""
    log("Odczyt dziennikow Security z kontrolerow (ostatnie %d dni) ..." % dni)
    f = (zrodlo or zbierz)(domena, login, haslo, dni, limit)
    if f.get("blad"):
        raise RuntimeError("Nie mozna polaczyc z domena: %s" % f["blad"])
    teraz = teraz or datetime.datetime.now()
    T = analizuj(f, teraz, dni)
    if not T["Kontrolery"]:
        raise RuntimeError("Nie wykryto kontrolerow domeny.")
    if not T["Podsumowanie"]:
        raise RuntimeError("Nie znaleziono kont w grupach uprzywilejowanych (brak prawa odczytu?).")
    for w in T["Kontrolery"]:
        if w[3] != "OK":
            log("%s %s: %s" % (w[3], w[0], w[4]))
    log(licznik(T))
    return T, wspolne_ad.zapisz_raport(KOLUMNY, T, out_dir, "logowania_adminow", teraz, log)


def gui(root):
    wspolne_ad.okno(
        root, "Logowania adminow", KOLUMNY,
        "Puste pola = bieżąca domena i zalogowany użytkownik. Potrzebne prawo czytania dziennika Security "
        "na kontrolerach.", "Sprawdź", licznik,
        lambda out, log, d, u, h, dni, limit: run(out, log, d, u, h, dni, limit),
        opcje=(("Ile dni wstecz:", DNI, 1, 365), ("Limit zdarzeń na zapytanie:", LIMIT, 100, 100000)))


def bez_okna():
    """--bez-okna [folder]: raport z ostatnich 7 dni bez okna."""
    i = sys.argv.index("--bez-okna")
    out = sys.argv[i + 1] if len(sys.argv) > i + 1 else os.path.join(APP_DIR, "OUTPUT", "Logowania adminow")
    run(out, print)


def selftest():
    import tempfile
    import openpyxl

    teraz = datetime.datetime(2026, 12, 24, 12, 0)
    admini = [{"sid": "S-1-5-21-1-500", "login": "Administrator", "upn": "", "grupy": "Administratorzy"},
              {"sid": "S-1-5-21-1-1100", "login": "=zła.łódź", "upn": "z.l@firma.test",
               "grupy": ["Domain Admins", "Domain Admins", "Administratorzy"]}]

    def z(nr, sid="S-1-5-21-1-500", czas="2026-12-24T10:00:00", **kw):
        return dict({"id": nr, "sid": sid, "czas": czas, "login": "Administrator", "typ": "10",
                     "ip": "::ffff:10.0.0.5", "stacja": "-", "kod": None}, **kw)

    dc = {"nazwa": "dc1.firma.test", "najstarszy": "2026-12-01T00:00:00", "jest4624": True, "jest4768": True,
          "obciete": [], "zdarzenia": [
              z(4624), z(4624),  # UAC: podwojny wpis
              z(4768, czas="2026-12-24T11:00:00", kod="0x0", ip="::1", typ=None),
              z(4625, "S-1-0-0", login="Z.L@FIRMA.TEST", typ="3", kod="0xC000006A", stacja="PC\x01-1"),
              z(4771, "S-1-5-21-1-1100", czas="2026-12-23T10:00:00", kod="0x18", typ=None),
              z(4624, "S-1-5-21-1-9999", login="zwykly")]}
    T = analizuj({"admini": admini, "kontrolery": dc}, teraz)  # 1 element = obiekt
    P = {w[0]: w for w in T["Podsumowanie"]}
    assert P["Administrator"][2:6] == [2, 0, "2026-12-24 11:00:00", "10.0.0.5, lokalnie"], P
    assert P["=zła.łódź"][1] == "Administratorzy, Domain Admins" and P["=zła.łódź"][3] == 2
    assert P["=zła.łódź"][6] == "OK" and len(T["Zdarzenia"]) == 4 and T["Zdarzenia"][0][3].startswith("bilet")
    powody = [w[5] for w in T["Zdarzenia"] if w[6] == "UWAGA"]
    assert powody == ["złe hasło", "złe hasło"], T["Zdarzenia"]
    assert [w[3] for w in T["Kontrolery"]] == ["OK"]

    # prog nieudanych, dziennik za krotki, brak inspekcji, limit i niedostepny drugi kontroler
    zly = dict(dc, najstarszy="2026-12-20T00:00:00", jest4624=False, jest4768=False, obciete="4625: tylko od X",
               zdarzenia=[z(4625, czas="2026-12-24T09:00:0%d" % i, kod="0xdead") for i in range(MIN_NIEUDANYCH)])
    T2 = analizuj({"admini": admini, "kontrolery": [zly, {"nazwa": "dc2.firma.test", "blad": "Odmowa"}]}, teraz)
    assert T2["Podsumowanie"][0][0] == "Administrator" and T2["Podsumowanie"][0][6] == "UWAGA"
    assert all("brak danych z: dc2" in w[7] for w in T2["Podsumowanie"])
    k = {w[0]: w for w in T2["Kontrolery"]}
    assert k["dc2.firma.test"][3] == "BŁĄD" and "Odmowa" in k["dc2.firma.test"][4]
    for slowo in ("sięga tylko", "4624", "4768", "limit"):
        assert slowo in k["dc1.firma.test"][4], slowo
    assert T2["Zdarzenia"][0][5] == "kod 0xdead"
    # granica: dziennik siegajacy dokladnie poczatku okresu jest wystarczajacy
    ok = analizuj({"admini": admini, "kontrolery": dict(dc, najstarszy="2026-12-17T12:00:00")}, teraz)
    assert ok["Kontrolery"][0][3] == "OK"
    # zaden kontroler nie odczytany: nie "0 logowan", tylko "?"
    nic = analizuj({"admini": admini, "kontrolery": {"nazwa": "dc1", "blad": "x"}}, teraz)
    assert {(w[2], w[3], w[6]) for w in nic["Podsumowanie"]} == {("?", "?", "UWAGA")}

    tmp = tempfile.mkdtemp()
    linie = []
    T, plik = run(tmp, linie.append, zrodlo=lambda *a: {"admini": admini, "kontrolery": dc}, teraz=teraz)
    wb = openpyxl.load_workbook(plik)
    assert wb.sheetnames == list(KOLUMNY) and wb["Zdarzenia"].max_row == len(T["Zdarzenia"]) + 1
    teksty = [c for r in wb["Podsumowanie"].iter_rows() for c in r if c.value == "=zła.łódź"]
    assert teksty and teksty[0].data_type == "s"
    assert any(c.value == "PC-1 10.0.0.5" for r in wb["Zdarzenia"].iter_rows() for c in r)
    for zle in ({"blad": "Brak domeny"}, {"kontrolery": [], "admini": admini}, {"kontrolery": dc, "admini": []}):
        try:
            run(tmp, linie.append, zrodlo=lambda *a: zle)
        except RuntimeError:
            pass
        else:
            raise AssertionError(zle)

    if sys.platform == "win32":  # prawdziwy skrypt: poza domena czytelny blad
        assert zbierz("nie-ma-takiej-domeny.test").get("blad")

        try:  # przekroczony czas: czytelny komunikat, bez zakodowanego skryptu
            wspolne_ad.uruchom_ps("Start-Sleep 30", timeout=1)
        except RuntimeError as e:
            assert "czas" in str(e) and len(str(e)) < 200
        else:
            raise AssertionError("brak timeoutu")
    print("selftest OK")
