"""Przeglad zasad grupy (GPO) przez LDAP i SYSVOL: linki, zasady niepodlinkowane i puste,
wylaczone czesci, zgodnosc wersji AD i SYSVOL. Tylko odczyt, bez RSAT."""
import datetime
import os
import re
import sys

from . import wspolne_ad
from .stanowisko import APP_DIR, lista

KOLUMNY = {
    "Zasady": ["Zasada", "Linki", "Włączone części", "Komputer AD/SYSVOL", "Użytkownik AD/SYSVOL",
               "Zmieniona", "Utworzona", "Filtr WMI", "Ocena", "Uwagi"],
    "Linki": ["Miejsce", "Rodzaj", "Kolejność", "Zasada", "Link", "Wymuszony", "Ocena", "Uwagi"],
}
CZESCI = {0: "komputer i użytkownik", 1: "tylko komputer", 2: "tylko użytkownik", 3: "żadna"}
LINK = re.compile(r"\[LDAP://([^\]]*);(\d+)\]", re.I)
GUID = re.compile(r"\{[0-9a-f-]{36}\}", re.I)

SKRYPT_PS = r"""
try {
    $domena = Domena
    $serwer = $domena.FindDomainController().Name
    $root = Wpis $serwer 'RootDSE'
    $dn = [string]$root.Properties['defaultNamingContext'].Value
    $konfiguracja = [string]$root.Properties['configurationNamingContext'].Value
    function Czas($d) { if ($d) { $d.ToLocalTime().ToString('s') } }

    # SYSVOL tego samego kontrolera co LDAP: inaczej opoznienie replikacji udaje niezgodnosc
    $sysvol = "\\$serwer\SYSVOL"
    $blad_sysvol = $null
    try {
        if ($env:CA_LOGIN) {
            $haslo = New-Object Security.SecureString
            foreach ($c in "$env:CA_HASLO".ToCharArray()) { $haslo.AppendChar($c) }
            $kto = New-Object Management.Automation.PSCredential($env:CA_LOGIN, $haslo)
            $null = New-PSDrive -Name CAgpo -PSProvider FileSystem -Root $sysvol -Credential $kto
            $sysvol = 'CAgpo:'
        }
        $zasady = "$sysvol\$($domena.Name)\Policies"
        $foldery = @(Get-ChildItem -LiteralPath $zasady -Directory -Force | ForEach-Object { $_.Name })
    } catch { $blad_sysvol = Blad $_; $foldery = @() }

    $gpo = @(foreach ($g in @(Szukaj $serwer "CN=Policies,CN=System,$dn" '(objectClass=groupPolicyContainer)' `
            'name','displayName','versionNumber','flags','whenCreated','whenChanged','gPCWQLFilter',
            'gPCMachineExtensionNames','gPCUserExtensionNames' 'OneLevel')) {
        $id = [string](Atr $g 'name')
        $w = @{ guid = $id; nazwa = [string](Atr $g 'displayname'); wersja = (Atr $g 'versionnumber')
                flagi = (Atr $g 'flags'); utworzona = (Czas (Atr $g 'whencreated')); zmieniona = (Czas (Atr $g 'whenchanged'))
                wmi = [bool](Atr $g 'gpcwqlfilter')
                ustawienia = [bool]((Atr $g 'gpcmachineextensionnames') -or (Atr $g 'gpcuserextensionnames')) }
        if (-not $blad_sysvol) {
            try {
                $ini = Get-Content -LiteralPath "$zasady\$id\gpt.ini"
                foreach ($linia in $ini) { if ($linia -match '^\s*Version\s*=\s*(\d+)') { $w.wersja_sysvol = [long]$Matches[1] } }
                if ($null -eq $w.wersja_sysvol) { $w.sysvol_blad = 'gpt.ini bez numeru wersji' }
            } catch [Management.Automation.ItemNotFoundException] { $w.brak_sysvol = $true }
            catch { $w.sysvol_blad = Blad $_ }
        }
        $w
    })

    $miejsca = @()
    foreach ($para in @(@($dn, '(|(objectClass=domainDNS)(objectClass=organizationalUnit))'),
                        @("CN=Sites,$konfiguracja", '(objectClass=site)'))) {
        $filtr = "(&$($para[1])(|(gPLink=*)(gPOptions=1)))"
        foreach ($m in @(Szukaj $serwer $para[0] $filtr 'distinguishedName','gPLink','gPOptions','objectClass')) {
            $miejsca += @{ dn = [string](Atr $m 'distinguishedname'); link = [string](Atr $m 'gplink')
                           opcje = (Atr $m 'gpoptions'); klasa = [string]@($m.Properties['objectclass'])[-1] }
        }
    }
    $wynik = @{ domena = $domena.Name; dn = $dn; serwer = $serwer; gpo = $gpo; miejsca = $miejsca
                foldery = $foldery; sysvol_blad = $blad_sysvol }
} catch {
    $wynik = @{ blad = (Blad $_) }
}
ConvertTo-Json $wynik -Depth 5 -Compress
"""


def zbierz(domena="", login="", haslo=""):
    return wspolne_ad.uruchom_ps(SKRYPT_PS, domena, login, haslo)


def linki(gplink):
    """gPLink -> [(guid, dn zasady, wylaczony, wymuszony, kolejnosc)]; 1 = najwyzszy priorytet."""
    w = LINK.findall(gplink or "")
    wynik = []
    for i, (dn, opcje) in enumerate(w):  # ostatni wpis w atrybucie ma kolejnosc 1
        m = GUID.search(dn)
        wynik.append(((m.group(0) if m else dn).upper(), dn, bool(int(opcje) & 1), bool(int(opcje) & 2),
                      len(w) - i))
    return sorted(wynik, key=lambda x: x[4])


def wersje(v):
    """versionNumber -> (komputer, uzytkownik); gorne 16 bitow to uzytkownik."""
    v = int(v or 0) & 0xFFFFFFFF
    return v & 0xFFFF, v >> 16


def analizuj(f):
    """Fakty -> {tabela: wiersze}."""
    dn_domeny = (f.get("dn") or "").lower()
    zasady = lista(f.get("gpo"))
    po_guid = {g["guid"].upper(): g for g in zasady}
    nazwa = lambda g: g.get("nazwa") or g.get("guid")
    L, uzycie = [], {}

    for m in sorted(lista(f.get("miejsca")), key=lambda m: (m.get("klasa") != "domainDNS",
                                                            m.get("klasa") == "site",
                                                            ",".join(m["dn"].split(",")[::-1]).lower())):
        rodzaj = {"domainDNS": "domena", "site": "lokacja"}.get(m.get("klasa"), "OU")
        if int(m.get("opcje") or 0) & 1:
            L.append([m["dn"], rodzaj, "", "(blokada dziedziczenia)", "", "", "INFO",
                      "zasady z wyższych poziomów nie działają (poza wymuszonymi)"])
        for guid, dn, wylaczony, wymuszony, kolej in linki(m.get("link")):
            g = po_guid.get(guid)
            obca = not dn.lower().endswith(",cn=policies,cn=system," + dn_domeny)
            ocena, uwaga = "OK", ""
            if obca:
                ocena, uwaga = "INFO", "zasada z innej domeny - nie sprawdzana"
            elif not g:
                ocena, uwaga = "UWAGA", "link do zasady, której nie ma (albo brak prawa jej odczytu)"
            elif wylaczony:
                ocena, uwaga = "INFO", "link wyłączony - zasada tu nie działa"
            L.append([m["dn"], rodzaj, kolej, nazwa(g) if g and not obca else guid,
                      "wyłączony" if wylaczony else "włączony", "tak" if wymuszony else "nie", ocena, uwaga])
            if not obca:
                uzycie.setdefault(guid, []).append(wylaczony)

    Z = []
    for g in zasady:
        uw = []
        uz = uzycie.get(g["guid"].upper(), [])
        flagi = int(g.get("flagi") or 0) & 3
        komp, uzyt = wersje(g.get("wersja"))
        if not uz:
            uw.append("niepodlinkowana")
        elif all(uz):
            uw.append("wszystkie linki wyłączone")
        if not g.get("ustawienia"):
            uw.append("pusta (brak ustawień)")
        if flagi == 3:
            uw.append("obie części wyłączone")
        else:  # bit 1 = uzytkownik, bit 2 = komputer
            if flagi & 1 and uzyt:
                uw.append("wyłączona część użytkownika, a były w niej zmiany")
            if flagi & 2 and komp:
                uw.append("wyłączona część komputera, a były w niej zmiany")
        sk, su = "?", "?"
        if g.get("brak_sysvol"):
            sk = su = "brak"
            uw.append("brak plików w SYSVOL (gpt.ini) - zasada się nie zastosuje")
        elif g.get("wersja_sysvol") is not None:
            sk, su = wersje(g["wersja_sysvol"])
            if (sk, su) != (komp, uzyt):
                uw.append("wersja w AD i SYSVOL różna - sprawdź replikację")
        else:
            uw.append("nie odczytano SYSVOL: %s" % (g.get("sysvol_blad") or f.get("sysvol_blad") or "?"))
        data = lambda s: (s or "").replace("T", " ")[:16]
        Z.append([nazwa(g), "%d (włączonych %d)" % (len(uz), uz.count(False)), CZESCI[flagi],
                  "%s / %s" % (komp, sk), "%s / %s" % (uzyt, su), data(g.get("zmieniona")),
                  data(g.get("utworzona")), "tak" if g.get("wmi") else "", "UWAGA" if uw else "OK",
                  "; ".join(uw)])

    for folder in lista(f.get("foldery")):
        if GUID.fullmatch(folder) and folder.upper() not in po_guid:
            Z.append([folder, "", "", "", "", "", "", "", "UWAGA",
                      "folder w SYSVOL bez zasady w AD (pozostałość albo brak prawa odczytu)"])
    Z.sort(key=lambda w: (w[8] != "UWAGA", w[0].lower()))
    return {"Zasady": Z, "Linki": L}


def licznik(T):
    ile = lambda slowo: sum(1 for w in T["Zasady"] if slowo in w[9])
    return "Zasady: %d  Z uwagami: %d  Niepodlinkowane: %d  Niezgodne wersje: %d" % (
        len(T["Zasady"]), sum(1 for w in T["Zasady"] if w[8] == "UWAGA"), ile("niepodlinkowana"),
        ile("SYSVOL różna"))


def run(out_dir, log, domena="", login="", haslo="", zrodlo=None, teraz=None):
    """Odczyt, analiza, XLSX. Zwraca (tabele, plik albo None)."""
    log("Odczyt zasad grupy ...")
    f = (zrodlo or zbierz)(domena, login, haslo)
    if f.get("blad"):
        raise RuntimeError("Nie mozna polaczyc z domena: %s" % f["blad"])
    if not lista(f.get("gpo")):  # kazda domena ma co najmniej dwie zasady domyslne
        raise RuntimeError("Nie odczytano zadnej zasady grupy (brak prawa odczytu?).")
    if f.get("sysvol_blad"):
        log("UWAGA: nie odczytano SYSVOL, wersji nie porownano: %s" % f["sysvol_blad"])
    T = analizuj(f)
    log("Domena %s, kontroler %s. %s" % (f.get("domena"), f.get("serwer"), licznik(T)))
    return T, wspolne_ad.zapisz_raport(KOLUMNY, T, out_dir, "gpo", teraz or datetime.datetime.now(), log)


def gui(root):
    wspolne_ad.okno(root, "Zasady grupy", KOLUMNY,
                    "Puste pola = bieżąca domena i zalogowany użytkownik. Kolejność 1 = najwyższy priorytet w "
                    "danym miejscu. Program tylko czyta.", "Sprawdź", licznik,
                    lambda out, log, d, u, h: run(out, log, d, u, h))


def bez_okna():
    """--bez-okna [folder]: raport bez okna."""
    i = sys.argv.index("--bez-okna")
    out = sys.argv[i + 1] if len(sys.argv) > i + 1 else os.path.join(APP_DIR, "OUTPUT", "Zasady grupy")
    run(out, print)


def selftest():
    import tempfile
    import openpyxl

    g1, g2, g3, obcy = ("{%s-0000-0000-0000-000000000000}" % (c * 8) for c in "ABCD")
    dn = "DC=firma,DC=test"
    link = lambda g, o, d=dn: "[LDAP://cn=%s,cn=policies,cn=system,%s;%d]" % (g.lower(), d, o)
    assert [(x[0], x[2], x[3], x[4]) for x in linki(link(g1, 1) + link(g2, 2))] == \
        [(g2, False, True, 1), (g1, True, False, 2)]
    assert linki(None) == [] and linki(" ") == []
    assert wersje((3 << 16) | 5) == (5, 3) and wersje(-65536) == (0, 65535)

    dobra = {"guid": g1, "nazwa": "=Zła <zasada>", "wersja": 65537, "wersja_sysvol": 65537, "flagi": 0,
             "ustawienia": True, "zmieniona": "2026-12-01T10:00:00", "wmi": True}
    f = {"dn": dn, "gpo": [
        dobra,
        {"guid": g2, "nazwa": "Sieroca", "wersja": 0, "wersja_sysvol": 0, "flagi": 3},
        {"guid": g3, "nazwa": "Rozjechana", "wersja": (2 << 16) | 2, "wersja_sysvol": 1, "flagi": 1,
         "ustawienia": True}],
        "miejsca": [
            {"dn": "OU=B/C," + dn, "klasa": "organizationalUnit", "opcje": 1, "link": link(g3, 1)},
            {"dn": dn, "klasa": "domainDNS", "link": link(g1, 2) + link(g3, 1) + link(obcy, 0)},
            {"dn": "CN=Centrala,CN=Sites,CN=Configuration," + dn, "klasa": "site",
             "link": link(obcy, 0, "DC=inna,DC=test")}],
        "foldery": [g1.lower(), g2, g3, obcy, "PolicyDefinitions"]}
    T = analizuj(f)
    Z = {w[0]: w for w in T["Zasady"]}
    assert Z["=Zła <zasada>"][8] == "OK" and Z["=Zła <zasada>"][1] == "1 (włączonych 1)", Z
    for slowo in ("niepodlinkowana", "pusta", "obie części"):
        assert slowo in Z["Sieroca"][9], slowo
    for slowo in ("wszystkie linki wyłączone", "wyłączona część użytkownika", "SYSVOL różna"):
        assert slowo in Z["Rozjechana"][9], slowo
    assert "komputera" not in Z["Rozjechana"][9] and Z["Rozjechana"][3] == "2 / 1"
    assert "bez zasady w AD" in Z[obcy][9] and len(T["Zasady"]) == 4
    L = T["Linki"]
    assert L[0][1] == "domena" and L[0][2] == 1 and L[0][6] == "UWAGA" and L[-1][1] == "lokacja"
    assert any(w[3] == "(blokada dziedziczenia)" for w in L) and "innej domeny" in L[-1][7]
    assert [w[5] for w in L if w[3] == "=Zła <zasada>"] == ["tak"]

    # brak SYSVOL: jednej zasady a calego udzialu to rozne rzeczy, zadna nie jest "OK"
    brak = analizuj({"dn": dn, "gpo": dict(dobra, wersja_sysvol=None, brak_sysvol=True)})["Zasady"][0]
    assert brak[3] == "1 / brak" and "brak plików" in brak[9]
    nie = analizuj({"dn": dn, "sysvol_blad": "Odmowa", "gpo": dict(dobra, wersja_sysvol=None)})["Zasady"][0]
    assert nie[3] == "1 / ?" and "Odmowa" in nie[9] and nie[8] == "UWAGA"

    tmp = tempfile.mkdtemp()
    linie = []
    T, plik = run(tmp, linie.append, zrodlo=lambda *a: f)
    wb = openpyxl.load_workbook(plik)
    komorka = [c for r in wb["Zasady"].iter_rows() for c in r if c.value == "=Zła <zasada>"]
    assert wb.sheetnames == list(KOLUMNY) and komorka[0].data_type == "s"
    for zle in ({"blad": "Brak domeny"}, {"gpo": []}):
        try:
            run(tmp, linie.append, zrodlo=lambda *a: zle)
        except RuntimeError:
            pass
        else:
            raise AssertionError(zle)

    if sys.platform == "win32":
        assert zbierz("nie-ma-takiej-domeny.test").get("blad")
    print("selftest OK")
