# Test-LexwareDns.ps1

Dieses PowerShell-Skript prüft schreibgeschützt, ob die für den Versand von Rechnungen über einen eigenen Mailserver mit Lexware erforderlichen DNS-Einstellungen für **SPF, DKIM und DMARC** vorhanden und passend sind. Es nimmt keine Änderungen an DNS-Einträgen oder am Mailserver vor.

## Was wird geprüft?

### SPF

- Sucht nach einem TXT-Eintrag für die angegebene Domain, der mit `v=spf1` beginnt.
- Prüft, ob der SPF-Eintrag beide Lexware-Includes enthält:
  - `include:_spf-e.cegedim.fr`
  - `include:_spf-i.cegedim.fr`
- Gibt eine Warnung aus, wenn mehr als ein SPF-Eintrag gefunden wird.

### DKIM

- Fragt den TXT-Eintrag unter `ceg-<account>._domainkey.<domain>` ab.
- Für den Selector wird der Accountnamen kleingeschrieben und von Leerzeichen bereinigt.
- Prüft auf `v=DKIM1` und vergleicht den `p=`-Schlüssel mit dem erwarteten öffentlichen Lexware-Schlüssel.

### DMARC

- Sucht nach einem TXT-Eintrag unter `_dmarc.<Domain>`, der mit `v=DMARC1` beginnt.
- Prüft, ob die Richtlinie `p=reject` gesetzt ist.
- Gibt eine Warnung aus, wenn mehr als ein DMARC-Eintrag gefunden wird.

## Voraussetzungen

- Windows PowerShell oder PowerShell mit dem Modul **DnsClient** und dem Cmdlet `Resolve-DnsName`.
- Internet- beziehungsweise DNS-Zugriff für die DNS-Abfragen.

## Parameter

| Parameter | Beschreibung | Standardwert im Skript |
|---|---|---|
| `-Domain` | Zu prüfende Domain | `deinedomain.de` (Platzhalter) |
| `-Account` | Lexware-Accountname für den DKIM-Selector | `dein-accountname` (Platzhalter) |

In der Praxis müssen `-Domain` und `-Account` mit den tatsächlichen Werten angegeben werden. Alternativ können die Werte direkt im Skript hardcodiert und das Skript ohne CLI-Parameter ausgeführt werden.

## Verwendung

```powershell
.\Test-LexwareDns.ps1 -Domain "firma.de" -Account "12345"
```

## Ausgabe und Exitcodes

- `[OK]` wird grün ausgegeben.
- `[WARN]` wird rot ausgegeben.
- Exitcode `0`: Alle Prüfungen bestanden.
- Exitcode `1`: Mindestens eine DNS-Prüfung ist fehlgeschlagen oder hat eine Warnung ergeben.
- Exitcode `2`: Für `-Domain` oder `-Account` wurde ein Platzhalter oder ein leerer Wert verwendet.

## Datenschutz und Sicherheit

Das Skript führt ausschließlich DNS-Abfragen mit `Resolve-DnsName -DnsOnly` aus. Es verändert weder DNS-Einträge noch Einstellungen am Mailserver.
