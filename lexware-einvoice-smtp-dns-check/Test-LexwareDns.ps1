<#
.SYNOPSIS
  Prueft die fuer Lexware benoetigten SPF-, DKIM- und DMARC-DNS-Eintraege.

.DESCRIPTION
  Das Skript ist rein lesend. Es loest die TXT-Records fuer die uebergebene Domain
  auf, prueft die beiden Cegedim-SPF-Includes, vergleicht den Lexware-DKIM-Schluessel
  und prueft die DMARC-Policy p=reject.

.PARAMETER Domain
  DNS-Domain, fuer die SPF- und DMARC-Pruefung ausgefuehrt wird.

.PARAMETER Account
  Lexware-Accountname. Daraus wird der DKIM-Selector
  ceg-<Account>._domainkey.<Domain> gebildet.

.EXAMPLE
  .\Test-LexwareDns.ps1 -Domain "firma.de" -Account "12345"
#>
[CmdletBinding()]
param(
    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Domain,

    [Parameter()]
    [ValidateNotNullOrEmpty()]
    [string]$Account
)

# Plausible Platzhalter; beide Werte koennen auch direkt hier eingetragen werden,
# falls das Skript aus dem Explorer oder ohne Kommandozeilenparameter gestartet wird.
$DomainWasProvided = -not [string]::IsNullOrWhiteSpace($Domain)
$AccountWasProvided = -not [string]::IsNullOrWhiteSpace($Account)

if (-not $DomainWasProvided)  { $Domain  = "deinedomain.de" }
if (-not $AccountWasProvided) { $Account = "dein-accountname" }

# Erwarteter Lexware-DKIM-Schluessel: nur der Inhalt des DKIM-Tags p=.
$ExpectedDkimKey = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDIOhDAvO6UnQQeDTedh4KliGeZ55X1ESlZ9em8VYgc0APGaSMEj+9BTz4a6nQTGw7Bxagny1MYTmR6k6OJPVoLyMhsrZU/Y51VwFW6WLg3biSoZz/IkFjmvGPWEsAdZ6uTuSv7at2uibTa4lOOiP/cBj5Tp3yIvtbUj8XXeXeNHQIDAQAB"
$script:HasFailure = $false

# --- Hilfsfunktionen ---
function Write-Result {
    param(
        [Parameter(Mandatory)]
        [bool]$Ok,

        [Parameter(Mandatory)]
        [string]$Message
    )

    if ($Ok) {
        Write-Host "[OK]   $Message" -ForegroundColor Green
    } else {
        Write-Host "[WARN] $Message" -ForegroundColor Red
        $script:HasFailure = $true
    }
}

function Get-TxtRecords {
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    try {
        $records = Resolve-DnsName -Name $Name -Type TXT -DnsOnly -ErrorAction Stop
        return @(
            $records |
                Where-Object { $_.Strings } |
                ForEach-Object { $_.Strings -join "" }
        )
    } catch {
        return @()
    }
}

# Normalisieren: Domain bereinigen und Accountnamen fuer den DNS-Namen kleinschreiben.
$Domain = $Domain.Trim().TrimEnd(".").ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($Domain) -or $Domain -eq "deinedomain.de") {
    Write-Host "[WARN] Bitte eine echte Domain mit -Domain angeben (Standard: deinedomain.de ist nur ein Platzhalter)." -ForegroundColor Red
    exit 2
}

$AccountForHost = (($Account -replace '\s', '').Trim()).ToLowerInvariant()
if ([string]::IsNullOrWhiteSpace($AccountForHost) -or $AccountForHost -eq "dein-accountname") {
    Write-Host "[WARN] Bitte einen echten Lexware-Accountnamen mit -Account angeben (Standard: dein-accountname ist nur ein Platzhalter)." -ForegroundColor Red
    exit 2
}

$DkimHost = "ceg-$AccountForHost._domainkey.$Domain"

Write-Host "DNS-Prüfung für $Domain (Lexware-Account: $Account)"
Write-Host ""

# --- SPF ---
$spfRecords = Get-TxtRecords -Name $Domain |
    Where-Object { $_ -match '^v=spf1(?:\s|$)' }

$spfRecord = $spfRecords | Select-Object -First 1

if (-not $spfRecord) {
    Write-Result $false "Kein SPF-Record für $Domain gefunden."
} else {
    $hasCegedimE = $spfRecord -match '(?i)(^|\s)include:_spf-e\.cegedim\.fr(\s|$)'
    $hasCegedimI = $spfRecord -match '(?i)(^|\s)include:_spf-i\.cegedim\.fr(\s|$)'

    Write-Result $hasCegedimE "SPF enthält include:_spf-e.cegedim.fr"
    Write-Result $hasCegedimI "SPF enthält include:_spf-i.cegedim.fr"

    if ($spfRecords.Count -gt 1) {
        Write-Result $false "Mehrere SPF-Records gefunden; für eine Domain sollte nur ein SPF-Record veröffentlicht sein."
    }
}

# --- DKIM: Selector/Hostname und Schlüssel vergleichen ---
$dkimRecords = Get-TxtRecords -Name $DkimHost
$dkimRecord = $dkimRecords |
    Where-Object { $_ -match '(?i)(^|;)\s*p\s*=' } |
    Select-Object -First 1

if (-not $dkimRecord) {
    Write-Result $false "Kein DKIM-TXT-Record unter $DkimHost gefunden."
} else {
    $keyMatch = [regex]::Match($dkimRecord, '(?i)(?:^|;)\s*p\s*=\s*([^;]*)')
    $actualDkimKey = ""

    if ($keyMatch.Success) {
        $actualDkimKey = ($keyMatch.Groups[1].Value -replace '\s', '')
    }

    $expectedKeyNormalized = ($ExpectedDkimKey -replace '\s', '')

    if ($actualDkimKey -ceq $expectedKeyNormalized) {
        Write-Result $true "DKIM-Schlüssel unter $DkimHost stimmt exakt mit dem erwarteten Lexware-Schlüssel überein."
    } else {
        Write-Result $false "DKIM-Schlüssel unter $DkimHost fehlt oder weicht vom erwarteten Schlüssel ab."
    }

    if ($dkimRecord -notmatch '(?i)(^|;)\s*v\s*=\s*DKIM1\s*(?:;|$)') {
        Write-Result $false "Der DKIM-Record enthält nicht v=DKIM1."
    } else {
        Write-Result $true "DKIM-Version v=DKIM1 gefunden."
    }
}

# --- DMARC ---
$dmarcHost = "_dmarc.$Domain"
$dmarcRecords = Get-TxtRecords -Name $dmarcHost |
    Where-Object { $_ -match '(?i)^v=DMARC1(?:;|$)' }

if (-not $dmarcRecords) {
    Write-Result $false "Kein DMARC-Record unter $dmarcHost gefunden."
} else {
    Write-Result $true "DMARC-Record unter $dmarcHost gefunden."

    $dmarcRecord = $dmarcRecords | Select-Object -First 1
    if ($dmarcRecord -match '(?i)(^|;)\s*p\s*=\s*reject\s*(?:;|$)') {
        Write-Result $true "DMARC-Policy ist p=reject."
    } else {
        Write-Result $false "DMARC-Policy ist nicht p=reject."
    }

    if ($dmarcRecords.Count -gt 1) {
        Write-Result $false "Mehrere DMARC-Records gefunden; es sollte nur einen geben."
    }
}

Write-Host ""
Write-Host "DKIM geprüft unter: $DkimHost"

if ($script:HasFailure) {
    exit 1
}

exit 0
