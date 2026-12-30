param([string]$Url, [string]$Sha256)

$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $true

function Get-VerifiedArchive($Url, $Sha256, $File) {
    curl.exe -fsSL --retry 3 $Url -o $File
    if ((Get-FileHash $File -Algorithm SHA256).Hash -ne $Sha256) {
        throw "SHA-256 mismatch for $Url"
    }
}

$root = Join-Path $env:RUNNER_TEMP 'strawberry'
$zip = "$root.zip"
Get-VerifiedArchive $Url $Sha256 $zip
[IO.Compression.ZipFile]::ExtractToDirectory($zip, $root)

# The non-portable ZIPs have fixed build and install paths. Keep MakeMaker
# and the linker away from the runner's preinstalled C:\strawberry.
if (!(Test-Path "$root\portable.perl")) {
    foreach ($config in 'Config.pm', 'Config_heavy.pl') {
        $path = "$root\perl\lib\$config"
        $text = [IO.File]::ReadAllText($path)
        $text = $text -replace 'C:\\\\strawberry', $root.Replace('\', '\\')
        $text = $text -replace 'C:\\strawberry', $root
        [IO.File]::WriteAllText($path, $text)
    }
}

$bins = "$root\perl\site\bin", "$root\perl\bin", "$root\c\bin"
$env:PATH = ($bins -join ';') + ";$env:PATH"
$bins | Add-Content $env:GITHUB_PATH
$site = perl -MConfig -e 'print $Config{installsitearch}'
if ($site -ne "$root\perl\site\lib") {
    throw "Unexpected module installation path $site"
}

# These releases predate cpanm or ship an old client. Use the same pinned
# sources as the Perl 5.6 job for the missing or outdated modules.
$version = [version](perl -MConfig -e 'print $Config{version}')
$make = perl -MConfig -e 'print $Config{make}'
$pins = Get-Content "$PSScriptRoot\legacy-perl-deps.txt"

function Install-CpanDistribution($Name) {
    $path, $hash = ($pins -like "*/$Name-*.tar.gz *") -split ' '
    $archive = Split-Path $path -Leaf
    $dist = $archive -replace '\.tar\.gz$'
    $file = Join-Path $env:RUNNER_TEMP $archive
    Get-VerifiedArchive "https://cpan.metacpan.org/authors/id/$path" $hash $file
    tar.exe -xzf $file -C $env:RUNNER_TEMP
    Push-Location (Join-Path $env:RUNNER_TEMP $dist)
    try {
        if ($Name -eq 'CryptX' -and $version -eq [version]'5.8.8') {
            # Include MinGW's declaration before XSUB.h defines its signal macro.
            perl Makefile.PL 'OPTIMIZE=-s -O2 -include signal.h'
        } else {
            perl Makefile.PL
        }
        & $make
        & $make install
    } finally {
        Pop-Location
    }
}

if ($version -lt [version]'5.12') {
    Install-CpanDistribution 'Test-Simple'
}
if ($version -lt [version]'5.14') {
    Install-CpanDistribution 'JSON'
    Install-CpanDistribution 'Compress-Raw-Zlib'
}
Install-CpanDistribution 'CryptX'
