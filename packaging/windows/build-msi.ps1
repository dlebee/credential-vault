# Builds the MSI with WiX v5, much as dlebee/k8s-buddy does:
#   packaging/windows/build-msi.ps1 -AppDir 'apps/windows/dist/Credential Vault' -Out credential-vault.msi
# AppDir is what "go run ./apps/windows/build" made. Sign its programs first, then the MSI.
param(
	[Parameter(Mandatory = $true)][string] $AppDir,
	[Parameter(Mandatory = $true)][string] $Out
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$AppDir = (Resolve-Path -LiteralPath $AppDir).Path
$Out = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)

# MSI versions are numbers only: 1.2.3-rc.1 installs as 1.2.3, a development version as 0.0.0.
$version = (Get-Content -LiteralPath (Join-Path $AppDir 'version.txt') -Raw).Trim()
$msiVersion = if ($version -match '^(\d+\.\d+\.\d+)(-|$)') { $Matches[1] } else { '0.0.0' }

$wixVersion = '5.0.2'
# Pinned: WiX builds the MSI before it is signed, so a changed tool would get signed too.
$pinned = [ordered]@{
	'wix'                    = 'F30EF0C74E2A986126539C5780BE93AC24E8136EAF723B1937B26272703AE173'
	'wixtoolset.ui.wixext'   = '5EF2C707614B9F70B6BBADD2D4ABCB4124EFEE215E9B16BFBC80113079A604C7'
	'wixtoolset.util.wixext' = 'DDA1CC1B4D3B2305B1246F167C6AF6FCDED5000BE84B3BBFF3DDA4F442BF4740'
}
$work = Join-Path ([IO.Path]::GetTempPath()) "credential-vault-msi-$([guid]::NewGuid())"
$feed = Join-Path $work 'feed'
New-Item -ItemType Directory -Path $feed | Out-Null
try {
	$ext = @()
	foreach ($id in $pinned.Keys) {
		$pkg = Join-Path $feed "$id.$wixVersion.nupkg"
		Invoke-WebRequest "https://api.nuget.org/v3-flatcontainer/$id/$wixVersion/$id.$wixVersion.nupkg" -OutFile $pkg -UseBasicParsing
		if ((Get-FileHash $pkg -Algorithm SHA256).Hash -ne $pinned[$id]) { throw "hash mismatch for $id" }
		if ($id -eq 'wix') { continue }
		Copy-Item $pkg "$pkg.zip"
		Expand-Archive "$pkg.zip" -DestinationPath (Join-Path $work $id)
		Remove-Item "$pkg.zip"
		$dll = @(Get-ChildItem (Join-Path $work $id) -Filter '*.wixext.dll' -Recurse)[0].FullName
		if (-not $dll) { throw "no extension in $id" }
		$ext += '-ext', $dll
	}
	# From the checked files only, and for this build only.
	$config = Join-Path $work 'nuget.config'
	"<configuration><packageSources><clear /><add key=`"local`" value=`"$feed`" /></packageSources></configuration>" | Set-Content $config
	dotnet tool install wix --version $wixVersion --tool-path (Join-Path $work 'bin') --configfile $config | Out-Host
	if ($LASTEXITCODE -ne 0) { throw 'wix install failed' }
	$wix = Join-Path $work 'bin\wix.exe'

	# The license page wants RTF.
	$text = (Get-Content (Join-Path $root 'LICENSE') -Raw).Replace('\', '\\').Replace('{', '\{').Replace('}', '\}') -replace "`r?`n", "\par`n"
	$rtf = Join-Path $work 'license.rtf'
	"{\rtf1\ansi\deff0{\fonttbl{\f0 Consolas;}}\f0\fs16 $text}" | Set-Content $rtf -Encoding ascii

	New-Item -ItemType Directory -Force -Path (Split-Path $Out) | Out-Null
	& $wix build (Join-Path $PSScriptRoot 'credential-vault.wxs') -arch x64 @ext -pdbtype none -intermediateFolder (Join-Path $work 'obj') `
		-d "Version=$msiVersion" -d "AppDir=$AppDir" -d "LicenseRtf=$rtf" -d "Art=$PSScriptRoot" -o $Out
	if ($LASTEXITCODE -ne 0) { throw "wix build failed ($LASTEXITCODE)" }
	& $wix msi validate $Out
	if ($LASTEXITCODE -ne 0) { throw "the MSI breaks Windows Installer's rules ($LASTEXITCODE)" }
	Write-Host "built $Out ($version, Windows Installer version $msiVersion)"
} finally {
	Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $work
}
