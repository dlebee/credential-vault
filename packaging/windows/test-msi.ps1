# Installs, repairs and removes an MSI on this PC, as an administrator, and checks what is left.
# For a test machine: it refuses where Credential Vault is installed or has vaults.
#   packaging/windows/test-msi.ps1 credential-vault.msi
param([Parameter(Mandatory = $true, Position = 0)][string] $Msi)
$ErrorActionPreference = 'Stop'
$Msi = (Resolve-Path -LiteralPath $Msi).Path
$program = Join-Path $env:ProgramFiles 'Credential Vault'
$data = Join-Path $env:ProgramData 'CredentialVault'
$link = Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Credential Vault.lnk'
foreach ($p in $program, $data) { if (Test-Path -LiteralPath $p) { throw "$p is there: not a test machine" } }

function Invoke-Msi([string] $what) {
	$log = Join-Path ([IO.Path]::GetTempPath()) 'credential-vault-msi.log'
	$p = Start-Process msiexec.exe -ArgumentList "$what `"$Msi`" /qn /norestart /l*v `"$log`"" -Wait -PassThru
	if ($p.ExitCode -notin 0, 3010) {
		Get-Content $log | Select-String 'WixQuietExec|return value 3' -Context 2, 0 | Out-Host
		throw "msiexec $what ended with $($p.ExitCode)"
	}
	Write-Host "msiexec $what ok"
}
function Assert-That([bool] $ok, [string] $what) { if (-not $ok) { throw "not so: $what" }; Write-Host "  $what" }
function Test-Installed {
	$s = Get-CimInstance Win32_Service -Filter "Name='CredentialVault'"
	Assert-That ($s.StartName -eq 'NT SERVICE\CredentialVault') 'the service has its own account'
	Assert-That ($s.PathName -eq "`"$program\cv-service.exe`" service CredentialVault") 'the service runs the installed program'
	Assert-That (Test-Path $link) 'it is in the Start menu'
	$open = (Get-Acl $program).Access | Where-Object { $_.IdentityReference -match 'Users|Everyone|INTERACTIVE' -and "$($_.FileSystemRights)" -match 'Write|Modify|FullControl' }
	Assert-That (-not $open) 'only administrators can change the program'
}
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')

Invoke-Msi '/i'; Test-Installed
& "$program\cv-service.exe" az-path
if ($LASTEXITCODE -ne 0) { throw 'az-path' }
Set-Content (Join-Path $data 'mine.txt') 'mine'
Start-Service CredentialVault

Remove-Item -LiteralPath "$program\cv.exe"
Invoke-Msi '/fa'; Test-Installed
Assert-That (Test-Path "$program\cv.exe") 'a repair brings files back'
Assert-That ([Environment]::GetEnvironmentVariable('Path', 'Machine') -like "$program\bin;*") 'a repair keeps az'

Invoke-Msi '/x'
Assert-That (-not (Get-Service CredentialVault -ErrorAction SilentlyContinue)) 'the service is gone'
Assert-That (-not (Test-Path -LiteralPath $program)) 'the program is gone'
Assert-That (-not (Test-Path $link)) 'it is not in the Start menu'
Assert-That ([Environment]::GetEnvironmentVariable('Path', 'Machine') -eq $path) 'the system PATH is as before'
Assert-That ((Get-Content (Join-Path $data 'mine.txt')) -eq 'mine') 'the vaults stay'
Remove-Item -LiteralPath $data -Recurse -Force
