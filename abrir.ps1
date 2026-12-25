# Abre los archivos .cif que estén en la misma carpeta que este script (o en -Origen) y los deja en -Destino.
# Si alguien cambió aunque sea un byte, no se abre.
param([Security.SecureString]$Clave, [string]$Origen, [string]$Destino)
$ErrorActionPreference = "Stop"
. "$PSScriptRoot\comun.ps1"
if (-not $Origen) { $Origen = if (Test-Path "$PSScriptRoot\*.cif") { $PSScriptRoot } else { "$(Split-Path $PSScriptRoot)\salida" } }
if (-not $Destino) { $Destino = "$Origen\winterkar-abierto" }
$cif = @(Get-ChildItem "$Origen\winterkar-*.cif" -File -ErrorAction SilentlyContinue)
if (-not $cif) { Write-Host "No encontré archivos .cif en $Origen"; exit 1 }
if (Test-Path $Destino) { Write-Host "Ya existe $Destino. Muévela o cámbiale el nombre para no encimar archivos."; exit 1 }
if (-not $Clave) { $Clave = Read-Host "Contraseña" -AsSecureString }

$abiertos = foreach ($f in $cif) {
  $d = Unprotect-Datos ([IO.File]::ReadAllBytes($f.FullName)) $Clave
  if ($null -eq $d) { Write-Host "$($f.Name): la contraseña no es correcta o el archivo fue modificado. No se abrió nada."; exit 1 }
  , $d
}
$base = [IO.Path]::GetFullPath($Destino).TrimEnd("\") + "\"
$n = 0
foreach ($d in $abiertos) {
  $z = New-Object IO.Compression.ZipArchive((New-Object IO.MemoryStream(, $d)))
  foreach ($e in $z.Entries) {
    $ruta = [IO.Path]::GetFullPath($base + $e.FullName.Replace("/", "\"))
    if (-not $ruta.StartsWith($base)) { throw "El archivo tiene una ruta no válida." }
    [IO.Directory]::CreateDirectory((Split-Path $ruta)) | Out-Null
    $s = $e.Open(); $o = [IO.File]::Create($ruta); $s.CopyTo($o); $o.Dispose(); $s.Dispose(); $n++
  }
  $z.Dispose()
}
Write-Host "Listo: $n archivos en $Destino"
