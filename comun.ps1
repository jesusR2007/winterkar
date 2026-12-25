# Cifrado AES-256 con sello HMAC-SHA256. La llave sale de la contraseña con PBKDF2.
# Formato: WKAR1 | sal (16) | vector (16) | datos | sello (32)
Add-Type -AssemblyName System.IO.Compression
$Marca = [Text.Encoding]::ASCII.GetBytes("WKAR1")
$Vueltas = 600000

function Get-Bytes([Security.SecureString]$Clave) {
  $p = [Runtime.InteropServices.Marshal]::SecureStringToGlobalAllocUnicode($Clave)
  try { [Text.Encoding]::UTF8.GetBytes([Runtime.InteropServices.Marshal]::PtrToStringUni($p)) }
  finally { [Runtime.InteropServices.Marshal]::ZeroFreeGlobalAllocUnicode($p) }
}
function Get-Llaves([Security.SecureString]$Clave, [byte[]]$Sal) {
  $k = New-Object Security.Cryptography.Rfc2898DeriveBytes((Get-Bytes $Clave), $Sal, $Vueltas, [Security.Cryptography.HashAlgorithmName]::SHA256)
  @{ Aes = $k.GetBytes(32); Sello = $k.GetBytes(32) }
}
function Protect-Datos([byte[]]$Datos, [Security.SecureString]$Clave) {
  $azar = [Security.Cryptography.RandomNumberGenerator]::Create()
  $sal = New-Object byte[] 16; $azar.GetBytes($sal)
  $iv = New-Object byte[] 16; $azar.GetBytes($iv)
  $k = Get-Llaves $Clave $sal
  $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $k.Aes; $aes.IV = $iv
  $c = $aes.CreateEncryptor().TransformFinalBlock($Datos, 0, $Datos.Length)
  $m = New-Object IO.MemoryStream
  foreach ($b in @($Marca, $sal, $iv, $c)) { $m.Write($b, 0, $b.Length) }
  $sello = (New-Object Security.Cryptography.HMACSHA256(, $k.Sello)).ComputeHash($m.ToArray())
  $m.Write($sello, 0, 32)
  , $m.ToArray()
}
# Devuelve nada si la contraseña no es la correcta o si el archivo cambió.
function Unprotect-Datos([byte[]]$Todo, [Security.SecureString]$Clave) {
  $n = $Todo.Length - 32
  if ($n -lt 53 -or [Text.Encoding]::ASCII.GetString($Todo, 0, 5) -cne "WKAR1") { return $null }
  $sal = [byte[]]$Todo[5..20]; $iv = [byte[]]$Todo[21..36]
  $k = Get-Llaves $Clave $sal
  $sello = (New-Object Security.Cryptography.HMACSHA256(, $k.Sello)).ComputeHash($Todo, 0, $n)
  $dif = 0; for ($i = 0; $i -lt 32; $i++) { $dif = $dif -bor ($sello[$i] -bxor $Todo[$n + $i]) }
  if ($dif) { return $null }
  $aes = [Security.Cryptography.Aes]::Create(); $aes.Key = $k.Aes; $aes.IV = $iv
  , $aes.CreateDecryptor().TransformFinalBlock($Todo, 37, $n - 37)
}
