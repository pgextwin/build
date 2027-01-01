@echo off
setlocal
set "PGSODIUM_KEY_FILE=%~dp0pgsodium_root.key"
if exist "%PGSODIUM_KEY_FILE%" goto :emit
powershell.exe -NoLogo -NoProfile -NonInteractive -Command "$b=New-Object byte[] 32; $r=[System.Security.Cryptography.RandomNumberGenerator]::Create(); try{$r.GetBytes($b)}finally{$r.Dispose()}; $h=($b|ForEach-Object{$_.ToString('x2')}) -join ''; [IO.File]::WriteAllText($env:PGSODIUM_KEY_FILE, $h, (New-Object System.Text.UTF8Encoding($false)))"
if errorlevel 1 exit /b 1
:emit
if not exist "%PGSODIUM_KEY_FILE%" exit /b 1
set /p KEY_HEX=<"%PGSODIUM_KEY_FILE%"
<nul set /p "=%KEY_HEX%"
exit /b 0
