# Builds Ice for Windows: build\ice.exe, and build\ice-cli.exe for a terminal and for agents, with SDL3.dll beside them. With "test" it runs the tests instead.
# Needs Odin (dev-2026-11), which brings SDL 3, and the C++ build tools of Visual Studio.
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

$root = (odin root).Trim()
New-Item -ItemType Directory -Force build | Out-Null
Copy-Item "$root\vendor\sdl3\SDL3.dll" build -Force

if ($args[0] -eq "test") {
	odin test src -out:build\ice-tests.exe -debug
} else {
	odin build src -out:build\ice.exe -o:speed -subsystem:windows
	if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
	odin build src -out:build\ice-cli.exe -o:speed -subsystem:console -define:ICE_CONSOLE=true
}
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "Done: $PSScriptRoot\build"
