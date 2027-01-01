# Tries Ice's service on Windows, as an administrator, on a computer that nobody needs: it installs the service, and blocks.
# Then it reads along with real programs. About three minutes.   odin\tests\filter_windows.ps1 ICE CLIENT PREPARE
# ICE is the program, built with -define:ICE_TALKS=true, CLIENT is tests\filter_client, PREPARE is tests\reading_prepare.
#
# The other side is a small Linux of its own (WSL) with addresses that are made for examples, because Windows calls
# everything loopback that stays on one computer, and Ice never blocks that.
param([string]$Ice, [string]$Client, [string]$Prepare)
$ErrorActionPreference = "Continue"
$PSNativeCommandUseErrorActionPreference = $false
$ice = (Resolve-Path $Ice).Path
$client = (Resolve-Path $Client).Path
$prepare = (Resolve-Path $Prepare).Path
$dir = "C:\ice-test"
New-Item -ItemType Directory -Force $dir | Out-Null
$v4 = "198.51.100.10"; $v4b = "198.51.100.11"; $many = (20..29 | ForEach-Object { "198.51.100.$_" }); $names = "198.51.100.53"; $v6 = "2001:db8:1::10"
$curl = "$env:SystemRoot\System32\curl.exe"
$talks = "C:\Windows\Temp\ice-talks.txt"
$line = "\\.\pipe\ice-odin"
$system = "S-1-5-18"
$script:good = 0; $script:bad = 0; $script:from = 0

# ── Helpers ──
function Lines($path) {
	if (-not (Test-Path $path)) { return @() }
	$f = [System.IO.File]::Open($path, "Open", "Read", "ReadWrite,Delete")
	try { $r = New-Object System.IO.StreamReader($f); $text = $r.ReadToEnd() } finally { $f.Dispose() }
	return @($text -split "`r?`n" | Where-Object { $_ -ne "" })
}
function Fresh { $script:from = (Lines "$dir\heard").Count }
function Recent { return @(Lines "$dir\heard" | Select-Object -Skip $script:from) }
function Heard($pattern, $seconds = 5) {
	$until = (Get-Date).AddSeconds($seconds)
	do {
		if (Recent | Where-Object { $_ -match $pattern }) { return $true }
		Start-Sleep -Milliseconds 50
	} while ((Get-Date) -lt $until)
	return $false
}
function Tell($order) { $script:talker.StandardInput.WriteLine($order); $script:talker.StandardInput.Flush() }
function Rules { Fresh; foreach ($order in $args) { Tell $order }; Start-Sleep -Milliseconds 400; Fresh }
function Ok($what, $is) {
	if ($is) { $script:good++; Write-Host "  yes  $what"; return }
	$script:bad++; Write-Host "  NO   $what"
	Recent | Select-Object -Last 8 | ForEach-Object { Write-Host "         $_" }
}
# One request. `ms` is how long it took, `code` is curl's: 0 is fine, 7 is refused.
function Get($url, $program = $curl, $seconds = 6, $more = @()) {
	$watch = [System.Diagnostics.Stopwatch]::StartNew()
	$out = & $program --noproxy "*" -s -S -o NUL -m $seconds -w "%{http_code} from %{remote_ip}" @more $url 2>&1 | Out-String
	$code = $LASTEXITCODE
	$r = [pscustomobject]@{ code = $code; ms = $watch.ElapsedMilliseconds; out = ($out -replace "\s+", " ").Trim() }
	Write-Host "         $url  code $($r.code), $($r.ms) ms, $($r.out)"
	return $r
}
function Quick($r) { return $r.code -ne 0 -and $r.ms -lt 1500 }
function Start-Window {
	$info = New-Object System.Diagnostics.ProcessStartInfo "cmd.exe", "/c `"`"$client`" $line $system >> $dir\heard 2>&1`""
	$info.RedirectStandardInput = $true; $info.UseShellExecute = $false
	$script:talker = [System.Diagnostics.Process]::Start($info)
}
function Part($name) { Write-Host ""; Write-Host "$name" }
function Service-Process { return Get-CimInstance Win32_Service -Filter "Name='IceOdinService'" }

# ── The world ──
Part "the other side"
$watch = [System.Diagnostics.Stopwatch]::StartNew()
curl.exe -fsSL -o "$dir\alpine.tar.gz" https://dl-cdn.alpinelinux.org/alpine/v3.22/releases/x86_64/alpine-minirootfs-3.22.0-x86_64.tar.gz
if ((Get-FileHash "$dir\alpine.tar.gz").Hash -ne "18879884e35b0718f017a50ff85b5e6568279e97233fc42822229585feb2fa4d") { throw "Not the Linux that was expected" }
$env:WSL_UTF8 = "1"
wsl.exe --version
wsl.exe --import other "$dir\other" "$dir\alpine.tar.gz" --version 2
Write-Host "imported with $LASTEXITCODE after $($watch.ElapsedMilliseconds) ms"
$here = (wsl.exe -d other -u root -e wslpath ($PSScriptRoot -replace "\\", "/") | Out-String).Trim()
wsl.exe -d other -u root -e sh -c "uname -r; apk add -q --no-progress python3 openssl; for a in $v4 $v4b $many $names; do ip addr add `$a/24 dev eth0; done; ip -6 addr add $v6/64 dev eth0; ip addr show eth0; sleep 2; mkdir -p /world; cp $here/filter_server.py /world/; cd /world; openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=test -addext subjectAltName=DNS:plain.test,DNS:blocked.test,DNS:second.test -keyout server.key -out server.pem 2>/dev/null; ls -l"
$other = Start-Process wsl.exe -ArgumentList "-d other -u root -e sh -c `"python3 -I /world/filter_server.py /world $(@($v4, $v4b) + $many -join ',') $v6 $names 2>&1`"" -PassThru -NoNewWindow
Get-NetAdapter -IncludeHidden | Where-Object Name -like "*WSL*" | Format-Table Name, ifIndex, Status | Out-String | Write-Host
$adapter = (Get-NetAdapter -IncludeHidden | Where-Object { $_.Name -like "vEthernet*WSL*" } | Select-Object -First 1).ifIndex
New-NetIPAddress -InterfaceIndex $adapter -IPAddress 198.51.100.2 -PrefixLength 24 -SkipAsSource $false | Out-Null
New-NetIPAddress -InterfaceIndex $adapter -IPAddress 2001:db8:1::2 -PrefixLength 64 | Out-Null
Set-NetFirewallHyperVVMSetting -Name "{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}" -DefaultInboundAction Allow -ErrorAction SilentlyContinue
Add-DnsClientNrptRule -Namespace ".test" -NameServers $names
Clear-DnsClientCache
for ($i = 0; $i -lt 15; $i++) { if ((Get "http://${v4}/" -seconds 1).code -eq 0) { break }; Start-Sleep -Milliseconds 250 }
$answers = (Get "http://plain.test/").code -eq 0
if (-not $answers) { Write-Host "Nobody answers, so nothing can be tried."; exit 1 }
Ok "it answers" ((Get "http://plain.test/").code -eq 0)
Ok "over IPv6 as well" ((Get "http://six.test/").code -eq 0)
Resolve-DnsName plain.test -ErrorAction Continue | Out-String | Write-Host

try {
	# ── The service ──
	Part "installing"
	$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
	& $ice service --install --owner $me
	Ok "works" ($LASTEXITCODE -eq 0)
	Start-Window
	Ok "the service answers, and says what it can do" (Heard "^welcome.*Block" 20)
	Lines "$dir\heard" | Select-Object -First 3 | ForEach-Object { Write-Host "         $_" }

	Part "watching"
	Rules "mode watch"
	Get "http://plain.test/slow" -seconds 3 | Out-Null
	Ok "a connection shows with its program and where it went" (Heard "^flow .* TCP ${v4}:80 .*program=C:\\Windows\\System32\\curl.exe")
	Ok "and the name that led there" (Heard "^(flow|named) .*host=plain.test")
	Get "http://ask.test/slow" -seconds 3 | Out-Null
	Ok "another name at the same address isn't mistaken for the first" (Heard "^(flow|named) .*host=ask.test")
	Ok "and how much moved" (Heard "(moved|flow) [0-9]+ .*in=[1-9][0-9]{2}")

	Part "a site"
	Rules "mode rules" "clear" "rule block name=Site site=blocked.test"
	Clear-DnsClientCache
	$first = Get "http://blocked.test/"
	Write-Host "         the first try after a fresh lookup: code $($first.code)"
	Start-Sleep -Milliseconds 300
	Ok "is refused from the second try on, quickly" (Quick (Get "http://blocked.test/"))
	Ok "and says so, with the rule, the name and the program" (Heard "^flow .* Blocked TCP ${v4}:80 host=blocked.test program=C:\\Windows\\System32\\curl.exe.*by=Site")
	Ok "a site below it as well" ((Get "http://www.blocked.test/").code -ne $null -and (Quick (Get "http://www.blocked.test/")))
	Copy-Item $curl "$dir\another.exe"
	Ok "another program goes on to the same address" ((Get "http://plain.test/" "$dir\another.exe").code -eq 0)
	Fresh
	$slow = Get "http://slow.blocked.test/slow" -seconds 8
	Ok "what was quicker than the filter is cut" ($slow.code -ne 0 -and $slow.ms -lt 3000)
	Rules "clear"
	Ok "without the rule it goes on again" ((Get "http://blocked.test/").code -eq 0)

	Part "an address, a program, a port"
	Rules "clear" "rule block name=Address address=$v4b"
	Ok "an address is refused, quickly" (Quick (Get "http://${v4b}/"))
	Ok "and says so" (Heard "Blocked TCP ${v4b}:80 .*curl.exe.*by=Address")
	Ok "the one beside it isn't" ((Get "http://${v4}/").code -eq 0)
	Rules "clear" "rule block name=Network address=198.51.100.8/30 port=80" "rule block name=Six address=${v6}"
	Ok "a network is" (Quick (Get "http://${v4}/"))
	Ok "IPv6 is" (Quick (Get "http://[${v6}]/"))
	Ok "and says so" (Heard "Blocked TCP 2001:db8:1::10:80 .*by=Six")
	Rules "clear" "rule block name=Program path=$dir\another.exe"
	Ok "a program is" (Quick (Get "http://plain.test/" "$dir\another.exe"))
	Ok "and says so" (Heard "Blocked .*program=C:\\ice-test\\another.exe.*by=Program")
	Ok "another one isn't" ((Get "http://plain.test/").code -eq 0)
	Rules "clear" "rule block name=Port port=443 address=198.51.100.0/24"
	Ok "a port is" (Quick (Get "https://${v4}/" -more @("-k")))
	Ok "another one isn't" ((Get "http://${v4}/").code -eq 0)
	Rules "clear" "rule allow name=First address=$v4" "rule block name=Second address=198.51.100.0/24"
	Ok "the first rule that fits decides" ((Get "http://${v4}/").code -eq 0)
	Ok "then the next" (Quick (Get "http://${v4b}/"))
	Rules "clear"

	Part "a new rule cuts what is open"
	foreach ($case in @(@("IPv4", "http://${v4}/slow", $v4), @("IPv6", "http://[${v6}]/slow", $v6))) {
		Rules "clear"
		$p = Start-Process $curl -ArgumentList "--noproxy * -s -S -m 15 -o NUL $($case[1])" -PassThru -NoNewWindow
		$null = $p.Handle
		$is_seen = Heard "^flow .*curl.exe" 8
		$cut = [System.Diagnostics.Stopwatch]::StartNew()
		Tell "rule block name=Late address=$($case[2])"
		$p.WaitForExit(16000) | Out-Null
		Ok "over $($case[0]), after $($cut.ElapsedMilliseconds) ms with $($p.ExitCode)" ($is_seen -and $p.ExitCode -ne 0 -and $cut.ElapsedMilliseconds -lt 2000)
		Ok "and says so" (Heard "by=Late")
	}
	Rules "clear"

	Part "asking"
	Rules "mode ask" "answer yes"
	$r = Get "http://ask.test/"
	Ok "the first try is refused, quickly" (Quick $r)
	Ok "the question names the program and the site" (Heard "^ask [0-9]+ C:\\Windows\\System32\\curl.exe ${v4}:80 host=ask.test")
	Start-Sleep -Milliseconds 300
	Ok "the next try gets through" ((Get "http://ask.test/").code -eq 0)
	Fresh; Get "http://ask.test/" | Out-Null
	Ok "and isn't asked about" (-not (Heard "^ask" 1))
	Rules "answer no"
	Ok "no refuses it" (Quick (Get "http://second.test/"))
	Ok "and says so" (Heard "Ask Mode")
	Ok "the next try as well" (Quick (Get "http://second.test/"))
	Rules "answer never"
	Ok "without an answer it is refused at first" (Quick (Get "http://six.test/"))
	Ok "the question ends by itself" (Heard "^over" 10)
	Start-Sleep -Milliseconds 300
	Ok "and then it goes on" ((Get "http://six.test/").code -eq 0)
	Rules "answer yes"
	$through = 0; $asked = 0
	# Windows says what it refused when it likes, usually within a second. A person takes longer to answer than that.
	$waits = @()
	for ($i = 0; $i -lt 10; $i++) {
		$url = "http://many$i.test/"
		$watch = [System.Diagnostics.Stopwatch]::StartNew()
		$is_refused = (Get $url).code -ne 0
		if ((Heard "^ask .*host=many$i.test") -and $is_refused) { $asked++ }
		$waits += $watch.ElapsedMilliseconds
		Start-Sleep -Milliseconds 300
		if ((Get $url).code -eq 0) { $through++ }
	}
	Ok "ten more sites: $asked were asked about, after $($waits -join ', ') ms, and $through got through at the second try" ($asked -eq 10 -and $through -eq 10)
	Ok "a question comes within two seconds" (($waits | Measure-Object -Maximum).Maximum -lt 2000)
	Rules "mode rules" "clear"

	Part "Lockdown"
	try {
		$near = (wsl.exe -d other -u root -e sh -c "ip -4 -o addr show eth0 | head -1 | tr -s ' ' | cut -d' ' -f4 | cut -d/ -f1" | Out-String).Trim()
		Rules "rule allow name=Fine address=$v4b" "mode lockdown"
		Ok "outside is refused, quickly" (Quick (Get "http://${v4}/"))
		Ok "and says so" (Heard "Blocked .*by=Lockdown Mode")
		Ok "over IPv6 too" (Quick (Get "http://[${v6}]/"))
		Ok "a rule lets something through" ((Get "http://${v4b}/").code -eq 0)
		$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback, 0); $listener.Start()
		$own = [System.Net.Sockets.TcpClient]::new(); $own.Connect([System.Net.IPAddress]::Loopback, $listener.LocalEndpoint.Port)
		Ok "this computer goes on" ($own.Connected)
		$own.Dispose(); $listener.Stop()
		$answer = Test-NetConnection $near -Port 80 -InformationLevel Quiet -WarningAction SilentlyContinue
		Write-Host "         the network nearby ($near): $answer"
	} finally { Rules "mode watch" "clear" }
	Ok "afterwards everything goes on" ((Get "https://github.com/" -seconds 15).code -eq 0)

	Part "a service that is killed"
	Rules "mode rules" "clear" "rule block name=Kept address=$v4"
	Ok "with a rule" (Quick (Get "http://${v4}/"))
	netsh wfp show filters file=$dir\before.xml | Out-Null
	Ok "its filters are in Windows' list" ((Get-Content "$dir\before.xml" -Raw) -match "Ice: Kept")
	Stop-Process -Id (Service-Process).ProcessId -Force
	$r = Get "http://${v4}/"
	Ok "takes them along at once" ($r.code -eq 0)
	Fresh
	Ok "Windows starts it again" (Heard "^welcome.*Block" 30)
	Start-Sleep -Milliseconds 500
	Ok "and it remembers the rules" (Quick (Get "http://${v4}/"))

	Part "removing"
	& $ice service --install --owner $me
	Ok "an update works while it runs" ($LASTEXITCODE -eq 0)
	& $ice service --remove
	Ok "works" ($LASTEXITCODE -eq 0)
	Get-Item "C:\Program Files\Ice Odin", "C:\ProgramData\Ice Odin" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "         left: $($_.FullName)"; Get-ChildItem -Recurse $_.FullName | ForEach-Object { Write-Host "         left: $($_.FullName)" } }
	Ok "everything goes through" ((Get "http://${v4}/").code -eq 0)
	netsh wfp show filters file=$dir\after.xml | Out-Null
	Ok "no filter is left" (-not ((Get-Content "$dir\after.xml" -Raw) -match "Ice: "))
	Ok "nor what told of lookups" (-not ((logman.exe query -ets | Out-String) -match "Ice Odin"))
	Ok "nor the service" ($null -eq (Service-Process))
	Ok "nor its folders" (-not (Test-Path "C:\Program Files\Ice Odin") -and -not (Test-Path "C:\ProgramData\Ice Odin"))

	# From here on Ice's real window talks to the service. Another one beside it would send its own rules.
	$script:talker.StandardInput.Close()
	Ok "the window that was played ends" ($script:talker.WaitForExit(5000))

	Part "reading along"
	$folder = "$env:APPDATA\Ice Odin"
	$settings = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
	function Script-Address { return (Get-ItemProperty $settings).AutoConfigURL }
	Get-ItemProperty $settings | Select-Object ProxyEnable, ProxyServer, AutoConfigURL | Format-List | Out-String | Write-Host
	Get-ChildItem "C:\Program Files\OpenSSL*", "C:\Program Files\FireDaemon*" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "         $($_.FullName)" }
	Get-ChildItem "C:\Program Files\OpenSSL*\bin\lib*.dll", "C:\Program Files\Git\mingw64\bin\libssl*" -ErrorAction SilentlyContinue | ForEach-Object { Write-Host "         $($_.FullName)" }
	# A program that does what most do: it asks Windows for the way, and for who can be trusted.
	Set-Content "$dir\ask.ps1" @'
param($url)
Add-Type -ReferencedAssemblies System.Net.Http, System.Net.Primitives, System.Net.Security, System.Security.Cryptography, System.Security.Cryptography.X509Certificates, System.Runtime @"
using System; using System.Net.Http; using System.Net.Security;
public static class Asks { public static string Get(string url) {
	string issuer = "nobody";
	var how = new HttpClientHandler();
	how.ServerCertificateCustomValidationCallback = (m, c, chain, e) => { issuer = c.Issuer; return e == SslPolicyErrors.None; };
	using (var client = new HttpClient(how)) { client.Timeout = TimeSpan.FromSeconds(15);
		try { var r = client.GetAsync(url).Result; return (int)r.StatusCode + " " + r.Content.ReadAsStringAsync().Result.Trim() + " issuer " + issuer; }
		catch (Exception e) { return "failed " + e.GetBaseException().Message + " issuer " + issuer; } } } }
"@
[Asks]::Get($url)
'@
	$pwsh = (Get-Process -Id $PID).Path
	function Ask($url) {
		$watch = [System.Diagnostics.Stopwatch]::StartNew()
		$said = (& $pwsh -NoProfile -File "$dir\ask.ps1" $url 2>&1 | Out-String).Trim()
		Write-Host "         $url  $said  $($watch.ElapsedMilliseconds) ms"
		return $said
	}
	function Open-Ice { $p = Start-Process $ice -ArgumentList "--close-quits" -PassThru -RedirectStandardError "$dir\ice.err" -RedirectStandardOutput "$dir\ice.out"; $null = $p.Handle; return $p }
	function Until($seconds, [scriptblock]$what) { $end = (Get-Date).AddSeconds($seconds); while ((Get-Date) -lt $end) { if (& $what) { return $true }; Start-Sleep -Milliseconds 100 }; return $false }
	# Its window has to be there before anybody can close it.
	function Close-Ice($p) { Until 10 { $p.Refresh(); $p.MainWindowHandle -ne 0 } | Out-Null; $p.CloseMainWindow() | Out-Null; return $p.WaitForExit(8000) }
	& $prepare "$folder/" "$dir\ice.cer" site=plain.test site=blocked.test
	certutil.exe -addstore Root "$dir\ice.cer" | Out-Null
	Get-Content \\wsl.localhost\other\world\server.pem | Set-Content "$dir\server.pem"
	certutil.exe -addstore Root "$dir\server.pem" | Out-Null
	$before = Ask "https://plain.test/"
	Ok "without Ice a program sees the server's own certificate" ($before -match "^200 hello from plain.test issuer CN=test")
	$window = Open-Ice
	Ok "Windows tells programs about Ice's script" (Until 10 { (Script-Address) -like "http://127.0.0.1:*/ice-*.pac" })
	Write-Host "         $(Script-Address)"
	$said = Ask "https://plain.test/"
	Ok "a program that follows Windows' setting is read" ($said -match "^200 hello from plain.test issuer .*Ice Local Inspection CA")
	$old = (powershell.exe -NoProfile -Command "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'; [Text.Encoding]::ASCII.GetString((Invoke-WebRequest -UseBasicParsing https://plain.test/).Content)" 2>&1 | Out-String).Trim()
	Ok "so is an old one ($old)" ($old -match "hello from plain.test")
	$edge = "C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
	$dom = (& $edge --headless --disable-gpu --no-first-run --user-data-dir=$dir\edge --dump-dom https://plain.test/edge 2>$null | Out-String).Trim()
	Ok "so is a browser" ($dom -match "hello from plain.test")
	Ok "a site that wasn't chosen isn't" ((Ask "https://second.test/") -match "^200 hello from second.test issuer CN=test")
	Ok "curl doesn't ask Windows, so it isn't either" ((& $curl -s -k -v -m 6 https://plain.test/ 2>&1 | Out-String) -match "hello from plain.test")
	Stop-Process -Id $window.Id -Force
	Ok "after a crash the setting is put back at once" (Until 5 { $null -eq (Script-Address) })
	Ok "and programs go on without Ice" ((Ask "https://plain.test/") -match "^200 hello from plain.test issuer CN=test")
	Ok "and nothing of Ice is left" (Until 5 { $null -eq (Get-Process ice -ErrorAction SilentlyContinue) })
	$window = Open-Ice
	Until 10 { (Script-Address) -like "http://127.0.0.1:*/ice-*.pac" } | Out-Null
	# The one that waits first, as when somebody ends them all.
	Get-Process ice | Where-Object Id -ne $window.Id | Stop-Process -Force
	Stop-Process -Id $window.Id -Force
	Start-Sleep 1
	Ok "when both are ended the setting stays" ((Script-Address) -like "http://127.0.0.1:*")
	& $prepare "$folder/" "$dir\ice.cer"
	$window = Open-Ice
	Ok "and the next start puts it back" (Until 10 { $null -eq (Script-Address) })
	Ok "Ice ends" (Close-Ice $window)

	Part "reading and blocking together"
	& $ice service --install --owner $me
	& $prepare "$folder/" "$dir\ice.cer" site=plain.test site=blocked.test allow=plain.test allow=$names mode=lockdown
	$window = Open-Ice
	try {
		Ok "Windows tells programs about Ice's script" (Until 10 { (Script-Address) -like "http://127.0.0.1:*/ice-*.pac" })
		Start-Sleep 2
		Ok "what a rule lets through is read, also in Lockdown" ((Ask "https://plain.test/") -match "^200 hello from plain.test issuer .*Ice Local Inspection CA")
		$said = Ask "https://blocked.test/"
		Ok "nothing gets around the rules by going through Ice" (-not ($said -match "hello"))
		Ok "nor past it" (Quick (Get "http://${v4b}/"))
	} finally {
		$has_ended = Close-Ice $window
		& $ice service --remove
	}
	Ok "Ice ends" $has_ended
	Ok "nor does the one that waits for a crash stay" (Until 5 { $null -eq (Get-Process ice -ErrorAction SilentlyContinue) })
	Ok "and puts the setting back" ($null -eq (Script-Address))
	Ok "programs go on" ((Ask "https://plain.test/") -match "^200 hello from plain.test issuer CN=test")
	$record = & $ice connections --site plain.test --limit 20 2>&1 | Out-String
	Write-Host $record
	Ok "the record knows which programs were read" ($record -match "pwsh|PowerShell")
	$raw = & $ice flows --contents --json --limit 40 2>&1 | Out-String
	Write-Host ($raw.Substring(0, [Math]::Min(1500, $raw.Length)))
	Ok "and what was said" ($raw -match "aGVsbG8gZnJvbSBwbGFpbi50ZXN0|hello from plain.test")
	Ok "and what was blocked" ((& $ice connections --show blocked 2>&1 | Out-String) -match "blocked.test")
	Get-Content "$dir\ice.err" | Select-Object -Last 20
} finally {
	& $ice service --remove | Out-Null
	Get-Process ice -ErrorAction SilentlyContinue | Stop-Process -Force
	if ($script:talker -and -not $script:talker.HasExited) { $script:talker.StandardInput.Close() }
	Get-DnsClientNrptRule | Where-Object Namespace -eq ".test" | Remove-DnsClientNrptRule -Force
	if ($other -and -not $other.HasExited) { $other.Kill() }
}
Write-Host ""
Write-Host "What the service said"
Lines $talks | Select-Object -Last 400 | ForEach-Object { Write-Host $_.Substring(0, [Math]::Min(400, $_.Length)) }
Write-Host "$($script:good) good, $($script:bad) not"
if ($script:bad -gt 0) { exit 1 }
