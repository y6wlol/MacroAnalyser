# Builds fake player folders, runs the checks on them and compares the results.
# powershell -ExecutionPolicy Bypass -File tests\run.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$work = Join-Path ([IO.Path]::GetTempPath()) ('MacroAnalyserTests_' + [Guid]::NewGuid().ToString('N'))
$MacroAnalyserNoRun = $true
. "$root\MacroAnalyser.ps1"

Add-Type -AssemblyName System.Web.Extensions
Add-Type -TypeDefinition $nativeCode
Add-Type -TypeDefinition $buttonTestCode -ReferencedAssemblies System.Windows.Forms, System.Drawing
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;
public class TestDatabase : IDisposable
{
    [DllImport("winsqlite3")] static extern int sqlite3_open_v2(byte[] file, out IntPtr db, int flags, IntPtr vfs);
    [DllImport("winsqlite3")] static extern int sqlite3_exec(IntPtr db, byte[] sql, IntPtr a, IntPtr b, IntPtr c);
    [DllImport("winsqlite3")] static extern int sqlite3_close(IntPtr db);
    IntPtr db;
    public TestDatabase(string path) { sqlite3_open_v2(Encoding.UTF8.GetBytes(path + "\0"), out db, 6, IntPtr.Zero); }
    public void Run(string sql) { int code = sqlite3_exec(db, Encoding.UTF8.GetBytes(sql + "\0"), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); if (code != 0) throw new Exception("SQLite " + code); }
    public void Dispose() { sqlite3_close(db); }
}
public static class TestResource
{
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr BeginUpdateResourceW(string file, bool delete);
    [DllImport("kernel32", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool UpdateResourceW(IntPtr update, IntPtr type, IntPtr name, ushort language, byte[] data, int length);
    [DllImport("kernel32", SetLastError = true)] static extern bool EndUpdateResourceW(IntPtr update, bool discard);
    public static void Add(string file, byte[] data)
    {
        IntPtr update = BeginUpdateResourceW(file, false);
        UpdateResourceW(update, (IntPtr)10, (IntPtr)1, 1033, data, data.Length);
        EndUpdateResourceW(update, false);
    }
}
'@

$passed = 0
$failed = 0

function Assert($What, $Condition) {
    if ($Condition) { $script:passed++; return }
    $script:failed++
    Write-Host "FAILED  $What" -ForegroundColor Red
    $findings | ForEach-Object { Write-Host "        $($_.Level) | $($_.Source) | $($_.Title) | $($_.Detail -join ' | ')" -ForegroundColor DarkGray }
}

function New-Player {
    $findings.Clear()
    $folder = Join-Path $work ([Guid]::NewGuid().ToString('N'))
    [void](New-Item -ItemType Directory -Path "$folder\AppData\Local", "$folder\AppData\Roaming" -Force)
    $script:MacroAnalyserUsers = @($folder)
    $folder
}

function Write-File($Path, $Text) {
    [void](New-Item -ItemType Directory -Path (Split-Path -Parent $Path) -Force)
    [IO.File]::WriteAllText($Path, $Text)
}

function Get-Found($Level, $Title) { , @($findings | Where-Object { $_.Level -eq $Level -and $_.Title -eq $Title }) }

# G HUB

function New-Click($Button, $Down) { if ($Down) { @{ mouse = @{ button = @{ hidUsage = "$Button"; isDown = $true } } } } else { @{ mouse = @{ button = @{ hidUsage = "$Button" } } } } }
function New-Delay($Time) { @{ delay = @{ durationMs = $Time } } }
function New-Card($Id, $Name, $Part, $Components) {
    $sequence = @{ defaultDelay = 50; heldSequence = @{}; pressSequence = @{}; releaseSequence = @{}; simpleSequence = @{}; toggleSequence = @{}; useDefaultDelay = $false }
    $sequence[$Part] = @{ components = $Components }
    [ordered]@{ applicationId = 'app1'; attribute = 'MACRO_PLAYBACK'; id = $Id; macro = [ordered]@{ sequence = $sequence; type = 'SEQUENCE' }; name = $Name }
}
function New-Settings($Cards, $Assignments, $Script) {
    $builtIn = 1..400 | ForEach-Object { @{ applicationId = 'app1'; attribute = 'MACRO_PLAYBACK'; id = "builtin$_"; macro = @{ actionName = 'D'; keystroke = @{ code = 7 }; type = 'KEYSTROKE' }; name = "Strafe $_"; readOnly = $true } }
    $data = @{
        applications = @{ applications = @(@{ applicationId = 'app1'; name = 'Minecraft' }) }
        cards = @{ cards = @($builtIn) + @($Cards) }
        profiles = @{ profiles = @(@{ activeForApplication = $true; applicationId = 'app1'; assignments = @($Assignments); id = 'p1'; name = 'PROFILE_NAME_DEFAULT' }) }
        created = '2025-06-23T06:14:16.503Z'
    }
    if ($Script) { $data.script = $Script }
    ($data | ConvertTo-Json -Depth 20).Replace("'", "''")
}

$crystal = New-Card 'a1' 'crystal' 'heldSequence' @((New-Click 1 $true), (New-Delay 12), (New-Click 1 $false), (New-Delay 30), (New-Click 2 $true), (New-Delay 12), (New-Click 2 $false))
$totem = New-Card 'a2' 'totem swap' 'simpleSequence' @(@{ keyboard = @{ displayName = 'E'; hidUsage = '8'; isDown = $true } }, (New-Delay 5), @{ keyboard = @{ displayName = 'E'; hidUsage = '8' } }, (New-Click 1 $true), (New-Click 1 $false))
$rebind = New-Card 'a3' 'just F' 'simpleSequence' @(@{ keyboard = @{ displayName = 'F'; hidUsage = '9'; isDown = $true } }, @{ keyboard = @{ displayName = 'F'; hidUsage = '9' } })
$clicker = New-Card 'a4' 'clicker' 'toggleSequence' @((New-Click 1 $true), (New-Delay 40), (New-Click 1 $false))
$onG3 = @{ cardId = '0f82f693-5b78-4cf5-867e-040700000000'; slotId = 'proxwirelessmouse_g3_m1' }
$onG5 = @{ cardId = 'a1'; slotId = 'proxwirelessmouse_g5_m1' }
$onG4 = @{ cardId = 'a4'; slotId = 'proxwirelessmouse_g4_m1_shifted' }

function New-GHub($Player, $Saves, $RestartAfter = 0) {
    $folder = "$Player\AppData\Local\LGHUB"
    [void](New-Item -ItemType Directory -Path $folder -Force)
    $database = New-Object TestDatabase("$folder\live.db")
    $database.Run('pragma journal_mode = wal; pragma wal_autocheckpoint = 0; create table data(_id integer primary key, _date_created datetime default current_timestamp, file blob not null); create table snapshots(_id integer primary key, _date_created datetime, uuid text, label text, file blob)')
    $day = 0
    foreach ($save in $Saves) {
        $day++
        $database.Run("begin; delete from data; insert into data(_date_created, file) values('2026-11-0$day 10:00:00', '$save'); commit")
        if ($day -eq 1) { $database.Run('pragma wal_checkpoint(truncate)') }
        if ($day -eq $RestartAfter) { $database.Run('pragma wal_checkpoint(restart)') }
    }
    [IO.File]::Copy("$folder\live.db", "$folder\settings.db")
    if (Test-Path "$folder\live.db-wal") { [MacroAnalyser.Files]::CopyShared("$folder\live.db-wal", "$folder\settings.db-wal", -1) }
    $database.Dispose()
    Remove-Item "$folder\live.db*" -Force
}

[void](New-Item -ItemType Directory -Path $tempFolder -Force)

New-GHub (New-Player) @((New-Settings @($crystal, $rebind) @($onG5)))
[void](Test-GHub)
$hit = Get-Found 'Macro on a button' 'crystal'
Assert 'G HUB macro on a button is found' ($hit.Count -eq 1)
Assert 'G HUB button, profile and game are shown' ($hit.Detail -contains 'Button G5, profile Default, Minecraft')
Assert 'G HUB repeat and steps are shown' ($hit.Detail -contains 'Repeats while held: left click down, 12 ms, left click up, 30 ms, right click down, 12 ms, right click up')
Assert 'G HUB built in binds and single key rebinds are ignored' ($findings.Count -eq 1)

New-GHub (New-Player) @((New-Settings @($crystal, $totem) @($onG5)), (New-Settings @($crystal) @()), (New-Settings @($clicker) @($onG4)))
[void](Test-GHub)
Assert 'G HUB deleted macro is recovered from the last save' (@(Get-Found 'Deleted macro recovered' 'crystal').Detail -contains "Last seen $(Format-Time ([datetime]::SpecifyKind('2026-11-02 10:00', 'Utc').ToLocalTime()))")
Assert 'G HUB deleted macro is recovered from before the last checkpoint' ((Get-Found 'Deleted macro recovered' 'totem swap').Count -eq 1)
Assert 'G HUB toggle clicker with one click counts' (@(Get-Found 'Macro on a button' 'clicker').Detail -contains 'Button G4 with G-Shift, profile Default, Minecraft')

New-GHub (New-Player) @((New-Settings @() @()), (New-Settings @() @()), (New-Settings @($crystal) @($onG5)), (New-Settings @() @()), (New-Settings @() @())) 4
[void](Test-GHub)
Assert 'G HUB deleted macro is recovered after the write log started over' ((Get-Found 'Deleted macro recovered' 'crystal').Count -eq 1)

New-GHub (New-Player) @((New-Settings @($crystal) @($onG5)), (New-Settings @($crystal) @()))
[void](Test-GHub)
$hit = Get-Found 'Macro saved, not on a button' 'crystal'
Assert 'G HUB macro taken off a button shows where it was' ($hit.Count -eq 1 -and (@($hit.Detail) -match '^Was on G5, profile Default, Minecraft until after ').Count -eq 1)

New-GHub (New-Player) @((New-Settings @() @() 'function OnEvent(event, arg) if arg == 5 then repeat PressAndReleaseMouseButton(1) Sleep(10) until not IsMouseButtonPressed(1) end end'))
[void](Test-GHub)
Assert 'G HUB Lua script is found' ((Get-Found 'Macro on a button' 'Lua script that clicks or presses keys').Count -eq 1)

New-GHub (New-Player) @((New-Settings @() @() 'function OnEvent(event, arg) OutputLogMessage(event) end'))
[void](Test-GHub)
Assert 'G HUB default Lua script is ignored' ($findings.Count -eq 0)

$player = New-Player
New-GHub $player @((New-Settings @() @()))
Set-ItemProperty "$player\AppData\Local\LGHUB\settings.db" IsReadOnly $true
[void](Test-GHub)
Assert 'G HUB read only settings are flagged' ((Get-Found 'Check by hand' 'Settings file is set to read only').Count -eq 1)

[void](New-Player)
Assert 'No G HUB is reported as missing' ((Test-GHub) -eq 'missing')

New-GHub (New-Player) @((New-Settings @() @($onG3)))
[void](Test-GHub)
Assert 'G HUB built in double click is found' (@(Get-Found 'Macro on a button' 'Double click').Detail -contains 'Button G3, profile Default, Minecraft')

$player = New-Player
New-GHub $player @((New-Settings @() @()))
Write-File "$player\AppData\Local\LGHUB\scripts\one\config.json" '{ "fileName": ".\script.lua", "name": "recoil" }'
Write-File "$player\AppData\Local\LGHUB\scripts\one\script.lua" "function OnEvent(event, arg)`nPressAndReleaseMouseButton(1)`nend"
[void](Test-GHub)
Assert 'G HUB Lua file is found with its name' (@(@(Get-Found 'Macro on a button' 'Lua script that clicks or presses keys').Detail) -match '^Script recoil, ')

New-GHub (New-Player) @((New-Settings @() @()).Replace('"PROFILE_NAME_DEFAULT"', '"PROFILE_NAME_DEFAULT", "scriptId": "c3"'))
[void](Test-GHub)
Assert 'G HUB deleted Lua script is noticed' ((Get-Found 'Deleted macro recovered' 'A profile still points to a Lua script that was deleted').Count -eq 1)

# Logitech Gaming Software

$player = New-Player
Write-File "$player\AppData\Local\Logitech\Logitech Gaming Software\profiles\a.xml" '<profiles xmlns="http://www.logitech.com/Cassandra/2010.7/Profile"><profile name="mc"><macros><macro name="anchor" guid="{1}"><multikey><key direction="down" value="Q"/><delay milliseconds="20"/><mousebutton direction="down" value="right"/></multikey></macro><macro name="one" guid="{2}"><keystroke><key value="A"/></keystroke></macro></macros><assignments><assignment contextid="G7" macroguid="{1}"/></assignments></profile></profiles>'
[void](Test-LogitechGamingSoftware)
Assert 'Logitech Gaming Software macro is found' (@(Get-Found 'Macro on a button' 'anchor').Detail -contains 'Button G7' -and $findings.Count -eq 1)

# Logitech memory

$page = New-Object byte[] 255
([byte[]](0x43, 0x02, 0x14, 0x40, 0x00, 0x0F, 0x44, 0x02, 0x14, 0x60, 0x00, 0x07, 0x00, 0x10)).CopyTo($page, 0)
$next = New-Object byte[] 255
([byte[]](0x41, 0x00, 0x01, 0x42, 0x00, 0x01, 0x02, 0xFF)).CopyTo($next, 0x10)
$memory = @{ 6 = $page; 7 = $next }
$macro = Get-LogitechSteps { param($sector) , $memory[$sector] } 6 0 255
Assert 'Logitech memory macro is decoded across pages' (($macro.Steps -join ', ') -eq 'Left Shift down, Q down, 15 ms, Left Shift up, Q up, left click down, left click up')
Assert 'Logitech memory repeat is decoded' ($macro.Repeat -eq 'Repeats while held')
$page = [Text.Encoding]::ASCII.GetBytes('123456789') + [byte[]](0x29, 0xB1)
Assert 'Logitech checksum matches the published value' (Test-LogitechCrc $page)

# Glorious

function New-CoreMacro($Id, $Name, $Mode, $Actions) { @{ id = $Id; name = $Name; value = 1; schedule = @{ entries = @($Actions | ForEach-Object { @{ componentIdentifier = $_[0]; targetIndex = -1; actions = @(@{ inputName = $_[0]; startTime = $_[1]; endTime = $_[2] }) } }) }; mode = $Mode } }
$player = New-Player
$store = "$player\AppData\Roaming\Glorious Core\datastore"
Write-File "$store\Macros.json" (@{ macros = @((New-CoreMacro 'm1' 'double anchor' 'Toggle' @(@('LeftButton', 0, 30), @('KeyQ', 60, 90))), (New-CoreMacro 'm2' 'spare' 'NoRepeat' @(@('KeyE', 0, 5), @('KeyF', 9, 12))), (New-CoreMacro 'm3' 'one key' 'NoRepeat' @(, @('KeyE', 0, 5)))) } | ConvertTo-Json -Depth 10)
Write-File "$store\Macros.json.tmp" (@{ macros = @((New-CoreMacro 'm4' 'older' 'RepeatWhileHolding' @(, @('LeftButton', 0, 12)))) } | ConvertTo-Json -Depth 10)
Write-File "$store\DeviceProfiles.json" (@{ profiles = @(@{ id = 'p1'; order = 0; layers = @{ '0' = @{ order = 0; keybindingData = @{ boundKeys = @(@{ componentIdentifier = 'BackButton'; target = @{ bindingType = 'Macro'; macroId = 'm1' } }, @{ componentIdentifier = 'ForwardButton'; target = @{ bindingType = 'Macro'; macroId = 'gone' } }) } } } }) } | ConvertTo-Json -Depth 12)
[void](Test-GloriousCore)
$hit = Get-Found 'Macro on a button' 'double anchor'
Assert 'Glorious Core macro on a button is found' (@($hit.Detail) -contains 'Back Button, profile 1')
Assert 'Glorious Core steps are in time order' (@($hit.Detail) -contains 'Repeats until pressed again: left click down, 30 ms, left click up, 30 ms, Q down, 30 ms, Q up')
Assert 'Glorious Core saved macro is found' ((Get-Found 'Macro saved, not on a button' 'spare').Count -eq 1)
Assert 'Glorious Core single key is ignored' (-not ($findings | Where-Object { $_.Title -eq 'one key' }))
Assert 'Glorious Core leftover file is read' ((Get-Found 'Deleted macro recovered' 'older').Count -eq 1)
Assert 'Glorious Core button left on a deleted macro is found' (@(Get-Found 'Deleted macro recovered' 'A button is still set to a macro that was deleted').Detail -contains 'Forward Button, profile 1')

$player = New-Player
Write-File "$player\AppData\Roaming\Glorious Core\userdata\me\data\MacroDB.db" ('{"_id":"x1","name":"old macro","events":[{"inputName":"A","type":"press"},{"inputName":"A","type":"release"}]}' + "`n" + '{"$$deleted":true,"_id":"x1"}')
[void](Test-GloriousCore)
Assert 'Older Glorious Core deleted record is recovered' ((Get-Found 'Deleted macro recovered' 'old macro').Count -eq 1)

$player = New-Player
Write-File "$player\AppData\Roaming\BY-COMBO2\Mac\crystal.mcf" 'x'
[void](Test-GloriousOldSoftware)
Assert 'Older Glorious macro file is found' ((Get-Found 'Macro saved, not on a button' 'crystal').Count -eq 1)

# Scripts

$player = New-Player
$MacroAnalyserScriptRoot = $player
Write-File "$player\a.ahk" "; Click here`r`nF1::`r`nLoop {`r`nClick`r`nSleep 10`r`n}`r`nreturn"
Write-File "$player\copy\b.ahk" "; Click here`r`nF1::`r`nLoop {`r`nClick`r`nSleep 10`r`n}`r`nreturn"
Write-File "$player\c.ahk" "#Requires AutoHotkey v2.0`r`n; Send nothing`r`nF1::Run `"notepad.exe`""
Write-File "$player\d.ahk" "#IfWinActive ahk_exe javaw.exe`r`nXButton1::`r`nSendInput {e}`r`nreturn"
Write-File "$player\e.pmc" 'x'
Write-File "$player\f.au3" "While 1`r`nMouseClick('left')`r`nSleep(5)`r`nWEnd"
[void](Test-MacroScripts)
Assert 'AutoHotkey clicker is found once with both copies' (@($findings | Where-Object { $_.Detail -contains "$player\a.ahk" -and $_.Detail -contains "$player\copy\b.ahk" }).Count -eq 1)
Assert 'AutoHotkey script that sends nothing is ignored' (-not ($findings | Where-Object { $_.Title -eq 'c.ahk' }))
Assert 'AutoHotkey script for Minecraft is first' ($findings[0].Title -eq 'd.ahk' -and $findings[0].Detail -contains 'Mentions Minecraft')
Assert 'Recorded macro file is found' ((Get-Found 'Macro script on this PC' 'e.pmc').Count -eq 1)
Assert 'AutoIt script is found' ((Get-Found 'Macro script on this PC' 'f.au3').Count -eq 1)

$exe = Get-ChildItem "$env:ProgramFiles\AutoHotkey" -Recurse -Filter 'AutoHotkey*64.exe' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($exe) {
    $player = New-Player
    [void](New-Item -ItemType Directory -Path "$player\Desktop" -Force)
    Copy-Item $exe.FullName "$player\Desktop\homework.exe"
    [TestResource]::Add("$player\Desktop\homework.exe", [Text.Encoding]::UTF8.GetBytes("F1::`r`n{`r`nLoop {`r`nClick`r`nSleep 10`r`n}`r`n}"))
    [void](Test-CompiledScripts)
    Assert 'Compiled and renamed AutoHotkey script is found and read' (@(Get-Found 'Macro script on this PC' 'homework.exe').Detail -contains 'Click')

    $player = New-Player
    Write-File "$player\notes.txt" "Persistent`r`nF24:: {`r`nSend `"a`"`r`n}"
    Copy-Item $exe.FullName "$player\svchost32.exe"
    $process = Start-Process "$player\svchost32.exe" -ArgumentList "`"$player\notes.txt`"" -PassThru
    Start-Sleep -Milliseconds 1500
    Test-RunningMacroPrograms
    Stop-Process $process
    Assert 'Running AutoHotkey is found when the program and script are renamed' ((Get-Found 'Macro running now' 'notes.txt').Count -eq 1)
} else { Write-Host 'AutoHotkey is not installed, so two tests were skipped' -ForegroundColor Yellow }

$bin = New-Player
$MacroAnalyserRecycleBin = @($bin)
[void](New-Item -ItemType Directory -Path "$bin\S-1" -Force)
$path = [Text.Encoding]::Unicode.GetBytes('C:\Users\me\Desktop\crystal.ahk')
[IO.File]::WriteAllBytes("$bin\S-1\`$IABC123.ahk", [BitConverter]::GetBytes(2L) + [BitConverter]::GetBytes(40L) + [BitConverter]::GetBytes(([datetime]'2026-11-05 12:00').ToFileTime()) + [BitConverter]::GetBytes(31) + $path)
Write-File "$bin\S-1\`$RABC123.ahk" "XButton2::`r`nClick`r`nreturn"
[void](Test-RecycleBin)
$hit = Get-Found 'Deleted or renamed file' 'crystal.ahk'
Assert 'Recycle Bin script is found with its contents' ((@($hit.Detail) -contains 'C:\Users\me\Desktop\crystal.ahk') -and (@($hit.Detail) -contains 'Deleted 05 Nov 2026 12:00') -and (@($hit.Detail) -contains 'Click'))

$text = [Text.Encoding]::Unicode.GetBytes("xx`0C:\Users\me\bones.ahk`0yy\VOLUME{01}\A\B.AHK`0c.ahkx")
Assert 'Paths are found in binary files' ((([MacroAnalyser.Traces]::Paths($text, $scriptExtensions)) -join '|') -eq 'C:\Users\me\bones.ahk|yy\VOLUME{01}\A\B.AHK')
Assert 'Paths are found at odd offsets' ([MacroAnalyser.Traces]::Paths([byte[]](, 7) + $text, $scriptExtensions) -contains 'C:\Users\me\bones.ahk')

# Razer

$player = New-Player
$oldProgramData = $env:ProgramData
$env:ProgramData = "$player\ProgramData"
Write-File "$player\ProgramData\Razer\Synapse3\Accounts\RZR_1\Macros\a.xml" '<Macro><Name>pearl</Name><Guid>1234</Guid><MacroEvents><MacroEvent><Type>1</Type></MacroEvent><MacroEvent><Type>1</Type></MacroEvent></MacroEvents></Macro>'
Write-File "$player\ProgramData\Razer\Synapse3\Accounts\RZR_1\Profiles\p.xml" '<Profile><Macro>1234</Macro></Profile>'
[void](Test-Razer)
$env:ProgramData = $oldProgramData
Assert 'Razer Synapse 3 macro is found' ((Get-Found 'Macro on a button' 'pearl').Count -eq 1)

# Mouse button test

function New-Press($Gaps, $Device = 'VID_046D', $Name = 'left click') {
    $time = 0.0
    foreach ($gap in $Gaps) {
        $time += $gap
        New-Object MacroAnalyser.InputEvent -Property @{ Time = $time; Name = $Name; Down = $true; Device = $Device }
        New-Object MacroAnalyser.InputEvent -Property @{ Time = $time + 5; Name = $Name; Down = $false; Device = $Device }
    }
}
function Get-Problem($Events) {
    $problem = $null
    [void][MacroAnalyser.ButtonTest]::Judge([MacroAnalyser.InputEvent[]]$Events, [ref]$problem)
    $problem
}
Assert 'Button test passes one press' (-not (Get-Problem (New-Press @(0))))
Assert 'Button test passes slow uneven clicking' (-not (Get-Problem (New-Press @(0, 192, 171, 240))))
Assert 'Button test asks again after fast uneven clicking' ((Get-Problem (New-Press @(0, 92, 71, 110, 84, 99))) -match '^If the player pressed once')
Assert 'Button test catches the real 3 click macro' ((Get-Problem (New-Press @(0, 52, 52.1))) -eq 'Timing is too even for a person')
Assert 'Button test passes a normal double click' (-not (Get-Problem (New-Press @(0, 130))))
Assert 'Button test catches even timing' ((Get-Problem (New-Press @(0, 80, 80.5, 79.8, 80.2, 80.1))) -eq 'Timing is too even for a person')
Assert 'Button test catches impossible speed' ((Get-Problem (New-Press @(0, 20, 31, 12))) -eq 'Too fast for a person')
Assert 'Button test catches clicks from a program' ((Get-Problem (New-Press @(0) 'a program')) -eq 'Sent by a program, not a mouse or keyboard')
Assert 'Button test catches clicks and keys from one device' ((Get-Problem (@(New-Press @(0)) + @(New-Press @(8) 'VID_046D' 'E key'))) -eq 'One button gave both clicks and keys')

# Report

$findings.Clear()
$checks.Clear()
Add-Finding 'Macro on a button' 'Logitech G HUB' 'crystal' @('Button G5')
Add-Finding 'Deleted macro recovered' 'Glorious Core' 'anchor' @('Back Button, profile 1')
$report = @(Get-ReportLine | ForEach-Object { $_.Text + $_.Extra })
Assert 'Report counts what was found' ($report -contains '1 in use, 1 deleted, 0 to check')
Assert 'Report names the macro and where it was' ($report -contains '  crystal  Logitech G HUB')

# House style

$source = [IO.File]::ReadAllText("$root\MacroAnalyser.ps1")
Assert 'Script is plain ASCII' ($source -notmatch '[^\x00-\x7F]')
Assert 'README is plain ASCII' (-not (Test-Path "$root\README.md") -or [IO.File]::ReadAllText("$root\README.md") -notmatch '[^\x00-\x7F]')
$parseErrors = $null
[void][Management.Automation.Language.Parser]::ParseInput($source, [ref]$null, [ref]$parseErrors)
Assert 'Script has no syntax errors' (-not $parseErrors)
Assert 'Script never writes to the network' ($source -notmatch 'WebClient|WebRequest|RestMethod|Sockets|HttpClient')

Remove-Item $work, $tempFolder -Recurse -Force -ErrorAction SilentlyContinue
Write-Host "$passed passed, $failed failed" -ForegroundColor $(if ($failed) { 'Red' } else { 'Green' })
exit $failed
