# MacroAnalyser
Finds mouse macros and macro programs on a player's PC during a screenshare.

It only reads. It changes no settings, installs nothing and uploads nothing. Everything is in one script, so you can read all of it before you run it.

Run it
Press Win + R, type cmd, press Enter and paste this:

powershell -ExecutionPolicy Bypass -Command "Invoke-Expression (Invoke-RestMethod 'https://raw.githubusercontent.com/y6wlol/MacroAnalyser/main/MacroAnalyser.ps1')"
Open cmd as administrator to trace deleted files and search every drive in full. Windows 10 or 11 is needed.

What it checks
Logitech	G HUB macros and Lua scripts, Logitech Gaming Software, memory inside the mouse
Glorious	Glorious Core, the older Model O and D software, memory inside wired mice
Razer	Synapse 3 macros. Synapse 4 is pointed out for a check by hand
SteelSeries	GG macros where they can be read
Attack Shark	X11 driver settings. Other models are pointed out for a check by hand
Macro programs	AutoHotkey, AutoIt, auto clickers, macro recorders and similar, running or used before
Scripts	AutoHotkey and AutoIt scripts on any drive, even if renamed or compiled
Other	Unplugged mice, sites allowed to change a mouse, drivers that can fake input
Deleted macros
Where	What comes back
G HUB saved settings	Older saves, with the steps, the button and the time
G HUB and Glorious Core, while open	Macros deleted since the program was opened
Glorious Core buttons	Buttons still set to a macro that was deleted
Logitech mouse memory	Macros no button uses any more
Recycle Bin	Scripts, with their contents
Windows history	Scripts and programs that were opened and are now gone
Drive history, as administrator	Deleted and renamed files, with times
The drive itself, as administrator	Contents of small deleted scripts that have not been overwritten
Tell the player to leave their mouse software open, and run this before anything is closed. Run it as administrator when you can.

Results
Result	Meaning
Macro running now	The macro or macro program was open during the check
Macro on a button	A mouse button is set to a macro
Deleted macro recovered	A macro was deleted and a copy or a trace of it was found
Deleted or renamed file	A macro script or program that was deleted or renamed
Macro saved, not on a button	A macro exists and no button uses it
Macro script on this PC	A script that clicks or presses keys
Macro program on this PC	Installed or used before
Check by hand	Staff should look at this in the program itself
A button changed to one other key is not counted. Two or more actions, or anything that repeats, is.

A result is evidence for staff to look at. Having AutoHotkey installed is not proof of cheating.

Mouse button test
Press B when the check is done. A window opens and the player presses each mouse button once, then holds each one. One press should show as one press. If it shows more, or the timing is too even, the button has a macro, even when the macro is stored inside the mouse. Clicks sent by a program are shown too.

What it cannot find
Macros that were deleted long enough ago to be overwritten, or deleted before G HUB was fully closed
Macros in mouse memory on models that cannot be read, if the player skips that button in the mouse button test
Macros in the Model O Wireless and other wireless Glorious mice, unless Glorious Core still has a trace of them
A player running an edited copy, so watch them paste the command
Tests
powershell -ExecutionPolicy Bypass -File tests\run.ps1
