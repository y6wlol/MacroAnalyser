![Macro Analyser](docs/banner.png)

Finds mouse macros and macro programs during a Minecraft screenshare, including ones the player just deleted.

## Run it

1. Press Win, type `cmd`, right click it and choose **Run as administrator**
2. Paste this and press Enter

```
curl -Lo "%USERPROFILE%\Downloads\MacroAnalyser.ps1" https://raw.githubusercontent.com/y6wlol/MacroAnalyser/main/MacroAnalyser.ps1 && powershell -ExecutionPolicy Bypass -File "%USERPROFILE%\Downloads\MacroAnalyser.ps1"
```

The script is saved to Downloads first, so Windows Defender can scan it before it runs.

It takes about a minute on Windows 10 or 11. It also runs without administrator, but then it cannot trace deleted files.

Have the player leave their mouse software open, and run this before anything is closed.

![Results](docs/results.png)

It only reads. It changes no settings, installs nothing and uploads nothing. Everything is in one script, so you can read all of it before you run it.

## Deleted macros

| Where | What comes back |
|---|---|
| G HUB saved settings | Older saves, with the steps, the button and the time |
| G HUB and Glorious Core, while open | Macros deleted since the program was opened |
| Glorious Core buttons | Buttons still set to a macro that was deleted |
| Logitech mouse memory | Macros no button uses any more |
| Recycle Bin | Scripts, with their contents |
| Windows history | Scripts and programs that were opened and are now gone |
| Drive history, as administrator | Deleted and renamed files, with times |
| The drive itself, as administrator | Contents of small deleted scripts that have not been overwritten |

## What it checks

| Brand or program | What is read |
|---|---|
| Logitech | G HUB macros and Lua scripts, Logitech Gaming Software, memory inside the mouse |
| Glorious | Glorious Core, the older Model O and D software, memory inside wired mice |
| Razer | Synapse 3 macros. Synapse 4 is pointed out for a check by hand |
| SteelSeries | GG macros where they can be read |
| Attack Shark | X11 driver settings. Other models are pointed out for a check by hand |
| Macro programs | AutoHotkey, AutoIt, auto clickers, macro recorders and similar, running or used before |
| Scripts | AutoHotkey and AutoIt scripts on any drive, even if renamed or compiled |
| Other | Unplugged mice, sites allowed to change a mouse, drivers that can fake input |

Logitech and Glorious were tested on real mice with real macros. The other brands were not.

## Results

| Result | Meaning |
|---|---|
| Macro running now | The macro or macro program was open during the check |
| Macro on a button | A mouse button is set to a macro |
| Deleted macro recovered | A macro was deleted and a copy or a trace of it was found |
| Deleted or renamed file | A macro script or program that was deleted or renamed |
| Macro saved, not on a button | A macro exists and no button uses it |
| Macro script on this PC | A script that clicks or presses keys |
| Macro program on this PC | Installed or used before |
| Check by hand | Staff should look at this in the program itself |

A button changed to one other key is not counted. Two or more actions, or anything that repeats, is.

A result is evidence for staff to look at. Having AutoHotkey installed is not proof of cheating.

## Mouse button test

Press B when the check is done. A window opens and the player presses each mouse button once, then holds each one. One press should show as one press. If it shows more, or the timing is too even, the button has a macro, even when the macro is stored inside the mouse. Clicks sent by a program are shown too.

## What it cannot find

| | |
|---|---|
| Old deletions | Macros that were overwritten, or deleted before G HUB was fully closed |
| Some mouse memory | Models that cannot be read, such as the Model O Wireless, if the player skips that button in the mouse button test |
| Edited copies | Watch the player paste the command, so you know it is this script |

## Tests

```
powershell -ExecutionPolicy Bypass -File tests\run.ps1
```
