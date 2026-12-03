# Scripted input driver

Native C scenario driver for a process and window you are authorized to test. It
posts virtual-key down/up messages without foregrounding the window or changing the
desktop. This is suitable only for games/menus that honor `WM_KEYDOWN/WM_KEYUP`;
raw-input/DirectInput paths require a separately verified driver and must not be
claimed as covered by this tool.

```
scenario_input.exe <pid> <script-file>
```

Script commands, one per line:

```
# milliseconds
wait 1000
# virtual-key code (hex accepted), optional hold time in milliseconds
key 0x0d 50
key 0x57 250
```

Use fixed waits initially, then replace them with observed game-state checkpoints
where possible. Pair each scenario with the same frame capture, crash log, and
`recomp-profile.csv` before comparing routine overrides.
