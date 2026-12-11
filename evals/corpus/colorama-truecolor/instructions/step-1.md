# 24-bit colours in colorama

Add true-colour support to colorama's ANSI helpers.

- [B1] `Fore.rgb(r, g, b)` returns the 24-bit foreground sequence `ESC[38;2;<r>;<g>;<b>m` and `Back.rgb(r, g, b)` the background sequence `ESC[48;2;<r>;<g>;<b>m` (`ESC` is `\033`).
- [B2] Each component must be an `int` from 0 to 255 (a `bool` is not accepted); otherwise `ValueError`.
- [B3] Everything that exists keeps working: every named colour and style attribute (e.g. `Fore.RED`, `Back.RESET`, `Style.BRIGHT`) is still the same escape string, `AnsiToWin32(stream, strip=True)` removes the new sequences like any other, and the repository's tests pass.
