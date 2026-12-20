# Sign-in screens (NEXT_TASK_17)

The sign-in window, the register window and the recovery-code windows share one look (`console/ui/signin_shell.*`). **Look only**: no login, lockout, unlock, forced-reset, Forgot password, recovery-code, password-policy, offline or audit logic changed.

* **Left:** the giant two-line "Cyber / Chowki" title with the vertical gradient, a slowly turning glowing wire cube behind it, a faint grid and glow, "DEVELOPED BY", the four names on ONE line (the font shrinks to fit, it never wraps), "1st Year · Intro to Cyber Security Project", "Air University".
* **Right:** one glass card (rounded, thin border, glow). Cards swap inside it with a 180 ms fade. Every card sits in a scroll area. Footer "Secure · TLS 1.3". The "No internet connection" line sits under the card.
* **Size:** opens at 1200 x 760 (never larger than the screen), minimum 900 x 600. Below 1000 px wide the left block is hidden and only the card is shown.
* **Cards:** sign in, e-mail code (6 boxes), account locked (8 boxes), register, Forgot password (4 cards, inside the same window), "Save your recovery codes" (two columns, "I saved them" tick, Continue disabled until ticked), and the required "Create recovery codes" card. Colours come from `design/Cyber_Chowki_App_Login.html` only.
* **Animation:** the cube timer runs at about 30 frames per second only while the window is shown and not minimised; hidden or minimised it is stopped.

## Limits
* **No webfont.** The font stack is the HTML's (`Sora`, `Bahnschrift`, `Segoe UI Variable Display`, `Avenir Next`, `Trebuchet MS`) with the system fallback; nothing is downloaded, so on a PC without Sora the look differs slightly.
* **NEXT_TASK_17B:** the window now has Minimize/Maximize/Close, F11 full screen (Esc leaves it first), remembers size and maximised state (never full screen), and paints the full animation set of `Cyber_Chowki_App_Login.html` (three nested cubes, glow, pulsing core, 80 particles, radar sweep in the card, slide-in). Frames are about 30 fps and drop to about 15 fps when a frame takes over 30 ms; the sweep repaints every third frame. One font family on all sign-in text: the first installed of Sora, Inter, Noto Sans, Cantarell, DejaVu Sans. Button texts are capitals (CONTINUE, VERIFY, ...).
* The cube canvas opacity is 0.5 instead of the HTML's 0.3 so it is clearly visible on the VM.
* Rule rows on the register card are check marks (a green tick when met), not the HTML's round dots; the strength bar has four segments.
* The first-run register card keeps its own "save your recovery codes" page (same palette) instead of the shared card.
* Everything was checked offscreen (renders in `tests/screens/`); the live window was not run.
