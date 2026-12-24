# Sambaza Screen Share App

Shares the screen of your computer with other devices on the same Wi-Fi. They
only need a web browser. You start it in a small window, and people watch with
the address and the password that the window shows.

## Requirements

- Python 3.10 or newer with Tk
- On Linux, Tk is often a package of its own: `sudo apt install python3-tk python3-venv`

## Installation

```bash
git clone https://github.com/MjakaMwise/Sambaza.git
cd Sambaza
python3 -m venv .venv
source .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

## Use

```bash
python main.py
```

1. Press **Start Server**. The window shows an address and a password.
2. On the other device, open the address in the browser and type the password.
3. Press **Stop Server** or close the window. That ends the picture for
   everybody. The next start makes a new password.

**Viewers** shows how many are watching. The other devices get up to 10 pictures
per second, without sound.

If port 8000 is taken by another program, choose another one: `python main.py 8001`.

## Safety

- **The connection is not encrypted.** Others in the same network could read the
  password and see the pictures. Use it only in your own Wi-Fi, not in a hotel or
  a café, and do not open the port to the internet.
- Everybody with the password sees your whole screen, also messages that pop up.
- After 5 wrong passwords a device has to wait one minute.

## When it does not work

- **The page does not open:** Both devices must be in the same Wi-Fi. The firewall
  of the computer has to let Python accept connections. A VPN or a guest Wi-Fi can
  also be in the way.
- **"The screen cannot be captured":** The window shows the reason. Linux with
  Wayland needs `gnome-screenshot` (GNOME), `grim` (Sway) or `spectacle` (KDE).
- **macOS shows only the wallpaper:** Allow Screen Recording for the terminal in
  System Settings, under Privacy & Security.

Tested on Linux with X11. Windows, macOS and Wayland were not tested.

## Tests

```bash
python -m unittest
```

The window tests need a screen. Without one they are skipped, or use
`xvfb-run python -m unittest`.

## Files

- `main.py`: the window
- `server.py`: the password page, the viewer page and the pictures
