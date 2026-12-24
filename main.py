import errno
import os
import secrets
import signal
import socket
import sys
import threading
import customtkinter as ctk
from tkinter import messagebox

from server import ScreenServer

# The window is only changed by functions that run in the main thread. The
# server has its own threads, and none of them touches the window.


# Helper functions for server management and network utilities
def get_private_ip():
    try:
        # This sends nothing. It only asks which address a connection would use.
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except OSError:
        return None


# The port that was typed after "python main.py"
def port_from(text):
    if not text.isdecimal() or not 1 <= int(text) <= 65535:
        sys.exit("Usage: python main.py [port]\nThe port is a number from 1 to 65535, for example 8001.")
    return int(text)


# Explains why the screen cannot be captured
def capture_problem(error):
    text = f"The screen cannot be captured: {error}"
    if os.environ.get("WAYLAND_DISPLAY"):
        text += "\nWith Wayland this needs gnome-screenshot (GNOME), grim (Sway) or spectacle (KDE)."
    return text


# Server configuration and UI elements
HOST = "0.0.0.0"  # Host address
PORT = 8000  # Port for the server to run on
PASSWORD_LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"  # without i, l, o, 0 and 1
httpServer = None

# Starts the server
def start_function():
    global httpServer
    if httpServer:
        return

    password = "".join(secrets.choice(PASSWORD_LETTERS) for _ in range(8))  # Generate a random password
    try:
        server = ScreenServer((HOST, PORT), password)
    except OSError as error:
        if error.errno == errno.EADDRINUSE:
            show_problem(f"Another program uses port {PORT}, maybe a second Sambaza window. Close it, "
                         f"or start with another port: python main.py {PORT + 1}")
        else:
            show_problem(f"The server could not start: {error}")
        return
    try:
        server.current_picture()
    except Exception as error:
        server.server_close()
        show_problem(capture_problem(error))
        return
    threading.Thread(target=server.serve_forever, args=(0.1,), daemon=True).start()
    httpServer = server

    # Update the UI with server info
    status_label.configure(text="🟢 Server Running", text_color="#10AC84")
    password_label.configure(text=password)
    set_button(start_button, False, "#10AC84")
    set_button(stop_button, True, "#EE5253")
    set_button(copy_pass_button, True, "#1F6AA5")
    update_window()

# Shows what can change while the server runs
def update_window():
    if httpServer:
        ip = get_private_ip()
        if ip:
            ip_label.configure(text=f"http://{ip}:{httpServer.server_address[1]}")
        else:
            ip_label.configure(text="No network found")
        set_button(copy_address_button, ip is not None, "#1F6AA5")
        connections_label.configure(text=str(httpServer.viewers))
        show_problem(capture_problem(httpServer.problem) if httpServer.problem else "")

# Stops the server
def stop_function():
    global httpServer
    if httpServer:
        httpServer.stop()
        httpServer = None

    # Update UI elements for stopping the server
    status_label.configure(text="🔴 Server Stopped", text_color="#EE5253")
    ip_label.configure(text="---")
    password_label.configure(text="---")
    connections_label.configure(text="0")
    show_problem("")
    set_button(start_button, True, "#10AC84")
    set_button(stop_button, False, "#EE5253")
    set_button(copy_address_button, False, "#1F6AA5")
    set_button(copy_pass_button, False, "#1F6AA5")

# Closing the window ends the sharing too
def close_window():
    if httpServer:
        httpServer.stop()
    root.destroy()

def show_problem(text):
    problem_label.configure(text=text)

# Only the button that does something has a color
def set_button(button, on, color):
    button.configure(state="normal" if on else "disabled", fg_color=color if on else "gray30")

# Copy address to clipboard
def copy_address():
    address = ip_label.cget("text")
    root.clipboard_clear()
    root.clipboard_append(address)
    messagebox.showinfo("Copied!", f"Address copied to clipboard:\n{address}")

# Copy password to clipboard
def copy_password():
    if httpServer:
        root.clipboard_clear()
        root.clipboard_append(httpServer.password)
        messagebox.showinfo("Copied!", f"Password copied to clipboard:\n{httpServer.password}")

# CustomTkinter configuration for the GUI
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

# Main GUI setup with labels, buttons, and status display
root = ctk.CTk()
root.title("Screen Capture Server")
root.geometry("600x660")
root.resizable(False, False)
root.protocol("WM_DELETE_WINDOW", close_window)

main_frame = ctk.CTkFrame(root, corner_radius=0)
main_frame.pack(fill="both", expand=True, padx=20, pady=20)

header = ctk.CTkLabel(main_frame, text="📡 Screen Capture Server", 
                      font=ctk.CTkFont(size=28, weight="bold"))
header.pack(pady=(20, 10))

# Status section
status_frame = ctk.CTkFrame(main_frame, corner_radius=10)
status_frame.pack(fill="x", padx=20, pady=10)

status_label = ctk.CTkLabel(status_frame, text="🔴 Server Stopped", 
                            font=ctk.CTkFont(size=18, weight="bold"),
                            text_color="#EE5253")
status_label.pack(pady=15)

# Control buttons for server management
button_frame = ctk.CTkFrame(main_frame, fg_color="transparent")
button_frame.pack(pady=20)

start_button = ctk.CTkButton(button_frame, text="▶ Start Server", 
                             command=start_function,
                             width=180, height=50,
                             font=ctk.CTkFont(size=16, weight="bold"),
                             text_color="#101010",
                             fg_color="#10AC84",
                             hover_color="#0E9C75")
start_button.grid(row=0, column=0, padx=10)

stop_button = ctk.CTkButton(button_frame, text="⬛ Stop Server",
                            command=stop_function,
                            width=180, height=50,
                            font=ctk.CTkFont(size=16, weight="bold"),
                            text_color="#101010",
                            fg_color="gray30",
                            hover_color="#D84445",
                            state="disabled")
stop_button.grid(row=0, column=1, padx=10)

# What the people who want to watch need to know
info_frame = ctk.CTkFrame(main_frame, corner_radius=10)
info_frame.pack(fill="x", padx=20, pady=10)

ctk.CTkLabel(info_frame, text="Address, for the browser of the other device").pack(pady=(12, 0))
ip_label = ctk.CTkLabel(info_frame, text="---", font=ctk.CTkFont(size=18, weight="bold"))
ip_label.pack()
copy_address_button = ctk.CTkButton(info_frame, text="Copy Address", command=copy_address,
                                    fg_color="gray30", state="disabled")
copy_address_button.pack(pady=(4, 10))

ctk.CTkLabel(info_frame, text="Password").pack()
password_label = ctk.CTkLabel(info_frame, text="---", font=ctk.CTkFont(family="Courier", size=22, weight="bold"))
password_label.pack()
copy_pass_button = ctk.CTkButton(info_frame, text="Copy Password", command=copy_password,
                                 fg_color="gray30", state="disabled")
copy_pass_button.pack(pady=(4, 10))

ctk.CTkLabel(info_frame, text="Viewers").pack()
connections_label = ctk.CTkLabel(info_frame, text="0", font=ctk.CTkFont(size=18, weight="bold"))
connections_label.pack(pady=(0, 12))

problem_label = ctk.CTkLabel(main_frame, text="", text_color="#FFB74D", wraplength=500)
problem_label.pack()

# Footer with instructions
footer = ctk.CTkLabel(main_frame, text="⚠️ Keep this window open while streaming", 
                     font=ctk.CTkFont(size=11),
                     text_color="gray")
footer.pack(pady=(10, 20))

def refresh():
    update_window()
    root.after(500, refresh)

refresh()

if __name__ == "__main__":
    if len(sys.argv) > 1:
        PORT = port_from(sys.argv[1])
    signal.signal(signal.SIGINT, lambda *_: close_window())  # Ctrl-C in the terminal
    root.mainloop()
