"""The web side of Sambaza: the password page, the viewer page and the pictures."""
import io
import json
import os
import secrets
import select
import socket
import socketserver
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlsplit

from PIL import ImageGrab

COOKIE = "sambaza"
PICTURES_PER_SECOND = 10
WRONG_TRIES = 5  # after so many wrong passwords one device has to wait
WAIT_SECONDS = 60

STYLE = """
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<link rel="icon" href="data:,">
<title>Sambaza Screen Share</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; min-height: 100vh; display: flex; align-items: center; justify-content: center;
         background: #242424; color: #dce4ee; font: 18px/1.5 system-ui, sans-serif; }
  form { width: 100%; max-width: 380px; margin: 16px; padding: 28px; border-radius: 10px; background: #333; }
  h1 { margin: 0 0 8px; font-size: 26px; line-height: 1.2; }
  p { margin: 0 0 20px; }
  label { display: block; margin-bottom: 6px; font-weight: bold; }
  input { width: 100%; padding: 12px; border: 2px solid #8a8a8a; border-radius: 6px; background: #1d1d1d;
          color: #fff; font: 24px ui-monospace, Consolas, monospace; letter-spacing: 2px; }
  button { width: 100%; margin-top: 16px; padding: 14px; border: 0; border-radius: 6px; background: #10ac84;
           color: #10201b; font: bold 18px system-ui, sans-serif; cursor: pointer; }
  button:hover { background: #17c497; }
  :focus-visible { outline: 3px solid #fff; outline-offset: 2px; }
  .problem { margin: 10px 0 0; color: #ff9f9f; }
  #picture { display: block; width: 100vw; height: 100vh; object-fit: contain; background: #000; }
  #message { padding: 24px; text-align: center; }
  [hidden] { display: none !important; }
</style>
"""

LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>""" + STYLE + """</head>
<body>
<form method="post" action="/login">
  <h1>Watch the shared screen</h1>
  <p>The password is in the Sambaza window on the computer that shares its screen.</p>
  <label for="password">Password</label>
  <input id="password" name="password" required autofocus autocomplete="off" autocapitalize="none"
         autocorrect="off" spellcheck="false" maxlength="40" aria-describedby="problem">
  <p id="problem" class="problem" role="alert">PROBLEM</p>
  <button>Watch</button>
</form>
</body>
</html>
"""

VIEWER_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>""" + STYLE + """</head>
<body>
<img id="picture" alt="The shared screen" hidden>
<p id="message" role="status">Loading the picture...</p>
<script>
  var picture = document.getElementById("picture"), message = document.getElementById("message");
  var view = "", misses = 0;

  function watch() {
    misses = 0;
    view = Math.random().toString(36).slice(2);
    picture.src = "/stream?view=" + view;
  }

  // Shows the picture, or a text in its place.
  function show(text) {
    message.textContent = text;
    message.hidden = !text;
    picture.hidden = !!text;
  }

  // A browser keeps the last picture when a stream ends. So ask if ours is still open.
  function check() {
    var request = new XMLHttpRequest();
    request.open("GET", "/status?view=" + view);
    request.timeout = 5000;
    request.onload = function () {
      if (request.status !== 200) {
        location.replace("/");  // started again, with a new password
        return;
      }
      var status = JSON.parse(request.responseText);
      if (status.watching) {
        misses = 0;
        show(status.problem);
      } else {
        show("Loading the picture...");
        misses += 1;
        if (misses > 2) watch();
      }
      setTimeout(check, 1500);
    };
    request.onerror = request.ontimeout = function () {
      show("The screen is not shared any more, or the connection is lost.");
      misses = 2;  // open the stream again when the computer answers
      setTimeout(check, 1500);
    };
    request.send();
  }

  window.onload = function () {
    watch();
    setTimeout(check, 300);
  };
</script>
</body>
</html>
"""


class ScreenServer(socketserver.ThreadingTCPServer):
    """Shows the screen to everybody who knows the password, until stop() is called."""

    daemon_threads = True
    # Start again right after Stop. Windows can do that without this option;
    # there it would let two programs use the same port.
    allow_reuse_address = os.name != "nt"

    def __init__(self, address, password, grab=ImageGrab.grab):
        super().__init__(address, ScreenCapture)
        self.password = password
        self.problem = ""  # why the screen cannot be captured right now
        self.stopped = threading.Event()
        self.grab = grab
        self.lock = threading.Lock()
        self.connections = set()  # every open connection
        self.streams = set()  # one entry for everybody who is watching
        self.sessions = set()
        self.wrong_tries = {}  # address -> (number, time of the last one)
        self.picture_lock = threading.Lock()
        self.picture = b""
        self.picture_time = None

    @property
    def viewers(self):
        return len(self.streams)

    def stop(self):
        """Ends the server and every connection, also the ones that are watching."""
        self.stopped.set()
        self.shutdown()
        self.server_close()
        with self.lock:
            for connection in self.connections:
                try:
                    connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # it is closed already

    def finish_request(self, request, client_address):
        with self.lock:
            self.connections.add(request)
        try:
            super().finish_request(request, client_address)
        finally:
            with self.lock:
                self.connections.discard(request)

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):  # browsers often hang up in the middle
            super().handle_error(request, client_address)

    def is_open(self, view):
        with self.lock:
            return any(name == view for name, _ in self.streams)

    def log_in(self, ip, password):
        """Returns the new session, or None and how many seconds this device has to wait."""
        now = time.monotonic()
        with self.lock:
            tries, last = self.wrong_tries.get(ip, (0, now))
            if now - last >= WAIT_SECONDS:
                tries = 0
            elif tries >= WRONG_TRIES:
                return None, int(WAIT_SECONDS - (now - last)) + 1
            if secrets.compare_digest(password.strip().lower().encode(), self.password.encode()):
                self.wrong_tries.pop(ip, None)
                session = secrets.token_urlsafe(32)
                self.sessions.add(session)
                return session, 0
            self.wrong_tries[ip] = (tries + 1, now)
            return None, WAIT_SECONDS if tries + 1 >= WRONG_TRIES else 0

    def current_picture(self):
        """The screen as a JPEG. Everybody who is watching gets the same picture."""
        with self.picture_lock:
            now = time.monotonic()
            if self.picture_time is None or now - self.picture_time >= 1 / PICTURES_PER_SECOND:
                try:
                    file = io.BytesIO()
                    self.grab().convert("RGB").save(file, format="JPEG", quality=75)
                except Exception as error:
                    self.problem = f"{type(error).__name__}: {error}"
                    raise
                self.problem = ""
                self.picture, self.picture_time = file.getvalue(), now
            return self.picture


class ScreenCapture(BaseHTTPRequestHandler):
    """Answers one request of a browser."""

    timeout = 10  # seconds without a sign of the browser

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.send_page(200, VIEWER_PAGE if self.has_session() else LOGIN_PAGE.replace("PROBLEM", ""))
        elif path not in ("/stream", "/status"):
            self.send_error(404)
        elif not self.has_session():
            self.send_error(403)
        elif path == "/stream":
            self.stream_screen()
        else:
            problem = "The screen cannot be shown at the moment. The computer that shares it says why."
            self.send_answer(200, "application/json", json.dumps({
                "watching": self.server.is_open(self.view()),
                "problem": problem if self.server.problem else "",
            }).encode())

    def do_POST(self):
        length = self.headers.get("Content-Length", "")
        if self.path != "/login" or not length.isdecimal() or int(length) > 1000:
            self.send_error(400)
            return
        form = parse_qs(self.rfile.read(int(length)).decode("utf-8", "replace"))
        session, wait = self.server.log_in(self.client_address[0], form.get("password", [""])[0])
        if session:
            # Without an end date the browser forgets the cookie when it is closed.
            self.send_answer(303, "text/plain", b"", ("Location", "/"),
                             ("Set-Cookie", f"{COOKIE}={session}; Path=/; HttpOnly; SameSite=Strict"))
        elif wait:
            text = f"Too many wrong passwords. Please try again in {wait} seconds."
            self.send_page(429, LOGIN_PAGE.replace("PROBLEM", text), ("Retry-After", str(wait)))
        else:
            self.send_page(403, LOGIN_PAGE.replace("PROBLEM", "That password is not right. Please try again."))

    def has_session(self):
        for cookie in self.headers.get("Cookie", "").split(";"):
            name, _, value = cookie.strip().partition("=")
            if name == COOKIE and value in self.server.sessions:
                return True
        return False

    # Every open page gives its stream a name of its own
    def view(self):
        return parse_qs(urlsplit(self.path).query).get("view", [""])[0]

    def send_page(self, status, html, *headers):
        self.send_answer(status, "text/html; charset=utf-8", html.encode(), *headers)

    def send_answer(self, status, content_type, body, *headers):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    # Streams the screen as JPEG images until the viewer leaves or the sharing stops
    def stream_screen(self):
        stream = (self.view(), self.client_address)
        with self.server.lock:
            self.server.streams.add(stream)
        print(f"Viewer connected: {self.client_address[0]}")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(b"--frame\r\n")
            while not self.server.stopped.is_set():
                started = time.monotonic()
                try:
                    picture = self.server.current_picture()
                except Exception:
                    # The window shows the problem. Try again, unless the viewer left.
                    if select.select([self.connection], [], [], 1)[0]:
                        break
                    continue
                # The browser shows a picture when it sees the line after it.
                self.wfile.write(b"Content-Type: image/jpeg\r\nContent-Length: %d\r\n\r\n" % len(picture)
                                 + picture + b"\r\n--frame\r\n")
                self.server.stopped.wait(started + 1 / PICTURES_PER_SECOND - time.monotonic())
        except OSError:
            pass  # the viewer left or cannot be reached any more
        finally:
            with self.server.lock:
                self.server.streams.discard(stream)
                if not self.server.streams:
                    self.server.problem = ""  # nobody asks for pictures now
            print(f"Viewer left: {self.client_address[0]}")

    def log_message(self, *args):
        """Only viewers are reported, not every single request."""
