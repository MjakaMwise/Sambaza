"""The web side, without a window and without a real screen."""
import http.client
import io
import socket
import threading
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

from PIL import Image

import server
from server import ScreenServer

PASSWORD = "abcd2345"


def picture():
    return Image.new("RGBA", (64, 48), "red")  # macOS gives pictures with transparency


def wait_until(is_true, seconds=5):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if is_true():
            return True
        time.sleep(0.02)
    return False


class ServerTest(unittest.TestCase):
    def setUp(self):
        quiet = mock.patch("builtins.print")
        quiet.start()
        self.addCleanup(quiet.stop)
        self.server = self.start()

    def start(self, port=0, grab=picture):
        new = ScreenServer(("127.0.0.1", port), PASSWORD, grab)
        threading.Thread(target=new.serve_forever, args=(0.05,), daemon=True).start()
        self.addCleanup(lambda: new.stopped.is_set() or new.stop())
        return new

    def ask(self, method, path, form=None, cookie="", address="127.0.0.1"):
        connection = http.client.HTTPConnection(*self.server.server_address, timeout=5, source_address=(address, 0))
        self.addCleanup(connection.close)
        headers = {"Cookie": cookie} if cookie else {}
        if form is not None:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        connection.request(method, path, form and urlencode(form), headers)
        return connection.getresponse()

    def log_in(self, password=PASSWORD, **options):
        return self.ask("POST", "/login", {"password": password}, **options)

    def cookie(self):
        return self.log_in().getheader("Set-Cookie").split(";")[0]

    def watch(self, view="one"):
        stream = self.ask("GET", f"/stream?view={view}", cookie=self.cookie())
        self.assertEqual(stream.status, 200)
        self.addCleanup(stream.close)  # keeps it open until then
        return stream

    def next_picture(self, stream):
        length = 0
        while True:
            line = stream.fp.readline()
            self.assertTrue(line, "the stream ended")
            if line.lower().startswith(b"content-length:"):
                length = int(line.split(b":")[1])
            if line == b"\r\n" and length:
                return Image.open(io.BytesIO(stream.fp.read(length)))


class PasswordTest(ServerTest):
    def test_shows_a_page_that_asks_for_the_password(self):
        page = self.ask("GET", "/")
        self.assertEqual(page.status, 200)
        self.assertIn(b'name="password"', page.read())

    def test_right_password_leads_to_the_picture(self):
        answer = self.log_in()
        self.assertEqual((answer.status, answer.getheader("Location")), (303, "/"))
        page = self.ask("GET", "/", cookie=self.cookie()).read()
        self.assertIn(b"/stream", page)
        self.assertNotIn(b'name="password"', page)

    def test_capital_letters_and_blanks_do_not_matter(self):
        self.assertEqual(self.log_in(" ABCD2345 ").status, 303)

    def test_the_cookie_ends_with_the_browser_session(self):
        cookie = self.log_in().getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        self.assertNotIn("Max-Age", cookie)
        self.assertNotIn("Expires", cookie)

    def test_wrong_password_or_none(self):
        for password in ("wrong", "", "é"):
            answer = self.log_in(password)
            self.assertEqual(answer.status, 403)
            self.assertIsNone(answer.getheader("Set-Cookie"))
            self.assertIn(b'name="password"', answer.read())

    def test_the_password_does_not_work_in_the_address(self):
        self.assertIn(b'name="password"', self.ask("GET", f"/?pass={PASSWORD}").read())
        self.assertEqual(self.ask("GET", f"/stream?pass={PASSWORD}").status, 403)

    def test_nothing_without_the_cookie(self):
        for path in ("/stream", "/status"):
            for cookie in ("", "sambaza=", "sambaza=made-up", "other=1"):
                self.assertEqual(self.ask("GET", path, cookie=cookie).status, 403)

    def test_a_cookie_of_another_program_does_no_harm(self):
        cookie = 'theme={"dark": 1}; ' + self.cookie() + "; x"
        self.assertEqual(self.ask("GET", "/status", cookie=cookie).status, 200)

    def test_wrong_tries_are_limited_for_each_device(self):
        for _ in range(server.WRONG_TRIES - 1):
            self.assertEqual(self.log_in("wrong").status, 403)
        blocked = self.log_in("wrong")
        self.assertEqual(blocked.status, 429)
        self.assertGreater(int(blocked.getheader("Retry-After")), 0)
        self.assertEqual(self.log_in().status, 429, "also the right password has to wait")
        try:
            other = self.log_in(address="127.0.0.2")
        except OSError:
            self.skipTest("this computer has no second address")
        self.assertEqual(other.status, 303)

    def test_the_wait_ends(self):
        with mock.patch.object(server, "WAIT_SECONDS", 0.3):
            for _ in range(server.WRONG_TRIES):
                self.log_in("wrong")
            self.assertEqual(self.log_in().status, 429)
            time.sleep(0.35)
            self.assertEqual(self.log_in().status, 303)

    def test_strange_requests(self):
        for headers in ({}, {"Content-Length": "x"}, {"Content-Length": "-1"}, {"Content-Length": "9999999"}):
            connection = http.client.HTTPConnection(*self.server.server_address, timeout=5)
            self.addCleanup(connection.close)
            connection.putrequest("POST", "/login")
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.endheaders()
            self.assertEqual(connection.getresponse().status, 400)
        self.assertEqual(self.ask("GET", "/nothing").status, 404)


class StreamTest(ServerTest):
    def test_sends_one_picture_after_the_other(self):
        stream = self.watch()
        for _ in range(3):
            image = self.next_picture(stream)
            self.assertEqual((image.format, image.size), ("JPEG", (64, 48)))

    def test_everybody_gets_the_same_picture(self):
        count = []
        self.server.grab = lambda: count.append(1) or picture()
        streams = [self.watch(str(number)) for number in range(5)]
        started = time.monotonic()
        for _ in range(5):
            for stream in streams:
                self.next_picture(stream)
        allowed = (time.monotonic() - started) * server.PICTURES_PER_SECOND + 12
        self.assertLess(len(count), min(allowed, 25))

    def test_counts_viewers_up_and_down(self):
        self.assertEqual(self.server.viewers, 0)
        first, second = self.watch("one"), self.watch("two")
        self.next_picture(second)
        self.assertEqual(self.server.viewers, 2)
        first.close()
        self.assertTrue(wait_until(lambda: self.server.viewers == 1))
        second.close()
        self.assertTrue(wait_until(lambda: self.server.viewers == 0))

    def test_status_knows_if_a_stream_is_open(self):
        cookie = self.cookie()
        stream = self.watch("one")
        self.next_picture(stream)
        self.assertIn(b'"watching": true', self.ask("GET", "/status?view=one", cookie=cookie).read())
        self.assertIn(b'"watching": false', self.ask("GET", "/status?view=two", cookie=cookie).read())
        stream.close()
        self.assertTrue(wait_until(lambda: self.server.viewers == 0))
        self.assertIn(b'"watching": false', self.ask("GET", "/status?view=one", cookie=cookie).read())

    def test_a_problem_with_the_screen_is_reported_and_does_not_end_the_stream(self):
        cookie, works = self.cookie(), threading.Event()

        def grab():
            if works.is_set():
                return picture()
            raise OSError("the screen is locked")

        self.server.grab = grab
        stream = self.watch()
        self.assertTrue(wait_until(lambda: self.server.problem))
        self.assertIn("the screen is locked", self.server.problem)
        self.assertNotIn(b'"problem": ""', self.ask("GET", "/status?view=one", cookie=cookie).read())
        works.set()
        self.assertEqual(self.next_picture(stream).format, "JPEG")
        self.assertEqual(self.server.problem, "")

    def test_a_viewer_who_leaves_during_a_problem_is_not_counted_any_more(self):
        self.server.grab = mock.Mock(side_effect=OSError("the screen is locked"))
        stream = self.watch()
        self.assertTrue(wait_until(lambda: self.server.problem))
        stream.close()
        self.assertTrue(wait_until(lambda: self.server.viewers == 0))
        self.assertEqual(self.server.problem, "")


class StopTest(ServerTest):
    def test_ends_every_stream_at_once(self):
        streams = [self.watch("one"), self.watch("two")]
        for stream in streams:
            self.next_picture(stream)
        self.server.stop()
        for stream in streams:
            started = time.monotonic()
            while stream.fp.readline():
                pass
            self.assertLess(time.monotonic() - started, 2)
        self.assertTrue(wait_until(lambda: self.server.viewers == 0))

    def test_does_not_wait_for_a_viewer_who_does_not_read(self):
        self.server.grab = lambda: Image.effect_noise((2000, 1500), 90)
        self.watch()  # never read, so the server cannot get rid of its data
        time.sleep(1)
        self.assertEqual(self.server.viewers, 1)
        started = time.monotonic()
        self.server.stop()
        self.assertLess(time.monotonic() - started, 1)
        self.assertTrue(wait_until(lambda: self.server.viewers == 0, 2))

    def test_does_not_wait_for_a_silent_connection(self):
        with socket.create_connection(self.server.server_address) as silent:
            time.sleep(0.2)
            started = time.monotonic()
            self.server.stop()
            self.assertLess(time.monotonic() - started, 1)
            silent.settimeout(2)
            self.assertEqual(silent.recv(1), b"")

    def test_starts_again_at_once_on_the_same_port_and_asks_again(self):
        cookie = self.cookie()
        self.next_picture(self.watch())
        port = self.server.server_address[1]
        self.server.stop()
        self.server = self.start(port)
        self.assertEqual(self.ask("GET", "/status", cookie=cookie).status, 403, "the old cookie is worth nothing")
        self.next_picture(self.watch())


if __name__ == "__main__":
    unittest.main()
