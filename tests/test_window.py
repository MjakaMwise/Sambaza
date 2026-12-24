"""The real window. Needs a screen; on a computer without one: xvfb-run python -m unittest"""
import http.client
import socket
import threading
import time
import tkinter
import unittest
from unittest import mock
from urllib.parse import urlencode

import customtkinter as ctk

try:
    import main
except tkinter.TclError as error:
    raise unittest.SkipTest(f"no screen: {error}")


class WindowTest(unittest.TestCase):
    def setUp(self):
        main.PORT = 0  # any free port
        for quiet in (mock.patch("builtins.print"), mock.patch.object(main.messagebox, "showinfo")):
            quiet.start()
            self.addCleanup(quiet.stop)
        self.addCleanup(main.stop_function)

    def wait_until(self, is_true, seconds=5):
        """Lets the window work until something happens."""
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            main.root.update()
            if is_true():
                return
            time.sleep(0.02)
        self.fail("this did not happen")

    def text(self, label):
        return label.cget("text")

    def ask(self, method, path, body=None, headers={}):
        connection = http.client.HTTPConnection("127.0.0.1", main.httpServer.server_address[1], timeout=5)
        self.addCleanup(connection.close)
        connection.request(method, path, body, headers)
        return connection.getresponse()

    def watch(self):
        """Watches like somebody who types what the window shows."""
        answer = self.ask("POST", "/login", urlencode({"password": self.text(main.password_label)}))
        self.assertEqual(answer.status, 303)
        stream = self.ask("GET", "/stream", headers={"Cookie": answer.getheader("Set-Cookie").split(";")[0]})
        self.addCleanup(stream.close)  # keeps it open until then
        return stream

    def test_start_watch_stop_and_start_again(self):
        main.start_button.invoke()
        self.assertIn("Running", self.text(main.status_label))
        self.assertEqual(self.text(main.connections_label), "0")
        stream = self.watch()
        self.assertEqual(stream.status, 200)
        self.wait_until(lambda: self.text(main.connections_label) == "1")
        stream.close()
        self.wait_until(lambda: self.text(main.connections_label) == "0")

        first, port = self.text(main.password_label), main.httpServer.server_address[1]
        stream = self.watch()
        main.stop_button.invoke()
        self.assertIn("Stopped", self.text(main.status_label))
        self.assertEqual(self.text(main.password_label), "---")
        self.assertIsNone(main.httpServer)
        while stream.fp.readline():  # ends, because the stream was closed
            pass

        main.PORT = port
        main.start_button.invoke()
        self.assertIn("Running", self.text(main.status_label))
        self.assertNotEqual(self.text(main.password_label), first)
        self.assertEqual(self.watch().status, 200)

    def test_only_one_button_works_at_a_time(self):
        def states():
            return main.start_button.cget("state"), main.stop_button.cget("state")

        self.assertEqual(states(), ("normal", "disabled"))
        main.start_button.invoke()
        self.assertEqual(states(), ("disabled", "normal"))
        running = main.httpServer
        main.start_function()
        self.assertIs(main.httpServer, running, "a second start changes nothing")
        main.stop_button.invoke()
        self.assertEqual(states(), ("normal", "disabled"))

    def test_copies_the_address_and_the_password(self):
        with mock.patch.object(main, "get_private_ip", return_value="192.0.2.7"):
            main.start_button.invoke()
            main.copy_address_button.invoke()
            self.assertEqual(main.root.clipboard_get(), f"http://192.0.2.7:{main.httpServer.server_address[1]}")
        main.copy_pass_button.invoke()
        self.assertEqual(main.root.clipboard_get(), main.httpServer.password)

    def test_says_when_there_is_no_network(self):
        with mock.patch.object(main, "get_private_ip", return_value=None):
            main.start_button.invoke()
            self.assertEqual(self.text(main.ip_label), "No network found")
            self.assertEqual(main.copy_address_button.cget("state"), "disabled")

    def test_says_when_the_port_is_taken(self):
        with socket.create_server(("", 0)) as other:
            main.PORT = other.getsockname()[1]
            main.start_button.invoke()
        self.assertIsNone(main.httpServer)
        self.assertIn("Stopped", self.text(main.status_label))
        self.assertIn(str(main.PORT), self.text(main.problem_label))
        main.start_button.invoke()
        self.assertIn("Running", self.text(main.status_label), "it works when the port is free again")
        self.assertEqual(self.text(main.problem_label), "")

    def test_does_not_start_when_the_screen_cannot_be_captured(self):
        with mock.patch.object(main.ScreenServer.__init__, "__defaults__", (mock.Mock(side_effect=OSError("no access")),)):
            main.start_button.invoke()
        self.assertIsNone(main.httpServer)
        self.assertIn("Stopped", self.text(main.status_label))
        self.assertIn("no access", self.text(main.problem_label))

    def test_shows_a_problem_with_the_screen_while_it_lasts(self):
        main.start_button.invoke()
        works, main.httpServer.grab = main.httpServer.grab, mock.Mock(side_effect=OSError("the screen is locked"))
        self.watch()
        self.wait_until(lambda: "the screen is locked" in self.text(main.problem_label))
        main.httpServer.grab = works
        self.wait_until(lambda: self.text(main.problem_label) == "")

    def test_only_the_main_thread_changes_the_window(self):
        threads = set()
        configure = ctk.CTkLabel.configure

        def watched(*args, **options):
            threads.add(threading.current_thread())
            return configure(*args, **options)

        with mock.patch.object(ctk.CTkLabel, "configure", watched):
            main.start_button.invoke()
            stream = self.watch()
            self.wait_until(lambda: self.text(main.connections_label) == "1")
            stream.close()
            self.wait_until(lambda: self.text(main.connections_label) == "0")
            main.stop_button.invoke()
        self.assertEqual(threads, {threading.main_thread()})

    def test_refuses_a_port_that_does_not_exist(self):
        self.assertEqual(main.port_from("8001"), 8001)
        for text in ("0", "65536", "-1", "web", ""):
            with self.assertRaises(SystemExit):
                main.port_from(text)

    def test_closing_the_window_ends_the_sharing(self):
        main.start_button.invoke()
        stream, running = self.watch(), main.httpServer
        with mock.patch.object(main.root, "destroy") as destroy:
            main.close_window()
        destroy.assert_called_once()
        self.assertTrue(running.stopped.is_set())
        while stream.fp.readline():
            pass


if __name__ == "__main__":
    unittest.main()
