"""HttpTransport against a loopback server: how much of an answer it reads."""
import http.client
import http.server
import socket
import threading
import unittest

from bam_py import DEFAULT_MAXIMUM_RESPONSE_BYTES, HttpTransport, ResponseTooLarge


class _Answers(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        size = int(self.path.rsplit("/", 1)[1])
        body = b"x" * size
        self.send_response(200)
        if self.path.startswith("/declared/"):
            self.send_header("Content-Length", str(size))
            self.end_headers()
            self.wfile.write(body)
        elif self.path.startswith("/lying/"):
            self.send_header("Content-Length", "10")  # says 10, sends more, which http.client stops at
            self.end_headers()
            self.wfile.write(body)
        else:  # chunked, so the size is known only by reading
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            for start in range(0, size, 1000):
                piece = body[start:start + 1000]
                self.wfile.write(b"%x\r\n%s\r\n" % (len(piece), piece))
            self.wfile.write(b"0\r\n\r\n")


class AnswerSize(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Answers)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.origin = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def get(self, path, maximum=100):
        return HttpTransport(self.origin, timeout=5, maximum_response_bytes=maximum).send("GET", path, {}, b"")

    def test_reads_an_answer_up_to_the_limit(self):
        self.assertEqual(len(self.get("/declared/100").body), 100)
        self.assertEqual(len(self.get("/chunked/100").body), 100)
        self.assertEqual(self.get("/declared/0").body, b"")

    def test_refuses_an_answer_whose_content_length_is_over_the_limit(self):
        with self.assertRaises(ResponseTooLarge) as caught:
            self.get("/declared/101")
        self.assertEqual(caught.exception.limit, 100)

    def test_refuses_a_chunked_answer_once_it_passes_the_limit(self):
        with self.assertRaises(ResponseTooLarge):
            self.get("/chunked/5000")
        with self.assertRaises(ResponseTooLarge):
            self.get("/chunked/101")

    def test_reads_no_more_than_the_content_length_says(self):
        self.assertEqual(len(self.get("/lying/5000").body), 10)

    def raw(self, head, body, maximum=40):
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)

        def serve():
            peer, _ = listener.accept()
            with peer:
                peer.recv(4096)
                peer.sendall(b"HTTP/1.1 200 OK\r\n" + head + b"Connection: close\r\n\r\n" + body)

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        try:
            origin = "http://127.0.0.1:%d" % listener.getsockname()[1]
            return HttpTransport(origin, timeout=5, maximum_response_bytes=maximum).send("GET", "/", {}, b"")
        finally:
            thread.join(5)
            listener.close()

    def test_a_body_that_ends_before_its_content_length_is_incomplete(self):
        with self.assertRaises(http.client.IncompleteRead):
            self.raw(b"Content-Length: 30\r\n", b"x" * 5)
        self.assertEqual(len(self.raw(b"Content-Length: 30\r\n", b"x" * 30).body), 30)

    def test_an_unreadable_content_length_is_read_to_the_close_under_the_limit(self):
        def answer(header):
            listener = socket.socket()
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)

            def serve():
                peer, _ = listener.accept()
                with peer:
                    peer.recv(4096)
                    peer.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: " + header + b"\r\nConnection: close\r\n\r\n" + b"x" * 50)

            thread = threading.Thread(target=serve, daemon=True)
            thread.start()
            try:
                origin = "http://127.0.0.1:%d" % listener.getsockname()[1]
                return HttpTransport(origin, timeout=5, maximum_response_bytes=40).send("GET", "/", {}, b"")
            finally:
                thread.join(5)
                listener.close()

        for header in (b"\xb2", b"\xd9\xa3", b"abc"):  # a superscript two, an Arabic-Indic digit, not a number
            with self.subTest(header):
                with self.assertRaises(ResponseTooLarge):
                    answer(header)

    def test_the_limit_must_be_a_positive_whole_number(self):
        for bad in (0, -1, 1.5, True, "100", None):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    HttpTransport(self.origin, maximum_response_bytes=bad)

    def test_the_default_is_16_mib(self):
        self.assertEqual(DEFAULT_MAXIMUM_RESPONSE_BYTES, 16 * 1024 * 1024)
        self.assertEqual(len(HttpTransport(self.origin, timeout=5).send("GET", "/chunked/70000", {}, b"").body), 70000)


if __name__ == "__main__":
    unittest.main()
