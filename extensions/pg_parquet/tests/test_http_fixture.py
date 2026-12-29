"""Execute the exact loopback fixture protocol using synthetic bytes only."""
import http.client
import threading
import unittest
from http_fixture import FixtureServer, OBJECT, MAX_BYTES


class ProtocolTests(unittest.TestCase):
    def setUp(self):
        self.server = FixtureServer()
        self.worker = threading.Thread(target=self.server.serve_forever)
        self.worker.start()
        self.data = b"PAR1abcdefghPAR1"

    def tearDown(self):
        self.server.shutdown()
        self.worker.join(timeout=10)
        self.server.server_close()
        self.assertFalse(self.worker.is_alive())

    def call(self, method, path=OBJECT, body=None, headers=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.server.server_port, timeout=5)
        try:
            conn.request(method, path, body, headers or {})
            response = conn.getresponse()
            return response.status, dict(response.getheaders()), response.read()
        finally:
            conn.close()

    def put(self):
        status, headers, _ = self.call("PUT", body=self.data)
        self.assertEqual(status, 201)
        return headers["ETag"]

    def test_put_get_head(self):
        self.assertEqual(self.call("GET")[0], 404)
        etag = self.put()
        status, headers, data = self.call("HEAD")
        self.assertEqual((status, headers["Content-Length"], headers["ETag"], data),
                         (200, str(len(self.data)), etag, b""))
        self.assertEqual(self.call("GET")[2], self.data)
        facts = self.server.facts()
        self.assertEqual((facts["put"], facts["head"], facts["get"], facts["parquetMagic"]),
                         (1, 1, 1, True))

    def test_ranges(self):
        self.put()
        for value, start, end in (("bytes=0-3", 0, 3), ("bytes=4-", 4, 15), ("bytes=-4", 12, 15)):
            status, headers, body = self.call("GET", headers={"Range": value})
            self.assertEqual((status, headers["Content-Range"], body),
                             (206, f"bytes {start}-{end}/16", self.data[start:end+1]))
        self.assertEqual(self.call("GET", headers={"Range": "bytes=16-"})[0], 416)
        self.assertEqual(self.server.facts()["range"], 3)

    def test_conditionals(self):
        etag = self.put()
        self.assertEqual(self.call("GET", headers={"If-Match": etag})[0], 200)
        self.assertEqual(self.call("GET", headers={"If-Match": '"wrong"'})[0], 412)
        self.assertEqual(self.call("GET", headers={"If-None-Match": etag})[0], 304)

    def test_rejected_requests(self):
        self.assertEqual(self.call("PUT", body=b"not parquet!")[0], 400)
        self.assertEqual(self.call("GET", "/other")[0], 403)
        self.assertEqual(self.call("GET", headers={"Host": "example.invalid"})[0], 403)
        self.assertEqual(self.call("GET", headers={"Authorization": "synthetic"})[0], 403)
        self.assertEqual(self.call("PUT", body=b"x", headers={"Content-Length": str(MAX_BYTES+1)})[0], 413)
        self.assertEqual(self.server.facts()["put"], 0)


if __name__ == "__main__":
    unittest.main()
