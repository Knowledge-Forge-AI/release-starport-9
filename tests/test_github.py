from email.message import Message
import io
import unittest
from unittest.mock import patch
from urllib.error import HTTPError
from urllib.request import Request

from rs9.errors import ContractError
from rs9.github import PublicClient, Redirects, validate_https


class Response(io.BytesIO):
    status = 200

    def geturl(self):
        return "https://api.github.com/example"


class Opener:
    def __init__(self, data):
        self.data = data

    def open(self, request, timeout):
        return Response(self.data)


class GithubTests(unittest.TestCase):
    def test_receipts_do_not_retain_redirect_query_values(self):
        class RedirectResponse(Response):
            def geturl(self):
                return "https://release-assets.githubusercontent.com/example?signature=synthetic-value"

        class RedirectOpener:
            def open(self, request, timeout):
                return RedirectResponse(b"data")

        client = PublicClient(RedirectOpener())
        client.get("https://github.com/example?temporary=synthetic-value", request_class="github-asset")
        self.assertEqual(client.receipts[0]["url"], "https://github.com/example")
        self.assertEqual(client.receipts[0]["final_url"], "https://release-assets.githubusercontent.com/example")

    def test_bounded_download_and_size(self):
        client = PublicClient(Opener(b"12345"))
        self.assertEqual(client.get("https://api.github.com/example", request_class="github-api", limit=5, expected_size=5), b"12345")
        for kwargs in ({"limit": 4}, {"expected_size": 6}):
            with self.assertRaises(ContractError):
                client.get("https://api.github.com/example", request_class="github-api", **kwargs)

    def test_hosts_credentials_ports_and_redirect_limits(self):
        for url in ("http://api.github.com/x", "https://evil.example/x", "https://user:pass@github.com/x", "https://github.com:80/x", "https://github.com/a\nb"):
            with self.assertRaises(ContractError):
                validate_https(url)
        req = Request("https://api.github.com/example")
        req.rs9_operation = "github-api"
        req.rs9_trace = {"operation": "github-api", "host": "api.github.com", "redirect_hops": 0}
        req.rs9_no_redirect = True
        with self.assertRaises(ContractError):
            Redirects().redirect_request(req, None, 302, "", {}, "https://github.com/new")
        req.rs9_no_redirect = False
        req.rs9_trace["redirect_hops"] = 5
        with self.assertRaises(ContractError):
            Redirects().redirect_request(req, None, 302, "", {}, "https://github.com/new")

    def test_repository_final_url_and_invalid_json(self):
        client = PublicClient(Opener(b"not JSON"))
        with self.assertRaises(ContractError):
            client.get("https://api.github.com/different", request_class="github-api", no_redirect=True)
        with self.assertRaises(ContractError):
            client.json("https://api.github.com/example", request_class="github-api")

    def rate_limited(self, *outcomes):
        """Run one fetch over scripted outcomes; return its result, waits and opener."""
        class Scripted:
            requests = 0

            def open(self, request, timeout):
                outcome = outcomes[self.requests]
                self.requests += 1
                if isinstance(outcome, bytes):
                    return Response(outcome)
                status, retry_after = outcome
                headers = Message()
                if retry_after is not None:
                    headers["Retry-After"] = retry_after
                self.bodies.append(io.BytesIO(b"withheld"))
                raise HTTPError(request.full_url, status, "withheld", headers, self.bodies[-1])
        opener = Scripted()
        opener.bodies = []
        client = PublicClient(opener)
        with patch("rs9.github.time.sleep") as sleep:
            try:
                result = client.get("https://api.github.com/example", request_class="github-api")
            except ContractError as error:
                result = error
        self.assertTrue(all(body.closed for body in opener.bodies))
        return result, [call.args[0] for call in sleep.call_args_list], opener.requests, client.receipts

    def test_rate_limit_is_waited_out(self):
        result, waits, requests, receipts = self.rate_limited((429, None), (429, "30"), (429, "tomorrow"), b"data")
        self.assertEqual((result, waits, requests, len(receipts)), (b"data", [5, 30, 60], 4, 1))
        self.assertEqual(self.rate_limited((429, "0"), b"data")[1], [5])

    def test_rate_limit_retry_is_bounded(self):
        for outcomes, waits in (([(429, None)] * 4, [5, 20, 60]), ([(429, "121")], []), ([(429, None), (429, "3600")], [5])):
            with self.subTest(outcomes):
                error, observed, requests, receipts = self.rate_limited(*outcomes)
                self.assertEqual((error.code, error.details["http_status"]), ("FETCH_FAILED", 429))
                self.assertEqual((observed, requests, receipts), (waits, len(outcomes), []))

    def test_other_failures_are_not_retried(self):
        for status in (403, 404, 500, 502, 503, 504):
            with self.subTest(status):
                error, waits, requests, _ = self.rate_limited((status, "1"))
                self.assertEqual((error.details["http_status"], waits, requests), (status, [], 1))
