"""Service clients built from a bam-service-description/1 description after its BAM-CLIENT-STATEMENT-1 check.

The statement and description vectors are bam.protocol's (tests/vectors/clients, see SOURCE.md there). The rest
covers what bam.py#7 asks for beyond the vectors: how a call goes through ActorClient.invoke, how refusals and replies
without the format header are reported, the time rules, a change of list, peer descriptions and the remembered times
kept beside the pin.
"""
import base64
import datetime
import http.client
import http.server
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from decimal import Decimal

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from bam_py import (
    ActorClient,
    BamError,
    ClientStatementRefused,
    FileHostPins,
    HostPins,
    HttpTransport,
    MemoryActorKeyStore,
    OperationOutcomeUnknown,
    Response,
    ServiceDescriptionRefused,
    StatementExpectation,
    VerifiedServiceDescription,
    WireReplyError,
    WireValueError,
    b64url_encode,
    create_service_client,
    fetch_service_description,
    read_service_description,
    verify_client_statement,
    verify_service_description,
)
from bam_py.client_statement import FUTURE_LIMIT_SECONDS, STATEMENT_TAG
from bam_py.token import encode_token

HERE = os.path.dirname(os.path.abspath(__file__))


def _load(name):
    with open(os.path.join(HERE, "vectors", "clients", name), "rb") as handle:
        return json.loads(handle.read().decode("utf-8"))


STATEMENTS = _load("client-statement.json")
DESCRIPTIONS = _load("service-description.json")
BODIES = {name: base64.b64decode(value) for name, value in STATEMENTS["bodies"].items()}
DOCUMENTS = {entry["name"]: entry for entry in DESCRIPTIONS["documents"]}
KEYS = {key["name"]: key for key in STATEMENTS["keys"]}
ALL_SPKI = [base64.b64decode(key["spkiNamedCurveBase64"]) for key in STATEMENTS["keys"]]
HOST = KEYS["client-statement host"]
AUDIENCE = "https://api.example.test"
SERVICE = "SampleService"
NOW = 1790000000


def host_private_key(key=HOST):
    return ec.derive_private_key(int(key["privateScalarHex"], 16), ec.SECP256R1())


def statement_header(body, signed_at, list_name="Execute", audience=AUDIENCE, service=SERVICE, language="json",
                     key=HOST, description_hash=None):
    import hashlib
    body_hash = hashlib.sha256(body).hexdigest()
    text = "\n".join([STATEMENT_TAG, audience, service, language, list_name, body_hash,
                      description_hash or body_hash, str(signed_at)]).encode("utf-8")
    signature = host_private_key(key).sign(text, ec.ECDSA(hashes.SHA256()))
    return b64url_encode(text) + "." + b64url_encode(signature)


def pins_for(fingerprints, audience=AUDIENCE, pins=None):
    pins = pins or HostPins()
    pins.pin(audience, fingerprints[0], fingerprints[1] if len(fingerprints) > 1 else None)
    return pins


def expectation(client):
    return StatementExpectation(client["configuredAudience"], client["askedService"], client["askedLanguage"],
                                client.get("expectedList"))


def body_of(case):
    return BODIES[case["body"]]


class StatementVectors(unittest.TestCase):
    """Every accepted case passes and reports its list; every refused case is refused by the check it names."""

    def test_accepted_statements_pass_and_report_the_list(self):
        self.assertTrue(STATEMENTS["accepted"])
        for case in STATEMENTS["accepted"]:
            with self.subTest(case["name"]):
                client = case["client"]
                check = verify_client_statement(case["header"], body_of(case), expectation(client), ALL_SPKI,
                                                pins_for(client["pinnedFingerprints"]), client["nowUnixSeconds"])
                self.assertEqual(check.list, case["reportedList"])
                self.assertEqual(check.statement.audience, client["configuredAudience"])
                self.assertIsNone(check.list_change)

    def test_refused_statements_are_refused_by_the_check_they_name(self):
        self.assertTrue(STATEMENTS["refused"])
        for case in STATEMENTS["refused"]:
            with self.subTest(case["name"]):
                client = case["client"]
                pins = pins_for(client["pinnedFingerprints"])
                with self.assertRaises(ClientStatementRefused) as refused:
                    verify_client_statement(case["header"], body_of(case), expectation(client), ALL_SPKI, pins,
                                            client["nowUnixSeconds"])
                self.assertEqual(refused.exception.reason, case["reason"])
                # Nothing refused is remembered.
                self.assertIsNone(pins.accepted(AUDIENCE, SERVICE, "json", "Execute"))

    def test_sequences_behave_as_listed(self):
        self.assertTrue(STATEMENTS["sequences"])
        for sequence in STATEMENTS["sequences"]:
            pins = HostPins()
            for audience in {step["configuredAudience"] for step in sequence["steps"]}:
                pins_for(sequence["client"]["pinnedFingerprints"], audience, pins)
            for index, step in enumerate(sequence["steps"]):
                with self.subTest(sequence["name"], step=index):
                    asked = StatementExpectation(step["configuredAudience"], step["askedService"],
                                                 step["askedLanguage"], step["expectedList"])
                    run = lambda: verify_client_statement(step["header"], body_of(step), asked, ALL_SPKI, pins,
                                                          step["nowUnixSeconds"])
                    if step["expect"] == "accepted":
                        check = run()
                        self.assertEqual(check.key_fingerprint, KEYS[step["signingKey"]]["fingerprint"])
                        self.assertEqual(check.list, step["reportedList"])
                        self.assertEqual(None if check.list_change is None else check.list_change.as_dict(),
                                         step["listChange"])
                    else:
                        with self.assertRaises(ClientStatementRefused) as refused:
                            run()
                        self.assertEqual(refused.exception.reason, step["reason"])

    def test_the_first_case_names_its_key_body_and_signature(self):
        first = STATEMENTS["accepted"][0]
        import hashlib
        self.assertEqual(hashlib.sha256(BODIES["served"]).hexdigest(), first["bodySha256"])
        self.assertEqual(first["header"].split(".")[1],
                         b64url_encode(bytes.fromhex(first["signatureDerHex"])))
        self.assertEqual(first["statement"].encode("utf-8").hex(), first["statementUtf8Hex"])

    def test_only_pinned_keys_are_used(self):
        case = STATEMENTS["accepted"][0]
        stranger = KEYS["client-statement stranger"]["fingerprint"]
        with self.assertRaises(ClientStatementRefused) as refused:
            verify_client_statement(case["header"], BODIES["served"], expectation(case["client"]), ALL_SPKI,
                                    pins_for([stranger]), NOW)
        self.assertEqual(refused.exception.reason, "signature")

    def test_a_host_with_no_pin_is_refused_and_nothing_is_pinned(self):
        case = STATEMENTS["accepted"][0]
        pins = HostPins()
        with self.assertRaises(ClientStatementRefused) as refused:
            verify_client_statement(case["header"], BODIES["served"], expectation(case["client"]), ALL_SPKI, pins, NOW)
        self.assertEqual(refused.exception.reason, "signature")
        self.assertIn("pinned", str(refused.exception))
        self.assertEqual(pins.fingerprints(AUDIENCE), ())


class DescriptionVectors(unittest.TestCase):
    def test_documents_read_from_their_bytes(self):
        for name, entry in DOCUMENTS.items():
            with self.subTest(name):
                body = base64.b64decode(entry["bodyBase64"])
                import hashlib
                self.assertEqual(hashlib.sha256(body).hexdigest(), entry["sha256"])
                description = read_service_description(body, SERVICE)
                expected = entry.get("description") or DOCUMENTS["served"]["description"]
                self.assertEqual([operation.name for operation in description.operations],
                                 [operation["name"] for operation in expected["operations"]])
                self.assertEqual(sorted(declared.name for declared in description.types),
                                 sorted(declared["name"] for declared in expected["types"]))

    def test_served_spaced_is_the_served_object_as_other_bytes(self):
        spaced = base64.b64decode(DOCUMENTS["servedSpaced"]["bodyBase64"])
        self.assertNotEqual(spaced, BODIES["served"])
        self.assertEqual(read_service_description(spaced), read_service_description(BODIES["served"]))

    def test_served_body_is_the_body_the_statements_sign(self):
        self.assertEqual(base64.b64decode(DOCUMENTS["served"]["bodyBase64"]), BODIES["served"])
        self.assertEqual(base64.b64decode(DOCUMENTS["previous"]["bodyBase64"]), BODIES["previous"])

    def test_every_accepted_json_vector_verifies_and_builds_a_client(self):
        for case in STATEMENTS["accepted"]:
            if case["client"]["askedLanguage"] != "json":
                continue
            with self.subTest(case["name"]):
                client = case["client"]
                verified = verify_service_description(body_of(case), case["header"], SERVICE,
                                                      client["configuredAudience"], ALL_SPKI,
                                                      pins_for(client["pinnedFingerprints"]),
                                                      client.get("expectedList"), client["nowUnixSeconds"])
                self.assertEqual(verified.list, case["reportedList"])
                built = create_service_client(actor(), verified)
                for operation in ("Echo", "GetOrder", "ListOrders", "MarkShipped", "PlaceOrder"):
                    self.assertTrue(callable(getattr(built, operation)))
                self.assertFalse(hasattr(built, "CancelOrder"))

    def test_from_assembly_and_previous_build_once_signed(self):
        for name, operations in (("fromAssembly", 6), ("previous", 4)):
            with self.subTest(name):
                body = base64.b64decode(DOCUMENTS[name]["bodyBase64"])
                verified = verify_service_description(body, statement_header(body, NOW), SERVICE, AUDIENCE,
                                                      ALL_SPKI, pins_for([HOST["fingerprint"]]), now=NOW)
                built = create_service_client(actor(), verified)
                self.assertEqual(len(built.description.operations), operations)

    def test_refused_descriptions_pass_the_statement_and_are_refused_for_their_reason(self):
        settings = DESCRIPTIONS["refusedStatementClient"]
        self.assertTrue(DESCRIPTIONS["refused"])
        for entry in DESCRIPTIONS["refused"]:
            if "py" not in entry["languages"]:
                continue
            with self.subTest(entry["name"]):
                body = base64.b64decode(entry["bodyBase64"])
                pins = pins_for(settings["pinnedFingerprints"])
                # The statement alone passes.
                verify_client_statement(entry["statement"], body, StatementExpectation(
                    settings["configuredAudience"], settings["askedService"], settings["askedLanguage"]),
                    ALL_SPKI, pins_for(settings["pinnedFingerprints"]), settings["nowUnixSeconds"])
                with self.assertRaises(ServiceDescriptionRefused) as refused:
                    verify_service_description(body, entry["statement"], settings["askedService"],
                                               settings["configuredAudience"], ALL_SPKI, pins,
                                               settings["expectedList"], settings["nowUnixSeconds"])
                self.assertEqual(refused.exception.reason, entry["reason"])

    def test_descriptions_refused_by_other_languages_only(self):
        """then and constructor are refused by bam.js only, and Python accepts them. A name with a leading underscore
        (such as __proto__, which the vectors list for py too) is always refused here."""
        settings = DESCRIPTIONS["refusedStatementClient"]
        served = {operation["name"] for operation in DOCUMENTS["served"]["description"]["operations"]}
        others = [entry for entry in DESCRIPTIONS["refused"] if "py" not in entry["languages"]]
        self.assertTrue(others)
        for entry in others:
            with self.subTest(entry["name"]):
                body = base64.b64decode(entry["bodyBase64"])
                verify = lambda: verify_service_description(body, entry["statement"], SERVICE, AUDIENCE, ALL_SPKI,
                                                            pins_for(settings["pinnedFingerprints"]), None,
                                                            settings["nowUnixSeconds"])
                extra = next(operation["name"] for operation in json.loads(body)["operations"]
                             if operation["name"] not in served)
                if extra.startswith("_"):
                    with self.assertRaises(ServiceDescriptionRefused) as refused:
                        verify()
                    self.assertEqual(refused.exception.reason, "identifier")
                else:
                    self.assertTrue(callable(getattr(create_service_client(actor(), verify()), extra)))

    def test_a_peer_description_says_peer_clients_are_not_supported_yet(self):
        entry = next(entry for entry in DESCRIPTIONS["refused"] if entry["reason"] == "kind")
        with self.assertRaises(ServiceDescriptionRefused) as refused:
            read_service_description(base64.b64decode(entry["bodyBase64"]))
        self.assertIn("Peer clients aren't supported yet", str(refused.exception))

    def test_a_description_for_another_service_is_refused(self):
        document = dict(DOCUMENTS["served"]["description"], name="AdminService")
        body = json.dumps(document, separators=(",", ":")).encode("utf-8")
        with self.assertRaises(ServiceDescriptionRefused) as refused:
            verify_service_description(body, statement_header(body, NOW), SERVICE, AUDIENCE, ALL_SPKI,
                                       pins_for([HOST["fingerprint"]]), now=NOW)
        self.assertEqual(refused.exception.reason, "name")

    def test_malformed_descriptions_are_refused(self):
        served = DOCUMENTS["served"]["description"]
        cases = {
            "duplicate property": b'{"format":"bam-service-description/1","format":"x"}',
            "byte-order mark": b"\xef\xbb\xbf" + BODIES["served"],
            "not json": b"{",
            "undeclared type": json.dumps(dict(served, types=[t for t in served["types"] if t["name"] != "Address"])),
            "unknown primitive": json.dumps(dict(served, operations=[dict(served["operations"][0], returns={
                "kind": "primitive", "type": "float128", "nullable": False})])),
            "keyword member": json.dumps(dict(served, types=served["types"] + [
                {"name": "Bad", "kind": "object", "members": [{"name": "from", "type": {
                    "kind": "primitive", "type": "string", "nullable": False}}]}])),
            "reserved operation name": json.dumps(dict(served, operations=[dict(
                served["operations"][0], name="types", operationIdentifier="Bam.Sample.SampleService+types, Bam.Sample")])),
        }
        for name, body in cases.items():
            with self.subTest(name):
                with self.assertRaises(ServiceDescriptionRefused):
                    read_service_description(body.encode("utf-8") if isinstance(body, str) else body)


# --- A stand-in host for the call path ------------------------------------------------------------------------------

ORDER = {
    "id": "o-1", "number": "9007199254740993", "ledgerKey": "340282366920938463463374607431768211455", "status": "Shipped", "flags": ["Gift", "Express"],
    "shipTo": {"line1": "1 Main St", "line2": None, "city": "Contoso", "postalCode": "98000"},
    "billTo": None,
    "lines": [{"sku": "A-1", "quantity": 2, "unitPrice": "12.50"}],
    "placedAt": "2026-12-27T10:11:12.1234567+00:00", "shippedAt": None,
    "tags": {"channel": "web"}, "note": None,
}


class StandInClientsHost:
    """Serves /actor/server-key, /clients/<service>.json and /invoke the way a host with clients on does.
    reply(envelope) gives the /invoke answer as (status, headers, body)."""

    def __init__(self, body=None, header=None, reply=None):
        self.body = BODIES["served"] if body is None else body
        self.header = STATEMENTS["accepted"][0]["header"] if header is None else header
        self.requests = []
        self.reply = reply or (lambda envelope: (200, {"bam-wire-format": "bam-wire/1"}, json.dumps(
            [ORDER] if envelope["OperationIdentifier"].endswith("+ListOrders, Bam.Sample") else ORDER).encode()))

    def send(self, method, target, headers, body):
        self.requests.append((method, target, dict(headers), body))
        if target == "/actor/server-key":
            return Response(200, {}, json.dumps({"current": {"publicKey": HOST["spkiBase64url"],
                                                             "fingerprint": "not read"}}).encode())
        if target == "/clients/SampleService.json":
            return Response(200, {"bam-client-statement": self.header, "content-type": "application/json"}, self.body)
        if target == "/invoke":
            status, reply_headers, reply_body = self.reply(json.loads(body))
            return Response(status, reply_headers, reply_body)
        return Response(404, {}, b"")

    def invokes(self):
        return [json.loads(body) for method, target, headers, body in self.requests if target == "/invoke"]


def actor(host=None, origin=AUDIENCE):
    return ActorClient(origin, "ada", MemoryActorKeyStore(), audience=origin, transport=host or StandInClientsHost(),
                       server_tokens=False, clock=lambda: NOW)


def built_client(host=None, pins=None):
    host = host or StandInClientsHost()
    client = actor(host)
    pins = pins or pins_for([HOST["fingerprint"]])
    verified = fetch_service_description(client, SERVICE, pins, clock=lambda: NOW)
    return host, create_service_client(client, verified)


class CallPath(unittest.TestCase):
    def test_fetches_verifies_and_calls_through_actor_invoke(self):
        host, sample = built_client()
        order = sample.GetOrder(9007199254740993)
        sent = host.invokes()[-1]
        self.assertEqual(sent, {"OperationIdentifier": "Bam.Sample.SampleService+GetOrder, Bam.Sample",
                                "Arguments": {"number": "9007199254740993"}, "Format": "bam-wire/1"})
        method, target, headers, _ = host.requests[-1]
        self.assertEqual((method, target), ("POST", "/invoke"))
        self.assertTrue(headers["Authorization"].startswith("Bearer "))
        self.assertIn("X-Bam-Body-Signature", headers)  # the request proof the actor client signs
        self.assertIsInstance(order, sample.types.Order)
        self.assertEqual(order.number, 9007199254740993)
        self.assertEqual(order.ledgerKey, 2 ** 128 - 1)
        self.assertIs(order.status, sample.types.OrderStatus.Shipped)
        self.assertEqual(order.flags, ["Gift", "Express"])
        self.assertEqual(order.lines[0].unitPrice, Decimal("12.50"))
        self.assertIsInstance(order.lines[0].unitPrice, Decimal)
        self.assertEqual(order.placedAt, datetime.datetime(2026, 12, 27, 10, 11, 12, 123456, datetime.timezone.utc))
        self.assertIsNone(order.billTo)
        self.assertEqual(order.shipTo.city, "Contoso")

    def test_the_description_fetch_is_the_actors_signed_request(self):
        host, _ = built_client()
        method, target, headers, _ = next(request for request in host.requests if request[1].startswith("/clients"))
        self.assertEqual((method, target), ("GET", "/clients/SampleService.json"))
        self.assertTrue(headers["Authorization"].startswith("Bearer "))

    def test_arguments_are_written_in_bam_wire(self):
        host, sample = built_client()
        types = sample.types
        sample.PlaceOrder(types.Address("1 Main St", None, "Contoso", "98000"),
                          [types.OrderLine("A-1", 2, Decimal("12.50")), {"sku": "B", "quantity": 1,
                                                                         "unitPrice": Decimal("0.1")}],
                          ["Express", "Gift", "Gift"], None)
        self.assertEqual(host.invokes()[-1]["Arguments"], {
            "shipTo": {"line1": "1 Main St", "line2": None, "city": "Contoso", "postalCode": "98000"},
            "lines": [{"sku": "A-1", "quantity": 2, "unitPrice": "12.50"}, {"sku": "B", "quantity": 1,
                                                                            "unitPrice": "0.1"}],
            "flags": ["Gift", "Express"], "note": None})
        orders = sample.ListOrders(status=types.OrderStatus.Pending, limit=5)
        self.assertEqual(host.invokes()[-1]["Arguments"], {"status": "Pending", "limit": 5})
        self.assertEqual([order.number for order in orders], [9007199254740993])
        sample.ListOrders(None, 1)
        self.assertEqual(host.invokes()[-1]["Arguments"], {"status": None, "limit": 1})

    def test_a_void_operation_returns_none(self):
        host, sample = built_client(StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"}, b"")))
        self.assertIsNone(sample.MarkShipped(number=7))
        self.assertEqual(host.invokes()[-1]["Arguments"], {"number": "7"})

    def test_bad_arguments_are_refused_before_anything_is_sent(self):
        host, sample = built_client()
        before = len(host.requests)
        for call in (lambda: sample.GetOrder(2 ** 63), lambda: sample.GetOrder("1"), lambda: sample.GetOrder(True),
                     lambda: sample.ListOrders("Lost", 1), lambda: sample.ListOrders(None, 2 ** 31),
                     lambda: sample.PlaceOrder({"line1": "x"}, [], [], None),
                     lambda: sample.PlaceOrder(sample.types.Address("a", None, "b", "c"),
                                               [{"sku": "A", "quantity": 1, "unitPrice": 0.1}], [], None),
                     lambda: sample.Echo(None)):
            with self.assertRaises(WireValueError):
                call()
        with self.assertRaises(TypeError):
            sample.Echo()
        self.assertEqual(len(host.requests), before)

    def test_a_refusal_reaches_the_caller_with_status_and_reason_without_the_format_header(self):
        for status in (400, 403, 461, 500, 503):
            with self.subTest(status):
                host, sample = built_client(StandInClientsHost(reply=lambda e, status=status: (
                    status, {"content-type": "application/problem+json"},
                    json.dumps({"detail": "Not today."}).encode())))
                with self.assertRaises(BamError) as refused:
                    sample.Echo("hi")
                self.assertNotIsInstance(refused.exception, OperationOutcomeUnknown)
                self.assertEqual((refused.exception.status, refused.exception.detail), (status, "Not today."))

    def test_a_200_without_the_format_header_may_have_run_and_is_not_retried(self):
        for headers in ({}, {"bam-wire-format": "bam-wire/2"}):
            with self.subTest(headers):
                host, sample = built_client(StandInClientsHost(reply=lambda e, headers=headers: (
                    200, headers, json.dumps("hi").encode())))
                with self.assertRaises(OperationOutcomeUnknown) as unknown:
                    sample.Echo("hi")
                self.assertIn("may have run", str(unknown.exception))
                self.assertEqual(len(host.invokes()), 1)

    def test_flags_are_single_bit_names_in_declaration_order(self):
        for flags, expected in (([], []), (["Express", "Gift"], ["Gift", "Express"])):
            with self.subTest(flags):
                _, sample = built_client(StandInClientsHost(reply=lambda e, flags=flags: (
                    200, {"bam-wire-format": "bam-wire/1"}, json.dumps(dict(ORDER, flags=flags)).encode())))
                self.assertEqual(sample.GetOrder(1).flags, expected)
        for flags in (["Gift", "Gift"], ["None"], [1]):
            with self.subTest(flags):
                _, sample = built_client(StandInClientsHost(reply=lambda e, flags=flags: (
                    200, {"bam-wire-format": "bam-wire/1"}, json.dumps(dict(ORDER, flags=flags)).encode())))
                with self.assertRaises(WireReplyError):
                    sample.GetOrder(1)

    def test_a_result_that_does_not_fit_the_description_is_refused(self):
        bad = dict(ORDER, number=9007199254740993)  # a JSON number, not text
        _, sample = built_client(StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"},
                                                                       json.dumps(bad).encode())))
        with self.assertRaises(WireReplyError):
            sample.GetOrder(1)

    def test_a_result_that_does_not_fit_says_the_operation_may_have_run(self):
        bad = dict(ORDER, placedAt="2026-12-27T10:11:12+99:00")
        host, sample = built_client(StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"},
                                                                          json.dumps(bad).encode())))
        with self.assertRaises(WireReplyError) as refused:
            sample.GetOrder(1)
        self.assertNotIsInstance(refused.exception, WireValueError)
        self.assertNotIsInstance(refused.exception, ValueError)
        self.assertIsInstance(refused.exception, OperationOutcomeUnknown)
        self.assertEqual(refused.exception.status, 200)
        self.assertIn("may have run", str(refused.exception))
        self.assertIn("placedAt", str(refused.exception))
        self.assertEqual(len(host.invokes()), 1)

    def test_a_200_whose_body_cannot_be_read_may_have_run(self):
        bodies = {"html": b"<html><body>Contoso</body></html>", "cut-off JSON": b'{"number": "1", "sta',
                  "invalid UTF-8": b'"\xff\xfe"', "a 5000-digit number": b"9" * 5000,
                  "200,000 nested arrays": b"[" * 200000 + b"]" * 200000}
        for name, body in bodies.items():
            with self.subTest(name):
                host, sample = built_client(StandInClientsHost(reply=lambda e, body=body: (
                    200, {"bam-wire-format": "bam-wire/1"}, body)))
                with self.assertRaises(WireReplyError) as refused:
                    sample.GetOrder(1)
                self.assertIsInstance(refused.exception, OperationOutcomeUnknown)
                self.assertNotIsInstance(refused.exception, ValueError)
                self.assertIsNotNone(refused.exception.__cause__)
                self.assertIn("may have run", str(refused.exception))
                self.assertEqual(len(host.invokes()), 1)

    def test_an_empty_200_where_a_result_is_described_may_have_run(self):
        host, sample = built_client(StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"}, b" ")))
        with self.assertRaises(WireReplyError):
            sample.GetOrder(1)
        self.assertEqual(len(host.invokes()), 1)
        self.assertIsNone(sample.MarkShipped(number=7))  # nothing described, so empty is the answer

    def test_invoke_without_a_wire_format_is_unchanged(self):
        host = StandInClientsHost(reply=lambda e: (200, {}, b'{"Greeting":"hi"}'))
        self.assertEqual(actor(host).invoke("Sample.Greeter+Greet, Sample", {"name": "Ada"}), {"Greeting": "hi"})
        self.assertNotIn("Format", host.invokes()[-1])

    def test_a_refused_fetch_is_a_bam_error(self):
        host = StandInClientsHost()
        host.send = lambda method, target, headers, body: Response(404, {}, b"")
        with self.assertRaises(BamError) as refused:
            fetch_service_description(actor(host), SERVICE, pins_for([HOST["fingerprint"]]), clock=lambda: NOW)
        self.assertEqual(refused.exception.status, 404)

    def test_a_service_name_that_is_not_a_name_is_refused_before_fetching(self):
        host = StandInClientsHost()
        with self.assertRaises(ValueError):
            fetch_service_description(actor(host), "../admin", pins_for([HOST["fingerprint"]]))
        self.assertEqual(host.requests, [])


class _BrokenReplies(http.server.BaseHTTPRequestHandler):
    """Answers /invoke and breaks off partway, the way the path asks."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        mode = self.server.mode
        status = 500 if mode.startswith("refused") else 200
        if mode == "no-status":
            self.close_connection = True
            return
        self.send_response(status)
        self.send_header("Bam-Wire-Format", "bam-wire/1")
        self.send_header("Connection", "close")
        if mode.endswith("chunked"):
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.wfile.write(b"5\r\n{\"num\r\n")
        else:
            self.send_header("Content-Length", "100")
            self.end_headers()
            self.wfile.write(b'{"num')
        self.wfile.flush()
        if mode == "slow":
            time.sleep(2)
        self.close_connection = True


class _LoopbackInvoke:
    """Sends /invoke to a real loopback http.server through HttpTransport; everything else to the stand-in host."""

    def __init__(self, origin, timeout):
        self.stand_in = StandInClientsHost()
        self.http = HttpTransport(origin, timeout=timeout)
        self.invokes = 0

    def send(self, method, target, headers, body):
        if target == "/invoke":
            self.invokes += 1
            return self.http.send(method, target, headers, body)
        return self.stand_in.send(method, target, headers, body)


class ConnectionDropsMidReply(unittest.TestCase):
    """A 200 that breaks off after its status arrived may have run; a failure before any status is the transport's."""

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BrokenReplies)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.origin = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def call(self, mode, timeout=5):
        self.server.mode = mode
        transport = _LoopbackInvoke(self.origin, timeout)
        _, sample = built_client(transport)
        try:
            sample.GetOrder(1)
        finally:
            self.assertEqual(transport.invokes, 1)

    def test_a_200_that_closes_mid_body_may_have_run(self):
        for mode in ("content-length", "chunked", "slow"):
            with self.subTest(mode):
                with self.assertRaises(WireReplyError) as refused:
                    self.call(mode, timeout=0.5 if mode == "slow" else 5)
                self.assertIn("may have run", str(refused.exception))
                self.assertIsInstance(refused.exception.__cause__, (OSError, http.client.HTTPException))
        with self.assertRaises(WireReplyError) as refused:
            self.call("slow", timeout=0.5)
        self.assertIsInstance(refused.exception.__cause__, TimeoutError)

    def test_a_refusal_that_closes_mid_body_and_a_failure_before_any_status_are_the_transports(self):
        for mode in ("refused", "refused-chunked", "no-status"):
            with self.subTest(mode):
                with self.assertRaises((OSError, http.client.HTTPException)) as failed:
                    self.call(mode)
                self.assertNotIsInstance(failed.exception, OperationOutcomeUnknown)


class _CutOffOwnReplies(http.server.BaseHTTPRequestHandler):
    """A host whose token and registration replies break off after a 200. /actor/token answers from
    server.token_replies in turn ("ok" or "cut"); /invoke answers 401; every path is recorded in server.paths."""

    def log_message(self, *args):
        pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        self.server.paths.append(self.path)
        reply = self.server.token_replies.pop(0) if self.path == "/actor/token" else "cut"
        if self.path == "/invoke":
            self.answer(401, b'{"detail": "The token was replaced."}')
        elif reply == "ok":
            claims = {"sub": "ada", "sid": "contoso-session", "iss": "contoso", "iat": NOW, "exp": NOW + 3600}
            self.answer(200, json.dumps({"token": encode_token(claims, lambda data: b"\x30\x00")}).encode())
        else:
            self.send_response(200)
            self.send_header("Content-Length", "500")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(b'{"tok')
            self.wfile.flush()
        self.close_connection = True

    def answer(self, status, body):
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)


class CutOffTokenReplies(unittest.TestCase):
    """Only the reply to /invoke can say the operation may have run. A token or registration reply cut off after its
    200 is a plain BamError naming that reply, and /invoke is not sent."""

    @classmethod
    def setUpClass(cls):
        cls.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _CutOffOwnReplies)
        threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.origin = "http://127.0.0.1:%d" % cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def client(self, token_replies):
        self.server.paths, self.server.token_replies = [], list(token_replies)
        return ActorClient(self.origin, "ada", MemoryActorKeyStore(), audience=AUDIENCE, clock=lambda: NOW,
                           transport=HttpTransport(self.origin, timeout=5), proof_audience=AUDIENCE)

    def assert_plain(self, error, what):
        self.assertNotIsInstance(error, OperationOutcomeUnknown)
        self.assertIs(type(error), BamError)
        self.assertEqual(error.status, 200)
        self.assertIn(what, error.detail)
        self.assertNotIn("may have run", str(error))
        self.assertIsInstance(error.__cause__, http.client.IncompleteRead)

    def test_a_token_reply_cut_off_before_invoke_is_not_the_operations_reply(self):
        client = self.client(["cut"])
        with self.assertRaises(BamError) as refused:
            client.invoke("Contoso.Orders+PlaceOrder, Contoso", {"sku": "A-1"}, wire_format="bam-wire/1")
        self.assert_plain(refused.exception, "the token request")
        self.assertEqual(self.server.paths, ["/actor/token"])

    def test_a_token_renewal_cut_off_after_a_401_is_not_the_operations_reply(self):
        client = self.client(["ok", "cut"])
        with self.assertRaises(BamError) as refused:
            client.invoke("Contoso.Orders+PlaceOrder, Contoso", {"sku": "A-1"}, wire_format="bam-wire/1",
                          expects_result=True)
        self.assert_plain(refused.exception, "the token request")
        self.assertEqual(self.server.paths, ["/actor/token", "/invoke", "/actor/token"])

    def test_a_registration_reply_cut_off_names_the_registration(self):
        client = self.client([])
        with self.assertRaises(BamError) as refused:
            client.register()
        self.assert_plain(refused.exception, "the registration")
        self.assertEqual(self.server.paths, ["/actor/register"])


class _Unreachable:
    """A transport that fails before any status arrives, with no status_received mark, as a refused or dropped
    connection does."""

    def __init__(self, error):
        self.error = error
        self.paths = []

    def send(self, method, target, headers, body):
        self.paths.append(target)
        raise self.error


class OwnRequestsFailingBeforeAnyStatus(unittest.TestCase):
    """A token or registration request that fails before any status raises the transport's own error, not a
    BamError: no status arrived, so there is none to report."""

    def errors(self):
        return [http.client.RemoteDisconnected("Remote end closed connection without response"),
                ConnectionRefusedError(10061, "Fabrikam refused the connection")]

    def client(self, transport):
        return ActorClient(AUDIENCE, "ada", MemoryActorKeyStore(), audience=AUDIENCE, transport=transport,
                           clock=lambda: NOW)

    def test_a_token_request_keeps_the_transports_error(self):
        for wire_format in ("bam-wire/1", None):
            for error in self.errors():
                with self.subTest(wire_format=wire_format, error=type(error).__name__):
                    transport = _Unreachable(error)
                    with self.assertRaises(Exception) as raised:
                        self.client(transport).invoke("Contoso.Orders+PlaceOrder, Contoso", {"sku": "A-1"},
                                                      wire_format=wire_format)
                    self.assertIs(raised.exception, error)
                    self.assertEqual(transport.paths, ["/actor/token"])

    def test_a_registration_keeps_the_transports_error(self):
        for error in self.errors():
            with self.subTest(type(error).__name__):
                transport = _Unreachable(error)
                with self.assertRaises(Exception) as raised:
                    self.client(transport).register()
                self.assertIs(raised.exception, error)
                self.assertEqual(transport.paths, ["/actor/register"])


class OnlyFromAVerifiedDescription(unittest.TestCase):
    def test_a_parsed_object_is_refused(self):
        description = read_service_description(BODIES["served"])
        for given in (description, DOCUMENTS["served"]["description"], BODIES["served"]):
            with self.assertRaises(TypeError):
                create_service_client(actor(), given)

    def test_a_verified_description_cannot_be_made_by_hand(self):
        with self.assertRaises(TypeError):
            VerifiedServiceDescription(read_service_description(BODIES["served"]), BODIES["served"], None)

    def test_a_description_signed_for_another_host_is_refused(self):
        _, sample = built_client()
        other = actor(origin="https://elsewhere.example.test")
        with self.assertRaises(ServiceDescriptionRefused) as refused:
            create_service_client(other, sample.verified)
        self.assertEqual(refused.exception.reason, "audience")

    def test_a_statement_for_another_host_is_refused_at_fetch(self):
        host = StandInClientsHost(header=statement_header(BODIES["served"], NOW, audience="https://elsewhere.example.test"))
        with self.assertRaises(ClientStatementRefused) as refused:
            fetch_service_description(actor(host), SERVICE, pins_for([HOST["fingerprint"]]), clock=lambda: NOW)
        self.assertEqual(refused.exception.reason, "audience")

    def test_the_expected_list_is_enforced_at_fetch(self):
        with self.assertRaises(ClientStatementRefused) as refused:
            fetch_service_description(actor(), SERVICE, pins_for([HOST["fingerprint"]]), expected_list="Read",
                                      clock=lambda: NOW)
        self.assertEqual(refused.exception.reason, "list")


class TimeRules(unittest.TestCase):
    def verify(self, pins, body, signed_at, now=NOW, list_name="Execute"):
        return verify_service_description(body, statement_header(body, signed_at, list_name), SERVICE, AUDIENCE,
                                          ALL_SPKI, pins, now=now)

    def test_a_statement_too_far_ahead_is_refused_and_never_remembered(self):
        pins = pins_for([HOST["fingerprint"]])
        with self.assertRaises(ClientStatementRefused) as refused:
            self.verify(pins, BODIES["served"], NOW + FUTURE_LIMIT_SECONDS + 1)
        self.assertEqual(refused.exception.reason, "future")
        self.assertIsNone(pins.accepted(AUDIENCE, SERVICE, "json", "Execute"))
        self.verify(pins, BODIES["served"], NOW + FUTURE_LIMIT_SECONDS)  # inclusive

    def test_an_older_statement_with_the_same_body_never_moves_the_time_back(self):
        pins = pins_for([HOST["fingerprint"]])
        self.verify(pins, BODIES["served"], NOW)
        self.verify(pins, BODIES["served"], NOW - 100)
        self.assertEqual(pins.accepted(AUDIENCE, SERVICE, "json", "Execute").signed_at, NOW)
        with self.assertRaises(ClientStatementRefused) as refused:
            self.verify(pins, BODIES["previous"], NOW - 50)
        self.assertEqual(refused.exception.reason, "older")

    def test_copies_of_one_host_started_at_different_times_do_not_lock_the_client_out(self):
        pins = pins_for([HOST["fingerprint"]])
        started = [NOW - 3600, NOW - 60, NOW - 1800]  # three copies, each signed the same body when it started
        for _ in range(3):
            for signed_at in started:
                self.verify(pins, BODIES["served"], signed_at)
        self.assertEqual(pins.accepted(AUDIENCE, SERVICE, "json", "Execute").signed_at, NOW - 60)
        # A new build rolls out: its copies sign a new body later, and the old copies' older time with the old body
        # is then refused, which is the check doing its job.
        self.verify(pins, BODIES["previous"], NOW)
        with self.assertRaises(ClientStatementRefused):
            self.verify(pins, BODIES["served"], NOW - 60)


    def test_the_same_body_exception_uses_only_the_newest_accepted_body(self):
        pins = pins_for([HOST["fingerprint"]])
        self.verify(pins, BODIES["served"], NOW - 100)     # A
        self.verify(pins, BODIES["previous"], NOW)         # a newer B
        with self.assertRaises(ClientStatementRefused) as refused:
            self.verify(pins, BODIES["served"], NOW - 100)  # the old A again
        self.assertEqual(refused.exception.reason, "older")
        self.assertEqual(pins.accepted(AUDIENCE, SERVICE, "json", "Execute").body_sha256,
                         __import__("hashlib").sha256(BODIES["previous"]).hexdigest())

    def test_a_statement_refused_as_older_is_refused_again_when_resent(self):
        pins = pins_for([HOST["fingerprint"]])
        self.verify(pins, BODIES["served"], NOW)
        header = statement_header(BODIES["previous"], NOW - 10)
        for _ in range(2):
            with self.assertRaises(ClientStatementRefused) as refused:
                verify_service_description(BODIES["previous"], header, SERVICE, AUDIENCE, ALL_SPKI, pins, now=NOW)
            self.assertEqual(refused.exception.reason, "older")
        self.assertEqual(pins.accepted(AUDIENCE, SERVICE, "json", "Execute").signed_at, NOW)


class ListChanges(unittest.TestCase):
    def verify(self, pins, body, signed_at, list_name):
        return verify_service_description(body, statement_header(body, signed_at, list_name), SERVICE, AUDIENCE,
                                          ALL_SPKI, pins, now=NOW)

    def test_a_change_of_list_is_shown_naming_both_and_not_refused(self):
        pins = pins_for([HOST["fingerprint"]])
        first = self.verify(pins, BODIES["served"], NOW, "Execute")
        self.assertIsNone(first.list_change)
        # Older than the Execute statement and another body: check 6 starts fresh for Read.
        changed = self.verify(pins, BODIES["previous"], NOW - 100, "Read")
        self.assertEqual(changed.list, "Read")
        self.assertEqual((changed.list_change.from_list, changed.list_change.to_list), ("Execute", "Read"))
        self.assertEqual(changed.list_change.as_dict(), {"from": "Execute", "to": "Read"})
        again = self.verify(pins, BODIES["previous"], NOW - 100, "Read")
        self.assertIsNone(again.list_change)
        back = self.verify(pins, BODIES["served"], NOW, "Execute")
        self.assertEqual((back.list_change.from_list, back.list_change.to_list), ("Read", "Execute"))

    def test_returning_to_an_earlier_list_uses_that_lists_time(self):
        pins = pins_for([HOST["fingerprint"]])
        self.verify(pins, BODIES["served"], NOW, "Execute")
        self.verify(pins, BODIES["previous"], NOW - 100, "Read")
        with self.assertRaises(ClientStatementRefused) as refused:
            self.verify(pins, BODIES["previous"], NOW - 50, "Execute")
        self.assertEqual(refused.exception.reason, "older")
        returned = self.verify(pins, BODIES["served"], NOW, "Execute")
        self.assertEqual(returned.list_change.as_dict(), {"from": "Read", "to": "Execute"})

    def test_the_change_is_per_host_service_and_language(self):
        pins = pins_for([HOST["fingerprint"]])
        self.verify(pins, BODIES["served"], NOW, "Execute")
        source = b"export const service = 1;\n"
        check = verify_client_statement(
            statement_header(source, NOW, "Read", language="js", description_hash="0" * 64), source,
            StatementExpectation(AUDIENCE, SERVICE, "js"), ALL_SPKI, pins, NOW)
        self.assertIsNone(check.list_change)


class PinsAndRememberedTimes(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = os.path.join(directory.name, "pins.json")

    def verify(self, pins, body, signed_at, list_name="Execute"):
        return verify_service_description(body, statement_header(body, signed_at, list_name), SERVICE, AUDIENCE,
                                          ALL_SPKI, pins, now=NOW)

    def test_the_remembered_time_is_kept_beside_the_pin_per_list(self):
        pins = FileHostPins(self.path)
        pins.pin(AUDIENCE, HOST["fingerprint"])
        self.verify(pins, BODIES["served"], NOW, "Execute")
        self.verify(pins, BODIES["served"], NOW - 10, "Read")
        reread = FileHostPins(self.path)
        self.assertEqual(reread.accepted(AUDIENCE, SERVICE, "json", "Execute").signed_at, NOW)
        self.assertEqual(reread.accepted(AUDIENCE, SERVICE, "json", "Read").signed_at, NOW - 10)
        with open(self.path, encoding="utf-8") as handle:
            stored = json.load(handle)["hosts"][AUDIENCE]
        self.assertEqual(stored["current"], HOST["fingerprint"])
        self.assertEqual(len(stored["accepted"]), 2)
        with self.assertRaises(ClientStatementRefused):
            self.verify(reread, BODIES["previous"], NOW - 5, "Execute")

    def test_removing_the_pin_entry_resets_the_remembered_time(self):
        pins = FileHostPins(self.path)
        pins.pin(AUDIENCE, HOST["fingerprint"])
        self.verify(pins, BODIES["served"], NOW)
        self.assertTrue(pins.remove(AUDIENCE))
        self.assertEqual(pins.fingerprints(AUDIENCE), ())
        pins.pin(AUDIENCE, HOST["fingerprint"])
        self.assertIsNone(pins.accepted(AUDIENCE, SERVICE, "json", "Execute"))
        self.verify(pins, BODIES["previous"], NOW - 100)

    def test_changing_the_pins_keeps_the_remembered_time(self):
        pins = HostPins()
        pins.pin(AUDIENCE, HOST["fingerprint"])
        self.verify(pins, BODIES["served"], NOW)
        pins.pin(AUDIENCE, HOST["fingerprint"], KEYS["client-statement host next"]["fingerprint"])
        self.assertEqual(pins.accepted(AUDIENCE, SERVICE, "json", "Execute").signed_at, NOW)

    def test_nothing_is_pinned_on_first_use(self):
        pins = FileHostPins(self.path)
        with self.assertRaises(ClientStatementRefused):
            fetch_service_description(actor(), SERVICE, pins, clock=lambda: NOW)
        self.assertFalse(os.path.exists(self.path))

    def test_pins_are_checked(self):
        pins = HostPins()
        with self.assertRaises(ValueError):
            pins.pin(AUDIENCE, "not a fingerprint")
        with self.assertRaises(ValueError):
            pins.pin("https://API.example.test/", HOST["fingerprint"])

    def test_a_file_written_by_hand_is_read(self):
        with open(self.path, "w", encoding="utf-8") as handle:
            json.dump({"format": "bam-py-host-pins/1",
                       "hosts": {AUDIENCE: {"current": HOST["fingerprint"].upper(), "next": None}}}, handle)
        pins = FileHostPins(self.path)
        self.assertEqual(pins.fingerprints(AUDIENCE), (HOST["fingerprint"],))
        self.verify(pins, BODIES["served"], NOW)


def _one_operation_body(service, parameters, types=(), returns=None):
    operation = {"name": "Create", "access": "Execute", "proof": "not-required",
                 "operationIdentifier": "Fabrikam.Notes.%s+Create, Fabrikam.Notes" % service,
                 "parameters": [{"name": name, "type": {"kind": "primitive", "type": "string", "nullable": True}}
                                for name in parameters], "returns": returns}
    document = {"name": service, "kind": "web", "transports": ["http"], "operations": [operation],
                "types": list(types), "format": "bam-service-description/1", "wireFormat": "bam-wire/1"}
    return json.dumps(document, separators=(",", ":")).encode("utf-8")


def _client_for(body, service, host=None):
    host = host or StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"}, b""))
    verified = verify_service_description(body, statement_header(body, NOW, service=service), service, AUDIENCE,
                                          ALL_SPKI, pins_for([HOST["fingerprint"]]), now=NOW)
    return host, create_service_client(actor(host), verified)


class ParameterNames(unittest.TestCase):
    """A parameter can take any name Python can spell, even the names of the client's own attributes."""

    def test_names_of_the_clients_attributes_build_and_are_sent(self):
        for name in ("description", "types", "verified", "self"):
            with self.subTest(name):
                host, notes = _client_for(_one_operation_body("Notes", ["title", name]), "Notes")
                self.assertIsNone(notes.Create(title="Fourth Coffee", **{name: "beans"}))
                self.assertEqual(host.invokes()[-1]["Arguments"], {"title": "Fourth Coffee", name: "beans"})
                notes.Create("Contoso", "positional")
                self.assertEqual(host.invokes()[-1]["Arguments"], {"title": "Contoso", name: "positional"})
                # The client's own attributes are untouched by the call.
                self.assertEqual(notes.description.name, "Notes")

    def test_all_of_them_together(self):
        names = ["title", "description", "types", "verified", "self"]
        host, notes = _client_for(_one_operation_body("Notes", names), "Notes")
        notes.Create(self="s", verified="v", types="t", description="d", title="Fabrikam")
        self.assertEqual(host.invokes()[-1]["Arguments"],
                         {"title": "Fabrikam", "description": "d", "types": "t", "verified": "v", "self": "s"})
        import inspect
        self.assertEqual(list(inspect.signature(notes.Create).parameters), names)
        self.assertEqual(list(inspect.signature(type(notes).Create).parameters), ["_client"] + names)
        with self.assertRaises(TypeError):
            notes.Create(title="x", unknown="y")

    def test_an_operation_still_cannot_take_an_attributes_name(self):
        body = _one_operation_body("Notes", ["title"]).replace(b'"name":"Create"', b'"name":"types"')
        with self.assertRaises(ServiceDescriptionRefused) as refused:
            read_service_description(body)
        self.assertEqual(refused.exception.reason, "identifier")

    def test_an_enum_value_python_keeps_for_itself_is_refused_as_a_description(self):
        status = {"name": "Status", "kind": "enum", "values": ["Open", "mro"]}
        body = _one_operation_body("Notes", ["title"], types=[status])
        with self.assertRaises(ServiceDescriptionRefused) as refused:
            _client_for(body, "Notes")
        self.assertEqual(refused.exception.reason, "identifier")
        fine = _one_operation_body("Notes", ["title"], types=[dict(status, values=["Open", "name", "value"])])
        _, notes = _client_for(fine, "Notes")
        self.assertEqual(notes.types.Status("name").value, "name")


_STRING = {"kind": "primitive", "type": "string", "nullable": False}
_COMMENT = {"kind": "object", "type": "Comment", "nullable": False}
_SHAPES = {
    "replies: Comment[]": ({"name": "replies", "type": {"kind": "array", "nullable": False, "element": _COMMENT}},
                           '{"text":"Contoso","replies":[', ']}', '{"text":"Fourth Coffee","replies":[]}', 2),
    "replyTo: Comment": ({"name": "replyTo", "type": dict(_COMMENT, nullable=True)},
                         '{"text":"Contoso","replyTo":', '}', '{"text":"Fourth Coffee","replyTo":null}', 1),
}
# The recursion limit while a deep result is read. The JSON is nested to fewer levels than this on Python before
# 3.12, where json.loads counts against it, and decode takes two frames a level there (the decode call and its
# comprehension). From 3.12 json.loads has its own limit, well above 1,000 levels, and decode takes a frame a level.
_DEEP_LIMIT = 600
_DEEP_JSON_LEVELS = 400 if sys.version_info < (3, 12) else 1000


class DeepResults(unittest.TestCase):
    """A result can be valid JSON and still nest too deeply for decode to walk. The operation ran, so it is a
    WireReplyError, not a bare RecursionError."""

    def client(self, shape, body):
        member, _, _, _, _ = _SHAPES[shape]
        types = [{"name": "Comment", "kind": "object", "members": [{"name": "text", "type": _STRING}, member]}]
        host = StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"}, body))
        return _client_for(_one_operation_body("Threads", ["text"], types=types, returns=_COMMENT), "Threads", host)

    def body(self, shape, comments):
        _, prefix, suffix, innermost, _ = _SHAPES[shape]
        return (prefix * (comments - 1) + innermost + suffix * (comments - 1)).encode("utf-8")

    def test_a_shallow_recursive_result_is_read(self):
        for shape in _SHAPES:
            with self.subTest(shape):
                _, threads = self.client(shape, self.body(shape, 3))
                comment = threads.Create("Fabrikam")
                inner = comment.replies[0] if shape.startswith("replies") else comment.replyTo
                self.assertEqual(inner.text, "Contoso")

    def test_a_result_too_deep_for_decode_may_have_run(self):
        for shape in _SHAPES:
            with self.subTest(shape):
                comments = _DEEP_JSON_LEVELS // _SHAPES[shape][4]
                body = self.body(shape, comments)
                host, threads = self.client(shape, body)
                limit = sys.getrecursionlimit()
                sys.setrecursionlimit(_DEEP_LIMIT)
                try:
                    json.loads(body)  # json.loads reads it, so the call below reaches decode
                    with self.assertRaises(WireReplyError) as refused:
                        threads.Create("Fabrikam")
                finally:
                    sys.setrecursionlimit(limit)
                self.assertIsInstance(refused.exception, OperationOutcomeUnknown)
                self.assertIsInstance(refused.exception.__cause__, RecursionError)
                self.assertIn("doesn't match the description", str(refused.exception))
                self.assertIn("may have run", str(refused.exception))
                self.assertEqual(len(host.invokes()), 1)


class DeepDescriptions(unittest.TestCase):
    def test_a_description_nested_too_deeply_is_malformed(self):
        # Written as text: json.dumps would refuse to write it.
        deep = ('{"kind":"array","nullable":false,"element":' * 5000 + json.dumps(_STRING) + "}" * 5000).encode()
        cases = {"200,000 nested arrays": b"[" * 200000 + b"]" * 200000,
                 "a result type 5,000 arrays deep": _one_operation_body("Notes", ["title"], returns="R").replace(
                     b'"returns":"R"', b'"returns":' + deep)}
        for name, body in cases.items():
            with self.subTest(name):
                with self.assertRaises(ServiceDescriptionRefused) as refused:
                    read_service_description(body)
                self.assertEqual(refused.exception.reason, "malformed")


class WireValues(unittest.TestCase):
    """Numbers, dates and bytes as bam-wire/1 writes them, through a client built from a small description."""

    @classmethod
    def setUpClass(cls):
        primitives = ["byte", "sbyte", "short", "ushort", "int", "uint", "long", "ulong", "int128", "uint128",
                      "float", "double", "decimal", "dateTime", "dateTimeOffset", "dateOnly", "timeOnly", "bytes",
                      "char", "bool", "guid"]
        cls.primitives = primitives
        operations = [{"name": "Take" + name[0].upper() + name[1:], "access": "Read", "proof": "not-required",
                       "operationIdentifier": "Bam.Sample.Values+Take%s, Bam.Sample" % (name[0].upper() + name[1:]),
                       "parameters": [{"name": "value", "type": {"kind": "primitive", "type": name,
                                                                 "nullable": False}}],
                       "returns": {"kind": "primitive", "type": name, "nullable": False}} for name in primitives]
        document = {"name": "Values", "kind": "web", "transports": ["http"], "operations": operations, "types": [],
                    "format": "bam-service-description/1", "wireFormat": "bam-wire/1"}
        cls.body = json.dumps(document, separators=(",", ":")).encode("utf-8")

    def client(self, answer):
        host = StandInClientsHost(reply=lambda e: (200, {"bam-wire-format": "bam-wire/1"}, json.dumps(answer).encode()))
        client = actor(host)
        verified = verify_service_description(self.body, statement_header(self.body, NOW, service="Values"), "Values",
                                              AUDIENCE, ALL_SPKI, pins_for([HOST["fingerprint"]]), now=NOW)
        return host, create_service_client(client, verified)

    def sent(self, method, value, answer=None):
        host, values = self.client(answer)
        result = getattr(values, method)(value)
        return host.invokes()[-1]["Arguments"]["value"], result

    def test_integer_ranges_and_signs(self):
        limits = {"byte": (0, 255), "sbyte": (-128, 127), "short": (-32768, 32767), "ushort": (0, 65535),
                  "int": (-2 ** 31, 2 ** 31 - 1), "uint": (0, 2 ** 32 - 1), "long": (-2 ** 63, 2 ** 63 - 1),
                  "ulong": (0, 2 ** 64 - 1), "int128": (-2 ** 127, 2 ** 127 - 1), "uint128": (0, 2 ** 128 - 1)}
        for name, (low, high) in limits.items():
            method = "Take" + name[0].upper() + name[1:]
            text = name in ("long", "ulong", "int128", "uint128")
            for good in (low, high):
                with self.subTest(name, value=good):
                    wire = str(good) if text else good
                    self.assertEqual(self.sent(method, good, wire), (wire, good))
            for bad in (low - 1, high + 1):
                with self.subTest(name, value=bad):
                    with self.assertRaises(WireValueError):
                        self.sent(method, bad)
                    with self.assertRaises(WireReplyError):
                        self.sent(method, low, str(bad) if text else bad)

    def test_wide_integers_travel_only_as_text(self):
        with self.assertRaises(WireReplyError):
            self.sent("TakeLong", 1, 1)
        with self.assertRaises(WireReplyError):
            self.sent("TakeUint128", 1, "-1")
        for bad in ("+1", "01", "-0", "1.0", "1e3", " 1", "\u0661", ""):
            with self.subTest(bad), self.assertRaises(WireReplyError):
                self.sent("TakeUlong", 1, bad)
        with self.assertRaises(WireReplyError):
            self.sent("TakeInt", 1, "1")

    def test_decimal_is_text_and_never_float(self):
        self.assertEqual(self.sent("TakeDecimal", Decimal("79228162514264337593543950335"), "0.10"),
                         ("79228162514264337593543950335", Decimal("0.10")))
        self.assertEqual(self.sent("TakeDecimal", Decimal("1E+3"), "1")[0], "1000")
        for wire in ("00.5", "1e3", "1E+3", "+1", ".5", "1."):
            with self.subTest(wire), self.assertRaises(WireReplyError):
                self.sent("TakeDecimal", Decimal(1), wire)
        self.assertEqual(self.sent("TakeDecimal", Decimal("-0.5"), "-12.50"), ("-0.5", Decimal("-12.50")))
        for bad in (0.1, Decimal("NaN"), "0.1"):
            with self.subTest(bad), self.assertRaises(WireValueError):
                self.sent("TakeDecimal", bad)
        with self.assertRaises(WireReplyError):
            self.sent("TakeDecimal", Decimal(1), 0.1)

    def test_dates_drop_the_seventh_digit(self):
        moment = datetime.datetime(2026, 12, 27, 1, 2, 3, 456789, datetime.timezone(datetime.timedelta(hours=-8)))
        wire, result = self.sent("TakeDateTimeOffset", moment, "2026-12-27T01:02:03.4567891-08:00")
        self.assertEqual(wire, "2026-12-27T01:02:03.456789-08:00")
        self.assertEqual(result, moment)
        self.assertEqual(self.sent("TakeDateTimeOffset", moment, "2026-12-27T09:02:03Z")[1],
                         datetime.datetime(2026, 12, 27, 9, 2, 3, tzinfo=datetime.timezone.utc))
        with self.assertRaises(WireValueError):
            self.sent("TakeDateTimeOffset", moment.replace(tzinfo=None))
        with self.assertRaises(WireReplyError):
            self.sent("TakeDateTimeOffset", moment, "2026-12-27T01:02:03")
        self.assertEqual(self.sent("TakeDateTime", moment.replace(tzinfo=None), "2026-12-27T01:02:03.1234567")[1],
                         datetime.datetime(2026, 12, 27, 1, 2, 3, 123456))
        self.assertEqual(self.sent("TakeDateOnly", datetime.date(2026, 1, 2), "2026-01-02"),
                         ("2026-01-02", datetime.date(2026, 1, 2)))
        self.assertEqual(self.sent("TakeTimeOnly", datetime.time(1, 2, 3, 500000), "01:02:03.1234567"),
                         ("01:02:03.5", datetime.time(1, 2, 3, 123456)))

    def test_a_utc_date_time_is_sent_with_z(self):
        utc = datetime.datetime(2026, 12, 27, 10, 0, 0, tzinfo=datetime.timezone.utc)
        self.assertEqual(self.sent("TakeDateTime", utc, "2026-12-27T10:00:00Z"),
                         ("2026-12-27T10:00:00Z", utc))
        zero = utc.replace(microsecond=250000, tzinfo=datetime.timezone(datetime.timedelta(0)))
        self.assertEqual(self.sent("TakeDateTime", zero, "2026-12-27T10:00:00Z")[0], "2026-12-27T10:00:00.250000Z")
        # A Z value read from the host goes back as Z.
        _, read = self.sent("TakeDateTime", utc, "2026-12-27T10:00:00Z")
        self.assertEqual(self.sent("TakeDateTime", read, "2026-12-27T10:00:00Z")[0], "2026-12-27T10:00:00Z")
        # Naive: no offset (.NET Unspecified). Another offset: kept (.NET converts it to local time).
        self.assertEqual(self.sent("TakeDateTime", utc.replace(tzinfo=None), "2026-12-27T10:00:00")[0],
                         "2026-12-27T10:00:00")
        plus_two = utc.replace(tzinfo=datetime.timezone(datetime.timedelta(hours=2)))
        self.assertEqual(self.sent("TakeDateTime", plus_two, "2026-12-27T10:00:00Z")[0], "2026-12-27T10:00:00+02:00")
        # A dateTimeOffset keeps +00:00, as "O" writes a DateTimeOffset.
        self.assertEqual(self.sent("TakeDateTimeOffset", utc, "2026-12-27T10:00:00Z")[0], "2026-12-27T10:00:00+00:00")

    def test_a_time_only_with_a_time_zone_is_refused_before_sending(self):
        host, values = self.client("01:02:03")
        with self.assertRaises(WireValueError):
            values.TakeTimeOnly(datetime.time(1, 2, 3, tzinfo=datetime.timezone.utc))
        self.assertEqual(host.invokes(), [])

    def test_results_that_do_not_fit_are_reply_errors_never_plain_value_errors(self):
        for method, argument, answer in (
                ("TakeDateTime", datetime.datetime(2026, 1, 1), "2026-12-27T10:00:00+99:00"),
                ("TakeDateTimeOffset", datetime.datetime(2026, 1, 1, tzinfo=datetime.timezone.utc),
                 "2026-12-27T10:00:00-99:00"),
                ("TakeLong", 1, "9" * 5000), ("TakeUint128", 1, "1" * 42), ("TakeDouble", 1.0, 10 ** 400),
                ("TakeFloat", 1.0, -10 ** 400)):
            with self.subTest(method, answer=str(answer)[:30]):
                with self.assertRaises(WireReplyError) as refused:
                    self.sent(method, argument, answer)
                self.assertNotIsInstance(refused.exception, ValueError)
                self.assertIn("may have run", str(refused.exception))
        # A long of 5000 digits is reported as out of range, never as Python's own digit limit.
        with self.assertRaises(WireReplyError) as refused:
            self.sent("TakeLong", 1, "9" * 5000)
        self.assertIn("outside the range of long", str(refused.exception))

    def test_a_result_that_is_not_a_finite_number_is_a_reply_error(self):
        for method in ("TakeDouble", "TakeFloat"):
            for body in (b"1e999", b"-1e999", b"NaN", b"Infinity", b"-Infinity"):
                with self.subTest(method, body=body):
                    host = StandInClientsHost(reply=lambda e, body=body: (200, {"bam-wire-format": "bam-wire/1"}, body))
                    client = actor(host)
                    verified = verify_service_description(self.body, statement_header(self.body, NOW, service="Values"),
                                                          "Values", AUDIENCE, ALL_SPKI, pins_for([HOST["fingerprint"]]),
                                                          now=NOW)
                    with self.assertRaises(WireReplyError) as refused:
                        getattr(create_service_client(client, verified), method)(1.0)
                    self.assertIn("finite", str(refused.exception))
        with self.assertRaises(WireReplyError) as refused:
            self.sent("TakeDouble", 1.0, 10 ** 400)
        self.assertIn("outside the range of double", str(refused.exception))

    def test_a_datetime_whose_offset_has_seconds_is_refused_before_sending(self):
        amsterdam_1900 = datetime.timezone(datetime.timedelta(minutes=19, seconds=32))
        moment = datetime.datetime(1900, 1, 1, 12, 0, tzinfo=amsterdam_1900)
        for method in ("TakeDateTime", "TakeDateTimeOffset"):
            with self.subTest(method):
                host, values = self.client("1900-01-01T12:00:00Z")
                with self.assertRaises(WireValueError):
                    getattr(values, method)(moment)
                self.assertEqual(host.invokes(), [])
        west = datetime.timezone(-datetime.timedelta(hours=5, minutes=30))
        self.assertEqual(self.sent("TakeDateTimeOffset", moment.replace(tzinfo=west), "1900-01-01T12:00:00Z")[0],
                         "1900-01-01T12:00:00-05:30")

    def test_a_double_too_large_for_a_double_is_refused_before_sending(self):
        for bad in (10 ** 400, -10 ** 400):
            with self.subTest(sign=bad > 0):
                host, values = self.client(1.0)
                with self.assertRaises(WireValueError):
                    values.TakeDouble(bad)
                with self.assertRaises(WireValueError):
                    values.TakeFloat(bad)
                self.assertEqual(host.invokes(), [])
        self.assertEqual(self.sent("TakeDouble", 10 ** 300, 1.0)[0], 10 ** 300)

    def test_bytes_char_bool_and_text(self):
        self.assertEqual(self.sent("TakeBytes", b"\x00\xff", "AP8="), ("AP8=", b"\x00\xff"))
        with self.assertRaises(WireReplyError):
            self.sent("TakeBytes", b"", "AP8")
        self.assertEqual(self.sent("TakeChar", "x", "y"), ("x", "y"))
        with self.assertRaises(WireValueError):
            self.sent("TakeChar", "xy")
        self.assertEqual(self.sent("TakeBool", True, False), (True, False))
        with self.assertRaises(WireValueError):
            self.sent("TakeBool", 1)
        self.assertEqual(self.sent("TakeDouble", 1.5, 2), (1.5, 2.0))
        with self.assertRaises(WireValueError):
            self.sent("TakeDouble", float("nan"))


class HostKeys(unittest.TestCase):
    def test_reads_current_and_next_and_ignores_the_stated_fingerprint(self):
        next_key = KEYS["client-statement host next"]
        host = StandInClientsHost()
        host.send = lambda method, target, headers, body: Response(200, {}, json.dumps({
            "current": {"publicKey": HOST["spkiBase64url"], "fingerprint": "0" * 64},
            "next": {"publicKey": next_key["spkiBase64url"], "fingerprint": "0" * 64}}).encode())
        from bam_py import fingerprint_of
        self.assertEqual([fingerprint_of(key) for key in actor(host).host_keys()],
                         [HOST["fingerprint"], next_key["fingerprint"]])

    def test_an_unreadable_key_is_a_bam_error(self):
        host = StandInClientsHost()
        host.send = lambda method, target, headers, body: Response(200, {}, b'{"current":{"publicKey":"AAAA"}}')
        with self.assertRaises(BamError):
            actor(host).host_keys()


if __name__ == "__main__":
    unittest.main()
