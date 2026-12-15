import json
import unittest

import checkout_link_extractor as extractor
import local_checkout_bridge as bridge


def nested_payload(depth, leaf):
    result = leaf
    for _ in range(depth):
        result = {"data": result}
    return result


class CheckoutPayloadLimitTests(unittest.TestCase):
    def test_cyclic_payloads_do_not_recurse(self):
        payload = {}
        payload["data"] = payload
        self.assertEqual(extractor.find_value(payload, ("token",)), "")
        self.assertIsNone(extractor.money_minor_units(payload))
        self.assertIsNone(extractor.checkout_amount_minor(payload))
        self.assertEqual(extractor.checkout_currency(payload), "")
        self.assertFalse(extractor.payload_has_invalid_promotion(payload))
        self.assertEqual(extractor.extract_processor_entity(payload), "")

    def test_payload_depth_is_bounded_and_shallow_values_still_parse(self):
        deep = nested_payload(extractor.MAX_PAYLOAD_DEPTH + 50, {"token": "too-deep"})
        self.assertEqual(extractor.find_value(deep, ("token",)), "")
        shallow = {
            "data": {
                "checkout_session": {
                    "processor_entity": "openai_fixture",
                    "total_summary": {"due": {"minorUnitsAmount": "0"}},
                    "currency": "php",
                }
            }
        }
        self.assertEqual(extractor.checkout_amount_minor(shallow), 0)
        self.assertEqual(extractor.checkout_currency(shallow), "PHP")
        self.assertEqual(extractor.extract_processor_entity(shallow), "openai_fixture")

    def test_html_parser_handles_deep_serialized_payload(self):
        payload = nested_payload(extractor.MAX_PAYLOAD_DEPTH + 50, {"checkoutState": {"total": 0}})
        html = f'<script type="application/json">{json.dumps(payload)}</script>'
        self.assertEqual(extractor.checkout_state_from_html(html), {})

    def test_bridge_error_is_redacted_and_trace_is_compact(self):
        try:
            raise RuntimeError(
                "Bearer eyJabcdefghijklmnop.qrstuvwxyz; "
                "https://fixture-user:fixture-pass@proxy.fixture:8080"
            )
        except RuntimeError as exc:
            message = bridge.safe_error_text(exc)
            frames = bridge.compact_trace(exc)
        self.assertNotIn("fixture-pass", message)
        self.assertNotIn("eyJabcdefghijklmnop", message)
        self.assertTrue(frames)
        self.assertTrue(all("\\" not in frame and "/" not in frame for frame in frames))


if __name__ == "__main__":
    unittest.main()
