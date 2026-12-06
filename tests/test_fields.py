import unittest

from netflow_v9.fields import FieldSpec, coerce_bytes, decode_record


class FieldDecodingTests(unittest.TestCase):
    def test_common_fields_decode_big_endian_and_addresses(self):
        specs = [
            FieldSpec(type=1, length=4),
            FieldSpec(type=8, length=4),
            FieldSpec(type=11, length=2),
            FieldSpec(type=7, length=2),
            FieldSpec(type=12, length=4),
        ]
        raw = bytes.fromhex("000f42400a00000101bbc8220a000002")
        parsed = decode_record(raw, specs)

        self.assertTrue(parsed.complete)
        self.assertEqual(parsed.consumed, 16)
        self.assertEqual(parsed.values["IN_BYTES"], 1_000_000)
        self.assertEqual(parsed.values["IPV4_SRC_ADDR"], "10.0.0.1")
        self.assertEqual(parsed.values["L4_DST_PORT"], 443)
        self.assertEqual(parsed.values["L4_SRC_PORT"], 51234)
        self.assertEqual(parsed.values["IPV4_DST_ADDR"], "10.0.0.2")

    def test_sixty_four_bit_counter_and_ipv6(self):
        specs = [FieldSpec(1, 8), FieldSpec(27, 16)]
        raw = (1234567890123456).to_bytes(8, "big") + bytes.fromhex(
            "20010db8000000000000000000000001"
        )
        parsed = decode_record(raw, specs)
        self.assertEqual(parsed.values["IN_BYTES"], 1_234_567_890_123_456)
        self.assertEqual(parsed.values["IPV6_SRC_ADDR"], "2001:db8::1")

    def test_truncated_record_reports_missing_fields(self):
        specs = [
            FieldSpec(1, 8),
            FieldSpec(8, 4),
            FieldSpec(12, 4),
            FieldSpec(7, 2),
            FieldSpec(11, 2),
        ]
        parsed = decode_record(bytes.fromhex("000462d53c8abac0c0a8"), specs)

        self.assertFalse(parsed.complete)
        self.assertEqual([field.name for field in parsed.fields], ["IN_BYTES"])
        self.assertEqual(
            [spec.name for spec in parsed.missing],
            ["IPV4_SRC_ADDR", "IPV4_DST_ADDR", "L4_SRC_PORT", "L4_DST_PORT"],
        )
        self.assertTrue(any("need 4 byte(s), 2 available" in issue for issue in parsed.issues))
        self.assertFalse(any("trailing byte" in issue for issue in parsed.issues))

    def test_coerce_bytes_accepts_hex_lists_and_containers(self):
        self.assertEqual(coerce_bytes("0x00ff"), b"\x00\xff")
        self.assertEqual(coerce_bytes("00 ff"), b"\x00\xff")
        self.assertEqual(coerce_bytes([0, 255]), b"\x00\xff")
        self.assertEqual(coerce_bytes({"hex": "aabb"}), b"\xaa\xbb")
        with self.assertRaises(ValueError):
            coerce_bytes("not-hex")


if __name__ == "__main__":
    unittest.main()
