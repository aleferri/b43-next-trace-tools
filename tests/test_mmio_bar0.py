"""Small synthetic versions of the MacPro6,1 and MacBookPro11,3 layouts."""
import io
import os
import unittest
from unittest.mock import patch

from b43trace.bus.mmio2ops import BAR0, parse_mmiotrace


def parse(text, bar0=None):
    with patch("builtins.open", return_value=io.StringIO(text)):
        return list(parse_mmiotrace("fixture", bar0))


PCI = "PCIDEV 0d00 14e443a0 0 a0200004 0 a0000004 0\n"
BAR2_MAP = "MAP 1.0 1 0xa0000000 0x0 0x200000 0x0 0\n"
BAR0_MAP = "MAP 1.1 2 0xa0200000 0x0 0x4000 0x0 0\n"
READ = "R 4 1.3 2 0xa0200004 0x1234 0x0 0\n"
OTHER = "W 4 1.2 1 0xa0000004 0x42 0x0 0\n"


class Mapping(unittest.TestCase):
    def test_both_orders_and_bar2_traffic(self):
        expected = parse(PCI + BAR0_MAP + READ)
        self.assertEqual([op.off for op in expected], [4])
        for maps in [BAR2_MAP + BAR0_MAP, BAR0_MAP + BAR2_MAP]:
            self.assertEqual(parse(PCI + maps + OTHER + READ), expected)

    def test_unmap_and_reuse(self):
        text = PCI + BAR0_MAP + READ + "UNMAP 1.4 2 0x0 0\n" + READ
        text += BAR2_MAP.replace("1.0 1", "1.0 2") + READ
        text += BAR0_MAP.replace("1.1 2", "1.1 3") + READ.replace("1.3 2", "1.3 3")
        self.assertEqual([op.off for op in parse(text)], [4, 4])

    def test_missing_inventory(self):
        self.assertEqual(parse(BAR2_MAP + BAR0_MAP + READ), parse(BAR0_MAP + READ))
        self.assertEqual(parse(f"R 4 1.0 0 {BAR0 + 4:#x} 0x1\n")[0].off, 4)

    def test_multiple_devices(self):
        text = BAR2_MAP + BAR0_MAP + OTHER + READ
        for header in ["", PCI + "PCIDEV 0e00 14e443a0 0 a0000004 0\n"]:
            with self.assertRaisesRegex(ValueError, "ambiguous"):
                parse(header + text)
            self.assertEqual(parse(header + text, 0xa0200000), parse(BAR0_MAP + READ))

    def test_no_matching_map(self):
        with self.assertRaisesRegex(ValueError, "no Broadcom BAR0"):
            parse(PCI + BAR2_MAP + OTHER)
        with self.assertRaisesRegex(ValueError, "no matching MAP"):
            parse(BAR0_MAP + READ, 0x12340000)

    def test_pipe(self):
        text = "MARK 0.5 load\n" + PCI + BAR2_MAP + BAR0_MAP + OTHER + READ
        expected = parse(text)
        for base in [None, 0xa0200000]:
            reader, writer = os.pipe()
            with os.fdopen(writer, "w") as stream:
                stream.write(text)
            with os.fdopen(reader) as pipe, patch("builtins.open", return_value=pipe):
                self.assertEqual(list(parse_mmiotrace("fixture", base)), expected)

    def test_truncated_records(self):
        for record in ["MAP 1", "UNMAP", "R 4", "W 4 1 2", "PCIDEV 0"]:
            for base in [None, 0xa0200000]:
                with self.subTest(record=record, base=base):
                    with self.assertRaisesRegex(ValueError, "line 2"):
                        parse(BAR0_MAP + record, base)

    def test_mapping_bounds(self):
        for address in ["0xa01ffffc", "0xa0203ffe"]:
            with self.assertRaisesRegex(ValueError, "outside"):
                parse(BAR0_MAP + READ.replace("0xa0200004", address))
