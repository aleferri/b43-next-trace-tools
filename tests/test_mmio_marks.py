import io
import unittest
from unittest.mock import patch

from b43trace.bus.mmio2ops import Decoder, OBJADDR, OBJDATA, Op, parse_mmiotrace


def parse(text):
    with patch("builtins.open", return_value=io.StringIO(text)):
        return list(parse_mmiotrace("fixture"))


class Markers(unittest.TestCase):
    def test_order_and_mapping(self):
        bus = ("MAP 1.000000 5 0xc0000000 0x0 0x4000\n"
               "R 2 1.500000 5 0xc0003800 0x3801\n"
               "R 2 1.600000 7 0xc0003802 0x3000\n")
        before = parse(bus)
        self.assertEqual(len(before), 1)
        ops = parse("MARK 0.125000 first  load\n" + bus + "MARK 2.125001 up\n")
        self.assertEqual(ops[1:-1], before)
        decoded = list(Decoder().decode(ops))
        self.assertEqual(decoded[0], (0.125, "MARK 'first  load'"))
        self.assertEqual(decoded[-1], (2.125001, "MARK 'up'"))
        self.assertEqual(decoded[1:-1], list(Decoder().decode(before)))

    def test_loss_and_empty_markers(self):
        ops = parse("\nMARK\nMARK bad time\nMARK 0.000000 Lost 7 events.\nMARK 1\n")
        self.assertEqual([(op.ts, op.val) for op in ops],
                         [(0.0, "Lost 7 events."), (1.0, "")])

    def test_buffered_write_at_marker_and_eof(self):
        writes = [Op(1., "W", 4, OBJADDR, 0x01000000), Op(2., "W", 4, OBJDATA, 42)]
        for tail in [[], [Op(9., "M", 0, 0, "end")]]:
            with self.subTest(tail=tail):
                result = list(Decoder().decode(writes + tail))
                ts, line = result[-1 - len(tail)]
                self.assertEqual(ts, 2.)
                self.assertTrue(line.startswith("OBJ.WR"))

    def test_expanded_run_before_marker(self):
        ops = [Op(1., "W", 4, OBJADDR, 0x01000000), Op(2., "W", 4, OBJDATA, 42),
               Op(3., "W", 4, OBJDATA, 43), Op(9., "M", 0, 0, "end")]
        self.assertEqual([t for t, _ in Decoder(bulk_min=100).decode(ops)], [2., 3., 9.])
        self.assertEqual([t for t, _ in Decoder().decode(ops)], [3., 9.])
