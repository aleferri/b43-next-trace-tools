"""Exercise only a private fake tracefs, without root or tracing."""
from pathlib import Path
import os
import signal
import time
import subprocess
import tempfile
import unittest


class Capture(unittest.TestCase):
    def setUp(self):
        self.root = Path(tempfile.mkdtemp())
        self.buffer = self.root / "per_cpu/cpu0/buffer_size_kb"
        self.buffer.parent.mkdir(parents=True)
        self.buffer.write_text("16\n")
        self.current = self.root / "current_tracer"
        self.current.write_text("nop\n")
        (self.root / "tracing_on").write_text("1")
        (self.root / "trace_pipe").write_text("MARK 1.000001 load\n")
        source = Path(__file__).resolve().parents[1] / "device/mmiotrace.sh"
        self.script = source.read_text().replace("/sys/kernel/tracing", ".")
        self.assertIn("trace=.\n", self.script)

    def capture(self, *args):
        return subprocess.run(["sh", "-c", self.script, "mmiotrace.sh", *args],
                              cwd=self.root, capture_output=True, text=True)

    def test_defaults(self):
        self.assertEqual(self.capture().returncode, 0)
        self.assertEqual(self.buffer.read_text(), "65536\n")
        self.assertEqual((self.root / "trace.log").read_text(), "MARK 1.000001 load\n")

    def test_arguments(self):
        self.assertEqual(self.capture("my trace", "512").returncode, 0)
        self.assertEqual(self.buffer.read_text(), "524288\n")
        self.assertEqual((self.root / "my trace").read_text(), "MARK 1.000001 load\n")
        self.assertFalse((self.root / "trace.log").exists())
        self.assertEqual(self.current.read_text(), "nop\n")

    def test_invalid(self):
        for size in ["", "0", "-1", "08", "1G", "2097152"]:
            self.assertEqual(self.capture("out", size).returncode, 2)
        self.assertEqual(self.buffer.read_text(), "16\n")
        self.assertFalse((self.root / "out").exists())

    def test_short_allocation(self):
        (self.root / "trace.log").write_bytes(b"prior")
        self.script = self.script.replace('actual=$(cat "$buffer")', 'actual=16')
        self.assertNotEqual(self.capture().returncode, 0)
        self.assertEqual((self.root / "trace.log").read_bytes(), b"prior")

    def test_busy(self):
        self.current.write_text("function\n")
        self.assertNotEqual(self.capture().returncode, 0)
        self.assertEqual(self.current.read_text(), "function\n")

    def test_disabled(self):
        (self.root / "tracing_on").write_text("0")
        self.assertNotEqual(self.capture().returncode, 0)
        self.assertFalse((self.root / "trace.log").exists())

    def test_reader_error(self):
        self.script = self.script.replace("$trace/trace_pipe", "$trace/missing")
        self.assertNotEqual(self.capture().returncode, 0)
        self.assertEqual(self.current.read_text(), "nop\n")

    def test_terminate_shell_while_reader_blocks(self):
        self.check_signal(signal.SIGTERM, 143)

    def test_interrupt_group_while_reader_blocks(self):
        self.check_signal(signal.SIGINT, 130)

    def check_signal(self, sig, status):
        os.mkfifo(self.root / "pipe")
        script = self.script.replace("$trace/trace_pipe", "$trace/pipe")
        with subprocess.Popen(["sh", "-c", script], cwd=self.root,
                              start_new_session=True) as proc:
            try:
                for _ in range(200):
                    if self.current.read_text().strip() == "mmiotrace":
                        break
                    time.sleep(0.01)
                else:
                    self.fail("tracer never started")
                if sig == signal.SIGINT:
                    os.killpg(proc.pid, sig)
                else:
                    proc.send_signal(sig)
                self.assertEqual(proc.wait(timeout=2), status)
                self.assertEqual(self.current.read_text(), "nop\n")
            finally:
                if proc.poll() is None:
                    os.killpg(proc.pid, signal.SIGTERM)
