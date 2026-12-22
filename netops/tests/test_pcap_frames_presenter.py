"""Presenter tests for the pcap frame list / TCP stream summary in conv detail."""
import unittest

from netops.gui import presenters


class ConvFramesPresenterTests(unittest.TestCase):
    def _conv(self):
        return {
            "proto": "tcp", "endpoints": ["10.0.0.5:443", "10.0.0.9:51000"],
            "packets": 150, "bytes": 40000, "duration_s": 1.5, "first": 1700000000.0, "last": 1700000001.5,
            "frames": [
                {"frame": 12, "ts": 1700000000.123, "size": 60, "src": "10.0.0.9", "dst": "10.0.0.5",
                 "sport": 51000, "dport": 443, "flags": "SYN", "payload_len": 0, "summary": "TCP SYN"},
                {"frame": 13, "ts": 1700000000.25, "size": 1500, "src": "10.0.0.5", "dst": "10.0.0.9",
                 "sport": 443, "dport": 51000, "flags": "PSH,ACK", "payload_len": 1440,
                 "summary": "TCP PSH,ACK data (1440 bytes)"},
            ],
            "frames_total": 150, "frames_truncated": True,
            "stream": {"endpoints": ["10.0.0.5:443", "10.0.0.9:51000"], "proto": "tcp", "packets": 150,
                       "segments": 3, "bytes": 2880, "retransmissions": 1, "out_of_order": 0, "gaps": 0,
                       "first_payload": "GET /x HTTP/1.1", "http_request": "GET /x HTTP/1.1"},
        }

    def test_frames_text_lists_first_frames_and_truncation(self):
        text = presenters.conv_frames_text(self._conv())
        self.assertIn("帧列表（显示前 2 帧 / 共 150 个包）", text)
        self.assertIn("#12", text)
        self.assertIn("TCP SYN", text)
        self.assertIn("10.0.0.9:51000 → 10.0.0.5:443", text)
        self.assertIn("负载 1440 B", text)
        self.assertIn("…共 150 个包，仅保留前 2 帧", text)

    def test_stream_text_shows_reassembly_summary(self):
        text = presenters.conv_stream_text(self._conv())
        self.assertIn("TCP 流重组摘要", text)
        self.assertIn("段数 3", text)
        self.assertIn("重传 1", text)
        self.assertIn("HTTP 请求行：GET /x HTTP/1.1", text)
        self.assertIn("首段负载预览：GET /x HTTP/1.1", text)

    def test_conv_detail_appends_frames_and_stream(self):
        ev = {"dns": {"records": []}, "experts": []}
        text = presenters.conv_detail_text(ev, self._conv())
        self.assertIn("相关异常发现", text)
        self.assertIn("帧列表", text)
        self.assertIn("TCP 流重组摘要", text)
        self.assertLess(text.index("相关异常发现"), text.index("帧列表"))

    def test_old_evidence_without_frames_still_renders(self):
        ev = {"dns": {"records": []}, "experts": []}
        conv = {"proto": "tcp", "endpoints": ["10.0.0.1:80", "10.0.0.2:50000"], "packets": 2,
                "bytes": 100, "duration_s": 0.1}
        text = presenters.conv_detail_text(ev, conv)
        self.assertNotIn("帧列表", text)
        self.assertNotIn("TCP 流重组摘要", text)
        self.assertIn("10.0.0.1:80", text)

    def test_empty_helpers_return_empty(self):
        self.assertEqual(presenters.conv_frames_text({}), "")
        self.assertEqual(presenters.conv_frames_text({"frames": []}), "")
        self.assertEqual(presenters.conv_stream_text({}), "")
        self.assertEqual(presenters.conv_stream_text({"stream": None}), "")


if __name__ == "__main__":
    unittest.main()
