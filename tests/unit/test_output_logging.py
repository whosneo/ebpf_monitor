#!/usr/bin/env python
"""输出/CSV 错误限速与计数。不依赖 BCC。"""

import logging

from src.utils.csv_writer import CsvWriter


class _BadMonitor(object):
    def get_csv_header(self):
        return ["timestamp", "value"]

    def format_for_csv(self, data):
        raise RuntimeError("bad row")


def _capture_logger(name):
    logger = logging.getLogger(name)
    logger.handlers = []
    logger.setLevel(logging.ERROR)
    logger.propagate = False
    records = []

    class _Capture(logging.Handler):
        def emit(self, record):
            records.append(record)

    logger.addHandler(_Capture())
    return logger, records


def test_csv_row_failures_are_throttled_and_counted(tmp_path):
    logger, records = _capture_logger("csv-writer-throttle")
    writer = CsvWriter(tmp_path, ",", True, logger, retention={})
    monitor = _BadMonitor()
    writer.setup_file("bad", monitor)
    try:
        failed = writer.write_batch(
            "bad", [{"value": 1}, {"value": 2}, {"value": 3}],
            {"bad": monitor}, 100,
        )
        assert failed == 3
        messages = [record.getMessage() for record in records]
        assert len([
            message for message in messages
            if message.startswith("output_io_failed ")
        ]) == 1
        assert "rows_failed=3" in messages[0]
    finally:
        writer.cleanup()
        logger.handlers = []


def test_csv_flush_failures_are_throttled(tmp_path):
    logger, records = _capture_logger("csv-flush-throttle")
    writer = CsvWriter(tmp_path, ",", True, logger, retention={})

    class _BadFile(object):
        def flush(self):
            raise RuntimeError("disk full")

    writer.csv_files["bad"] = _BadFile()
    try:
        failures = writer.flush_all()
        assert failures == {"bad": 1}
        assert len([
            record for record in records
            if record.getMessage().startswith("output_io_failed ")
        ]) == 1
    finally:
        writer.cleanup()
        logger.handlers = []
