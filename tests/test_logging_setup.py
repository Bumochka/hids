import io
import logging
import unittest
from contextlib import redirect_stderr

from hids.config import AgentConfig
from hids.logging_setup import setup_logging


class LoggingTests(unittest.TestCase):
    def setUp(self):
        logger = logging.getLogger("hids")
        self.addCleanup(logger.setLevel, logger.level)
        self.addCleanup(setattr, logger, "propagate", logger.propagate)
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            self.addCleanup(logger.addHandler, handler)
        self.output = self.enterContext(redirect_stderr(io.StringIO()))
        self.addCleanup(self.remove_handlers, logger)

    @staticmethod
    def remove_handlers(logger):
        for handler in logger.handlers[:]:
            logger.removeHandler(handler)
            handler.close()

    def test_child_logger_format_and_default_level(self):
        logger = setup_logging(AgentConfig(10))
        child = logging.getLogger("hids.runner")
        child.debug("скрыто")
        child.info("Интервал %d с", 10)
        self.assertFalse(logger.propagate)
        self.assertRegex(
            self.output.getvalue(),
            r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z INFO hids\.runner \| Интервал 10 с\n\Z",
        )

    def test_repeated_setup_changes_level_without_duplicates(self):
        logger = setup_logging(AgentConfig(10))
        setup_logging(AgentConfig(10, log_level="WARNING"))
        logger.info("скрыто")
        logger.warning("проверка")
        lines = self.output.getvalue().splitlines()
        self.assertEqual(len(lines), 1)
        self.assertIn("WARNING hids | проверка", lines[0])
