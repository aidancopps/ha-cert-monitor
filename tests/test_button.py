"""Unit tests for the refresh button.

Skipped when Home Assistant is not installed locally.
"""

from __future__ import annotations

import importlib.util
import pathlib
import sys
import unittest
from unittest.mock import AsyncMock, MagicMock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))


@unittest.skipUnless(
    importlib.util.find_spec("homeassistant"), "Home Assistant is not installed"
)
class TestRefreshButton(unittest.IsolatedAsyncioTestCase):
    """Tests for CertMonitorRefreshButton."""

    async def test_can_retry_after_failed_check(self) -> None:
        """The button stays available and refreshes when the last check failed."""
        from custom_components.cert_monitor.button import CertMonitorRefreshButton

        coordinator = MagicMock(
            last_update_success=False, async_request_refresh=AsyncMock()
        )
        button = CertMonitorRefreshButton(coordinator, MagicMock(entry_id="abc"))

        self.assertTrue(button.available)
        await button.async_press()
        coordinator.async_request_refresh.assert_awaited_once()


if __name__ == "__main__":
    unittest.main()
