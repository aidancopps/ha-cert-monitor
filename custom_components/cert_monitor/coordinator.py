"""DataUpdateCoordinator for SSL Certificate Monitor."""

from __future__ import annotations

from datetime import timedelta
import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed

from .cert_checker import (
    CertConnectionError,
    CertificateInfo,
    fetch_certificate_info,
)
from .const import (
    CONF_HOST,
    CONF_PORT,
    CONF_SCAN_INTERVAL,
    CONF_SERVER_NAME,
    CONF_TIMEOUT,
    CONF_VERIFY_SSL,
    DEFAULT_PORT,
    DEFAULT_SCAN_INTERVAL_HOURS,
    DEFAULT_TIMEOUT,
    DEFAULT_VERIFY_SSL,
    DOMAIN,
)

_LOGGER = logging.getLogger(__name__)


class CertMonitorCoordinator(DataUpdateCoordinator[CertificateInfo]):
    """Coordinator that periodically fetches TLS certificate metadata."""

    config_entry: ConfigEntry

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry) -> None:
        """Initialize the coordinator."""
        self.config_entry = entry
        merged = {**entry.data, **entry.options}

        self.host: str = merged[CONF_HOST]
        self.port: int = int(merged.get(CONF_PORT, DEFAULT_PORT))
        self.server_name: str = (merged.get(CONF_SERVER_NAME) or "").strip() or self.host
        self.verify_ssl: bool = bool(merged.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL))
        self.timeout: int = int(merged.get(CONF_TIMEOUT, DEFAULT_TIMEOUT))
        scan_hours: int = int(
            merged.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_HOURS)
        )

        super().__init__(
            hass,
            _LOGGER,
            name=f"{DOMAIN}_{entry.entry_id}",
            update_interval=timedelta(hours=scan_hours),
        )

    async def _async_update_data(self) -> CertificateInfo:
        """Fetch certificate information in an executor thread."""
        try:
            return await self.hass.async_add_executor_job(
                fetch_certificate_info,
                self.host,
                self.port,
                self.server_name,
                self.verify_ssl,
                self.timeout,
            )
        except CertConnectionError as err:
            raise UpdateFailed(str(err)) from err
