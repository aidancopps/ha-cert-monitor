"""Button platform for SSL Certificate Monitor."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.const import EntityCategory
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import CertMonitorConfigEntry
from .const import DOMAIN
from .coordinator import CertMonitorCoordinator


async def async_setup_entry(
    hass: HomeAssistant,
    entry: CertMonitorConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up SSL Certificate Monitor buttons from a config entry."""
    coordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities([CertMonitorRefreshButton(coordinator, entry)])


class CertMonitorRefreshButton(CoordinatorEntity[CertMonitorCoordinator], ButtonEntity):
    """Button to trigger an immediate TLS certificate check."""

    _attr_has_entity_name = True
    _attr_translation_key = "refresh"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_icon = "mdi:refresh"

    def __init__(
        self,
        coordinator: CertMonitorCoordinator,
        entry: CertMonitorConfigEntry,
    ) -> None:
        """Initialize the refresh button."""
        super().__init__(coordinator)
        self._attr_unique_id = f"{entry.entry_id}_refresh"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=entry.title,
            manufacturer="SSL Certificate Monitor",
            model=f"{coordinator.host}:{coordinator.port}",
        )

    @property
    def available(self) -> bool:
        """Stay available after a failed check so it can be retried."""
        return True

    async def async_press(self) -> None:
        """Handle button press."""
        await self.coordinator.async_request_refresh()
