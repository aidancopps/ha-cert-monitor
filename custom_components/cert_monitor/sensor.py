"""Sensor platform for SSL Certificate Monitor."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from homeassistant.components.sensor import (
    SensorDeviceClass,
    SensorEntity,
    SensorEntityDescription,
    SensorStateClass,
)
from homeassistant.const import EntityCategory, UnitOfInformation, UnitOfTime
from homeassistant.core import HomeAssistant
from homeassistant.helpers.device_registry import DeviceInfo
from homeassistant.helpers.entity_platform import AddEntitiesCallback
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from . import CertMonitorConfigEntry
from .cert_checker import CertificateInfo
from .const import DOMAIN, MAX_STATE_LENGTH
from .coordinator import CertMonitorCoordinator


def _truncate_state(value: str | None) -> str | None:
    """Truncate a string so it stays within Home Assistant's 255-char state limit."""
    if value is None:
        return None
    if len(value) <= MAX_STATE_LENGTH:
        return value
    return f"{value[: MAX_STATE_LENGTH - 3]}..."


@dataclass(frozen=True, kw_only=True)
class CertMonitorSensorDescription(SensorEntityDescription):
    """Describes an SSL Certificate Monitor sensor."""

    value_fn: Callable[[CertificateInfo], Any]
    attributes_fn: Callable[[CertificateInfo], dict[str, Any]] | None = None


SENSOR_DESCRIPTIONS: tuple[CertMonitorSensorDescription, ...] = (
    CertMonitorSensorDescription(
        key="expiration",
        translation_key="expiration",
        device_class=SensorDeviceClass.TIMESTAMP,
        icon="mdi:certificate-outline",
        value_fn=lambda info: info.not_after,
        attributes_fn=lambda info: info.as_attributes(),
    ),
    CertMonitorSensorDescription(
        key="days_remaining",
        translation_key="days_remaining",
        native_unit_of_measurement=UnitOfTime.DAYS,
        state_class=SensorStateClass.MEASUREMENT,
        icon="mdi:calendar-clock",
        value_fn=lambda info: info.days_remaining,
    ),
    CertMonitorSensorDescription(
        key="subject",
        translation_key="subject",
        icon="mdi:card-account-details-outline",
        value_fn=lambda info: _truncate_state(info.common_name or info.subject),
        attributes_fn=lambda info: {
            "subject": info.subject,
            "common_name": info.common_name,
            "sans": info.sans,
        },
    ),
    CertMonitorSensorDescription(
        key="key_length",
        translation_key="key_length",
        native_unit_of_measurement=UnitOfInformation.BITS,
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:key-variant",
        value_fn=lambda info: info.key_length,
        attributes_fn=lambda info: {
            "key_type": info.key_type,
            "key_curve": info.key_curve,
            "key_summary": info.key_summary,
            "signature_algorithm": info.signature_algorithm,
        },
    ),
    CertMonitorSensorDescription(
        key="issuer",
        translation_key="issuer",
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:shield-check-outline",
        value_fn=lambda info: _truncate_state(info.issuer_common_name or info.issuer),
        attributes_fn=lambda info: {
            "issuer": info.issuer,
            "issuer_common_name": info.issuer_common_name,
        },
    ),
    CertMonitorSensorDescription(
        key="status",
        translation_key="status",
        device_class=SensorDeviceClass.ENUM,
        options=["valid", "invalid", "expired"],
        icon="mdi:shield-lock-outline",
        value_fn=lambda info: info.status,
        attributes_fn=lambda info: {
            "is_valid": info.is_valid,
            "is_expired": info.is_expired,
            "error": info.error,
            "serial_number": info.serial_number,
            "sha256_fingerprint": info.sha256_fingerprint,
            "last_checked": info.last_checked.isoformat(),
        },
    ),
    CertMonitorSensorDescription(
        key="issued",
        translation_key="issued",
        device_class=SensorDeviceClass.TIMESTAMP,
        entity_category=EntityCategory.DIAGNOSTIC,
        icon="mdi:calendar-check-outline",
        value_fn=lambda info: info.not_before,
    ),
)


async def async_setup_entry(
    hass: HomeAssistant,
    entry: CertMonitorConfigEntry,
    async_add_entities: AddEntitiesCallback,
) -> None:
    """Set up SSL Certificate Monitor sensors from a config entry."""
    coordinator = hass.data[DOMAIN][entry.entry_id]
    async_add_entities(
        CertMonitorSensor(coordinator, entry, description)
        for description in SENSOR_DESCRIPTIONS
    )


class CertMonitorSensor(CoordinatorEntity[CertMonitorCoordinator], SensorEntity):
    """Sensor representing a single property of a monitored TLS certificate."""

    entity_description: CertMonitorSensorDescription
    _attr_has_entity_name = True

    def __init__(
        self,
        coordinator: CertMonitorCoordinator,
        entry: CertMonitorConfigEntry,
        description: CertMonitorSensorDescription,
    ) -> None:
        """Initialize the sensor."""
        super().__init__(coordinator)
        self.entity_description = description
        self._attr_unique_id = f"{entry.entry_id}_{description.key}"
        self._attr_device_info = DeviceInfo(
            identifiers={(DOMAIN, entry.entry_id)},
            name=entry.title,
            manufacturer="SSL Certificate Monitor",
            model=f"{coordinator.host}:{coordinator.port}",
        )

    @property
    def native_value(self) -> Any:
        """Return the sensor value."""
        if self.coordinator.data is None:
            return None
        return self.entity_description.value_fn(self.coordinator.data)

    @property
    def extra_state_attributes(self) -> dict[str, Any] | None:
        """Return extra state attributes for the sensor."""
        if (
            self.coordinator.data is None
            or self.entity_description.attributes_fn is None
        ):
            return None
        return self.entity_description.attributes_fn(self.coordinator.data)
