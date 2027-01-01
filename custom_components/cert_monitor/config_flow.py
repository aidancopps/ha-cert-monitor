"""Config flow for SSL Certificate Monitor."""

from __future__ import annotations

import logging
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResult

from .cert_checker import CertConnectionError, fetch_certificate_info
from .const import (
    CONF_HOST,
    CONF_NAME,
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


def _default_name(host: str, port: int) -> str:
    """Build a default display name for an endpoint."""
    return host if port == DEFAULT_PORT else f"{host}:{port}"


def _build_unique_id(host: str, port: int, server_name: str) -> str:
    """Build a stable unique ID for a configured TLS endpoint."""
    return f"{host.lower()}:{port}:{server_name.lower()}"


def _user_schema(defaults: dict[str, Any] | None = None) -> vol.Schema:
    """Build the config flow schema."""
    values = defaults or {}
    return vol.Schema(
        {
            vol.Required(CONF_HOST, default=values.get(CONF_HOST, "")): str,
            vol.Optional(
                CONF_PORT, default=values.get(CONF_PORT, DEFAULT_PORT)
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=65535)),
            vol.Optional(CONF_NAME, default=values.get(CONF_NAME, "")): str,
            vol.Optional(
                CONF_SERVER_NAME, default=values.get(CONF_SERVER_NAME, "")
            ): str,
            vol.Optional(
                CONF_VERIFY_SSL,
                default=values.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL),
            ): bool,
            vol.Optional(
                CONF_TIMEOUT, default=values.get(CONF_TIMEOUT, DEFAULT_TIMEOUT)
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=60)),
            vol.Optional(
                CONF_SCAN_INTERVAL,
                default=values.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_HOURS),
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=168)),
        }
    )


def _options_schema(defaults: dict[str, Any]) -> vol.Schema:
    """Build the options flow schema."""
    return vol.Schema(
        {
            vol.Optional(
                CONF_SERVER_NAME, default=defaults.get(CONF_SERVER_NAME, "")
            ): str,
            vol.Optional(
                CONF_VERIFY_SSL,
                default=defaults.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL),
            ): bool,
            vol.Optional(
                CONF_TIMEOUT, default=defaults.get(CONF_TIMEOUT, DEFAULT_TIMEOUT)
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=60)),
            vol.Optional(
                CONF_SCAN_INTERVAL,
                default=defaults.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_HOURS),
            ): vol.All(vol.Coerce(int), vol.Range(min=1, max=168)),
        }
    )


class CertMonitorConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    """Handle a config flow for SSL Certificate Monitor."""

    VERSION = 1

    async def async_step_user(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Handle the initial step."""
        errors: dict[str, str] = {}

        if user_input is not None:
            host = user_input[CONF_HOST].strip()
            port = int(user_input.get(CONF_PORT, DEFAULT_PORT))
            server_name = user_input.get(CONF_SERVER_NAME, "").strip() or host
            name = user_input.get(CONF_NAME, "").strip() or _default_name(host, port)
            verify_ssl = bool(user_input.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL))
            timeout = int(user_input.get(CONF_TIMEOUT, DEFAULT_TIMEOUT))
            scan_interval = int(
                user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_HOURS)
            )

            if not host:
                errors["base"] = "invalid_host"
            else:
                unique_id = _build_unique_id(host, port, server_name)
                await self.async_set_unique_id(unique_id)
                self._abort_if_unique_id_configured()

                try:
                    await self.hass.async_add_executor_job(
                        fetch_certificate_info,
                        host,
                        port,
                        server_name,
                        verify_ssl,
                        timeout,
                    )
                except CertConnectionError:
                    errors["base"] = "cannot_connect"
                except Exception:  # pylint: disable=broad-except
                    _LOGGER.exception(
                        "Unexpected error checking certificate for %s:%s", host, port
                    )
                    errors["base"] = "unknown"
                else:
                    return self.async_create_entry(
                        title=name,
                        data={
                            CONF_HOST: host,
                            CONF_PORT: port,
                            CONF_NAME: name,
                            CONF_SERVER_NAME: "" if server_name == host else server_name,
                            CONF_VERIFY_SSL: verify_ssl,
                            CONF_TIMEOUT: timeout,
                            CONF_SCAN_INTERVAL: scan_interval,
                        },
                    )

        return self.async_show_form(
            step_id="user",
            data_schema=_user_schema(user_input),
            errors=errors,
        )

    @staticmethod
    @callback
    def async_get_options_flow(
        config_entry: config_entries.ConfigEntry,
    ) -> CertMonitorOptionsFlow:
        """Return the options flow handler."""
        return CertMonitorOptionsFlow()


class CertMonitorOptionsFlow(config_entries.OptionsFlow):
    """Handle options flow for SSL Certificate Monitor."""

    async def async_step_init(
        self, user_input: dict[str, Any] | None = None
    ) -> FlowResult:
        """Manage integration options."""
        errors: dict[str, str] = {}
        current = {**self.config_entry.data, **self.config_entry.options}

        if user_input is not None:
            host = current[CONF_HOST]
            port = int(current.get(CONF_PORT, DEFAULT_PORT))
            server_name = user_input.get(CONF_SERVER_NAME, "").strip() or host
            verify_ssl = bool(user_input.get(CONF_VERIFY_SSL, DEFAULT_VERIFY_SSL))
            timeout = int(user_input.get(CONF_TIMEOUT, DEFAULT_TIMEOUT))
            scan_interval = int(
                user_input.get(CONF_SCAN_INTERVAL, DEFAULT_SCAN_INTERVAL_HOURS)
            )

            try:
                await self.hass.async_add_executor_job(
                    fetch_certificate_info,
                    host,
                    port,
                    server_name,
                    verify_ssl,
                    timeout,
                )
            except CertConnectionError:
                errors["base"] = "cannot_connect"
            except Exception:  # pylint: disable=broad-except
                _LOGGER.exception(
                    "Unexpected error validating options for %s:%s", host, port
                )
                errors["base"] = "unknown"
            else:
                return self.async_create_entry(
                    title="",
                    data={
                        CONF_SERVER_NAME: "" if server_name == host else server_name,
                        CONF_VERIFY_SSL: verify_ssl,
                        CONF_TIMEOUT: timeout,
                        CONF_SCAN_INTERVAL: scan_interval,
                    },
                )

        return self.async_show_form(
            step_id="init",
            data_schema=_options_schema(user_input or current),
            errors=errors,
        )
