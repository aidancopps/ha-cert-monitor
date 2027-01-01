"""Constants for the SSL Certificate Monitor integration."""

DOMAIN = "cert_monitor"

CONF_HOST = "host"
CONF_PORT = "port"
CONF_NAME = "name"
CONF_SERVER_NAME = "server_name"
CONF_VERIFY_SSL = "verify_ssl"
CONF_TIMEOUT = "timeout"
CONF_SCAN_INTERVAL = "scan_interval"

DEFAULT_PORT = 443
DEFAULT_VERIFY_SSL = True
DEFAULT_TIMEOUT = 10
DEFAULT_SCAN_INTERVAL_HOURS = 6

MAX_STATE_LENGTH = 255
