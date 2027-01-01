# SSL Certificate Monitor for Home Assistant

A lightweight Home Assistant custom integration that monitors TLS/SSL certificates served by HTTPS endpoints—including remote devices like OpenWRT and Ubiquiti EdgeOS, local apps, or Home Assistant itself.

Unlike the built-in `cert_expiry` integration, this integration exposes full X.509 certificate metadata (subject, SANs, key type and length, issuer, signature algorithm, serial number, and SHA-256 fingerprint) and still retrieves certificate details even when verification fails (e.g., expired, staging, or self-signed certificates).

## Features

- **UI Config Flow & Options Flow**: Add, configure, and update endpoints in **Settings → Devices & Services**.
- **SNI Override**: Connect to a local IP (such as `127.0.0.1` or a LAN IP) while sending your domain name for SNI and hostname verification—handy for checking Home Assistant's own certificate or reverse-proxied services without hairpin NAT issues.
- **Graceful Validation**: When chain or hostname verification fails, the peer certificate is still inspected so you can see *what* cert is being served alongside `is_valid: false` and the verification error.
- **6-hour default polling** (configurable from 1 to 168 hours) plus a manual **Refresh** button per certificate.
- **Dashboard card included**: See every certificate at a glance, problems first. No dashboard resource to add.
- **HACS compatible**: Includes `hacs.json` for installation as a custom repository.
- **No extra dependencies**: Uses Python's `cryptography` library, which is already bundled with Home Assistant.

## Entities Created per Endpoint

| Entity | Type | Description |
|---|---|---|
| **Expiration** | Sensor (`timestamp`) | Certificate `not_after` timestamp, with all metadata in attributes |
| **Days remaining** | Sensor (`days`) | Days until expiration (negative if expired) |
| **Subject** | Sensor | Common Name (or full subject DN), with `subject` and `sans` attributes |
| **Key length** | Sensor (`bits`, diagnostic) | Public key size (e.g. `256` for EC P-256, `2048`/`4096` for RSA), with `key_type`, `key_curve`, `key_summary`, and `signature_algorithm` |
| **Issuer** | Sensor (diagnostic) | Issuer Common Name (helps catch staging vs production CAs) |
| **Status** | Sensor (`enum`) | `valid`, `invalid`, or `expired`, with `is_valid`, `error`, `serial_number`, `sha256_fingerprint`, and `last_checked` |
| **Issued** | Sensor (`timestamp`, diagnostic) | Certificate `not_before` timestamp |
| **Refresh** | Button (config) | Triggers an immediate certificate check |

## Installation via HACS

1. Open **HACS** in Home Assistant.
2. Open the menu (`⋮`) → **Custom repositories**.
3. Add this repository URL with category **Integration**.
4. Install **SSL Certificate Monitor** and restart Home Assistant.

### Manual Installation

Copy `custom_components/cert_monitor` into your Home Assistant `/config/custom_components/` directory and restart Home Assistant.

## Configuration

1. Go to **Settings → Devices & Services → Add Integration**.
2. Search for **SSL Certificate Monitor**.
3. Enter:
   - **Host or IP address**: e.g., `router.lan` or `ha.example.com`
   - **Port**: Default `443`
   - **Friendly name** *(optional)*: Display name in Home Assistant
   - **Server name / SNI override** *(optional)*: Domain name to send during TLS handshake and verify against
   - **Verify SSL certificate chain and hostname**: Default `true`
   - **Connection timeout**: Default `10` seconds
   - **Check interval**: Default `6` hours

### Monitoring Home Assistant's Own Certificate

If your Home Assistant Container instance serves HTTPS directly on port `8123` (or via a local reverse proxy on `443`), set:
- **Host or IP address**: `127.0.0.1` (or the Pi's LAN IP)
- **Port**: `8123` (or `443`)
- **Server name / SNI override**: your public domain (e.g., `ha.example.com`)

## Dashboard Card

The integration loads its own card. After installing or updating, restart Home Assistant and refresh your browser, then edit a dashboard and add **Certificate Monitor Card**.

The card finds all monitored certificates automatically and lists expired, invalid and soon-to-expire ones first. Tap a certificate for its details, **Check now** and **History**.

All options are optional and can be set in the visual editor:

| Option | Default | Description |
|---|---|---|
| `title` | `Certificates` | Card title |
| `devices` | all | List of device IDs to show |
| `warning_days` | `21` | Show a warning below this many days |
| `critical_days` | `7` | Show as critical below this many days |

```yaml
type: custom:cert-monitor-card
title: Certificates
warning_days: 21
critical_days: 7
```

If you previously added `cert-monitor-card.js` as a dashboard resource yourself, remove that resource.

## Example Expiry Alert Automation

```yaml
alias: "SSL Certificate Expiring Soon"
trigger:
  - platform: numeric_state
    entity_id: sensor.router_lan_days_remaining
    below: 21
action:
  - service: notify.persistent_notification
    data:
      title: "SSL Certificate Expiring Soon"
      message: >
        {{ state_attr('sensor.router_lan_expiration', 'common_name') }}
        expires in {{ states('sensor.router_lan_days_remaining') }} days.
```

## License

MIT
