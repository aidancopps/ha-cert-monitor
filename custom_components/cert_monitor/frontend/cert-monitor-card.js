/**
 * Certificate Monitor Card
 * Dashboard card for the SSL Certificate Monitor (cert_monitor) integration.
 * https://github.com/aidancopps/ha-cert-monitor
 */
const PLATFORM = "cert_monitor";
const DAY = 86400000;
const DEFAULTS = { title: "Certificates", warning_days: 21, critical_days: 7 };

const STYLES = `
  ha-card { overflow: hidden; }
  button { font: inherit; color: inherit; background: none; border: 0; padding: 0; cursor: pointer; }
  button:focus-visible { outline: 2px solid var(--primary-color); outline-offset: -2px; }
  button:disabled { cursor: default; opacity: .6; }
  header { display: flex; align-items: center; gap: 8px; padding: 12px 8px 8px 16px; }
  .heading { flex: 1; min-width: 0; }
  .title { font-size: 16px; font-weight: 500; line-height: 24px; color: var(--primary-text-color); }
  .summary { font-size: 14px; line-height: 20px; color: var(--secondary-text-color); }
  .icon-button { width: 44px; height: 44px; border-radius: 50%; flex: none; color: var(--secondary-text-color); }
  .busy ha-icon { animation: spin 1s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }
  @media (prefers-reduced-motion: reduce) { .busy ha-icon { animation: none; } }
  .cert { border-top: 1px solid var(--divider-color); --level: var(--success-color, #43a047); }
  .cert.warning { --level: var(--warning-color, #ffa600); }
  .cert.error { --level: var(--error-color, #db4437); }
  .row { display: grid; grid-template-columns: 24px minmax(0, 1fr) auto; column-gap: 12px;
    align-items: center; width: 100%; padding: 10px 16px; text-align: start; }
  .row > ha-icon { color: var(--level); }
  .name { font-size: 14px; font-weight: 500; line-height: 20px; color: var(--primary-text-color); overflow-wrap: anywhere; }
  .detail { font-size: 12px; line-height: 16px; color: var(--secondary-text-color); overflow-wrap: anywhere; }
  .value { font-size: 14px; font-weight: 500; color: var(--primary-text-color); white-space: nowrap; }
  .bar { grid-column: 2 / -1; height: 4px; margin-top: 8px; border-radius: 2px;
    background: var(--divider-color); overflow: hidden; }
  .bar > div { height: 100%; border-radius: 2px; background: var(--level); }
  .more { padding: 0 16px 12px 52px; }
  dl { display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 4px 12px; margin: 0 0 4px; font-size: 12px; line-height: 16px; }
  dt { color: var(--secondary-text-color); }
  dd { margin: 0; color: var(--primary-text-color); overflow-wrap: anywhere; }
  .mono { font-family: var(--code-font-family, ui-monospace, monospace); }
  .actions { display: flex; gap: 20px; }
  .actions button { min-height: 44px; font-size: 14px; font-weight: 500; color: var(--primary-color); }
  .empty { padding: 4px 16px 16px; font-size: 14px; color: var(--secondary-text-color); }
`;

// Certificate fields come from remote servers, so text is only ever set through
// textContent and never parsed as HTML.
const el = (tag, props = {}, ...children) => {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === undefined) continue;
    if (key === "text") node.textContent = value;
    else if (key === "onclick") node.addEventListener("click", value);
    else node.setAttribute(key, value);
  }
  node.append(...children.filter(Boolean));
  return node;
};

const plural = (n, word) => `${n} ${word}${n === 1 ? "" : "s"}`;

class CertMonitorCard extends HTMLElement {
  constructor() {
    super();
    this.attachShadow({ mode: "open" });
    this._open = new Set();
    this._busy = new Set();
  }

  static getStubConfig() {
    return {};
  }

  static getConfigForm() {
    const days = { number: { min: 0, max: 365, mode: "box", unit_of_measurement: "days" } };
    const labels = {
      title: "Title",
      devices: "Certificates (leave empty to show all)",
      warning_days: "Warning below",
      critical_days: "Critical below",
    };
    return {
      schema: [
        { name: "title", selector: { text: {} } },
        { name: "devices", selector: { device: { multiple: true, filter: { integration: PLATFORM } } } },
        {
          type: "grid",
          name: "",
          schema: [
            { name: "warning_days", default: DEFAULTS.warning_days, selector: days },
            { name: "critical_days", default: DEFAULTS.critical_days, selector: days },
          ],
        },
      ],
      computeLabel: (field) => labels[field.name],
    };
  }

  setConfig(config) {
    if (config.devices !== undefined && !Array.isArray(config.devices)) {
      throw new Error("devices must be a list of device IDs");
    }
    for (const key of ["warning_days", "critical_days"]) {
      if (config[key] !== undefined && !Number.isFinite(config[key])) {
        throw new Error(`${key} must be a number`);
      }
    }
    this._config = { ...DEFAULTS, ...config };
    this._update();
  }

  set hass(hass) {
    this._hass = hass;
    this._update();
  }

  getCardSize() {
    return 1 + 2 * (this._certs?.length || 1);
  }

  getGridOptions() {
    return { columns: 12, min_columns: 6, rows: "auto" };
  }

  /**
   * Home Assistant sets hass on every state change in the system. Only do work
   * when a certificate changed, or hourly so the day counts stay right.
   */
  _update() {
    if (!this._hass || !this._config) return;
    const { entities, devices, locale, states } = this._hass;
    const tracked = (this._certs ?? []).flatMap((cert) => [states[cert.sensor], states[cert.button]]);
    const inputs = [this._config, entities, devices, locale, Math.floor(Date.now() / 3600000), ...tracked];
    if (this._inputs?.length === inputs.length && inputs.every((v, i) => v === this._inputs[i])) return;
    this._certs = this._collect();
    this._inputs = [...inputs.slice(0, 5),
      ...this._certs.flatMap((cert) => [states[cert.sensor], states[cert.button]])];
    this._render();
  }

  _collect() {
    const { entities, devices, states } = this._hass;
    const wanted = this._config.devices?.length ? new Set(this._config.devices) : null;
    const found = new Map();
    for (const entity of Object.values(entities)) {
      if (entity.platform !== PLATFORM || !entity.device_id) continue;
      if (wanted && !wanted.has(entity.device_id)) continue;
      const entry = found.get(entity.device_id) ?? {};
      if (entity.translation_key === "expiration") entry.sensor = entity.entity_id;
      // Pressing an unavailable button (e.g. integration not loaded) does nothing, so leave it out.
      if (entity.entity_id.startsWith("button.") && states[entity.entity_id]
        && states[entity.entity_id].state !== "unavailable") entry.button = entity.entity_id;
      found.set(entity.device_id, entry);
    }
    return [...found]
      .filter(([, entry]) => entry.sensor)
      .map(([id, entry]) => {
        const device = devices[id];
        const state = states[entry.sensor];
        return this._describe({
          id,
          ...entry,
          name: device?.name_by_user || device?.name || entry.sensor,
          available: !!state && !["unavailable", "unknown"].includes(state.state),
          attrs: state?.attributes ?? {},
        });
      })
      .sort((a, b) => a.rank - b.rank || (a.days ?? 0) - (b.days ?? 0) || a.name.localeCompare(b.name));
  }

  _describe(cert) {
    const { attrs } = cert;
    if (!cert.available) {
      return { ...cert, rank: 1, level: "warning", icon: "mdi:shield-off-outline",
        value: "Unavailable", detail: "The last check could not reach this endpoint" };
    }
    const start = Date.parse(attrs.not_before);
    const end = Date.parse(attrs.not_after);
    const days = Math.floor((end - Date.now()) / DAY);
    const remaining = Math.round(Math.min(1, Math.max(0, (end - Date.now()) / (end - start))) * 100);
    const base = { ...cert, days, remaining };
    if (attrs.is_expired || end <= Date.now()) {
      return { ...base, remaining: 0, rank: 0, level: "error", icon: "mdi:shield-alert",
        value: "Expired", detail: `Expired ${this._date(attrs.not_after)}` };
    }
    if (!attrs.is_valid) {
      return { ...base, rank: 0, level: "error", icon: "mdi:shield-alert",
        value: "Invalid", detail: attrs.error || "Verification failed" };
    }
    const expiry = {
      value: days < 1 ? "Under 1 day" : plural(days, "day"),
      detail: `Expires ${this._date(attrs.not_after)}`,
    };
    if (days < this._config.critical_days) {
      return { ...base, ...expiry, rank: 0, level: "error", icon: "mdi:shield-alert" };
    }
    if (days < this._config.warning_days) {
      return { ...base, ...expiry, rank: 1, level: "warning", icon: "mdi:shield-alert-outline" };
    }
    return { ...base, ...expiry, rank: 2, level: "ok", icon: "mdi:shield-check" };
  }

  _date(iso, withTime = false) {
    const { locale, config } = this._hass;
    return new Intl.DateTimeFormat(locale?.language, {
      dateStyle: "medium",
      ...(withTime && { timeStyle: "short" }),
      timeZone: locale?.time_zone === "server" ? config?.time_zone : undefined,
    }).format(new Date(iso));
  }

  _render() {
    const focused = this.shadowRoot.activeElement?.dataset.key;
    const certs = this._certs;
    const problems = certs.filter((cert) => cert.level !== "ok").length;
    const summary = problems
      ? `${problems} of ${certs.length} ${problems === 1 ? "needs" : "need"} attention`
      : certs.length === 1 ? "Healthy" : `All ${certs.length} healthy`;
    const refreshable = certs.filter((cert) => cert.button);

    const card = el("ha-card", {},
      el("header", {},
        el("div", { class: "heading" },
          this._config.title && el("div", { class: "title", text: this._config.title }),
          certs.length > 0 && el("div", { class: "summary", text: summary })),
        refreshable.length > 0 && el("button", {
          class: `icon-button ${this._busy.size ? "busy" : ""}`,
          "aria-label": "Check all certificates now",
          title: "Check all now",
          "data-key": "all",
          disabled: this._busy.size ? "" : undefined,
          onclick: () => this._refresh(refreshable),
        }, el("ha-icon", { icon: "mdi:refresh" }))),
      ...certs.map((cert) => this._renderCert(cert)),
      certs.length === 0 && el("div", { class: "empty",
        text: "No certificates found. Add one under Settings → Devices & services → SSL Certificate Monitor." }));

    this.shadowRoot.replaceChildren(el("style", { text: STYLES }), card);
    if (focused) this.shadowRoot.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  }

  _renderCert(cert) {
    const open = this._open.has(cert.id);
    const bar = cert.remaining !== undefined && el("div", { class: "bar" }, el("div", {}));
    if (bar) bar.firstChild.style.width = `${cert.remaining}%`;
    return el("section", { class: `cert ${cert.level}` },
      el("button", {
        class: "row",
        "aria-expanded": String(open),
        "data-key": `row-${cert.id}`,
        onclick: () => {
          if (!this._open.delete(cert.id)) this._open.add(cert.id);
          this._render();
        },
      },
        el("ha-icon", { icon: cert.icon }),
        el("div", {},
          el("div", { class: "name", text: cert.name }),
          el("div", { class: "detail", text: cert.detail })),
        el("div", { class: "value", text: cert.value }),
        bar),
      open && this._renderMore(cert));
  }

  _renderMore(cert) {
    const a = cert.attrs;
    const busy = this._busy.has(cert.id);
    const rows = cert.available ? [
      ["Problem", a.error],
      ["Endpoint", `${a.host}:${a.port}`],
      ["Subject", a.common_name || a.subject],
      ["Covers", a.sans?.join(", ")],
      ["Issuer", a.issuer],
      ["Key", a.key_summary],
      ["Issued", a.not_before && this._date(a.not_before, true)],
      ["Expires", a.not_after && this._date(a.not_after, true)],
      ["Checked", a.last_checked && this._date(a.last_checked, true)],
      ["SHA-256", a.sha256_fingerprint, "mono"],
    ].filter(([, value]) => value) : [];
    return el("div", { class: "more" },
      rows.length > 0 && el("dl", {}, ...rows.flatMap(([label, value, cls]) =>
        [el("dt", { text: label }), el("dd", { class: cls, text: value })])),
      el("div", { class: "actions" },
        cert.button && el("button", {
          "data-key": `check-${cert.id}`,
          disabled: busy ? "" : undefined,
          text: busy ? "Checking…" : "Check now",
          onclick: () => this._refresh([cert]),
        }),
        el("button", {
          "data-key": `info-${cert.id}`,
          text: "History",
          onclick: () => this.dispatchEvent(new CustomEvent("hass-more-info", {
            bubbles: true, composed: true, detail: { entityId: cert.sensor },
          })),
        })));
  }

  async _refresh(certs) {
    certs.forEach((cert) => this._busy.add(cert.id));
    this._render();
    try {
      // The Home Assistant frontend shows its own message if the action fails.
      await this._hass.callService("button", "press", { entity_id: certs.map((cert) => cert.button) });
    } catch (err) {
      console.error("cert-monitor-card: refresh failed", err);
    } finally {
      certs.forEach((cert) => this._busy.delete(cert.id));
      this._render();
    }
  }
}

if (!customElements.get("cert-monitor-card")) {
  customElements.define("cert-monitor-card", CertMonitorCard);
  window.customCards = window.customCards || [];
  window.customCards.push({
    type: "cert-monitor-card",
    name: "Certificate Monitor Card",
    description: "Expiry and validity of certificates from SSL Certificate Monitor",
    preview: true,
    documentationURL: "https://github.com/aidancopps/ha-cert-monitor",
  });
}
