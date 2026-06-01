(function () {
  "use strict";

  const DEFAULTS = {
    trustedDomains: [],
    openInNewTab: false,
    alwaysShowFullUrl: true
  };

  const openInNewTabInput = document.getElementById("openInNewTab");
  const alwaysShowFullUrlInput = document.getElementById("alwaysShowFullUrl");
  const trustedDomainsList = document.getElementById("trustedDomains");
  const emptyState = document.getElementById("emptyState");
  const resetAllButton = document.getElementById("resetAll");
  const status = document.getElementById("status");

  let settings = { ...DEFAULTS };
  let statusTimer = null;

  document.addEventListener("DOMContentLoaded", init);

  async function init() {
    settings = await getSettings();
    render();

    openInNewTabInput.addEventListener("change", () => updateSetting("openInNewTab", openInNewTabInput.checked));
    alwaysShowFullUrlInput.addEventListener("change", () => updateSetting("alwaysShowFullUrl", alwaysShowFullUrlInput.checked));
    resetAllButton.addEventListener("click", resetAll);
  }

  function getSettings() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(DEFAULTS, (items) => {
        resolve({
          trustedDomains: Array.isArray(items.trustedDomains) ? items.trustedDomains : [],
          openInNewTab: Boolean(items.openInNewTab),
          alwaysShowFullUrl: items.alwaysShowFullUrl !== false
        });
      });
    });
  }

  function saveSettings(nextSettings) {
    return new Promise((resolve) => {
      chrome.storage.sync.set(nextSettings, resolve);
    });
  }

  async function updateSetting(key, value) {
    settings = { ...settings, [key]: value };
    await saveSettings({ [key]: value });
    render();
    showStatus("Saved.");
  }

  async function removeTrustedDomain(domain) {
    const trustedDomains = settings.trustedDomains.filter((item) => item !== domain);
    settings = { ...settings, trustedDomains };
    await saveSettings({ trustedDomains });
    render();
    showStatus("Domain removed.");
  }

  async function resetAll() {
    settings = { ...DEFAULTS };
    await saveSettings(settings);
    render();
    showStatus("Settings reset.");
  }

  function render() {
    openInNewTabInput.checked = settings.openInNewTab;
    alwaysShowFullUrlInput.checked = settings.alwaysShowFullUrl;

    trustedDomainsList.replaceChildren();
    const domains = [...settings.trustedDomains].sort();
    emptyState.hidden = domains.length > 0;

    domains.forEach((domain) => {
      const item = document.createElement("li");
      const code = document.createElement("code");
      code.textContent = domain;

      const button = document.createElement("button");
      button.type = "button";
      button.textContent = "Remove";
      button.addEventListener("click", () => removeTrustedDomain(domain));

      item.append(code, button);
      trustedDomainsList.append(item);
    });
  }

  function showStatus(message) {
    status.textContent = message;
    clearTimeout(statusTimer);
    statusTimer = setTimeout(() => {
      status.textContent = "";
    }, 2200);
  }
})();
