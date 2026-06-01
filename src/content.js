(function () {
  "use strict";

  const STORAGE_DEFAULTS = {
    trustedDomains: [],
    openInNewTab: false,
    alwaysShowFullUrl: true
  };

  const REDIRECT_PARAMS = ["url", "q", "u"];
  const SUSPICIOUS_TLDS = new Set(["zip", "mov", "click", "top", "xyz", "quest"]);
  const MODAL_ROOT_ID = "phishguard-modal-root";
  const MESSAGE_CONTAINER_SELECTOR = [
    ".adn",
    ".gs",
    "[role='listitem']",
    "[data-message-id]",
    "[data-legacy-message-id]"
  ].join(",");
  const SENDER_SELECTOR = [
    "[email]",
    "[data-hovercard-id]",
    "span.gD",
    "span.go",
    "span[email]"
  ].join(",");
  const FOCUSABLE_SELECTOR = [
    "button:not([disabled])",
    "input:not([disabled])",
    "select:not([disabled])",
    "textarea:not([disabled])",
    "a[href]",
    "[tabindex]:not([tabindex='-1'])"
  ].join(",");

  let activeModal = null;
  let lastKeyboardLink = null;
  let settingsCache = { ...STORAGE_DEFAULTS };

  loadSettings();
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName !== "sync") {
      return;
    }

    settingsCache = {
      trustedDomains: changes.trustedDomains
        ? sanitizeTrustedDomains(changes.trustedDomains.newValue)
        : settingsCache.trustedDomains,
      openInNewTab: changes.openInNewTab
        ? Boolean(changes.openInNewTab.newValue)
        : settingsCache.openInNewTab,
      alwaysShowFullUrl: changes.alwaysShowFullUrl
        ? changes.alwaysShowFullUrl.newValue !== false
        : settingsCache.alwaysShowFullUrl
    };
  });

  document.addEventListener("click", handleClick, true);
  document.addEventListener("keydown", handleDocumentKeydown, true);

  function handleClick(event) {
    if (event.defaultPrevented || event.button !== 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }

    const link = getClosestLink(event.target);
    if (!link || shouldIgnoreLink(link)) {
      return;
    }

    interceptLink(event, link);
  }

  function handleDocumentKeydown(event) {
    if (activeModal) {
      handleModalKeydown(event);
      return;
    }

    if (event.key !== "Enter" || event.defaultPrevented || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) {
      return;
    }

    const link = getClosestLink(document.activeElement);
    if (!link || shouldIgnoreLink(link)) {
      return;
    }

    lastKeyboardLink = link;
    interceptLink(event, link);
  }

  function getClosestLink(target) {
    if (!(target instanceof Element)) {
      return null;
    }

    return target.closest("a[href]");
  }

  function shouldIgnoreLink(link) {
    if (link.closest(`#${MODAL_ROOT_ID}`)) {
      return true;
    }

    const rawHref = link.getAttribute("href") || "";
    const trimmedHref = rawHref.trim();
    if (!trimmedHref) {
      return true;
    }

    const lowerHref = trimmedHref.toLowerCase();
    if (
      lowerHref.startsWith("mailto:") ||
      lowerHref.startsWith("tel:") ||
      lowerHref.startsWith("javascript:")
    ) {
      return true;
    }

    const url = getUrl(trimmedHref);
    if (!url) {
      return true;
    }

    if (isInternalGmailUrl(url)) {
      return true;
    }

    return !/^https?:$/.test(url.protocol);
  }

  function isInternalGmailUrl(url) {
    if (url.hash && url.origin === window.location.origin && url.pathname === window.location.pathname) {
      return true;
    }

    return url.hostname === "mail.google.com";
  }

  function interceptLink(event, link) {
    const originalUrl = getUrl(link.href);
    if (!originalUrl) {
      return;
    }

    const targetUrl = resolveTargetUrl(originalUrl);
    if (!targetUrl) {
      return;
    }

    const hostname = targetUrl.hostname.toLowerCase();
    if (settingsCache.trustedDomains.includes(hostname)) {
      return;
    }

    event.preventDefault();
    event.stopPropagation();
    if (typeof event.stopImmediatePropagation === "function") {
      event.stopImmediatePropagation();
    }

    if (activeModal) {
      return;
    }

    showModal({
      targetUrl,
      originalUrl,
      link,
      settings: settingsCache,
      sender: getSenderContext(link),
      warnings: getWarnings(targetUrl, link)
    });
  }

  function getUrl(value) {
    try {
      return new URL(value, window.location.href);
    } catch (_error) {
      return null;
    }
  }

  function resolveTargetUrl(originalUrl) {
    if (!isGoogleRedirectWrapper(originalUrl)) {
      return originalUrl;
    }

    for (const param of REDIRECT_PARAMS) {
      const value = originalUrl.searchParams.get(param);
      if (!value) {
        continue;
      }

      const decoded = getUrl(value);
      if (decoded && /^https?:$/.test(decoded.protocol)) {
        return decoded;
      }
    }

    return originalUrl;
  }

  function isGoogleRedirectWrapper(url) {
    const hostname = url.hostname.toLowerCase();
    return hostname === "google.com" || hostname.endsWith(".google.com");
  }

  function getWarnings(url, link) {
    const warnings = [];
    const hostname = url.hostname.toLowerCase();
    const labels = hostname.split(".").filter(Boolean);
    const tld = labels[labels.length - 1] || "";

    if (hostname.includes("xn--")) {
      warnings.push("Punycode domain detected. This can hide lookalike characters.");
    }

    if (isIpAddress(hostname)) {
      warnings.push("This link uses an IP address instead of a domain name.");
    }

    if (url.protocol !== "https:") {
      warnings.push("This link is not HTTPS.");
    }

    if (SUSPICIOUS_TLDS.has(tld)) {
      warnings.push(`The .${tld} domain ending is commonly abused.`);
    }

    if (labels.length >= 4) {
      warnings.push("This link has many subdomains. Check the real domain carefully.");
    }

    const displayedDomain = extractDisplayedDomain(link);
    const comparableHostname = stripWww(hostname);
    if (displayedDomain && displayedDomain !== comparableHostname && !comparableHostname.endsWith(`.${displayedDomain}`)) {
      warnings.push(`The visible link text mentions ${displayedDomain}, but the link opens ${hostname}.`);
    }

    return warnings;
  }

  function isIpAddress(hostname) {
    const ipv4 = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname);
    const ipv6 = hostname.includes(":");
    return ipv4 || ipv6;
  }

  function extractDisplayedDomain(link) {
    const text = (link.innerText || link.textContent || "").trim();
    if (!text || text.length > 300) {
      return null;
    }

    const match = text.match(/\b(?:https?:\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,})(?:[/:?#]|\b)/i);
    return match ? stripWww(match[1].toLowerCase()) : null;
  }

  function stripWww(hostname) {
    return hostname.replace(/^www\./, "");
  }

  function normalizeTrustedHostname(hostname) {
    return String(hostname || "").trim().toLowerCase();
  }

  function sanitizeTrustedDomains(value) {
    return Array.isArray(value)
      ? value.map(normalizeTrustedHostname).filter(Boolean)
      : [];
  }

  async function loadSettings() {
    settingsCache = await getSettings();
  }

  async function getSettings() {
    return new Promise((resolve) => {
      chrome.storage.sync.get(STORAGE_DEFAULTS, (items) => {
        resolve({
          trustedDomains: sanitizeTrustedDomains(items.trustedDomains),
          openInNewTab: Boolean(items.openInNewTab),
          alwaysShowFullUrl: items.alwaysShowFullUrl !== false
        });
      });
    });
  }

  async function saveTrustedDomain(hostname) {
    const settings = await getSettings();
    const normalized = normalizeTrustedHostname(hostname);
    const trustedDomains = Array.from(new Set([...settings.trustedDomains, normalized])).sort();

    return new Promise((resolve) => {
      chrome.storage.sync.set({ trustedDomains }, () => {
        settingsCache = { ...settingsCache, trustedDomains };
        resolve();
      });
    });
  }

  function getSenderContext(link) {
    const messageContainer = link.closest(MESSAGE_CONTAINER_SELECTOR) || document;
    const candidates = Array.from(messageContainer.querySelectorAll(SENDER_SELECTOR));

    for (const candidate of candidates) {
      const sender = parseSenderElement(candidate);
      if (sender) {
        return sender;
      }
    }

    return null;
  }

  function parseSenderElement(element) {
    const email = extractEmail(
      element.getAttribute("email") ||
      element.getAttribute("data-hovercard-id") ||
      element.getAttribute("aria-label") ||
      element.getAttribute("title") ||
      element.textContent
    );

    if (!email) {
      return null;
    }

    const rawName =
      element.getAttribute("name") ||
      element.getAttribute("aria-label") ||
      element.getAttribute("title") ||
      element.textContent ||
      "";
    const name = cleanSenderName(rawName, email);

    return {
      email,
      name,
      domain: email.split("@")[1].toLowerCase()
    };
  }

  function extractEmail(value) {
    const text = String(value || "");
    const match = text.match(/[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}/i);
    return match ? match[0].toLowerCase() : null;
  }

  function cleanSenderName(value, email) {
    const name = String(value || "")
      .replace(email, "")
      .replace(/[<>()[\]"']/g, " ")
      .replace(/\s+/g, " ")
      .trim();

    if (!name || extractEmail(name) || name.length > 80) {
      return "";
    }

    return name;
  }

  function showModal({ targetUrl, link, settings, sender, warnings }) {
    const previousFocus = document.activeElement || link || lastKeyboardLink;
    const root = document.createElement("div");
    root.id = MODAL_ROOT_ID;
    root.innerHTML = "";

    const overlay = document.createElement("div");
    overlay.className = "phishguard-overlay";
    overlay.setAttribute("role", "presentation");

    const dialog = document.createElement("section");
    dialog.className = "phishguard-dialog";
    dialog.setAttribute("role", "dialog");
    dialog.setAttribute("aria-modal", "true");
    dialog.setAttribute("aria-labelledby", "phishguard-title");
    dialog.setAttribute("aria-describedby", "phishguard-description");
    dialog.tabIndex = -1;

    const title = document.createElement("h1");
    title.id = "phishguard-title";
    title.textContent = "Verify before opening";

    const context = document.createElement("p");
    context.id = "phishguard-description";
    context.className = "phishguard-context";
    context.textContent = sender
      ? "Confirm this sender and destination match the email you expected."
      : "Confirm you expected this email.";

    const senderBlock = document.createElement("div");
    senderBlock.className = "phishguard-sender";

    const senderLabel = document.createElement("div");
    senderLabel.className = "phishguard-label";
    senderLabel.textContent = "Sender";

    const senderValue = document.createElement("div");
    senderValue.className = sender ? "phishguard-sender-value" : "phishguard-sender-value phishguard-sender-missing";
    senderValue.textContent = sender
      ? `${sender.name ? `${sender.name} ` : ""}<${sender.email}>`
      : "Could not detect sender from this Gmail view.";

    senderBlock.append(senderLabel, senderValue);

    const hostnameLabel = document.createElement("div");
    hostnameLabel.className = "phishguard-label";
    hostnameLabel.textContent = "Destination";

    const hostname = document.createElement("div");
    hostname.className = "phishguard-hostname";
    hostname.textContent = targetUrl.hostname.toLowerCase();

    const checklistLabel = document.createElement("div");
    checklistLabel.className = "phishguard-checklist-label";
    checklistLabel.textContent = "Confirm the following";

    const checklist = document.createElement("ul");
    checklist.className = "phishguard-checklist";
    [
      sender ? `The sender is expected: ${sender.email}` : "The sender shown in Gmail is expected.",
      "The destination domain matches what the email claims.",
      "The message is not pressuring you to act immediately."
    ].forEach((item) => {
      const li = document.createElement("li");
      li.textContent = item;
      checklist.append(li);
    });

    const urlBlock = document.createElement("div");
    urlBlock.className = settings.alwaysShowFullUrl ? "phishguard-url" : "phishguard-url phishguard-url-compact";
    urlBlock.textContent = targetUrl.href;
    urlBlock.title = targetUrl.href;

    const warningBox = document.createElement("div");
    warningBox.className = warnings.length ? "phishguard-warnings" : "phishguard-warnings phishguard-warnings-empty";
    if (warnings.length) {
      const warningTitle = document.createElement("strong");
      warningTitle.textContent = "Warnings";
      warningBox.append(warningTitle);

      const warningList = document.createElement("ul");
      warnings.forEach((warning) => {
        const li = document.createElement("li");
        li.textContent = warning;
        warningList.append(li);
      });
      warningBox.append(warningList);
    } else {
      warningBox.textContent = "No obvious link warning signs detected.";
    }

    const trustLabel = document.createElement("label");
    trustLabel.className = "phishguard-trust";
    const trustCheckbox = document.createElement("input");
    trustCheckbox.type = "checkbox";
    trustCheckbox.value = "1";
    const trustText = document.createElement("span");
    trustText.textContent = "Trust this domain in Gmail";
    trustLabel.append(trustCheckbox, trustText);

    const actions = document.createElement("div");
    actions.className = "phishguard-actions";

    const cancelButton = document.createElement("button");
    cancelButton.type = "button";
    cancelButton.className = "phishguard-button phishguard-button-secondary";
    cancelButton.textContent = "Cancel";

    const openButton = document.createElement("button");
    openButton.type = "button";
    openButton.className = "phishguard-button phishguard-button-primary";
    openButton.textContent = "Open Link";

    actions.append(cancelButton, openButton);
    dialog.append(title, context, senderBlock, hostnameLabel, hostname, checklistLabel, checklist, urlBlock, warningBox, trustLabel, actions);
    overlay.append(dialog);
    root.append(overlay);
    document.documentElement.append(root);

    activeModal = {
      root,
      dialog,
      previousFocus,
      targetUrl,
      trustCheckbox,
      settings
    };

    cancelButton.addEventListener("click", () => closeModal(true));
    overlay.addEventListener("click", (event) => {
      if (event.target === overlay) {
        closeModal(true);
      }
    });
    openButton.addEventListener("click", async () => {
      if (trustCheckbox.checked) {
        await saveTrustedDomain(targetUrl.hostname);
      }

      const href = targetUrl.href;
      closeModal(false);

      if (settings.openInNewTab) {
        window.open(href, "_blank", "noopener,noreferrer");
      } else {
        window.location.href = href;
      }
    });

    setTimeout(() => dialog.focus(), 0);
  }

  function handleModalKeydown(event) {
    if (event.key === "Escape") {
      event.preventDefault();
      closeModal(true);
      return;
    }

    if (event.key !== "Tab" || !activeModal) {
      return;
    }

    const focusable = Array.from(activeModal.dialog.querySelectorAll(FOCUSABLE_SELECTOR))
      .filter((element) => element.offsetParent !== null || element === document.activeElement);

    if (!focusable.length) {
      event.preventDefault();
      activeModal.dialog.focus();
      return;
    }

    const first = focusable[0];
    const last = focusable[focusable.length - 1];

    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  function closeModal(restoreFocus) {
    if (!activeModal) {
      return;
    }

    const { root, previousFocus } = activeModal;
    root.remove();
    activeModal = null;

    if (restoreFocus && previousFocus && typeof previousFocus.focus === "function") {
      previousFocus.focus({ preventScroll: true });
    }
  }
})();
