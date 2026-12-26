/**
 * Browser-in-the-Browser (BiTB) Phishing Detector
 * Author: Md Mahbubul Alam
 * License: MIT
 *
 * Defensive tool only. It scans the page you are currently viewing for
 * signs of a fake login popup drawn inside the webpage, and prints
 * clear warnings. It does not collect, send, or store any data.
 *
 * How to use:
 *   1. Open the suspicious page.
 *   2. Open the browser console (F12 -> Console).
 *   3. Paste the contents of this file and press Enter.
 *   Or save it as a bookmarklet and click it on the page.
 */
(function (global) {
  "use strict";

  // Well-known login domains that attackers commonly imitate.
  var BRAND_DOMAINS = [
    "google.com",
    "accounts.google.com",
    "microsoft.com",
    "login.microsoftonline.com",
    "live.com",
    "apple.com",
    "icloud.com",
    "facebook.com",
    "instagram.com",
    "paypal.com",
    "amazon.com",
    "netflix.com",
    "github.com",
    "linkedin.com",
    "yahoo.com",
    "outlook.com",
    "office.com",
    "dropbox.com",
    "zoom.us"
  ];

  /** True if `hostname` is `domain` or a subdomain of it. */
  function hostnameMatchesDomain(hostname, domain) {
    if (!hostname || !domain) return false;
    hostname = String(hostname).toLowerCase().replace(/\.$/, "");
    domain = String(domain).toLowerCase().replace(/\.$/, "");
    return hostname === domain || hostname.endsWith("." + domain);
  }

  /** Extract hostnames that look like URLs or bare domains from text. */
  function extractHostnamesFromText(text) {
    if (!text) return [];
    var found = [];
    var re = /(?:https?:\/\/)?((?:[a-z0-9-]+\.)+(?:com|net|org|io|us|co|info|online|site|xyz))\b/gi;
    var match;
    while ((match = re.exec(String(text))) !== null) {
      var host = match[1].toLowerCase();
      if (found.indexOf(host) === -1) found.push(host);
    }
    return found;
  }

  /**
   * Find brand domains mentioned in `text` that do NOT match the real
   * hostname of the page. This is the core BiTB signal: the page shows
   * "google.com" in a fake address bar, but you are not on google.com.
   */
  function findBrandMismatches(text, actualHostname) {
    var mismatches = [];
    var mentioned = extractHostnamesFromText(text);
    mentioned.forEach(function (host) {
      BRAND_DOMAINS.forEach(function (brand) {
        var mentionsBrand =
          hostnameMatchesDomain(host, brand) || hostnameMatchesDomain(brand, host);
        if (mentionsBrand && !hostnameMatchesDomain(actualHostname, brand)) {
          if (mismatches.indexOf(brand) === -1) mismatches.push(brand);
        }
      });
    });
    return mismatches;
  }

  /** True if a form action sends data to a different origin than the page. */
  function formActionIsCrossOrigin(actionUrl, pageOrigin) {
    if (!actionUrl) return false;
    try {
      var action = new URL(actionUrl, pageOrigin);
      var page = new URL(pageOrigin);
      return action.origin !== page.origin;
    } catch (e) {
      return false;
    }
  }

  /** True if a URL uses plain http (no encryption). */
  function isInsecureUrl(url) {
    return typeof url === "string" && /^http:\/\//i.test(url.trim());
  }

  function textOf(el) {
    return (el && (el.innerText || el.textContent) || "").trim();
  }

  /**
   * Scan a document for BiTB indicators.
   * Returns an array of warnings: { level: "high"|"medium"|"info", message }
   */
  function scanDocument(doc, loc) {
    var warnings = [];
    var actualHostname = (loc && loc.hostname) || "";
    var pageOrigin = (loc && loc.origin) || "";

    function add(level, message) {
      warnings.push({ level: level, message: message });
    }

    // 1. Fake address bars: visible text showing a brand domain that is
    //    not the real hostname of this page.
    var allElements = doc.querySelectorAll("div, span, p, header, nav, section");
    var seenMismatch = {};
    allElements.forEach(function (el) {
      // Only look at small elements, like a fake URL bar, not whole pages.
      if (el.children && el.children.length > 6) return;
      var text = textOf(el);
      if (!text || text.length > 200) return;
      findBrandMismatches(text, actualHostname).forEach(function (brand) {
        if (!seenMismatch[brand]) {
          seenMismatch[brand] = true;
          add(
            "high",
            'Page text shows "' + brand + '" but you are actually on "' +
              actualHostname + '". This can be a fake address bar drawn ' +
              "inside the webpage. Do NOT enter your password."
          );
        }
      });
    });

    // 2. Password fields inside iframes from a different origin.
    doc.querySelectorAll("iframe").forEach(function (frame) {
      var src = frame.getAttribute("src") || "";
      if (!src) return;
      var frameHost = "";
      try {
        frameHost = new URL(src, pageOrigin).hostname;
      } catch (e) {
        return;
      }
      if (frameHost && !hostnameMatchesDomain(frameHost, actualHostname) &&
          !hostnameMatchesDomain(actualHostname, frameHost)) {
        add(
          "medium",
          'This page embeds a frame from another site ("' + frameHost +
            '"). If that frame asks for a password, do not type it here. ' +
            "Open the real site yourself in a new tab."
        );
      }
    });

    // 3. Fake windows: floating boxes that contain a password field.
    doc.querySelectorAll("input[type='password']").forEach(function (input) {
      var node = input;
      for (var depth = 0; depth < 8 && node && node.parentElement; depth++) {
        node = node.parentElement;
        var style = "";
        try {
          style = (global.getComputedStyle ? global.getComputedStyle(node) : node.style) || {};
        } catch (e) {
          style = node.style || {};
        }
        var position = style.position || (node.style && node.style.position) || "";
        if (position === "fixed" || position === "absolute") {
          add(
            "high",
            "A password field sits inside a floating box drawn by the " +
              "webpage itself. A real login window is separate from the " +
              "page. Try the drag test: if the box cannot be dragged " +
              "outside the browser window, it is fake."
          );
          break;
        }
      }

      // 4. Password form sending data to another site, or over http.
      var form = input.form;
      if (form) {
        var action = form.getAttribute("action") || "";
        if (action && formActionIsCrossOrigin(action, pageOrigin)) {
          add(
            "high",
            'The password form sends data to a different site ("' + action +
              '"). Do NOT submit it.'
          );
        }
        if (isInsecureUrl(action) || (loc && loc.protocol === "http:")) {
          add(
            "high",
            "This login uses plain http, not https. Passwords can be " +
              "read in transit. Do NOT enter your password."
          );
        }
      }
    });

    if (warnings.length === 0) {
      add(
        "info",
        "No clear Browser-in-the-Browser signs found on this page. " +
          "This is not a guarantee of safety. Still check the real " +
          "address bar at the top of your browser before logging in."
      );
    }
    return warnings;
  }

  function report(warnings) {
    var lines = ["=== Browser-in-the-Browser Detector ==="];
    warnings.forEach(function (w) {
      lines.push("[" + w.level.toUpperCase() + "] " + w.message);
    });
    lines.push("Reminder: never log in from a link someone sent you.");
    lines.push("Open the real website yourself in a new tab.");
    var text = lines.join("\n");
    if (typeof console !== "undefined") console.log(text);
    return text;
  }

  var api = {
    BRAND_DOMAINS: BRAND_DOMAINS,
    hostnameMatchesDomain: hostnameMatchesDomain,
    extractHostnamesFromText: extractHostnamesFromText,
    findBrandMismatches: findBrandMismatches,
    formActionIsCrossOrigin: formActionIsCrossOrigin,
    isInsecureUrl: isInsecureUrl,
    scanDocument: scanDocument,
    report: report
  };

  // Node.js export for tests.
  if (typeof module !== "undefined" && module.exports) {
    module.exports = api;
  }

  // Browser: run immediately when pasted into the console.
  if (typeof window !== "undefined" && typeof document !== "undefined") {
    global.BiTBDetector = api;
    report(scanDocument(document, window.location));
  }
})(typeof window !== "undefined" ? window : globalThis);
