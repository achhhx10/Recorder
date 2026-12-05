#!/usr/bin/env python3
"""navrec — enregistreur de navigation Chrome (CDP), hors dépôt.

Deux modes :
  serve   : démon attaché à un Chrome déjà lancé (survit aux redémarrages)
  cmd     : envoie une commande au démon et imprime le résultat JSON

Aucune interception : les listeners sont PASSIFS (pas de preventDefault, pas de
modificateur clavier). Ils vivent dans un « isolated world » CDP, donc le JS de
la page ne peut ni les voir ni les énumérer.
"""
from __future__ import annotations

import base64
import json
import os
import pathlib
import re
import signal
import subprocess
import sys
import time
import traceback
import urllib.parse

#: En-têtes qui ne doivent **jamais** atterrir dans les traces : un cookie ou un
#: jeton d'autorisation suffit à rejouer une session.
_SECRET_HEADERS = (
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "x-csrf-token", "x-xsrf-token", "api-key", "x-api-key",
    "x-auth-token", "token",
)

#: Corps de requête : les valeurs de ces clés sont masquées.
_SECRET_JSON_RE = re.compile(
    r'(?i)("(?:password|passwd|pwd|otp|secret|token|access_token|id_token)"\s*:\s*")([^"]*)(")'
)
_SECRET_PAIR_RE = re.compile(
    r"(?i)\b(password|passwd|pwd|otp|secret|token|access_token|id_token)=([^&\s]+)"
)

#: Une adresse e-mail est une donnée personnelle : elle ne doit apparaître nulle
#: part dans la trace, ni dans un corps de requête, ni dans une description de
#: champ. ``NAVREC_KEEP_EMAIL=1`` désactive ce masquage (débogage uniquement).
_KEEP_EMAIL = os.getenv("NAVREC_KEEP_EMAIL") == "1"
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")
_EMAIL_JSON_RE = re.compile(
    r'(?i)("(?:e?-?mail|courriel|username|login|identifiant)"\s*:\s*")([^"]*)(")'
)
_EMAIL_PAIR_RE = re.compile(r"(?i)\b(e?-?mail|courriel|username|login|identifiant)=([^&\s]+)")


def _redact_headers(headers: dict | None) -> dict | None:
    if not isinstance(headers, dict):
        return headers
    out: dict = {}
    for key, value in headers.items():
        if any(marker in str(key).lower() for marker in _SECRET_HEADERS):
            out[key] = "«redacted»"
        else:
            out[key] = value
    return out


def _redact_text(text: str) -> str:
    """Masque les secrets d'un corps de requête/réponse (form, JSON, HTML)."""
    text = _SECRET_JSON_RE.sub(r"\1«secret»\3", text)
    text = _SECRET_PAIR_RE.sub(lambda m: f"{m.group(1)}=«secret»", text)
    if _KEEP_EMAIL:
        return text
    text = _EMAIL_JSON_RE.sub(r"\1«email»\3", text)
    text = _EMAIL_PAIR_RE.sub(lambda m: f"{m.group(1)}=«email»", text)
    # Dernier filet : une adresse nue au milieu d'un HTML ou d'un texte libre.
    return _EMAIL_RE.sub("«email»", text)


#: Hôtes de mesure d'audience et de publicité. Leurs POST ne sont pas des
#: « écritures applicatives » : sans ce filtre, une seule recherche produisait
#: 85 faux `api_write` (tiktok, bing, clarity, adroll…) noyés dans le bruit.
_TRACKING_HOSTS = (
    "c.jobup.ch", "a.jobup.ch", "bat.bing.com", "clarity.ms", "d.adroll.com",
    "analytics.tiktok.com", "analytics-ipv6.tiktokw.us", "ct.pinterest.com",
    "analytics.twitter.com", "t.co", "www.facebook.com", "connect.facebook.net",
    "googletagmanager.com", "google-analytics.com", "stats.g.doubleclick.net",
    "doubleclick.net", "demdex.net", "adnxs.com", "criteo.com", "criteo.net",
    "yieldlab.net", "media.net", "mediavine.com", "pubmatic.com",
    "smartadserver.com", "3lift.com", "outbrain.com", "rubiconproject.com",
    "creativecdn.com", "bidswitch.net", "tealiumiq.com", "webvitalize.io",
    "recombee.com", "jobcloud.services", "hotjar.com", "segment.io",
    "sentry.io", "adsrvr.org",
)
_TRACKING_PATH_MARKERS = (
    "/i.gif", "/collect", "/pixel", "/tr/", "/monitor", "/impression",
    "/analytics", "/beacon", "/tag/", "/portal/", "/openrtb", "/prebid",
)


def _is_tracking(url: str | None) -> bool:
    """Vrai pour un appel de mesure d'audience ou de publicité."""
    if not url:
        return False
    try:
        parsed = urllib.parse.urlparse(url)
    except Exception:  # noqa: BLE001
        return False
    host = (parsed.netloc or "").lower()
    if any(host == h or host.endswith("." + h) for h in _TRACKING_HOSTS):
        return True
    path = (parsed.path or "").lower()
    return any(marker in path for marker in _TRACKING_PATH_MARKERS)

CDP_URL = os.getenv("NAVREC_CDP", "http://127.0.0.1:9222")

#: Politique de capture d'écran.
#:   smart (défaut) : transitions de page, envois, sélections + consignes
#:   all            : l'ancien comportement (une capture par clic, frappe…)
#:   off            : aucune capture automatique (les consignes restent prises)
SHOTS_MODE = os.getenv("NAVREC_SHOTS", "smart").lower()
SHOT_KINDS_ALL = {"click", "change", "submit", "selection", "navigated", "input"}
SHOT_KINDS_SMART = {"navigated", "submit", "selection"}
SHOT_KINDS = (SHOT_KINDS_ALL if SHOTS_MODE == "all"
              else set() if SHOTS_MODE == "off" else SHOT_KINDS_SMART)
#: Dossier de trace, **à côté du recorder** : ``sessions/<session>/``.
#: Rien n'est écrit dans le dépôt, rien n'est partagé, rien n'est versionné.
_HERE = pathlib.Path(__file__).resolve().parent
BASE = pathlib.Path(
    os.getenv(
        "NAVREC_BASE",
        str(_HERE / "sessions" / os.getenv("NAVREC_SESSION", "default")),
    )
)

# --------------------------------------------------------------------------- #
# Script injecté (isolated world) : observation pure, jamais d'interception.
# --------------------------------------------------------------------------- #
RECORDER_JS = r"""
(() => {
  if (window.__navrecSeen) { return; }
  window.__navrecSeen = true;
  window.__navrecQ = [];

  const push = (o) => {
    o.ts = Date.now();
    o.url = location.href;
    // Canal direct (CDP `Runtime.addBinding`) : l'événement part au moment où
    // il se produit. La file ci-dessous n'est qu'un repli, pour le cas où le
    // document serait déchargé avant le prochain sondage du démon.
    try {
      if (typeof window.__navrecPush === "function") {
        window.__navrecPush(JSON.stringify(o));
        return;
      }
    } catch (e) { /* repli */ }
    window.__navrecQ.push(o);
    if (window.__navrecQ.length > 300) { window.__navrecQ.shift(); }
  };

  // Les frappes destinées au panneau d'annotation passent par le même DOM :
  // sans ce filtre, la consigne elle-même serait enregistrée comme une saisie
  // dans le formulaire. Le panneau vit dans un Shadow DOM, donc on remonte les
  // racines (`ShadowRoot.host`) avant de tester l'attribut.
  const inPanel = (el) => {
    try {
      let n = el;
      while (n) {
        if (n.nodeType === 11 && n.host) { n = n.host; }
        if (n.nodeType === 1 && n.matches && n.matches("[data-navrec-panel]")) { return true; }
        n = n.parentNode;
      }
    } catch (e) { /* ignore */ }
    return false;
  };

  const txt = (s) => (s || "").replace(/\s+/g, " ").trim().slice(0, 120);

  const cssPath = (el) => {
    if (!el || el.nodeType !== 1) { return null; }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 8) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) { parts.unshift(part + "#" + cur.id); break; }
      const parent = cur.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter(
          (c) => c.tagName === cur.tagName
        );
        if (same.length > 1) { part += ":nth-of-type(" + (same.indexOf(cur) + 1) + ")"; }
      }
      parts.unshift(part);
      cur = cur.parentElement;
      depth += 1;
    }
    return parts.join(" > ");
  };

  const isUnique = (sel) => {
    try { return document.querySelectorAll(sel).length === 1; } catch (e) { return false; }
  };

  // Identité **stable** du champ : id si unique, sinon name, data-cy/testid,
  // sinon chemin CSS. Le hash court sert à citer un champ sans ambiguïté dans
  // les rapports (« champ #a1b2c3 ») même quand il n'a pas d'id.
  const hashOf = (s) => {
    let h = 2166136261;
    for (let i = 0; i < s.length; i += 1) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, "0");
  };

  const fieldKey = (el) => {
    const cands = [];
    if (el.id) { cands.push("#" + el.id); }
    const nm = el.getAttribute && el.getAttribute("name");
    if (nm) { cands.push(el.tagName.toLowerCase() + '[name="' + nm + '"]'); }
    const cy = el.getAttribute && (el.getAttribute("data-cy") ||
      el.getAttribute("data-testid") || el.getAttribute("data-test") ||
      el.getAttribute("data-qa"));
    if (cy) {
      const attr = el.getAttribute("data-cy") ? "data-cy"
        : el.getAttribute("data-testid") ? "data-testid"
        : el.getAttribute("data-test") ? "data-test" : "data-qa";
      cands.push("[" + attr + '="' + cy + '"]');
    }
    for (const c of cands) {
      if (isUnique(c)) { return { key: c, unique: true }; }
    }
    const css = cssPath(el);
    if (css && isUnique(css)) { return { key: css, unique: true }; }
    return { key: css || "", unique: false };
  };

  // Libellé du champ : label[for], label englobant, aria-labelledby, sinon le
  // texte du plus proche titre de section (c'est ce qui nomme les zones de
  // dépôt de fichiers sur les ATS).
  const labelOf = (el) => {
    if (!el || el.nodeType !== 1) { return null; }
    try {
      if (el.labels && el.labels.length) { return txt(el.labels[0].innerText); }
      const by = el.getAttribute("aria-labelledby");
      if (by) {
        const node = document.getElementById(by.split(/\s+/)[0]);
        if (node) { return txt(node.innerText || node.textContent); }
      }
      const wrap = el.closest ? el.closest("label") : null;
      if (wrap) { return txt(wrap.innerText || wrap.textContent); }
    } catch (e) { /* ignore */ }
    return null;
  };

  const sectionOf = (el) => {
    // Un champ dans un fieldset est nommé par son legend (groupe de radios).
    try {
      const fs = el.closest ? el.closest("fieldset") : null;
      if (fs) {
        const lg = fs.querySelector("legend");
        const t = lg ? txt(lg.innerText || lg.textContent) : "";
        if (t) { return t; }
      }
    } catch (e) { /* ignore */ }
    // Sinon, le plus proche titre h1..h6 *précédent* dans le même scope.
    let node = el;
    for (let d = 0; node && d < 6; d += 1) {
      let prev = node.previousElementSibling;
      while (prev) {
        try {
          if (prev.matches && prev.matches("h1,h2,h3,h4,h5,h6")) {
            const t = txt(prev.innerText || prev.textContent);
            if (t) { return t; }
          }
          if (prev.querySelector) {
            const h = prev.querySelector("h1,h2,h3,h4,h5,h6");
            if (h) {
              const t = txt(h.innerText || h.textContent);
              if (t) { return t; }
            }
          }
        } catch (e) { /* ignore */ }
        prev = prev.previousElementSibling;
      }
      node = node.parentElement;
    }
    return null;
  };

  const valueOf = (el) => {
    if (!el || el.nodeType !== 1) { return null; }
    try {
      // Jamais de secret sur disque : un mot de passe, un OTP ou un champ
      // marqué `autocomplete=current-password` ne livre que sa LONGUEUR.
      if (isSecret(el)) {
        const raw = typeof el.value === "string" ? el.value : "";
        return "«secret:" + raw.length + "»";
      }
      if (isEmailField(el)) {
        const raw = typeof el.value === "string" ? el.value : "";
        return "«email:" + raw.length + "»";
      }
      if (el.isContentEditable) { return txt(el.innerText || el.textContent); }
      if (el.tagName === "SELECT") {
        const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
        return opt ? txt(opt.text) : null;
      }
      if (el.type === "checkbox" || el.type === "radio") {
        return el.checked ? "checked" : "unchecked";
      }
      if (typeof el.value === "string") { return el.value; }
    } catch (e) { /* ignore */ }
    return null;
  };

  const isSecret = (el) => {
    if (!el || el.nodeType !== 1) { return false; }
    try {
      if (el.type === "password") { return true; }
      const ac = (el.getAttribute && el.getAttribute("autocomplete")) || "";
      if (/current-password|new-password|one-time-code/i.test(ac)) { return true; }
      const id = ((el.getAttribute && (el.id || "")) + " " +
        (el.getAttribute && (el.getAttribute("name") || ""))).toLowerCase();
      if (/\b(pass|pwd|mot de passe|otp|one.?time|2fa|verification code)\b/.test(id)) {
        return true;
      }
    } catch (e) { /* ignore */ }
    return false;
  };

  // Une adresse e-mail est une donnée personnelle : sa valeur n'est pas
  // nécessaire pour reproduire un parcours, seul le champ compte.
  //
  // Le test ne peut pas reposer sur `type=email` : les ATS utilisent des champs
  // `type=text` à id opaque (umantis `#input_3614`). On regarde donc AUSSI la
  // forme de la valeur et le libellé visible.
  const isEmailField = (el) => {
    if (!el || el.nodeType !== 1) { return false; }
    try {
      if (el.type === "email") { return true; }
      const v = typeof el.value === "string" ? el.value.trim() : "";
      if (v && /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v)) { return true; }
      const hints = [(el.getAttribute && el.getAttribute("aria-label")) || "",
                     (el.getAttribute && el.getAttribute("placeholder")) || ""].join(" ");
      const id = ((el.getAttribute && (el.id || "")) + " " +
        (el.getAttribute && (el.getAttribute("name") || "")) + " " + hints).toLowerCase();
      return /\b(email|e-mail|courriel|username|identifiant|login)\b/.test(id);
    } catch (e) { return false; }
  };

  const describe = (el) => {
    if (!el || el.nodeType !== 1) { return null; }
    const rect = el.getBoundingClientRect();
    const css = cssPath(el);
    const out = {
      tag: el.tagName.toLowerCase(),
      id: el.id || null,
      testid: el.getAttribute("data-testid") || el.getAttribute("data-test") || null,
      role: el.getAttribute("role") || null,
      name: el.getAttribute("name") || null,
      type: el.getAttribute("type") || null,
      aria: el.getAttribute("aria-label") || null,
      title: el.getAttribute("title") || null,
      href: el.getAttribute("href") || null,
      alt: el.getAttribute("alt") || null,
      value_len: (el.value || "").length,
      text: txt(el.innerText || el.textContent),
      label: labelOf(el),
      section: sectionOf(el),
      aria_expanded: el.getAttribute && el.getAttribute("aria-expanded"),
      aria_checked: el.getAttribute && el.getAttribute("aria-checked"),
      aria_pressed: el.getAttribute && el.getAttribute("aria-pressed"),
      placeholder: el.getAttribute && el.getAttribute("placeholder"),
      files: el.files ? Array.from(el.files).map((f) => f.name) : null,
      css: css,
      css_unique: css ? isUnique(css) : false,
      field: fieldKey(el).key,
      field_unique: fieldKey(el).unique,
      field_hash: hashOf(fieldKey(el).key || ""),
      value_seen: valueOf(el),
      x: Math.round(rect.x), y: Math.round(rect.y),
      w: Math.round(rect.width), h: Math.round(rect.height),
      scrollY: Math.round(window.scrollY)
    };
    // Une liste déroulante porte la valeur du filtre (tri, distance…) : c'est
    // l'information qui permet de reconstruire l'URL. Les champs texte ne
    // livrent que leur longueur.
    if (el.tagName === "SELECT") {
      out.value = el.value || null;
      const opt = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
      out.option_text = opt ? txt(opt.text) : null;
      out.options = el.options ? Array.from(el.options).slice(0, 12).map((o) => ({v: o.value, t: txt(o.text)})) : null;
    }
    if (el.tagName === "INPUT" && ["submit", "button", "checkbox", "radio"].includes(el.type)) {
      out.value = el.value || null;
      out.checked = el.checked === undefined ? null : el.checked;
    }
    return out;
  };

  const mods = (e) => ({
    meta: !!e.metaKey, ctrl: !!e.ctrlKey, alt: !!e.altKey, shift: !!e.shiftKey,
    button: e.button
  });

  document.addEventListener("mousedown", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "mousedown", mods: mods(e), target: describe(e.target),
           x: Math.round(e.clientX), y: Math.round(e.clientY) });
  }, true);

  document.addEventListener("click", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "click", mods: mods(e), target: describe(e.target),
           x: Math.round(e.clientX), y: Math.round(e.clientY) });
  }, true);

  document.addEventListener("dblclick", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "dblclick", target: describe(e.target) });
  }, true);

  document.addEventListener("keydown", (e) => {
    if (inPanel(e.target)) { return; }
    const meta = e.metaKey || e.ctrlKey;
    push({ kind: "keydown",
           key: meta ? ("META+" + e.key) : (e.key.length === 1 ? "CHAR" : e.key),
           mods: mods(e), target: describe(e.target) });
  }, true);

  document.addEventListener("focusin", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "focus", target: describe(e.target) });
  }, true);

  // Texte réellement saisi. L'ancienne version ne notait que la *longueur* de
  // la valeur : impossible de reproduire ce qui avait été tapé. Le délai de
  // 180 ms regroupe une frappe ; la valeur finale de chaque champ est aussi
  // relevée sur `change` et sur `blur`.
  let inputTimer = null;
  let inputEl = null;
  let inputType = null;
  document.addEventListener("input", (e) => {
    if (inPanel(e.target)) { return; }
    inputEl = e.target;
    inputType = e.inputType || null;
    if (inputTimer) { clearTimeout(inputTimer); }
    inputTimer = setTimeout(() => {
      inputTimer = null;
      push({ kind: "input", input_type: inputType,
             target: describe(inputEl), value: valueOf(inputEl) });
    }, 180);
  }, true);

  document.addEventListener("change", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "change", target: describe(e.target), value: valueOf(e.target) });
  }, true);

  document.addEventListener("blur", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "blur", target: describe(e.target), value: valueOf(e.target) });
  }, true);

  document.addEventListener("paste", (e) => {
    if (inPanel(e.target)) { return; }
    let text = "";
    try { text = (e.clipboardData || window.clipboardData).getData("text"); }
    catch (err) { text = ""; }
    push({ kind: "paste", target: describe(e.target),
           value: isSecret(e.target) ? ("«secret:" + text.length + "»")
             : isEmailField(e.target) ? ("«email:" + text.length + "»") : text });
  }, true);

  document.addEventListener("submit", (e) => {
    if (inPanel(e.target)) { return; }
    push({ kind: "submit", target: describe(e.target),
           fields: Array.from(new FormData(e.target).keys()) });
  }, true);

  let selTimer = null;
  document.addEventListener("selectionchange", () => {
    if (selTimer) { return; }
    selTimer = setTimeout(() => {
      selTimer = null;
      const sel = window.getSelection();
      const text = txt(sel ? sel.toString() : "");
      if (!text) { return; }
      let host = null;
      try {
        const node = sel.anchorNode;
        host = node ? (node.nodeType === 1 ? node : node.parentElement) : null;
      } catch (e) { host = null; }
      push({ kind: "selection", text: text, host: describe(host) });
    }, 400);
  }, true);

  let scrollTimer = null;
  window.addEventListener("scroll", () => {
    if (scrollTimer) { return; }
    scrollTimer = setTimeout(() => {
      scrollTimer = null;
      push({ kind: "scroll", scrollY: Math.round(window.scrollY) });
    }, 600);
  }, true);
})();
"""

#: Panneau d'annotation, injecté dans le **monde principal** (il doit recevoir
#: le clavier). Raccourcis : Alt+N = consigne sur le champ visé, Alt+E = consigne
#: d'étape (sans champ), Alt+S = capture pleine page immédiate.
#:
#: Le panneau vit dans un Shadow DOM (le CSS du site ne peut pas le casser) et
#: communique par un attribut sur ``<html>``, que le monde isolé relit : les deux
#: mondes partagent le DOM, pas le JS.
ANNOTATE_JS = r"""
(() => {
  if (window.__navrecAnn) { return; }
  window.__navrecAnn = true;
  let lastPointer = null;
  document.addEventListener("mousedown", (e) => { lastPointer = e.target; }, true);

  const norm = (s) => (s || "").replace(/\s+/g, " ").trim().slice(0, 160);

  const cssPath = (el) => {
    if (!el || el.nodeType !== 1) { return null; }
    const parts = [];
    let cur = el;
    let depth = 0;
    while (cur && cur.nodeType === 1 && depth < 8) {
      let part = cur.tagName.toLowerCase();
      if (cur.id) { parts.unshift(part + "#" + cur.id); break; }
      const parent = cur.parentElement;
      if (parent) {
        const same = Array.from(parent.children).filter((c) => c.tagName === cur.tagName);
        if (same.length > 1) { part += ":nth-of-type(" + (same.indexOf(cur) + 1) + ")"; }
      }
      parts.unshift(part);
      cur = cur.parentElement;
      depth += 1;
    }
    return parts.join(" > ");
  };

  const isField = (el) => {
    if (!el || el.nodeType !== 1) { return false; }
    try {
      return el.matches("input,select,textarea,[contenteditable='']," +
        "[contenteditable='true'],[role='combobox'],[role='listbox']," +
        "[role='radio'],[role='checkbox'],[role='button'][aria-haspopup]," +
        "[role='radiogroup'],[aria-pressed]");
    } catch (e) { return false; }
  };

  const labelOf = (el) => {
    try {
      if (el.labels && el.labels.length) { return norm(el.labels[0].innerText); }
      const by = el.getAttribute("aria-label");
      if (by) { return norm(by); }
      const wrap = el.closest ? el.closest("label") : null;
      if (wrap) { return norm(wrap.innerText || wrap.textContent); }
      const fieldset = el.closest ? el.closest("fieldset") : null;
      if (fieldset) {
        const lg = fieldset.querySelector("legend");
        if (lg) { return norm(lg.innerText || lg.textContent); }
      }
    } catch (e) { /* ignore */ }
    return null;
  };

  const sectionOf = (el) => {
    try {
      const fs = el.closest ? el.closest("fieldset") : null;
      if (fs) {
        const lg = fs.querySelector("legend");
        const t = lg ? norm(lg.innerText || lg.textContent) : "";
        if (t) { return t; }
      }
    } catch (e) { /* ignore */ }
    let node = el;
    for (let d = 0; node && d < 6; d += 1) {
      let prev = node.previousElementSibling;
      while (prev) {
        try {
          if (prev.matches && prev.matches("h1,h2,h3,h4,h5,h6")) {
            const t = norm(prev.innerText || prev.textContent);
            if (t) { return t; }
          }
          if (prev.querySelector) {
            const h = prev.querySelector("h1,h2,h3,h4,h5,h6");
            if (h) {
              const t = norm(h.innerText || h.textContent);
              if (t) { return t; }
            }
          }
        } catch (e) { /* ignore */ }
        prev = prev.previousElementSibling;
      }
      node = node.parentElement;
    }
    return null;
  };

  const isUnique = (sel) => {
    try { return document.querySelectorAll(sel).length === 1; } catch (e) { return false; }
  };

  const hashOf = (s) => {
    let h = 2166136261;
    for (let i = 0; i < s.length; i += 1) {
      h ^= s.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return (h >>> 0).toString(16).padStart(8, "0");
  };

  const fieldKey = (el) => {
    const cands = [];
    if (el.id) { cands.push("#" + el.id); }
    const nm = el.getAttribute("name");
    if (nm) { cands.push(el.tagName.toLowerCase() + '[name="' + nm + '"]'); }
    const cy = el.getAttribute("data-cy") || el.getAttribute("data-testid") ||
      el.getAttribute("data-test") || el.getAttribute("data-qa");
    if (cy) {
      const attr = el.getAttribute("data-cy") ? "data-cy"
        : el.getAttribute("data-testid") ? "data-testid"
        : el.getAttribute("data-test") ? "data-test" : "data-qa";
      cands.push("[" + attr + '="' + cy + '"]');
    }
    for (const c of cands) { if (isUnique(c)) { return { key: c, unique: true }; } }
    const css = cssPath(el);
    if (css && isUnique(css)) { return { key: css, unique: true }; }
    return { key: css || "", unique: false };
  };

  // Confirmation visuelle courte : l'utilisateur voit que sa consigne ou sa
  // capture a été prise. Le démon retire ce badge avant chaque capture, donc il
  // n'apparaît jamais sur les images.
  let toastTimer = null;
  const toast = (message) => {
    let el = document.querySelector("[data-navrec-toast]");
    if (!el) {
      el = document.createElement("div");
      el.setAttribute("data-navrec-toast", "1");
      el.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;" +
        "background:#111;color:#fff;border:1px solid #444;border-radius:8px;" +
        "padding:8px 12px;font:13px/1.3 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;" +
        "box-shadow:0 6px 24px rgba(0,0,0,.45);";
      document.documentElement.appendChild(el);
    }
    el.textContent = message;
    if (toastTimer) { clearTimeout(toastTimer); }
    toastTimer = setTimeout(() => { if (el && el.parentNode) { el.remove(); } }, 1400);
  };

  const isSecret = (el) => {
    if (!el || el.nodeType !== 1) { return false; }
    try {
      if (el.type === "password") { return true; }
      const ac = (el.getAttribute && el.getAttribute("autocomplete")) || "";
      if (/current-password|new-password|one-time-code/i.test(ac)) { return true; }
      const id = ((el.getAttribute && (el.id || "")) + " " +
        (el.getAttribute && (el.getAttribute("name") || ""))).toLowerCase();
      if (/\b(pass|pwd|mot de passe|otp|one.?time|2fa|verification code)\b/.test(id)) {
        return true;
      }
    } catch (e) { /* ignore */ }
    return false;
  };

  // Une adresse e-mail est une donnée personnelle : sa valeur n'est pas
  // nécessaire pour reproduire un parcours, seul le champ compte.
  const isEmailField = (el) => {
    if (!el || el.nodeType !== 1) { return false; }
    try {
      if (el.type === "email") { return true; }
      const v = typeof el.value === "string" ? el.value.trim() : "";
      if (v && /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v)) { return true; }
      const id = ((el.getAttribute && (el.id || "")) + " " +
        (el.getAttribute && (el.getAttribute("name") || "")) + " " +
        ((el.getAttribute && (el.getAttribute("aria-label") || "")) || "")).toLowerCase();
      return /\b(email|e-mail|courriel|username|identifiant|login)\b/.test(id);
    } catch (e) { return false; }
  };

  const describe = (el) => {
    if (!el || el.nodeType !== 1) { return null; }
    const rect = el.getBoundingClientRect();
    return {
      tag: el.tagName.toLowerCase(),
      id: el.id || null,
      name: el.getAttribute("name") || null,
      type: el.getAttribute("type") || null,
      role: el.getAttribute("role") || null,
      aria: el.getAttribute("aria-label") || null,
      label: labelOf(el),
      section: sectionOf(el),
      text: norm(el.innerText || el.textContent),
      value: isSecret(el)
        ? ("«secret:" + ((typeof el.value === "string" ? el.value : "").length) + "»")
        : isEmailField(el)
          ? ("«email:" + ((typeof el.value === "string" ? el.value : "").length) + "»")
          : (typeof el.value === "string" ? el.value : null),
      checked: el.checked === undefined ? null : el.checked,
      aria_pressed: el.getAttribute("aria-pressed"),
      aria_expanded: el.getAttribute("aria-expanded"),
      options: el.options ? Array.from(el.options).slice(0, 20).map((o) => norm(o.text)) : null,
      files: el.files ? Array.from(el.files).map((f) => f.name) : null,
      css: cssPath(el),
      field: fieldKey(el).key,
      field_unique: fieldKey(el).unique,
      field_hash: hashOf(fieldKey(el).key || ""),
      x: Math.round(rect.x), y: Math.round(rect.y),
      w: Math.round(rect.width), h: Math.round(rect.height),
    };
  };

  const pick = () => {
    const active = document.activeElement;
    if (isField(active)) { return active; }
    if (isField(lastPointer)) { return lastPointer; }
    return null;
  };

  let host = null;
  let ta = null;
  let mode = "field";
  let captured = null;

  const close = () => { if (host) { host.remove(); } host = null; ta = null; };

  const save = () => {
    const text = (ta && ta.value ? ta.value : "").trim();
    if (!text) { close(); return; }
    const payload = {
      kind: "note",
      mode: mode,
      text: text,
      target: captured ? describe(captured) : null,
      page_title: norm(document.title),
      at: Date.now(),
    };
    // Envoi immédiat : une consigne suivie d'une navigation ne doit pas être
    // perdue parce que le démon sondait au mauvais moment.
    let sent = false;
    try {
      if (typeof window.__navrecNote === "function") {
        window.__navrecNote(JSON.stringify(payload));
        sent = true;
      }
    } catch (e) { /* repli */ }
    if (!sent) {
      document.documentElement.setAttribute("data-navrec-note", JSON.stringify(payload));
    }
    close();
    toast(mode === "field" ? "✓ consigne sur le champ enregistrée" : "✓ consigne d'étape enregistrée");
  };

  const open = (kind) => {
    close();
    mode = kind;
    captured = kind === "field" ? pick() : null;
    host = document.createElement("div");
    host.setAttribute("data-navrec-panel", "1");
    host.style.cssText = "position:fixed;z-index:2147483647;right:16px;bottom:16px;width:380px;";
    const root = host.attachShadow({ mode: "open" });
    const box = document.createElement("div");
    box.style.cssText = "background:#111;color:#eee;border:1px solid #444;border-radius:10px;" +
      "padding:10px;box-shadow:0 8px 30px rgba(0,0,0,.5);" +
      "font:13px/1.4 -apple-system,BlinkMacSystemFont,'Segoe UI',sans-serif;";
    const title = document.createElement("div");
    let where = "";
    if (kind === "field") {
      if (captured) {
        const d = describe(captured);
        where = " — " + (d.label || d.section || d.tag);
      } else {
        where = " — aucun champ visé (cliquez d'abord dans le champ)";
      }
    }
    title.textContent = (kind === "field" ? "Consigne sur ce champ" : "Consigne d'étape") + where;
    title.style.cssText = "font-weight:600;margin-bottom:6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;";
    ta = document.createElement("textarea");
    ta.placeholder = kind === "field"
      ? "ex. ici je choisis la Suisse, puis je tape le numéro sans le +41"
      : "ex. à cette étape je vérifie le CV avant de continuer";
    ta.style.cssText = "width:100%;box-sizing:border-box;height:84px;background:#1c1c1c;color:#fff;" +
      "border:1px solid #555;border-radius:6px;padding:8px;resize:vertical;font:13px/1.4 inherit;";
    const hint = document.createElement("div");
    hint.textContent = "Entrée = enregistrer · Maj+Entrée = ligne · Échap = annuler";
    hint.style.cssText = "opacity:.65;font-size:11px;margin-top:6px;";
    box.append(title, ta, hint);
    root.append(box);
    document.documentElement.appendChild(host);
    setTimeout(() => { ta.focus(); }, 0);
    ta.addEventListener("keydown", (e) => {
      e.stopPropagation();
      if (e.key === "Escape") { e.preventDefault(); close(); }
      else if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); save(); }
    }, true);
  };

  document.addEventListener("keydown", (e) => {
    if (!e.altKey) { return; }
    if (e.code === "KeyN") {
      e.preventDefault(); e.stopPropagation(); open("field");
    } else if (e.code === "KeyE") {
      e.preventDefault(); e.stopPropagation(); open("step");
    } else if (e.code === "KeyS" || e.code === "KeyC") {
      e.preventDefault(); e.stopPropagation();
      document.documentElement.setAttribute("data-navrec-note",
        JSON.stringify({ kind: "shot-request", mode: "shot", text: "", at: Date.now() }));
      toast("📷 capture pleine page");
    }
  }, true);
})();
"""

STATE_JS = r"""
(() => {
  const el = document.activeElement;
  const t = (s) => (s || "").replace(/\s+/g, " ").trim().slice(0, 80);
  return JSON.stringify({
    url: location.href,
    title: document.title,
    ready: document.readyState,
    nodes: document.querySelectorAll("*").length,
    text_len: (document.body && document.body.innerText || "").length,
    active: el && el !== document.body
      ? { tag: el.tagName.toLowerCase(), id: el.id || null,
          name: el.getAttribute && el.getAttribute("name"),
          type: el.getAttribute && el.getAttribute("type"),
          testid: el.getAttribute && el.getAttribute("data-testid") }
      : null,
    sel: t(window.getSelection ? window.getSelection().toString() : ""),
    scrollY: Math.round(window.scrollY)
  });
})()
"""


#: Instantané **structuré** de la page (le « quoi »), là où RECORDER_JS ne
#: capture que le geste (le « comment »). Écrit dans ``pages.jsonl`` : une ligne
#: par page stabilisée, avec les champs du formulaire déjà étiquetés et les
#: éléments `data-cy` (le vocabulaire stable des sites). C'est ce qui permet de
#: reconstruire l'extraction sans avoir à surligner la page à la main.
SNAPSHOT_JS = r"""
(() => {
  const t = (s) => (s || "").replace(/\s+/g, " ").trim();
  const cut = (s, n) => t(s).slice(0, n);
  const ident = (el) => {
    if (el.id) { return "#" + el.id; }
    const cy = el.getAttribute && (el.getAttribute("data-cy") || el.getAttribute("data-testid") ||
      el.getAttribute("data-test") || el.getAttribute("data-qa"));
    if (cy) {
      const a = el.getAttribute("data-cy") ? "data-cy"
        : el.getAttribute("data-testid") ? "data-testid"
        : el.getAttribute("data-test") ? "data-test" : "data-qa";
      return "[" + a + '="' + cy + '"]';
    }
    const nm = el.getAttribute && el.getAttribute("name");
    if (nm) { return el.tagName.toLowerCase() + '[name="' + nm + '"]'; }
    return null;
  };
  const labelOf = (el) => {
    try {
      if (el.labels && el.labels.length) { return cut(el.labels[0].innerText, 120); }
      const by = el.getAttribute("aria-label");
      if (by) { return cut(by, 120); }
      const w = el.closest ? el.closest("label") : null;
      if (w) { return cut(w.innerText || w.textContent, 120); }
    } catch (e) { /* ignore */ }
    return null;
  };
  const isSecret = (el) => {
    try {
      if (el.type === "password") { return true; }
      const ac = (el.getAttribute && el.getAttribute("autocomplete")) || "";
      if (/current-password|new-password|one-time-code/i.test(ac)) { return true; }
      const id = ((el.id || "") + " " + (el.getAttribute("name") || "")).toLowerCase();
      return /\b(pass|pwd|otp|one.?time|2fa)\b/.test(id);
    } catch (e) { return false; }
  };
  const isEmail = (el) => {
    try {
      if (el.type === "email") { return true; }
      const v = typeof el.value === "string" ? el.value.trim() : "";
      if (v && /^[^@\s]+@[^@\s]+\.[a-z]{2,}$/i.test(v)) { return true; }
      const h = ((el.id || "") + " " + (el.getAttribute("name") || "") + " " +
        (labelOf(el) || "")).toLowerCase();
      return /email|e-mail|courriel|identifiant|username|login/.test(h);
    } catch (e) { return false; }
  };
  const valueOf = (el) => {
    try {
      if (isSecret(el)) {
        const v = typeof el.value === "string" ? el.value : "";
        return "«secret:" + v.length + "»";
      }
      if (isEmail(el)) {
        const v = typeof el.value === "string" ? el.value : "";
        return "«email:" + v.length + "»";
      }
      if (el.tagName === "SELECT") {
        const o = el.options && el.selectedIndex >= 0 ? el.options[el.selectedIndex] : null;
        return o ? cut(o.text, 80) : (el.value || null);
      }
      if (el.type === "checkbox" || el.type === "radio") {
        return el.checked ? "checked" : "unchecked";
      }
      if (typeof el.value === "string") { return cut(el.value, 300); }
      if (el.isContentEditable) { return cut(el.innerText, 300); }
    } catch (e) { /* ignore */ }
    return null;
  };
  const out = {
    url: location.href, title: cut(document.title, 200), ready: document.readyState,
    h1: null, data_cy: {}, fields: [], anchors: [],
    text_len: (document.body ? (document.body.innerText || "").length : 0),
    scrollY: Math.round(window.scrollY)
  };
  const h1n = document.querySelector("h1");
  if (h1n) { out.h1 = cut(h1n.innerText || h1n.textContent, 200); }
  document.querySelectorAll("[data-cy]").forEach((el) => {
    const k = el.getAttribute("data-cy");
    if (!k || Object.prototype.hasOwnProperty.call(out.data_cy, k)) { return; }
    const raw = t(el.innerText || el.value || el.getAttribute("content") || "");
    if (!raw) { return; }
    out.data_cy[k] = raw.slice(0, 300);
    // Une description d'offre fait 2 000 à 4 000 caractères : tronquer à 300
    // suffit à reconnaître la page, pas à écrire la candidature.
    if (raw.length > 300) {
      out.data_cy_full = out.data_cy_full || {};
      out.data_cy_full[k] = raw.slice(0, 20000);
    }
  });
  document.querySelectorAll(
    "input,select,textarea,[contenteditable='true'],[role='combobox']"
  ).forEach((el) => {
    out.fields.push({
      sel: ident(el), tag: el.tagName.toLowerCase(),
      type: el.getAttribute("type") || null, label: labelOf(el),
      required: !!(el.required || el.getAttribute("aria-required") === "true"),
      value: valueOf(el), checked: el.checked === undefined ? null : el.checked,
      options: el.tagName === "SELECT" && el.options
        ? Array.from(el.options).slice(0, 20).map((o) => cut(o.text, 60)) : null
    });
  });
  Array.from(document.querySelectorAll("a[href], a[id]")).slice(0, 120).forEach((a) => {
    out.anchors.push({
      id: a.id || null, href: (a.getAttribute("href") || "").slice(0, 300),
      text: cut(a.innerText || a.textContent, 100)
    });
  });
  // Listes structurées (infos d'offre, lieux multiples, options d'un ATS) :
  // un `<ul>` porte des informations qu'aucun `data-cy` ne nomme — les offres
  // « plusieurs lieux disponibles » n'existent que là.
  out.lists = [];
  Array.from(document.querySelectorAll("ul")).forEach((u) => {
    if (out.lists.length >= 10) { return; }
    const items = Array.from(u.querySelectorAll(":scope > li"))
      .map((li) => t(li.innerText).slice(0, 400))
      .filter((x) => x.length > 2);
    if (items.length >= 2 && items.length <= 25) { out.lists.push(items); }
  });
  return JSON.stringify(out);
})()
"""


# --------------------------------------------------------------------------- #
# Utilitaires IPC
# --------------------------------------------------------------------------- #
def session_dir() -> pathlib.Path:
    return BASE


def ensure_dirs() -> None:
    for sub in ("cmd", "out", "shots", "dom"):
        (session_dir() / sub).mkdir(parents=True, exist_ok=True)


def log(msg: str) -> None:
    stamp = time.strftime("%H:%M:%S")
    line = f"[{stamp}] {msg}\n"
    with (session_dir() / "navrec.log").open("a", encoding="utf-8") as fh:
        fh.write(line)
    print(line, end="", flush=True)


_SEQ = {"n": 0}


def daemon_file() -> pathlib.Path:
    return session_dir() / "daemon.json"


def write_daemon(**extra) -> None:
    """Témoin de vie : un fichier que l'extérieur peut surveiller.

    Sans lui, un démon mort ne se distinguait pas d'un démon silencieux — c'est
    exactement ce qui a coûté une session entière de candidatures.
    """
    payload = {
        "pid": os.getpid(),
        "session": BASE.name,
        "cdp": CDP_URL,
        "shots": SHOTS_MODE,
        "seq": _SEQ["n"],
        "updated": round(time.time(), 3),
        "state": "running",
    }
    payload.update(extra)
    try:
        daemon_file().write_text(json.dumps(payload, ensure_ascii=False),
                                 encoding="utf-8")
    except Exception:  # noqa: BLE001
        pass


def notify(title: str, message: str) -> None:
    """Notification macOS : l'utilisateur doit savoir, sans regarder un terminal."""
    try:
        subprocess.run(
            ["osascript", "-e",
             f'display notification {json.dumps(message)} with title {json.dumps(title)}'],
            check=False, timeout=5,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:  # noqa: BLE001
        pass


def append_event(rec: dict, tab=None, frame=None) -> None:
    """Écrit un événement horodaté et **numéroté**.

    Une trace sert à reconstruire un ordre : sans ``seq`` ni ``t`` unifiés, les
    trois sources (DOM, réseau, démon) ne se recoupent pas de façon fiable.
    ``at`` (secondes) et ``ts`` (millisecondes) restent écrits pour compatibilité.
    """
    _SEQ["n"] += 1
    rec["seq"] = _SEQ["n"]
    if "t" not in rec:
        rec["t"] = round(time.time(), 3)
    if tab is not None:
        rec["tab"] = tab
    if frame is not None:
        rec["frame"] = frame
    with (session_dir() / "events.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")


# --------------------------------------------------------------------------- #
# Démon
# --------------------------------------------------------------------------- #
def serve() -> int:
    from playwright.sync_api import sync_playwright

    ensure_dirs()
    # La numérotation reprend là où la trace s'est arrêtée : un redémarrage du
    # démon ne doit pas réémettre les mêmes `seq`.
    try:
        ev_path = session_dir() / "events.jsonl"
        if ev_path.exists():
            _SEQ["n"] = sum(1 for _ in ev_path.open(encoding="utf-8"))
    except Exception:  # noqa: BLE001
        pass
    log(f"attach {CDP_URL} -> {session_dir()} (seq {_SEQ['n']})")

    with sync_playwright() as pw:
        browser = pw.chromium.connect_over_cdp(CDP_URL)
        context = browser.contexts[0]
        log(f"contexte récupéré, {len(context.pages)} onglet(s)")

        pages: dict[int, dict] = {}
        net: list[dict] = []
        pending: dict[str, dict] = {}
        _api_seen: dict = {}
        stop = {"flag": False, "reason": None}
        want_quit = {"flag": False}
        _TAB = {"n": 0}
        #: Libellé d'onglet **persistant** : après un redémarrage du démon, le
        #: même onglet physique garde son t1 au lieu d'en recevoir un nouveau.
        tabs_path = session_dir() / "tabs.json"
        try:
            _TAB_MAP: dict = json.loads(tabs_path.read_text(encoding="utf-8"))
            _TAB["n"] = max([int(str(v)[1:]) for v in _TAB_MAP.values()] or [0])
        except Exception:  # noqa: BLE001
            _TAB_MAP = {}
        _LAST_CLICK: dict = {"target": None}
        pending_snaps: list[tuple[float, dict, str]] = []
        _last_snap: dict = {"key": None, "t": 0.0}

        def request_stop(reason: str, signum: int | None = None) -> None:
            if stop["flag"]:
                return
            stop["flag"] = True
            stop["reason"] = reason
            suffix = f" (signal {signum})" if signum else ""
            log(f"arrêt demandé: {reason}{suffix}")

        # Un SIGTERM/SIGINT ne doit pas emporter la fin de la trace : on marque
        # l'arrêt, la boucle termine proprement, puis vide ce qui reste.
        for _sig, _name in ((signal.SIGTERM, "SIGTERM"), (signal.SIGINT, "SIGINT"),
                            (signal.SIGHUP, "SIGHUP")):
            try:
                signal.signal(_sig, lambda s, f, n=_name: request_stop(n, s))
            except Exception:  # noqa: BLE001 — hors thread principal
                pass
        #: Demandes de capture émises **hors** de la file DOM (navigation CDP).
        #: Sans cette liste, `navigated` ne déclenchait aucune capture : le
        #: filtrage SHOT_KINDS ne voyait que les événements de `drain`.
        shot_requests: list[tuple[float, dict]] = []
        #: Consignes reçues par le canal direct, traitées par la boucle (elles
        #: déclenchent une capture, ce que le callback CDP ne peut pas faire).
        notes_inbox: list[tuple[dict, dict]] = []

        def open_cmd() -> dict | None:
            files = sorted((session_dir() / "cmd").glob("*.json"))
            if not files:
                return None
            path = files[0]
            try:
                payload = json.loads(path.read_text(encoding="utf-8"))
            except Exception:
                path.unlink(missing_ok=True)
                return None
            path.unlink(missing_ok=True)
            return payload

        def answer(cid: str, data) -> None:
            (session_dir() / "out" / f"{cid}.json").write_text(
                json.dumps(data, ensure_ascii=False, indent=1), encoding="utf-8"
            )

        def pick_frame_id(cdp) -> str | None:
            tree = cdp.send("Page.getFrameTree")
            return tree["frameTree"]["frame"]["id"]

        def inject(cdp, info: dict) -> str | None:
            """Pose l'enregistreur dans TOUTES les frames (y compris iframes).

            Une iframe a son propre contexte JS : sans injection par frame, les
            clics dans les bannières consentement (TrustArc…) sont invisibles.
            """
            try:
                frame_id = pick_frame_id(cdp)
                tree = cdp.send("Page.getFrameTree")

                def walk(node):
                    out = [node["frame"]["id"]]
                    for child in node.get("childFrames", []) or []:
                        out.extend(walk(child))
                    return out

                frames = walk(tree["frameTree"])
                injected = 0
                for fid in frames:
                    try:
                        ctx = cdp.send("Page.createIsolatedWorld",
                                       {"frameId": fid, "worldName": "navrec"})
                        ctx_id = ctx["executionContextId"]
                        info.setdefault("ctx", {})[fid] = ctx_id
                        info.setdefault("ctx_frame", {})[ctx_id] = fid
                        # Le canal direct doit exister AVANT le script : c'est
                        # lui qui porte chaque événement sans perte.
                        try:
                            cdp.send("Runtime.addBinding",
                                     {"name": "__navrecPush",
                                      "executionContextId": ctx_id})
                        except Exception:  # noqa: BLE001
                            pass
                        cdp.send("Runtime.evaluate",
                                 {"contextId": ctx_id,
                                  "expression": RECORDER_JS, "returnByValue": True})
                        injected += 1
                    except Exception:  # noqa: BLE001 — frame inaccessible (OOPIF…)
                        continue
                cdp.send("Page.addScriptToEvaluateOnNewDocument",
                         {"source": RECORDER_JS, "worldName": "navrec"})
                # Panneau d'annotation : monde PRINCIPAL (il doit recevoir le
                # clavier). `addScriptToEvaluateOnNewDocument` le repose à chaque
                # navigation ; l'appel direct couvre la page courante.
                try:
                    cdp.send("Page.addScriptToEvaluateOnNewDocument",
                             {"source": ANNOTATE_JS})
                    cdp.send("Runtime.evaluate",
                             {"expression": ANNOTATE_JS, "returnByValue": True})
                except Exception as exc:  # noqa: BLE001
                    log(f"panneau d'annotation non posé: {type(exc).__name__}: {exc}")
                info["injected"] = True
                # Le contexte de la frame PRINCIPALE est retenu à part : c'est
                # lui qui porte l'état de la page et les instantanés. Utiliser
                # « le premier contexte injecté » donnait un état vide dès que
                # l'ordre des frames changeait.
                info["main_ctx"] = info["ctx"].get(frame_id)
                log(f"enregistreur posé sur {injected}/{len(frames)} frame(s)")
                return info.get("main_ctx")
            except Exception as exc:  # noqa: BLE001
                log(f"injection échouée: {type(exc).__name__}: {exc}")
                return None

        def inject_frame(cdp, info: dict, fid: str | None) -> None:
            """Pose l'enregistreur dans une frame apparue **après** l'injection.

            Une iframe créée dynamiquement (consentement, widget d'ATS) a déjà
            chargé son document : ``addScriptToEvaluateOnNewDocument`` ne la
            couvre pas rétroactivement.
            """
            if not fid:
                return
            try:
                ctx = cdp.send("Page.createIsolatedWorld",
                               {"frameId": fid, "worldName": "navrec"})
                cdp.send("Runtime.evaluate",
                         {"contextId": ctx["executionContextId"],
                          "expression": RECORDER_JS, "returnByValue": True})
                info.setdefault("ctx", {})[fid] = ctx["executionContextId"]
            except Exception:  # noqa: BLE001 — OOPIF ou frame détruite
                return

        def set_tab(info: dict, url: str) -> None:
            """Attribue (ou retrouve) un identifiant d'onglet stable (t1, t2, …)."""
            tid = info.get("target_id")
            existing = _TAB_MAP.get(tid) if tid else None
            if existing:
                info["tab"] = existing
                append_event({"kind": "tab_attached", "url": url,
                              "target_id": tid}, tab=existing)
                return
            _TAB["n"] += 1
            info["tab"] = f"t{_TAB['n']}"
            if tid:
                _TAB_MAP[tid] = info["tab"]
                try:
                    tabs_path.write_text(json.dumps(_TAB_MAP), encoding="utf-8")
                except Exception:  # noqa: BLE001
                    pass
            append_event({"kind": "tab_opened", "url": url,
                          "target_id": tid,
                          "opener": _LAST_CLICK.get("target")},
                         tab=info["tab"])

        def safe_title(page) -> str | None:
            try:
                return page.title()[:200]
            except Exception:  # noqa: BLE001 — page fermée
                return None

        def attach(page) -> dict:
            info: dict = {"page": page, "cdp": None, "ctx": {}, "injected": False,
                          "main_ctx": None}
            try:
                cdp = context.new_cdp_session(page)
            except Exception as exc:  # noqa: BLE001
                log(f"session CDP impossible: {exc}")
                return info
            info["cdp"] = cdp
            # Identifiant de cible Chrome : stable même si le démon redémarre,
            # contrairement au label t1/t2 propre à chaque exécution.
            try:
                ti = cdp.send("Target.getTargetInfo").get("targetInfo", {})
                info["target_id"] = ti.get("targetId")
            except Exception:  # noqa: BLE001
                info["target_id"] = None
            info.setdefault("ctx_frame", {})

            def add_binding(name: str, ctx_id) -> None:
                try:
                    cdp.send("Runtime.addBinding",
                             {"name": name, "executionContextId": ctx_id})
                except Exception:  # noqa: BLE001
                    pass

            def on_ctx_created(ev):
                """Nouveau contexte JS (navigation, iframe, monde isolé).

                On y (re)pose le canal direct : `addScriptToEvaluateOnNewDocument`
                recrée un contexte à chaque document, et un binding appartient à
                un contexte précis.
                """
                c = ev.get("context", {})
                aux = c.get("auxData") or {}
                if c.get("name") == "navrec":
                    info.setdefault("ctx_frame", {})[c.get("id")] = aux.get("frameId")
                    add_binding("__navrecPush", c.get("id"))
                elif aux.get("isDefault"):
                    # Panneau d'annotation : il vit dans le monde principal.
                    add_binding("__navrecNote", c.get("id"))

            def on_binding(ev):
                """Événement poussé par la page, sans attendre le prochain sondage."""
                name = ev.get("name")
                try:
                    item = json.loads(ev.get("payload") or "")
                except Exception:  # noqa: BLE001
                    return
                if not isinstance(item, dict):
                    return
                kind = item.get("kind")
                if "t" not in item and isinstance(item.get("ts"), int):
                    item["t"] = round(item["ts"] / 1000, 3)
                item.setdefault("url", getattr(page, "url", None))
                if kind == "click":
                    _LAST_CLICK["target"] = item.get("target")
                    _LAST_CLICK["url"] = item.get("url")
                    # Un clic peut révéler du contenu sans changer l'URL :
                    # instantané de contrôle, dédoublonné s'il n'y a rien de neuf.
                    pending_snaps.append((time.time() + 1.5, info, "after-click"))
                append_event(item, tab=info.get("tab"),
                             frame=info.get("ctx_frame", {}).get(
                                 ev.get("executionContextId")))
                if kind in ("note", "shot-request"):
                    notes_inbox.append((info, item))

            cdp.on("Runtime.executionContextCreated", on_ctx_created)
            cdp.on("Runtime.bindingCalled", on_binding)

            for domain in ("Page.enable", "Runtime.enable", "Network.enable"):
                try:
                    cdp.send(domain)
                except Exception:  # noqa: BLE001
                    pass

            def on_req(ev):
                rid = ev.get("requestId")
                req = ev.get("request", {})
                rtype = ev.get("type") or "Other"
                pending[rid] = {
                    "kind": "net",
                    "req": {
                        "method": req.get("method"),
                        "url": req.get("url"),
                        "headers": _redact_headers(req.get("headers")),
                        "post_len": len(req.get("postData") or ""),
                        # `type` distingue un envoi de formulaire (Document) d'un
                        # appel d'API (XHR/Fetch) : c'est ce qui permet de dire
                        # « la candidature est partie ».
                        "type": rtype,
                        "document_url": ev.get("documentURL"),
                    },
                    "page_url": page.url,
                    "tab": info.get("tab"),
                    "at": time.time(),
                }
                if req.get("postData"):
                    raw_post = req["postData"][:4000]
                    # Un POST peut porter du binaire compressé : on ne garde le
                    # texte que s'il est lisible, sinon seulement sa taille
                    # (sinon le JSONL contient des octets de contrôle).
                    printable = sum(
                        1 for ch in raw_post if ch.isprintable() or ch in "\n\t "
                    )
                    if printable >= len(raw_post) - 2:
                        pending[rid]["req"]["post_data"] = _redact_text(raw_post)
                    else:
                        pending[rid]["req"]["post_data_b64_len"] = len(raw_post)

            def on_resp(ev):
                rid = ev.get("requestId")
                if rid in pending:
                    r = ev.get("response", {})
                    pending[rid]["status"] = r.get("status")
                    pending[rid]["mime"] = r.get("mimeType")
                    pending[rid]["resp_headers"] = _redact_headers(r.get("headers"))

            def on_done(ev):
                rid = ev.get("requestId")
                rec = pending.pop(rid, None)
                if not rec:
                    return
                try:
                    body = cdp.send("Network.getResponseBody", {"requestId": rid})
                    text = body.get("body") or ""
                    mime = (rec.get("mime") or "").lower()
                    cap = 400_000 if "html" in mime else 20_000
                    if body.get("base64Encoded"):
                        # CDP renvoie du base64 quand il ne sait pas décoder :
                        # pour un type TEXTE (json, html, xhtml, xml, plain),
                        # jeter le corps perdait les données d'API — dont la
                        # liste des candidatures déjà envoyées.
                        if any(k in mime for k in ("json", "html", "xml", "text/")):
                            try:
                                text = base64.b64decode(text).decode(
                                    "utf-8", errors="replace")
                            except Exception:  # noqa: BLE001
                                rec["body_b64_len"] = len(text)
                                text = ""
                        else:
                            rec["body_b64_len"] = len(text)
                            text = ""
                    if text:
                        rec["body"] = _redact_text(text[:cap])
                        rec["body_full_len"] = len(text)
                        rec["body_truncated"] = len(text) > cap
                except Exception:  # noqa: BLE001 — corps évincé
                    pass
                net.append(rec)
                if len(net) > 4000:
                    net.pop(0)
                url = rec["req"].get("url") or ""
                tracking = _is_tracking(url)
                if tracking:
                    # Conservé, mais marqué : la trace reste complète, les
                    # lecteurs peuvent ignorer le bruit publicitaire.
                    rec["tracking"] = True
                append_event(rec, tab=rec.get("tab"))

                method = (rec["req"].get("method") or "GET").upper()
                status = rec.get("status")
                rtype = rec["req"].get("type")
                ok = status is not None and 200 <= status < 400
                if method in ("POST", "PUT", "PATCH", "DELETE") and not tracking:
                    body = rec["req"].get("post_data") or ""
                    low = url.lower()
                    pairs = body.count("=") if "=" in body else 0
                    landed_ok = any(marker in (page.url or "").lower()
                                    for marker in ("/ok", "confirm", "thank",
                                                   "success", "merci", "sent"))
                    body_low = (rec.get("body") or "")[:6000].lower()
                    confirm_words = ("merci", "vielen dank", "thank you", "erfolgreich",
                                     "bestätigung", "candidature envoyée",
                                     "bewerbung erhalten", "application received",
                                     "successfully submitted")
                    landed_ok = landed_ok or any(w in body_low for w in confirm_words)
                    # Un POST de navigation (SuccessFactors, portails) n'est PAS
                    # une candidature : on distingue les deux.
                    looks_submit = ("applyjob" in low or "submit" in low
                                    or "send" in low.rsplit("/", 1)[-1]
                                    or "/apply" in low or "postuler" in low)
                    if rtype == "Document":
                        append_event({"kind": "form_post", "method": method,
                                      "url": url, "status": status, "ok": ok,
                                      "fields": pairs, "tab_url": page.url},
                                     tab=rec.get("tab"))
                        if looks_submit or landed_ok:
                            append_event({"kind": "submitted", "method": method,
                                          "url": url, "status": status, "ok": ok,
                                          "via": "form", "fields": pairs},
                                         tab=rec.get("tab"))
                    else:
                        payload = {"kind": "api_write", "method": method,
                                   "url": url, "status": status, "ok": ok}
                        raw = body
                        if raw.startswith("{"):
                            try:
                                obj = json.loads(raw)
                                if isinstance(obj.get("status"), str):
                                    payload["body_status"] = obj["status"]
                                payload["body_keys"] = list(obj.keys())[:20]
                            except Exception:  # noqa: BLE001
                                pass
                        key = (method, url.split("?")[0])
                        seen = _api_seen.get(key)
                        # Les ATS interrogent la même URL en boucle (picklists) :
                        # hors changement d'état, un seul événement suffit.
                        if not seen or seen[0] != status or time.time() - seen[1] > 20:
                            append_event(payload, tab=rec.get("tab"))
                            _api_seen[key] = (status, time.time())
                        if looks_submit and ok:
                            append_event({"kind": "submitted", "method": method,
                                          "url": url, "status": status, "ok": ok,
                                          "via": "xhr"}, tab=rec.get("tab"))

            cdp.on("Network.requestWillBeSent", on_req)
            cdp.on("Network.responseReceived", on_resp)
            cdp.on("Network.loadingFinished", on_done)

            def on_frame(ev):
                frame = ev.get("frame", {})
                if frame.get("parentId") is None:
                    append_event({"kind": "navigated", "url": frame.get("url"),
                                  "title": safe_title(page)}, tab=info.get("tab"))
                    info["ctx"] = {}
                    info["main_ctx"] = None
                    inject(cdp, info)
                    # Le document vient de changer : on programme un instantané
                    # structuré et une capture une fois la page stabilisée.
                    pending_snaps.append((time.time() + 2.0, info, "navigation"))
                    if SHOTS_MODE != "off":
                        shot_requests.append((time.time() + 1.2, info))
                else:
                    append_event({"kind": "frame_navigated", "url": frame.get("url")},
                                 tab=info.get("tab"), frame=frame.get("id"))
                    inject_frame(cdp, info, frame.get("id"))

            def on_nav_within(ev):
                """Navigation SPA (history.pushState) : `?jobid=…`, filtres, onglets.

                Ces changements d'URL ne déclenchent AUCUN `frameNavigated` : sans
                ce hook, la vue scindée des offres passait inaperçue.
                """
                append_event({"kind": "navigated_within", "url": ev.get("url")},
                             tab=info.get("tab"))
                pending_snaps.append((time.time() + 1.5, info, "nav-within"))
                if SHOTS_MODE != "off":
                    shot_requests.append((time.time() + 1.2, info))

            cdp.on("Page.frameNavigated", on_frame)
            cdp.on("Page.navigatedWithinDocument", on_nav_within)
            cdp.on("Page.frameAttached",
                   lambda ev: inject_frame(cdp, info, ev.get("frameId")))
            inject(cdp, info)
            return info

        def sync_pages() -> None:
            """Suit les onglets **et élague les pages fermées**.

            Sans cet élagage, un onglet fermé restait dans ``pages`` et toute
            commande qui le touchait échouait en ``TargetClosedError``.
            """
            try:
                current = list(context.pages)
            except Exception:  # noqa: BLE001
                return
            live = {id(p) for p in current}
            for key in list(pages):
                entry = pages[key]
                closed = entry["page"].is_closed() if entry.get("page") else True
                if key not in live or closed:
                    pages.pop(key, None)
                    log(f"onglet fermé, retiré du suivi ({len(pages)} restant(s))")
            for page in current:
                key = id(page)
                if key in pages:
                    continue
                try:
                    url = page.url
                except Exception:  # noqa: BLE001
                    continue
                info = attach(page)
                if info.get("cdp"):
                    set_tab(info, url)
                pages[key] = info
                log(f"nouvel onglet suivi [{info.get('tab')}]: {url[:90]}")
                # Onglet ouvert par un clic (ATS externe, formulaire jobup) : sa
                # navigation initiale a eu lieu AVANT l'attache, donc aucune
                # `frameNavigated` ne viendra. Sans cet instantané, le formulaire
                # n'existait nulle part dans la trace.
                if info.get("cdp"):
                    pending_snaps.append((time.time() + 2.0, info, "tab-open"))

        def drain(info) -> list[dict]:
            """Vide la file d'événements **et** récupère une éventuelle consigne.

            La consigne est écrite par le panneau (monde principal) dans
            ``<html data-navrec-note="…">`` : les deux mondes partagent le DOM,
            pas le JS, donc c'est le seul canal simple entre le panneau et
            l'enregistreur isolé.
            """
            cdp = info.get("cdp")
            if not cdp:
                return []
            items: list[dict] = []
            expression = (
                "(() => {"
                " const q = window.__navrecQ ? window.__navrecQ.splice(0) : [];"
                " const d = document.documentElement;"
                " const raw = d ? d.getAttribute('data-navrec-note') : null;"
                " if (raw) { d.removeAttribute('data-navrec-note');"
                "   try { const o = JSON.parse(raw); o.ts = o.ts || Date.now();"
                "         o.url = location.href; q.push(o); } catch (e) {} }"
                " return JSON.stringify(q); })()"
            )
            for frame_id in list(info.get("ctx", {})):
                ctx_id = info["ctx"][frame_id]
                try:
                    res = cdp.send(
                        "Runtime.evaluate",
                        {
                            "contextId": ctx_id,
                            "expression": expression,
                            "returnByValue": True,
                        },
                    )
                    raw = res.get("result", {}).get("value") or "[]"
                    for item in json.loads(raw):
                        if "t" not in item and isinstance(item.get("ts"), int):
                            item["t"] = round(item["ts"] / 1000, 3)
                        if item.get("kind") == "click":
                            _LAST_CLICK["target"] = item.get("target")
                            _LAST_CLICK["url"] = item.get("url")
                        append_event(item, tab=info.get("tab"), frame=frame_id)
                        items.append(item)
                except Exception:  # noqa: BLE001
                    info["ctx"].pop(frame_id, None)
                    if info.get("main_ctx") == ctx_id:
                        info["main_ctx"] = None
            return items

        def strip_overlays(info) -> None:
            """Retire le badge de confirmation avant une capture.

            Le **panneau** d'annotation n'est jamais retiré ici : il peut être en
            cours de saisie quand une capture d'étape se déclenche, et le fermer
            ferait perdre la consigne. Les captures sont simplement reportées
            tant qu'il est ouvert (voir ``panel_open``).
            """
            cdp = info.get("cdp")
            ctx = info.get("main_ctx") or next(iter(info.get("ctx", {}).values()), None)
            if not cdp or not ctx:
                return
            try:
                cdp.send("Runtime.evaluate", {
                    "contextId": ctx,
                    "expression": (
                        "document.querySelectorAll('[data-navrec-toast]')"
                        ".forEach(n => n.remove())"
                    ),
                    "returnByValue": True,
                })
            except Exception:  # noqa: BLE001
                pass

        def panel_open(info) -> bool:
            cdp = info.get("cdp")
            ctx = info.get("main_ctx") or next(iter(info.get("ctx", {}).values()), None)
            if not cdp or not ctx:
                return False
            try:
                res = cdp.send("Runtime.evaluate", {
                    "contextId": ctx,
                    "expression": "!!document.querySelector('[data-navrec-panel]')",
                    "returnByValue": True,
                })
                return bool(res.get("result", {}).get("value"))
            except Exception:  # noqa: BLE001
                return False

        def shot(info, name: str, full: bool) -> str | None:
            page = info["page"]
            path = session_dir() / "shots" / f"{name}.png"
            strip_overlays(info)
            try:
                page.screenshot(path=str(path), full_page=full)
                return str(path)
            except Exception as exc:  # noqa: BLE001
                log(f"capture échouée: {exc}")
                return None

        def state_of(info) -> dict:
            cdp = info.get("cdp")
            ctx = info.get("main_ctx") or next(iter(info.get("ctx", {}).values()), None)
            if not cdp or not ctx:
                return {"url": info["page"].url if info.get("page") else None}
            try:
                res = cdp.send(
                    "Runtime.evaluate",
                    {"contextId": ctx, "expression": STATE_JS, "returnByValue": True},
                )
                return json.loads(res["result"]["value"])
            except Exception:  # noqa: BLE001
                return {"url": info["page"].url if info.get("page") else None}

        def snapshot(info, reason: str = "page") -> dict | None:
            """Instantané **structuré** de la page → ``pages.jsonl``.

            C'est la couche « quoi » : champs étiquetés, `data-cy`, liens. Elle
            évite d'avoir à surligner la page pour dire ce qu'il faut lire.
            """
            cdp = info.get("cdp")
            ctx = info.get("main_ctx")
            if not cdp or not ctx:
                return None
            try:
                res = cdp.send("Runtime.evaluate", {
                    "contextId": ctx, "expression": SNAPSHOT_JS,
                    "returnByValue": True,
                })
                raw = res.get("result", {}).get("value")
                if not raw:
                    return None
                snap = json.loads(raw)
            except Exception as exc:  # noqa: BLE001
                log(f"instantané échoué: {type(exc).__name__}: {exc}")
                return None
            snap["reason"] = reason
            snap["tab"] = info.get("tab")
            snap["t"] = round(time.time(), 3)
            # Signature de contenu : un clic qui révèle du texte (« Afficher
            # plus », accordéon, onglet) doit produire un nouvel instantané,
            # même si l'URL ne change pas.
            lists = snap.get("lists") or []
            bulk = sum(len(x) for lst in lists for x in lst) + (snap.get("text_len") or 0)
            key = (snap.get("tab"), snap.get("url"), snap.get("h1"),
                   len(snap.get("fields") or []), len(snap.get("anchors") or []),
                   len(lists), bulk)
            if key == _last_snap["key"] and time.time() - _last_snap["t"] < 4:
                return None
            _last_snap["key"] = key
            _last_snap["t"] = time.time()
            with (session_dir() / "pages.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(snap, ensure_ascii=False) + "\n")
            return snap

        def handle(cmd: dict) -> tuple[bool, object]:
            op = cmd.get("op")
            target = None
            want = cmd.get("page")
            tab = cmd.get("tab")
            if tab is not None:
                ordered = list(pages.values())
                # `tab` accepte l'étiquette (t2) comme l'index historique (1).
                if isinstance(tab, str) and tab.startswith("t"):
                    target = next((i for i in ordered if i.get("tab") == tab), None)
                else:
                    try:
                        idx = int(tab)
                    except (TypeError, ValueError):
                        idx = -1
                    if 0 <= idx < len(ordered):
                        target = ordered[idx]
                if target is None:
                    return False, {"error": f"tab {tab} inexistant",
                                   "tabs": [i.get("tab") for i in ordered],
                                   "count": len(ordered)}
            for info in ([] if target is not None else pages.values()):
                page = info.get("page")
                if page is None or page.is_closed():
                    continue
                if want:
                    if want in (page.url or ""):
                        target = info
                        break
                elif target is None:
                    target = info
            if target is None:
                return False, {"error": f"aucun onglet ne correspond à {want!r}",
                               "pages": [p.url for p in context.pages]}
            if op == "cookies":
                cdp = target["cdp"]
                urls = cmd.get("urls") or ["https://www.hays.ch/"]
                res = cdp.send("Network.getCookies", {"urls": urls})
                return True, [
                    {k: c.get(k) for k in ("name", "value", "domain", "path",
                                           "expires", "httpOnly", "secure",
                                           "sameSite")}
                    for c in res.get("cookies", [])
                ]
            if op == "tabs":
                return True, [
                    {"tab": info.get("tab"), "index": i, "url": info["page"].url,
                     "title": safe_title(info["page"])}
                    for i, info in enumerate(pages.values())
                    if info.get("page") and not info["page"].is_closed()
                ]
            if op == "open":
                # `context.new_page()` échoue sur un Chrome attaché en CDP
                # (TargetClosedError) : on passe par le domaine Target.
                tab_id = None
                final_url = None
                bs = None
                try:
                    bs = browser.new_browser_cdp_session()
                    created = bs.send("Target.createTarget", {"url": cmd["url"]})
                    tab_id = created.get("targetId")
                    deadline = time.time() + 25
                    while time.time() < deadline:
                        # Chaque appel CDP fait tourner la boucle de Playwright :
                        # sans lui, `context.pages` ne voit pas le nouvel onglet.
                        infos = bs.send("Target.getTargets").get("targetInfos", [])
                        cur = next((t for t in infos if t.get("targetId") == tab_id), None)
                        if cur:
                            final_url = cur.get("url")
                            if final_url and final_url not in ("about:blank", ""):
                                break
                        time.sleep(0.2)
                except Exception as exc:  # noqa: BLE001
                    log(f"Target.createTarget indisponible: {exc}")

                # Playwright découvre la cible un peu après le protocole : on
                # laisse quelques instants, en pompant la connexion.
                found = None
                settle = time.time() + 5
                while time.time() < settle and found is None:
                    try:
                        if bs is not None:
                            bs.send("Target.getTargets")
                    except Exception:  # noqa: BLE001
                        pass
                    sync_pages()
                    for info in pages.values():
                        try:
                            if ((tab_id and info.get("target_id") == tab_id) or
                                    (final_url and info["page"].url == final_url)):
                                found = info
                                break
                        except Exception:  # noqa: BLE001
                            continue
                    if found is None:
                        time.sleep(0.15)
                if found is not None:
                    snapshot(found, "open")
                    if SHOTS_MODE != "off":
                        shot_requests.append((time.time() + 0.8, found))
                    return True, {"opened": found["page"].url,
                                  "tab": found.get("tab"),
                                  "state": state_of(found)}
                return True if final_url else False, {
                    "opened": final_url or cmd["url"], "target_id": tab_id,
                    "tracked": len(pages)}

            if op == "stop":
                request_stop("commande stop")
                return True, {"stopped": True}
            if op == "quit":
                # Fermeture **de cette instance** via CDP : Chrome ignore
                # SIGTERM, et `quit` AppleScript fermerait aussi les fenêtres
                # personnelles de l'utilisateur.
                request_stop("fermeture Chrome")
                want_quit["flag"] = True
                return True, {"quitting": True}
            if op == "status":
                ev = session_dir() / "events.jsonl"
                n = 0
                if ev.exists():
                    n = sum(1 for _ in ev.open(encoding="utf-8"))
                return True, {"pages": [p.url for p in context.pages],
                              "tabs": [i.get("tab") for i in pages.values()],
                              "tracked": len(pages), "net": len(net), "events": n,
                              "shots": SHOTS_MODE, "seq": _SEQ["n"]}
            if op == "state":
                return True, state_of(target)
            if op == "snapshot":
                return True, snapshot(target, "cmd") or {"error": "pas de snapshot"}
            if op == "snap":
                name = cmd.get("name") or f"snap-{int(time.time())}"
                a = shot(target, f"{name}-viewport", False)
                b = shot(target, f"{name}-full", True)
                return True, {"viewport": a, "full": b,
                              "snapshot": bool(snapshot(target, name)),
                              "state": state_of(target)}
            if op == "eval":
                cdp = target["cdp"]
                ctx = target.get("main_ctx") or next(
                    iter(target.get("ctx", {}).values()), None)
                res = cdp.send("Runtime.evaluate",
                               {"contextId": ctx, "expression": cmd["expr"],
                                "returnByValue": True, "awaitPromise": True})
                return True, res.get("result", {})
            if op == "click_at":
                cdp = target["cdp"]
                x, y = int(cmd["x"]), int(cmd["y"])
                for kind in ("mousePressed", "mouseReleased"):
                    cdp.send("Input.dispatchMouseEvent",
                             {"type": kind, "x": x, "y": y, "button": "left",
                              "clickCount": 1})
                    target["page"].wait_for_timeout(60)
                target["page"].wait_for_timeout(300)
                return True, {"clicked": [x, y], "state": state_of(target)}
            if op == "nav":
                target["page"].goto(cmd["url"], wait_until="domcontentloaded", timeout=45000)
                target["page"].wait_for_timeout(1200)
                target["ctx"] = {}
                target["main_ctx"] = None
                inject(target["cdp"], target)
                snapshot(target, "nav")
                return True, state_of(target)
            if op == "dom":
                cdp = target["cdp"]
                frame_id = pick_frame_id(cdp)
                res = cdp.send("DOM.getDocument", {"depth": 0})
                html = target["page"].content()
                name = cmd.get("name") or f"dom-{int(time.time())}"
                path = session_dir() / "dom" / f"{name}.html"
                path.write_text(html, encoding="utf-8")
                return True, {"path": str(path), "bytes": len(html),
                              "root": res["root"]["nodeId"]}
            if op == "har":
                path = session_dir() / "session.har"
                entries = []
                for rec in net:
                    entries.append({
                        "startedDateTime": time.strftime(
                            "%Y-%m-%dT%H:%M:%S.000Z", time.gmtime(rec["at"])),
                        "request": {"method": rec["req"]["method"],
                                    "url": rec["req"]["url"],
                                    "headers": [{"name": k, "value": v}
                                                for k, v in (rec["req"]["headers"] or {}).items()]},
                        "response": {"status": rec.get("status") or 0,
                                     "headers": [{"name": k, "value": v}
                                                 for k, v in (rec.get("resp_headers") or {}).items()],
                                     "content": {"mimeType": rec.get("mime") or "",
                                                 "text": rec.get("body", "")}},
                    })
                path.write_text(json.dumps(
                    {"log": {"version": "1.2", "entries": entries}}, indent=1),
                    encoding="utf-8")
                return True, {"path": str(path), "entries": len(entries)}
            return False, {"error": f"op inconnue: {op}"}

        sync_pages()
        last_state = 0.0
        last_beat = 0.0
        want_shot: tuple | None = None
        step_no = 0
        note_no = 0
        last_shot_key = {"sig": None, "t": 0.0}
        log(f"captures automatiques: {SHOTS_MODE}")

        def record_note(info, item: dict) -> None:
            """Consigne (ou capture manuelle) : capture PLEINE PAGE + trace.

            C'est le seul point où l'annotation est indispensable : elle porte
            l'**intention**, que rien dans le DOM ne peut révéler.
            """
            nonlocal note_no
            note_no += 1
            kind = item.get("kind")
            name = f"note-{note_no:03d}" if kind == "note" else f"manual-{note_no:03d}"
            full = shot(info, f"{name}-full", True)
            view = shot(info, f"{name}-viewport", False)
            entry = dict(item)
            entry["note_no"] = note_no
            entry["shot_full"] = full
            entry["shot_viewport"] = view
            entry["tab"] = info["page"].url if info.get("page") else None
            entry["tab_id"] = info.get("tab")
            with (session_dir() / "notes.jsonl").open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
            # Une consigne fige aussi l'état de la page au moment où tu parles :
            # c'est souvent là que se trouve l'information à extraire.
            snapshot(info, f"note-{note_no:03d}")
            log(f"consigne #{note_no} ({kind}) -> {full}")

        while not stop["flag"]:
            try:
                sync_pages()
                for info in list(pages.values()):
                    page = info.get("page")
                    if page is None or page.is_closed():
                        continue
                    try:
                        items = drain(info)
                    except Exception:  # noqa: BLE001
                        continue
                    kinds = [it.get("kind") for it in items]
                    for it in items:
                        if it.get("kind") in ("note", "shot-request"):
                            record_note(info, it)
                        elif it.get("kind") == "click":
                            # Un clic peut révéler du contenu sans changer l'URL
                            # (« Afficher plus », accordéon). L'instantané est
                            # dédoublonné : il ne coûte rien si rien ne change.
                            pending_snaps.append((time.time() + 1.5, info, "after-click"))
                    if any(k in SHOT_KINDS for k in kinds):
                        # La capture doit viser L'ONGLET QUI A ÉMIS l'événement,
                        # pas le premier onglet suivi.
                        want_shot = (time.time() + 0.7, info)

                # Consignes reçues par le canal direct (sans attendre un sondage).
                while notes_inbox:
                    info_n, item_n = notes_inbox.pop(0)
                    page_n = info_n.get("page")
                    if page_n is not None and not page_n.is_closed():
                        record_note(info_n, item_n)
                now = time.time()

                # Demandes de capture issues du CDP (navigation, SPA).
                if shot_requests:
                    want_shot = shot_requests[-1]
                    shot_requests.clear()

                # Instantanés structurés programmés (navigation, ouverture…).
                for idx in range(len(pending_snaps) - 1, -1, -1):
                    when, info, reason = pending_snaps[idx]
                    if now < when:
                        continue
                    del pending_snaps[idx]
                    page = info.get("page")
                    if page is not None and not page.is_closed():
                        try:
                            snapshot(info, reason)
                        except Exception:  # noqa: BLE001
                            pass

                if now - last_state > 1.5:
                    last_state = now
                    for info in list(pages.values()):
                        try:
                            (session_dir() / "state.json").write_text(
                                json.dumps(state_of(info), ensure_ascii=False),
                                encoding="utf-8")
                        except Exception:  # noqa: BLE001
                            pass
                if want_shot is not None and now >= want_shot[0]:
                    _, info0 = want_shot
                    want_shot = None
                    page0 = info0.get("page")
                    if page0 is not None and not page0.is_closed():
                        if panel_open(info0):
                            # Le panneau est ouvert : on REPORTE la capture au
                            # lieu de la perdre (elle montrera l'état après la
                            # consigne, panneau refermé).
                            want_shot = (now + 0.4, info0)
                        else:
                            # Anti-doublon : deux captures du même onglet sur la
                            # même URL à moins d'une seconde d'intervalle sont
                            # interchangeables (c'était 90 Mo pour 48 min).
                            sig = (info0.get("tab"), page0.url)
                            if sig == last_shot_key["sig"] and now - last_shot_key["t"] < 1.2:
                                pass
                            else:
                                last_shot_key["sig"] = sig
                                last_shot_key["t"] = now
                                step_no += 1
                                name = f"step-{step_no:03d}"
                                full = shot(info0, f"{name}-full", True)
                                view = shot(info0, f"{name}-viewport", False)
                                with (session_dir() / "steps.jsonl").open(
                                    "a", encoding="utf-8"
                                ) as fh:
                                    fh.write(json.dumps(
                                        {"step": step_no, "shot": full,
                                         "shot_viewport": view, "tab_id": info0.get("tab"),
                                         "tab": page0.url,
                                         "state": state_of(info0)},
                                        ensure_ascii=False) + "\n")
                cmd = open_cmd()
                if cmd:
                    cid = cmd.get("id") or str(int(time.time() * 1000))
                    try:
                        ok, data = handle(cmd)
                        answer(cid, {"ok": ok, "data": data})
                    except Exception as exc:  # noqa: BLE001
                        answer(cid, {"ok": False, "error": f"{type(exc).__name__}: {exc}",
                                     "tb": traceback.format_exc()[-1200:]})
                    if want_quit["flag"]:
                        want_quit["flag"] = False
                        log("fermeture de Chrome demandée")
                        try:
                            browser.close()
                        except Exception as exc:  # noqa: BLE001
                            log(f"fermeture Chrome: {type(exc).__name__}: {exc}")
                live = next((i for i in pages.values()
                             if i.get("page") and not i["page"].is_closed()), None)
                if now - last_beat > 1.0:
                    last_beat = now
                    write_daemon(tabs=[i.get("tab") for i in pages.values()],
                                 tracked=len(pages), events=_SEQ["n"],
                                 urls=[safe_title(i.get("page")) for i in pages.values()])
                if live is not None:
                    try:
                        live["page"].wait_for_timeout(250)
                    except Exception:  # noqa: BLE001
                        time.sleep(0.25)
                else:
                    time.sleep(0.25)
            except KeyboardInterrupt:
                request_stop("KeyboardInterrupt")
                break
            except Exception:  # noqa: BLE001
                log("boucle: " + traceback.format_exc()[-600:])
                time.sleep(0.5)

        # --- Arrêt : on vide tout ce qui est en vol avant de rendre la main. ---
        def flush_all() -> None:
            for info in list(pages.values()):
                page = info.get("page")
                if page is None or page.is_closed():
                    continue
                try:
                    drain(info)
                except Exception:  # noqa: BLE001
                    pass
                try:
                    snapshot(info, "shutdown")
                except Exception:  # noqa: BLE001
                    pass
            while notes_inbox:
                info_n, item_n = notes_inbox.pop(0)
                page_n = info_n.get("page")
                if page_n is not None and not page_n.is_closed():
                    try:
                        record_note(info_n, item_n)
                    except Exception:  # noqa: BLE001
                        pass
            try:
                write_daemon(state="stopped", reason=stop.get("reason"))
            except Exception:  # noqa: BLE001
                pass

        flush_all()
        log(f"démon arrêté ({stop.get('reason') or 'fin de boucle'}) — "
            f"{_SEQ['n']} événements")
    return 0


def supervise() -> int:
    """Relance `serve` après un arrêt **non demandé**.

    Un démon tué par un signal, une connexion CDP perdue ou une exception
    inattendue ne doit pas coûter une session de candidatures : ici on le sait,
    on le dit (journal + notification macOS) et on se rattache.
    """
    ensure_dirs()
    sentinel = session_dir() / ".stop"
    failures = 0
    while True:
        if sentinel.exists():
            sentinel.unlink(missing_ok=True)
            log("superviseur: arrêt demandé, fin")
            return 0
        started = time.time()
        try:
            serve()
        except BaseException as exc:  # noqa: BLE001 — on veut TOUT rattraper
            failures += 1
            detail = f"{type(exc).__name__}: {exc}"
            log(f"superviseur: interrompu — {detail}")
            if failures <= 3:
                notify("navrec — enregistreur interrompu",
                       f"{type(exc).__name__}. Relance automatique en cours.")
            delay = min(2 ** failures, 15)
            write_daemon(state="restarting", reason=detail, retry_in=delay)
            log(f"superviseur: nouvelle tentative dans {delay}s")
            time.sleep(delay)
            continue
        # `serve` ne rend la main que sur arrêt demandé (cmd ou signal).
        sentinel.unlink(missing_ok=True)
        log("superviseur: fin propre")
        return 0


def health() -> int:
    path = daemon_file()
    out: dict = {"alive": False, "session": BASE.name}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        out.update(data)
        age = round(time.time() - float(data.get("updated") or 0), 1)
        out["age"] = age
        pid = int(data.get("pid") or 0)
        pid_ok = False
        if pid:
            try:
                os.kill(pid, 0)
                pid_ok = True
            except OSError:
                pid_ok = False
        out["pid_alive"] = pid_ok
        out["alive"] = bool(pid_ok and age < 6 and data.get("state") == "running")
    except Exception:  # noqa: BLE001
        out["age"] = None
        out["pid_alive"] = False
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0 if out.get("alive") else 1


# --------------------------------------------------------------------------- #
# Client
# --------------------------------------------------------------------------- #
def cmd(payload: dict, timeout: float = 60.0) -> dict:
    ensure_dirs()
    cid = f"{int(time.time() * 1000)}-{os.getpid()}"
    payload["id"] = cid
    (session_dir() / "cmd" / f"{cid}.json").write_text(
        json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    out = session_dir() / "out" / f"{cid}.json"
    deadline = time.time() + timeout
    while time.time() < deadline:
        if out.exists():
            return json.loads(out.read_text(encoding="utf-8"))
        time.sleep(0.2)
    return {"ok": False, "error": "timeout démon"}


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: navrec.py supervise | serve | health | cmd '<json>'",
              file=sys.stderr)
        return 2
    if argv[1] == "supervise":
        return supervise()
    if argv[1] == "serve":
        return serve()
    if argv[1] == "health":
        return health()
    if argv[1] == "cmd":
        payload = json.loads(argv[2]) if len(argv) > 2 else {"op": "status"}
        print(json.dumps(cmd(payload), ensure_ascii=False, indent=1))
        return 0
    print(f"inconnu: {argv[1]}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
