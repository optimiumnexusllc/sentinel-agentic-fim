/* SENTINEL-AGENTIC-FIM — boot. © Optimium Nexus LLC. */
"use strict";
SAF.previewMode = function () {
  SAF.preview = true;
  const link = document.querySelector('link[href="/brand/theme.css"]');
  if (link) link.remove();
  const style = document.createElement("style");
  document.head.appendChild(style);
  let lastView = "", lastShape = "";
  const shapeKeys = ["name", "short", "suffix", "asset_urls", "logo_svg", "nav_labels", "classification", "banner", "banner_level", "footer", "hide_version", "version"];
  window.addEventListener("message", async (e) => {
    if (e.origin !== location.origin || !e.data || e.data.type !== "saf-brand-preview") return;
    const { brand, css, view } = e.data;
    style.textContent = css || "";
    SAF.applyBrand(brand);
    if (view === "login") {
      lastView = "login";
      $("#root").innerHTML = SAF.loginHTML(brand, true);
      return;
    }
    const shape = JSON.stringify(shapeKeys.map((k) => brand[k]));
    if (lastView === "shell" && shape === lastShape) return;
    lastView = "shell";
    lastShape = shape;
    if (!SAF.state.me) {
      try {
        SAF.state.me = await SAF.api("GET", "/api/auth/me");
      } catch (err) {
        $("#root").innerHTML = `<div class="empty">Aperçu indisponible : ${esc(err.message)}</div>`;
        return;
      }
    }
    SAF.renderShell();
  });
  parent.postMessage({ type: "saf-brand-preview-ready" }, location.origin);
};

(async function () {
  // live preview of the white-label editor: the page is framed by the editor,
  // which sends the brand being edited (never saved from here)
  if (new URLSearchParams(location.search).has("wlpreview")) return SAF.previewMode();
  try {
    SAF.state.brand = await fetch("/api/brand").then((r) => r.json());
  } catch (e) {
    SAF.state.brand = { name: "FIM", short: "FIM" };
  }
  SAF.applyBrand(SAF.state.brand);
  if (SAF.state.brand.theme === "auto")
    matchMedia("(prefers-color-scheme: light)").addEventListener("change", () => SAF.applyBrand(SAF.state.brand));
  try {
    SAF.state.me = await SAF.api("GET", "/api/auth/me");
    if (SAF.state.me.must_change || SAF.state.me.mfa_setup_required) {
      SAF.renderLogin();
      SAF.afterLogin();
      return;
    }
    SAF.renderShell();
  } catch (e) {
    SAF.renderLogin();
  }
})();
