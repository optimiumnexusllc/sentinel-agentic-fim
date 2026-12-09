/* SENTINEL-AGENTIC-FIM — boot. © Optimium Nexus LLC. */
"use strict";
(async function () {
  try {
    SAF.state.brand = await fetch("/api/brand").then((r) => r.json());
  } catch (e) {
    SAF.state.brand = { name: "FIM", short: "FIM" };
  }
  const b = SAF.state.brand;
  document.title = b.name;
  const root = document.documentElement.style;
  if (b.primary) root.setProperty("--pri", b.primary);
  if (b.secondary) root.setProperty("--sec", b.secondary);
  if (b.danger) root.setProperty("--crit", b.danger);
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
