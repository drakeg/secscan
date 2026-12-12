// Branding is bound to the authenticated tenant returned by the server.
// Never accept a tenant ID or HTML content from the browser.
(function () {
  const company = document.getElementById("brand-company");
  const tagline = document.getElementById("brand-tagline");
  const nav = document.getElementById("branding-nav");
  const form = document.getElementById("branding-form");
  if (!company || !tagline || !nav || !form) return;

  function apply(branding) {
    company.textContent = branding.company_name;
    tagline.textContent = branding.tagline;
    document.title = branding.company_name + " · Security workspace";
    document.documentElement.style.setProperty("--brand-accent", branding.accent_color);
    nav.classList.toggle("hidden", !branding.can_edit);
    document.getElementById("branding-company").value = branding.company_name;
    document.getElementById("branding-tagline").value = branding.tagline;
    document.getElementById("branding-accent").value = branding.accent_color;
  }

  async function load() {
    try {
      const response = await fetch("/api/v1/branding", {credentials: "same-origin", cache: "no-store"});
      if (response.ok) apply(await response.json());
    } catch (_) {
      // A failed request must not reveal a previous tenant's branding.
    }
  }

  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    try {
      const response = await fetch("/api/v1/branding", {
        method: "PUT",
        credentials: "same-origin",
        headers: {"Content-Type": "application/json"},
        body: JSON.stringify({
          company_name: document.getElementById("branding-company").value,
          tagline: document.getElementById("branding-tagline").value,
          accent_color: document.getElementById("branding-accent").value
        })
      });
      if (!response.ok) throw new Error("Unable to save branding (" + response.status + ")");
      apply(await response.json());
      if (typeof flash === "function") flash("Organization branding saved");
    } catch (error) {
      if (typeof flash === "function") flash(error.message, true);
    }
  });
  load();
})();
