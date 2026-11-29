(() => {
  const root = document.documentElement;
  const themeBtn = document.getElementById("theme-toggle");
  const heroImg = document.getElementById("hero-screenshot");

  const currentTheme = () => {
    const saved = localStorage.getItem("ferroacs-site-theme");
    if (saved === "light" || saved === "dark") return saved;
    return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
  };

  const applyTheme = (theme) => {
    root.setAttribute("data-theme", theme);
    if (themeBtn) {
      themeBtn.textContent = theme === "dark" ? "☀" : "☾";
      themeBtn.title = theme === "dark" ? "Switch to light theme" : "Switch to dark theme";
    }
    if (heroImg) {
      heroImg.src = theme === "dark"
        ? "screenshots/dashboard-desktop-dark.png"
        : "screenshots/dashboard-desktop-light.png";
    }
  };

  applyTheme(currentTheme());

  if (themeBtn) {
    themeBtn.addEventListener("click", () => {
      const next = root.getAttribute("data-theme") === "dark" ? "light" : "dark";
      localStorage.setItem("ferroacs-site-theme", next);
      applyTheme(next);
    });
  }

  // Marks a toggle button as selected, both visually and for assistive technology.
  const setPressed = (btn, on) => {
    btn.classList.toggle("active", on);
    btn.setAttribute("aria-pressed", String(on));
  };

  // Gallery filter buttons
  const filterBtns = document.querySelectorAll("[data-filter]");
  const shotCards = document.querySelectorAll(".shot-card");
  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      const filter = btn.getAttribute("data-filter");
      filterBtns.forEach((b) => setPressed(b, b === btn));
      shotCards.forEach((card) => {
        const cat = card.getAttribute("data-category");
        card.classList.toggle("hidden", filter !== "all" && cat !== filter);
      });
    });
  });

  // Lightbox
  const lb = document.getElementById("lightbox");
  const lbImg = document.getElementById("lightbox-img");
  const lbTitle = document.getElementById("lightbox-title");
  const lbClose = document.getElementById("lightbox-close");
  shotCards.forEach((card) => {
    card.addEventListener("click", () => {
      const img = card.querySelector("img");
      const title = card.querySelector("strong")?.textContent || "";
      if (lb && lbImg && img) {
        lbImg.src = img.src;
        lbImg.alt = img.alt;
        if (lbTitle) lbTitle.textContent = title;
        lb.classList.add("open");
      }
    });
  });
  const closeLb = () => lb && lb.classList.remove("open");
  if (lbClose) lbClose.addEventListener("click", closeLb);
  if (lb) lb.addEventListener("click", (e) => { if (e.target === lb) closeLb(); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeLb(); });

  // Quickstart code tabs
  const codeTabs = document.querySelectorAll("[data-code-tab]");
  const codePanels = document.querySelectorAll("[data-code-panel]");
  codeTabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      const id = tab.getAttribute("data-code-tab");
      codeTabs.forEach((t) => setPressed(t, t === tab));
      codePanels.forEach((p) => p.classList.toggle("active", p.getAttribute("data-code-panel") === id));
    });
  });

  // Copy buttons
  document.querySelectorAll(".copy-btn").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const pre = btn.parentElement?.querySelector("pre");
      if (!pre) return;
      try {
        await navigator.clipboard.writeText(pre.textContent || "");
        const prev = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => { btn.textContent = prev; }, 1600);
      } catch {
        btn.textContent = "Select & copy";
      }
    });
  });
})();
