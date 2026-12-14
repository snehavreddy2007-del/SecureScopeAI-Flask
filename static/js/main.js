document.addEventListener("DOMContentLoaded", () => {
  // Initialize Lucide icons
  if (window.lucide) {
    window.lucide.createIcons();
  }

  // Collapsible sidebar toggle
  const sidebar = document.getElementById("appSidebar");
  const toggleBtn = document.getElementById("sidebarToggle");
  if (sidebar && toggleBtn) {
    toggleBtn.addEventListener("click", () => {
      if (window.innerWidth < 992) {
        sidebar.classList.toggle("mobile-open");
      } else {
        sidebar.classList.toggle("collapsed");
      }
    });
  }

  // Password visibility toggles
  document.querySelectorAll("[data-toggle-password]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const targetId = btn.getAttribute("data-toggle-password");
      const input = document.getElementById(targetId);
      if (!input) return;
      const isPassword = input.getAttribute("type") === "password";
      input.setAttribute("type", isPassword ? "text" : "password");
    });
  });

  // Loading state on scan submission
  const scanForm = document.getElementById("scanSubmitForm");
  const scanBtn = document.getElementById("scanSubmitBtn");
  if (scanForm && scanBtn) {
    scanForm.addEventListener("submit", () => {
      scanBtn.disabled = true;
      scanBtn.innerHTML =
        '<span class="spinner-border spinner-border-sm me-2" role="status"></span>Scanning Target...';
    });
  }

  // Auto-dismiss flash toast alerts after 6 seconds
  setTimeout(() => {
    document.querySelectorAll(".alert-dismissible").forEach((el) => {
      el.classList.remove("show");
    });
  }, 6000);
});
