document.addEventListener("DOMContentLoaded", () => {
  const inputs = Array.from(document.querySelectorAll(".otp-digit"));
  if (inputs.length === 6) {
    inputs[0].focus();
    inputs.forEach((input, idx) => {
      input.addEventListener("input", (e) => {
        const val = e.target.value.replace(/\D/g, "");
        e.target.value = val.slice(-1);
        if (val && idx < 5) {
          inputs[idx + 1].focus();
        }
      });

      input.addEventListener("keydown", (e) => {
        if (e.key === "Backspace" && !e.target.value && idx > 0) {
          inputs[idx - 1].focus();
        }
      });

      input.addEventListener("paste", (e) => {
        const pasted = (e.clipboardData || window.clipboardData)
          .getData("text")
          .replace(/\D/g, "")
          .slice(0, 6);
        if (pasted.length > 0) {
          e.preventDefault();
          pasted.split("").forEach((char, cIdx) => {
            if (inputs[cIdx]) inputs[cIdx].value = char;
          });
          const focusIndex = Math.min(pasted.length, 5);
          inputs[focusIndex].focus();
        }
      });
    });
  }

  // OTP resend countdown timer
  const countdownEl = document.getElementById("resendCountdown");
  const resendBtn = document.getElementById("resendOtpBtn");
  if (countdownEl && resendBtn) {
    let remaining = parseInt(countdownEl.getAttribute("data-seconds") || "0", 10);
    const updateTimer = () => {
      if (remaining <= 0) {
        countdownEl.textContent = "Ready";
        resendBtn.disabled = false;
        return;
      }
      countdownEl.textContent = `${remaining}s`;
      resendBtn.disabled = true;
      remaining -= 1;
      setTimeout(updateTimer, 1000);
    };
    updateTimer();
  }
});
