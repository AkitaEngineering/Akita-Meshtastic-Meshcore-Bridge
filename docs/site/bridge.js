const screenshotDialog = document.querySelector(".screenshot-dialog");

if (typeof screenshotDialog.showModal === "function") {
  const fullScreenshot = screenshotDialog.querySelector("img");
  const originalLink = screenshotDialog.querySelector(".dialog-original");

  for (const link of document.querySelectorAll(".screenshot-link")) {
    link.setAttribute("aria-haspopup", "dialog");
    link.addEventListener("click", (event) => {
      if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) {
        return;
      }

      fullScreenshot.src = link.href;
      fullScreenshot.alt = link.querySelector("img").alt;
      originalLink.href = link.href;
      screenshotDialog.showModal();
      event.preventDefault();
    });
  }

  screenshotDialog.addEventListener("click", (event) => {
    if (event.target === screenshotDialog) {
      screenshotDialog.close();
    }
  });
}

const copyButton = document.querySelector(".copy-button");

if (navigator.clipboard?.writeText) {
  const commands = document.querySelector("#setup-commands code");
  const copyStatus = document.querySelector(".copy-status");

  copyButton.hidden = false;
  copyButton.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(commands.textContent);
      copyStatus.textContent = "Commands copied.";
    } catch {
      copyStatus.textContent = "Clipboard unavailable. Select the commands to copy them.";
    }
  });
}
