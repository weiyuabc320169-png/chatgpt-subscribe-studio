(function () {
  "use strict";

  var modeSwitch = document.querySelector(".switch");
  if (modeSwitch) {
    function syncMode() {
      modeSwitch.querySelectorAll("button").forEach(function (button) {
        button.setAttribute("aria-pressed", String(button.classList.contains("active")));
      });
    }
    syncMode();
    new MutationObserver(syncMode).observe(modeSwitch, { attributes: true, attributeFilter: ["class"], subtree: true });
  }

  var steps = document.getElementById("steps");
  var progress = document.getElementById("flowProgress");
  if (steps && progress) {
    function syncProgress() {
      var items = Array.from(steps.querySelectorAll("li"));
      var done = items.filter(function (item) { return item.classList.contains("done"); }).length;
      var running = items.findIndex(function (item) { return item.classList.contains("run"); });
      var hasFailure = items.some(function (item) { return item.classList.contains("fail"); });
      progress.max = items.length;
      progress.value = done;
      document.getElementById("flowCount").textContent = done + " / " + items.length;
      document.getElementById("flowStatus").textContent = hasFailure ? "请查看步骤详情" : running >= 0 ? "第 " + (running + 1) + " 步执行中" : done === items.length ? "步骤已完成" : done ? "等待下一步" : "等待开始";
    }
    syncProgress();
    new MutationObserver(syncProgress).observe(steps, { attributes: true, attributeFilter: ["class"], childList: true, subtree: true });
  }
}());
