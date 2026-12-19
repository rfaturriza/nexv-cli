(function () {
  "use strict";

  function initReveal() {
    var root = document.documentElement;
    var reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    var items = document.querySelectorAll(".reveal-item");

    if (reduced || !("IntersectionObserver" in window) || items.length === 0) {
      items.forEach(function (el) {
        el.classList.add("is-visible");
      });
      return;
    }

    root.classList.add("js-reveal");

    var observer = new IntersectionObserver(
      function (entries) {
        entries.forEach(function (entry) {
          if (entry.isIntersecting) {
            entry.target.classList.add("is-visible");
            observer.unobserve(entry.target);
          }
        });
      },
      { threshold: 0.08, rootMargin: "0px 0px -24px 0px" }
    );

    items.forEach(function (el) {
      observer.observe(el);
    });
  }

  function initTabs() {
    var tablists = document.querySelectorAll('[role="tablist"]');

    tablists.forEach(function (tablist) {
      var tabs = Array.prototype.slice.call(tablist.querySelectorAll('[role="tab"]'));
      if (tabs.length === 0) return;

      function activate(targetTab, focusTab) {
        if (typeof window.__nexvStopReplay === "function") {
          window.__nexvStopReplay();
        }
        tabs.forEach(function (tab) {
          var selected = tab === targetTab;
          tab.setAttribute("aria-selected", selected ? "true" : "false");
          tab.setAttribute("tabindex", selected ? "0" : "-1");

          var panelId = tab.getAttribute("aria-controls");
          if (panelId) {
            var panel = document.getElementById(panelId);
            if (panel) {
              panel.hidden = !selected;
              if (selected) {
                panel.querySelectorAll(".term-line.is-step-hidden").forEach(function (line) {
                  line.classList.remove("is-step-hidden");
                });
              }
            }
          }
        });

        if (focusTab) {
          targetTab.focus();
        }
      }

      tabs.forEach(function (tab, index) {
        tab.addEventListener("click", function () {
          activate(tab, false);
        });

        tab.addEventListener("keydown", function (event) {
          var nextIndex = null;
          if (event.key === "ArrowRight") {
            nextIndex = (index + 1) % tabs.length;
          } else if (event.key === "ArrowLeft") {
            nextIndex = (index - 1 + tabs.length) % tabs.length;
          } else if (event.key === "Home") {
            nextIndex = 0;
          } else if (event.key === "End") {
            nextIndex = tabs.length - 1;
          }

          if (nextIndex !== null) {
            event.preventDefault();
            activate(tabs[nextIndex], true);
          }
        });
      });
    });
  }

  function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      return navigator.clipboard.writeText(text);
    }
    return new Promise(function (resolve, reject) {
      try {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        var ok = document.execCommand("copy");
        document.body.removeChild(area);
        if (ok) resolve();
        else reject(new Error("copy command failed"));
      } catch (err) {
        reject(err);
      }
    });
  }

  function initCopyButtons() {
    var statusEl = document.getElementById("copy-status");
    var buttons = document.querySelectorAll("[data-copy-target], [data-copy-text]");

    buttons.forEach(function (btn) {
      var labelEl = btn.querySelector("[data-copy-label]");
      var defaultLabel = labelEl ? labelEl.textContent : btn.textContent;
      var resetTimer = null;

      btn.addEventListener("click", function () {
        var text = btn.getAttribute("data-copy-text") || "";
        var targetId = btn.getAttribute("data-copy-target");
        if (!text && targetId) {
          var target = document.getElementById(targetId);
          text = target ? target.textContent.trim() : "";
        }
        if (!text) return;

        copyText(text)
          .then(function () {
            btn.classList.add("is-copied");
            if (labelEl) labelEl.textContent = "Copied";
            if (statusEl) {
              statusEl.textContent = "Copied command to clipboard.";
            }
            if (resetTimer) window.clearTimeout(resetTimer);
            resetTimer = window.setTimeout(function () {
              btn.classList.remove("is-copied");
              if (labelEl) labelEl.textContent = defaultLabel;
            }, 1800);
          })
          .catch(function () {
            if (statusEl) {
              statusEl.textContent = "Unable to copy automatically. Select the command and copy manually.";
            }
          });
      });
    });
  }

  function initMobileNav() {
    var toggle = document.getElementById("menu-toggle");
    var drawer = document.getElementById("mobile-nav");
    if (!toggle || !drawer) return;

    function setOpen(open) {
      toggle.setAttribute("aria-expanded", open ? "true" : "false");
      toggle.setAttribute("aria-label", open ? "Close navigation menu" : "Open navigation menu");
      drawer.hidden = !open;
    }

    toggle.addEventListener("click", function () {
      var isOpen = toggle.getAttribute("aria-expanded") === "true";
      setOpen(!isOpen);
    });

    drawer.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        setOpen(false);
      });
    });

    document.addEventListener("keydown", function (event) {
      if (event.key === "Escape" && toggle.getAttribute("aria-expanded") === "true") {
        setOpen(false);
        toggle.focus();
      }
    });

    window.addEventListener("resize", function () {
      if (window.innerWidth >= 1024 && toggle.getAttribute("aria-expanded") === "true") {
        setOpen(false);
      }
    });
  }

  function initTerminalReplay() {
    var replayBtn = document.getElementById("replay-demo-btn");
    var statusEl = document.getElementById("copy-status");
    if (!replayBtn) return;

    var timers = [];
    var labelEl = replayBtn.querySelector("[data-replay-label]");

    function clearTimers() {
      timers.forEach(function (id) {
        window.clearTimeout(id);
      });
      timers = [];
      replayBtn.classList.remove("is-playing");
      if (labelEl) labelEl.textContent = "Replay Demo";
    }

    window.__nexvStopReplay = clearTimers;

    replayBtn.addEventListener("click", function () {
      var activePanel = document.querySelector(".terminal-shell .terminal-body:not([hidden])");
      if (!activePanel) return;
      var lines = Array.prototype.slice.call(activePanel.querySelectorAll(".term-line"));
      clearTimers();

      var reduced =
        window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
      if (reduced || lines.length === 0) {
        lines.forEach(function (line) {
          line.classList.remove("is-step-hidden");
        });
        if (statusEl) statusEl.textContent = "Displayed terminal demo output.";
        return;
      }

      replayBtn.classList.add("is-playing");
      if (labelEl) labelEl.textContent = "Playing...";
      lines.forEach(function (line) {
        line.classList.add("is-step-hidden");
      });

      var delay = 40;
      lines.forEach(function (line, idx) {
        var timerId = window.setTimeout(function () {
          line.classList.remove("is-step-hidden");
          if (idx === lines.length - 1) {
            replayBtn.classList.remove("is-playing");
            if (labelEl) labelEl.textContent = "Replay Demo";
            if (statusEl) statusEl.textContent = "Finished terminal workflow replay.";
          }
        }, delay);
        timers.push(timerId);
        delay += 150;
      });
    });
  }

  function initBillingToggle() {
    var buttons = document.querySelectorAll(".billing-btn[data-billing]");
    if (buttons.length === 0) return;

    var nums = document.querySelectorAll(".tier-price-num");
    var units = document.querySelectorAll(".tier-price-unit");
    var statusEl = document.getElementById("copy-status");

    buttons.forEach(function (btn) {
      btn.addEventListener("click", function () {
        var mode = btn.getAttribute("data-billing") || "monthly";
        buttons.forEach(function (b) {
          b.setAttribute("aria-pressed", b === btn ? "true" : "false");
        });
        nums.forEach(function (el) {
          var next = el.getAttribute(mode === "annual" ? "data-annual" : "data-monthly");
          if (next !== null) el.textContent = next;
        });
        units.forEach(function (el) {
          var unit = el.getAttribute(mode === "annual" ? "data-annual-unit" : "data-monthly-unit");
          if (unit !== null) el.textContent = unit;
        });
        if (statusEl) {
          statusEl.textContent =
            mode === "annual" ? "Switched pricing view to annual billing." : "Switched pricing view to monthly billing.";
        }
      });
    });
  }

  function initCheckoutBanner() {
    var banner = document.getElementById("checkout-success-banner");
    var idEl = document.getElementById("checkout-id-value");
    if (!banner || !idEl) return;

    var params = new URLSearchParams(window.location.search);
    var rawId = params.get("checkout_id");
    if (!rawId) return;

    var checkoutId = rawId.trim();
    if (!checkoutId || checkoutId.length > 128) return;

    idEl.textContent = checkoutId;
    banner.hidden = false;
  }

  document.addEventListener("DOMContentLoaded", function () {
    initReveal();
    initTabs();
    initCopyButtons();
    initMobileNav();
    initTerminalReplay();
    initBillingToggle();
    initCheckoutBanner();
  });
})();
