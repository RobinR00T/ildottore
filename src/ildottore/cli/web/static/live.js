// The live log of a scan in the Il Dottore web console (u12 A-138, ADR-0029).
// Served by the console itself (CSP script-src 'self'); it only reads the console's own log
// endpoint and writes text nodes, never HTML.
(function () {
  "use strict";
  var box = document.getElementById("live-log");
  if (!box) { return; }
  var source = box.getAttribute("data-src");
  var follow = document.getElementById("live-follow");
  var state = document.getElementById("live-state");
  var offset = 0;
  var wasRunning = box.getAttribute("data-running") === "1";
  var LIMIT = 2 * 1024 * 1024;

  function show(text) {
    if (!text) { return; }
    box.appendChild(document.createTextNode(text));
    if (box.textContent.length > LIMIT) {
      box.textContent = box.textContent.slice(-LIMIT);
    }
    if (!follow || follow.checked) { box.scrollTop = box.scrollHeight; }
  }

  function tick() {
    fetch(source + "?offset=" + offset, { credentials: "same-origin", cache: "no-store" })
      .then(function (response) {
        if (!response.ok) { throw new Error(String(response.status)); }
        return response.json();
      })
      .then(function (data) {
        if (data.reset) { box.textContent = ""; }
        show(data.text);
        offset = data.offset;
        if (state) { state.textContent = data.state; }
        if (data.running) {
          setTimeout(tick, 1000);
        } else if (wasRunning) {
          // Finished while watched: reload once for the findings and the reports.
          window.location.reload();
        }
      })
      .catch(function () { setTimeout(tick, 3000); });
  }

  box.textContent = "";
  tick();
})();
