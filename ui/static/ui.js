// Gulyabani web UI: optional helpers. The pages work without this file.
// It only adds a name filter to the scans table and an open/close-all button for evidence blocks.
// Rules: text goes in with textContent only; no HTML strings are built; no network requests are made.
"use strict";

(function () {
  function addFilter(table) {
    var wrap = document.createElement("div");
    wrap.className = "filter";
    var label = document.createElement("label");
    label.htmlFor = "scan-filter";
    label.textContent = "Filter by name";
    var input = document.createElement("input");
    input.type = "search";
    input.id = "scan-filter";
    input.autocomplete = "off";
    wrap.appendChild(label);
    wrap.appendChild(input);
    table.parentNode.insertBefore(wrap, table);
    var rows = table.tBodies[0].rows;
    input.addEventListener("input", function () {
      var wanted = input.value.toLowerCase();
      for (var i = 0; i < rows.length; i++) {
        var name = rows[i].cells[1].textContent.toLowerCase();
        rows[i].hidden = wanted !== "" && name.indexOf(wanted) === -1;
      }
    });
    document.addEventListener("keydown", function (event) {
      if (event.key === "/" && document.activeElement !== input) {
        event.preventDefault();
        input.focus();
      }
    });
  }

  function addToggle(blocks) {
    var heading = blocks[0].closest("section").querySelector("h2");
    var button = document.createElement("button");
    button.type = "button";
    button.className = "toggle-all";
    button.textContent = "Close all evidence";
    button.addEventListener("click", function () {
      var open = button.textContent === "Open all evidence";
      for (var i = 0; i < blocks.length; i++) {
        blocks[i].open = open;
      }
      button.textContent = open ? "Close all evidence" : "Open all evidence";
    });
    heading.parentNode.insertBefore(button, heading.nextSibling);
  }

  document.addEventListener("DOMContentLoaded", function () {
    var table = document.getElementById("scans");
    if (table && table.tBodies.length) {
      addFilter(table);
    }
    var blocks = document.querySelectorAll(".finding details");
    if (blocks.length) {
      addToggle(blocks);
    }
  });
})();
