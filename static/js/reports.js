/* Reports: reload the on-screen preview for the chosen period. */
(function () {
  "use strict";
  const select = document.getElementById("range-select");
  const link = document.getElementById("apply-preview");
  if (!select || !link) return;
  link.addEventListener("click", (e) => { e.preventDefault(); location.href = "/reports?range=" + encodeURIComponent(select.value); });
})();
