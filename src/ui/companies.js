// The company guide page: plays the company version of the guided video.
(function () {
  "use strict";
  const b = document.getElementById("watchCompany");
  if (b) b.addEventListener("click", () => { if (window.LucentTour) window.LucentTour.open({ company: true }); });
  if (location.hash === "#video" && window.LucentTour) window.LucentTour.open({ company: true });
})();
