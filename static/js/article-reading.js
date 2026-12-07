(() => {
  const wrapTables = (root) => {
    root.querySelectorAll("table").forEach((table) => {
      if (table.parentElement.classList.contains("table-scroll")) return;
      const wrapper = document.createElement("div");
      wrapper.className = "table-scroll";
      table.before(wrapper);
      wrapper.append(table);
    });
  };

  wrapTables(document);
  document.addEventListener("report:loaded", () => wrapTables(document));

  const article = document.querySelector(".page-body");
  if (!article) return;
  const chapters = [...article.querySelectorAll("details")];
  if (!chapters.length) return;

  const controls = document.createElement("div");
  controls.className = "reading-controls";
  controls.setAttribute("role", "group");
  controls.setAttribute("aria-label", "Affichage des chapitres");

  [["Tout déplier", true], ["Tout replier", false]].forEach(([label, open]) => {
    const button = document.createElement("button");
    button.type = "button";
    button.textContent = label;
    button.addEventListener("click", () => {
      chapters.forEach((chapter) => { chapter.open = open; });
    });
    controls.append(button);
  });
  article.before(controls);

  const revealHash = () => {
    if (!location.hash) return false;
    let id;
    try { id = decodeURIComponent(location.hash.slice(1)); }
    catch { return false; }
    const target = document.getElementById(id);
    if (!target) return false;
    for (let node = target; node && node !== article.parentElement; node = node.parentElement) {
      if (node.tagName === "DETAILS") node.open = true;
    }
    requestAnimationFrame(() => target.scrollIntoView({ block: "start" }));
    return true;
  };

  if (!revealHash() && !chapters.some((chapter) => chapter.open)) {
    let firstChapter = chapters[0];
    while (firstChapter) {
      firstChapter.open = true;
      firstChapter = firstChapter.querySelector("details.writeup-subsection");
    }
  }
  window.addEventListener("hashchange", revealHash);
})();
