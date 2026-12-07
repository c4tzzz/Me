(function () {
  const params = new URLSearchParams(window.location.search);
  const slugFromQuery = params.get("slug");
  const normalizedPathSlug = window.location.pathname
    .split("/")
    .pop()
    .replace(/\.html$/i, "")
    .replace(/\.md$/i, "");
  const normalizedSlug = (slugFromQuery || normalizedPathSlug).trim();

  const headerEl = document.getElementById("report-title");
  const bodyEl = document.getElementById("report-body");

  if (!bodyEl) return;

  if (!normalizedSlug) {
    bodyEl.innerHTML = "<p>Slug missing for this report.</p>";
    bodyEl.setAttribute("aria-busy", "false");
    return;
  }

  const isAbsoluteOrRoot = (value) => /^(?:[a-z]+:)?\/\//i.test(value) || value.startsWith("/");

  const rewriteAssetPath = (base, value) => {
    if (!value || isAbsoluteOrRoot(value) || value.startsWith("#")) {
      return value;
    }

    const clean = value.replace(/^\.\//, "").replace(/^\.\.\//, "");
    return `/research/${base}/${clean}`;
  };

  const parseFrontMatter = (raw) => {
    const match = raw.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n?/);
    if (!match) return { metadata: {}, content: raw };

    const block = match[1];
    const content = raw.slice(match[0].length);
    const metadata = {};

    block.split("\n").forEach((line) => {
      const index = line.indexOf(":");
      if (index < 0) return;

      const key = line.slice(0, index).trim().toLowerCase();
      const value = line
        .slice(index + 1)
        .trim()
        .replace(/^"|"$/g, "")
        .replace(/^'|'$/g, "");

      if (key) metadata[key] = value;
    });

    return { metadata, content };
  };

  const fallbackMarkdown = (text) => {
    return text
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>")
      .replace(/`([^`]+)`/g, "<code>$1</code>")
      .replace(/\n{2,}/g, "</p><p>")
      .replace(/\n/g, "<br/>");
  };

  const renderMeta = (meta, fallbackId) => {
    const slugId = fallbackId.replace(/_/g, "-").toUpperCase();
    const id = meta.id || slugId;
    if (headerEl) headerEl.textContent = id;
    document.title = `${id} | research | c4tz`;
    const originalReport = ["CVE-2026-42456", "CVE-2026-7663"].includes(id);
    document.body.classList.toggle("research-detail-page", !originalReport);
  };

  const loadMarkdown = async (postSlug) => {
    const encodedSlug = encodeURIComponent(postSlug);
    const pageDir = new URL(".", window.location.href).pathname;
    const candidates = [
      `/research/${encodedSlug}.md`,
      `${pageDir.replace(/([^/])$/, "$1/")}${encodedSlug}.md`,
    ];

    const uniqueCandidates = [...new Set(candidates)];

    for (const candidate of uniqueCandidates) {
      const response = await fetch(candidate, { cache: "no-cache" });
      if (response.ok) {
        return response.text();
      }
    }

    throw new Error("Report not found");
  };

  const applyRelativeAssetRewrite = (container, postSlug) => {
    const images = container.querySelectorAll("img");
    images.forEach((image) => {
      image.setAttribute("src", rewriteAssetPath(postSlug, image.getAttribute("src") || ""));
    });

    container.querySelectorAll("a[href]").forEach((link) => {
      const href = link.getAttribute("href");
      const rewritten = rewriteAssetPath(postSlug, href || "");
      link.setAttribute("href", rewritten);
    });
  };

  const renderMarkdown = (markdown, postSlug) => {
    const parsed = parseFrontMatter(markdown);
    const meta = parsed.metadata;
    const fallbackId = postSlug.replace(/_/g, "-").toUpperCase();

    const raw = parsed.content || "";
    if (window.marked) {
      bodyEl.innerHTML = window.marked.parse(raw);
    } else {
      bodyEl.innerHTML = `<p>${fallbackMarkdown(raw)}</p>`;
    }

    applyRelativeAssetRewrite(bodyEl, postSlug);
    bodyEl.querySelector(":scope > p")?.classList.add("research-opening");
    renderMeta(meta, fallbackId);
    bodyEl.setAttribute("aria-busy", "false");
    document.dispatchEvent(new Event("report:loaded"));
  };

  loadMarkdown(normalizedSlug)
    .then((markdown) => {
      renderMarkdown(markdown, normalizedSlug);
    })
    .catch(() => {
      if (headerEl) headerEl.textContent = normalizedSlug;
      document.title = `${normalizedSlug} | research | c4tz`;
      bodyEl.setAttribute("aria-busy", "false");
      bodyEl.innerHTML = "<p>Impossible to load this report.</p>";
    });
})();
