/**
 * @fileoverview Safe, pure-DOM Markdown renderer (zero HTML string injection)
 * designed for narrow Side Panel chat bubbles:
 * - Headings, bold, italic, inline code, blockquotes, bullet & numbered lists
 * - Fenced code blocks with 1-click Copy button
 * - Compact file:// chip rendering (strips long local filesystem paths to basename)
 * - Safe external http(s) links opened in a new Chrome tab
 * - Automatic "Show full reply ▾ / Collapse ▴" folding for long historical messages
 * @license Apache-2.0
 */

const SVG_NS = "http://www.w3.org/2000/svg";

function buildChevronSvg(expanded) {
  const svg = document.createElementNS(SVG_NS, "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("width", "12");
  svg.setAttribute("height", "12");
  svg.setAttribute("fill", "none");
  svg.setAttribute("stroke", "currentColor");
  svg.setAttribute("stroke-width", "2.2");
  svg.setAttribute("stroke-linecap", "round");
  svg.setAttribute("stroke-linejoin", "round");
  svg.setAttribute("aria-hidden", "true");
  const poly = document.createElementNS(SVG_NS, "polyline");
  poly.setAttribute("points", expanded ? "18 15 12 9 6 15" : "6 9 12 15 18 9");
  svg.appendChild(poly);
  return svg;
}

export class SafeMarkdownRenderer {
  /**
   * Renders Markdown `text` into `container` using pure DOM node construction.
   * @param {HTMLElement} container
   * @param {string} text
   * @param {{
   *   collapsible?: boolean,
   *   expanded?: boolean,
   *   onToggleExpand?: (expanded: boolean) => void
   * }} options
   */
  static renderInto(container, text, { collapsible = false, expanded = false, onToggleExpand } = {}) {
    container.replaceChildren();
    const raw = String(text || "").replace(/\r\n/g, "\n").trim();
    if (!raw) return;

    const body = document.createElement("div");
    body.className = "md-body";

    const lines = raw.split("\n");
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];

      // 1. Fenced code block ```lang
      if (line.trimStart().startsWith("```")) {
        const lang = line.trimStart().slice(3).trim();
        const codeLines = [];
        i += 1;
        while (i < lines.length && !lines[i].trimStart().startsWith("```")) {
          codeLines.push(lines[i]);
          i += 1;
        }
        i += 1; // skip closing ```
        body.appendChild(SafeMarkdownRenderer._buildCodeBlock(codeLines.join("\n"), lang));
        continue;
      }

      // 2. Horizontal rule ---
      if (/^\s*([-*_]){3,}\s*$/.test(line)) {
        const hr = document.createElement("hr");
        hr.className = "md-hr";
        body.appendChild(hr);
        i += 1;
        continue;
      }

      // 3. Heading #, ##, ###, ####
      const headingMatch = line.match(/^(#{1,4})\s+(.+)$/);
      if (headingMatch) {
        const level = Math.min(headingMatch[1].length + 1, 4);
        const h = document.createElement(`h${level}`);
        h.className = "md-heading";
        SafeMarkdownRenderer._appendInline(h, headingMatch[2].trim());
        body.appendChild(h);
        i += 1;
        continue;
      }

      // 4. Blockquote >
      if (line.trimStart().startsWith(">")) {
        const quoteLines = [];
        while (i < lines.length && lines[i].trimStart().startsWith(">")) {
          quoteLines.push(lines[i].replace(/^\s*>\s?/, ""));
          i += 1;
        }
        const bq = document.createElement("blockquote");
        bq.className = "md-quote";
        SafeMarkdownRenderer._appendInline(bq, quoteLines.join(" "));
        body.appendChild(bq);
        continue;
      }

      // 5. Unordered list - or *
      if (/^\s*[-*•]\s+/.test(line)) {
        const ul = document.createElement("ul");
        ul.className = "md-list";
        while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
          const li = document.createElement("li");
          SafeMarkdownRenderer._appendInline(li, lines[i].replace(/^\s*[-*•]\s+/, ""));
          ul.appendChild(li);
          i += 1;
        }
        body.appendChild(ul);
        continue;
      }

      // 6. Ordered list 1.
      if (/^\s*\d+\.\s+/.test(line)) {
        const ol = document.createElement("ol");
        ol.className = "md-list";
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          const li = document.createElement("li");
          SafeMarkdownRenderer._appendInline(li, lines[i].replace(/^\s*\d+\.\s+/, ""));
          ol.appendChild(li);
          i += 1;
        }
        body.appendChild(ol);
        continue;
      }

      // 7. Blank line
      if (!line.trim()) {
        i += 1;
        continue;
      }

      // 8. Normal paragraph (coalesce consecutive plain lines)
      const paraLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !lines[i].trimStart().startsWith("```") &&
        !lines[i].trimStart().startsWith(">") &&
        !/^(#{1,4})\s+/.test(lines[i]) &&
        !/^\s*[-*•]\s+/.test(lines[i]) &&
        !/^\s*\d+\.\s+/.test(lines[i]) &&
        !/^\s*([-*_]){3,}\s*$/.test(lines[i])
      ) {
        paraLines.push(lines[i]);
        i += 1;
      }

      const p = document.createElement("p");
      p.className = "md-para";
      paraLines.forEach((pl, idx) => {
        if (idx > 0) p.appendChild(document.createElement("br"));
        SafeMarkdownRenderer._appendInline(p, pl);
      });
      body.appendChild(p);
    }

    const shouldCollapse = collapsible && (lines.length > 16 || raw.length > 900);
    if (shouldCollapse) {
      let isExpanded = Boolean(expanded);
      body.classList.toggle("md-collapsed", !isExpanded);
      const toggleBtn = document.createElement("button");
      toggleBtn.type = "button";
      toggleBtn.className = "md-expand-btn";

      const syncToggleLabel = () => {
        const label = document.createElement("span");
        label.textContent = isExpanded ? "Show less" : "Show full message";
        toggleBtn.replaceChildren(label, buildChevronSvg(isExpanded));
      };
      syncToggleLabel();

      toggleBtn.addEventListener("click", () => {
        isExpanded = !isExpanded;
        body.classList.toggle("md-collapsed", !isExpanded);
        syncToggleLabel();
        if (typeof onToggleExpand === "function") {
          onToggleExpand(isExpanded);
        }
      });
      container.append(body, toggleBtn);
    } else {
      container.appendChild(body);
    }
  }

  static _buildCodeBlock(codeText, lang) {
    const wrap = document.createElement("div");
    wrap.className = "md-code-wrap";

    const bar = document.createElement("div");
    bar.className = "md-code-bar";

    const langSpan = document.createElement("span");
    langSpan.textContent = lang || "code";

    const copyBtn = document.createElement("button");
    copyBtn.type = "button";
    copyBtn.className = "md-copy-btn";
    copyBtn.textContent = "Copy";
    copyBtn.addEventListener("click", () => {
      navigator.clipboard?.writeText(codeText).then(() => {
        copyBtn.textContent = "Copied";
        setTimeout(() => {
          copyBtn.textContent = "Copy";
        }, 1200);
      });
    });

    bar.append(langSpan, copyBtn);

    const pre = document.createElement("pre");
    pre.className = "md-pre";
    const code = document.createElement("code");
    code.textContent = codeText;
    pre.appendChild(code);

    wrap.append(bar, pre);
    return wrap;
  }

  /**
   * Tokenizes inline Markdown (`code`, [label](url), **bold**, *italic*) into safe DOM nodes.
   * @param {HTMLElement} target
   * @param {string} text
   */
  static _appendInline(target, text) {
    const tokenRe =
      /(`[^`\n]+`|\[([^\]\n]+)\]\(((?:[^()\s]+|\([^()\s]*\))+)\)|\*\*([^*]+)\*\*|\*([^*\n]+)\*)/g;
    let cursor = 0;
    let match;

    while ((match = tokenRe.exec(text)) !== null) {
      if (match.index > cursor) {
        target.appendChild(document.createTextNode(text.slice(cursor, match.index)));
      }

      const full = match[0];
      if (full.startsWith("`")) {
        const code = document.createElement("code");
        code.className = "md-inline-code";
        code.textContent = full.slice(1, -1);
        target.appendChild(code);
      } else if (match[2] !== undefined && match[3] !== undefined) {
        const label = match[2];
        const href = match[3];
        if (/^https?:\/\//i.test(href)) {
          const a = document.createElement("a");
          a.className = "md-link";
          a.href = href;
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = label;
          target.appendChild(a);
        } else {
          // Local file:// or custom URI -> render compact readable chip without gigantic raw path
          const chip = document.createElement("span");
          chip.className = "md-file-chip";
          chip.title = href;
          chip.textContent = label;
          target.appendChild(chip);
        }
      } else if (match[4] !== undefined) {
        const strong = document.createElement("strong");
        strong.textContent = match[4];
        target.appendChild(strong);
      } else if (match[5] !== undefined) {
        const em = document.createElement("em");
        em.textContent = match[5];
        target.appendChild(em);
      }

      cursor = match.index + full.length;
    }

    if (cursor < text.length) {
      target.appendChild(document.createTextNode(text.slice(cursor)));
    }
  }
}
