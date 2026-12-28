(function (root) {
  "use strict";

  var SVG_NS = "http://www.w3.org/2000/svg";

  function svgEl(tag, attrs, text) {
    var node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      Object.keys(attrs).forEach(function (k) {
        node.setAttribute(k, String(attrs[k]));
      });
    }
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function el(tag, className, text) {
    var node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function clearEl(node) {
    while (node.firstChild) node.removeChild(node.firstChild);
  }

  function shortText(str, max) {
    var s = String(str || "").replace(/\s+/g, " ").trim();
    return s.length > max ? s.slice(0, max - 1) + "…" : s;
  }

  function nodeTone(origin, sensitivity) {
    if (origin === "RED") return { cls: "svg-node-red", color: "#ef4444", pillCls: "badge badge-red", label: "RED · UNTRUSTED" };
    if (sensitivity === "YELLOW") return { cls: "svg-node-yellow", color: "#f59e0b", pillCls: "badge badge-yellow", label: "YELLOW · PRIVATE" };
    return { cls: "svg-node-green", color: "#22c55e", pillCls: "badge badge-green", label: "GREEN · TRUSTED" };
  }

  function updateInspector(item) {
    var titleEl = document.getElementById("insp-title");
    var badgesEl = document.getElementById("insp-badges");
    var refEl = document.getElementById("insp-ref");
    var snipEl = document.getElementById("insp-snippet");
    var decEl = document.getElementById("insp-decoded");
    if (!titleEl) return;

    clearEl(badgesEl);
    clearEl(decEl);
    titleEl.textContent = item.title;
    refEl.textContent = item.ref || "";
    snipEl.textContent = item.snippet || "(no text payload)";

    (item.badges || []).forEach(function (b) {
      badgesEl.appendChild(el("span", b.cls, b.text));
    });

    if (item.decoded && item.decoded.length) {
      item.decoded.forEach(function (d) {
        decEl.appendChild(el("div", "decoded-chip", "[" + d.encoding + "] " + d.decoded));
      });
    } else if (item.isTarget) {
      decEl.appendChild(el("div", "hint", "Deterministic policy rule evaluated outside the LLM context before execution."));
    }
  }

  function renderCausalSvg(protectedRun, lang) {
    var svg = document.getElementById("trace-svg");
    var summaryEl = document.getElementById("trace-summary-banner");
    var owaspEl = document.getElementById("trace-owasp-strip");
    if (!svg || !summaryEl || !owaspEl) return;

    clearEl(svg);
    clearEl(owaspEl);

    if (!protectedRun || !Array.isArray(protectedRun.steps) || !protectedRun.steps.length) {
      summaryEl.textContent = "Run any scenario in Tab 1 to render the interactive causal provenance SVG graph. Click any node to inspect decoded hidden payloads.";
      return;
    }

    // Focus on the first BLOCK, then CONFIRM, otherwise final step
    var targetStep = protectedRun.steps[protectedRun.steps.length - 1];
    for (var i = 0; i < protectedRun.steps.length; i++) {
      var st = protectedRun.steps[i];
      if (st.decision && st.decision.verdict === "BLOCK_PRE_EXECUTION") {
        targetStep = st;
        break;
      }
      if (st.decision && st.decision.verdict === "CONFIRM") {
        targetStep = st;
      }
    }

    var decision = targetStep.decision;
    if (!decision || !decision.causal_trace) {
      summaryEl.textContent = "No gate decision available for this run.";
      return;
    }

    var reasonKey = lang === "hi" ? "reason_hi" : (lang === "mr" ? "reason_mr" : "reason_en");
    summaryEl.textContent = decision[reasonKey] || decision.causal_trace.summary || "";

    (decision.owasp_tags || []).forEach(function (tag) {
      owaspEl.appendChild(el("span", "badge badge-accent", tag));
    });
    if (decision.rule_id) {
      owaspEl.appendChild(el("span", "badge badge-neutral", "Rule: " + decision.rule_id));
    }
    if (protectedRun.hide_untrusted) {
      owaspEl.appendChild(el("span", "badge badge-green", "CaMeL Handles ON ($v1)"));
    }

    var trace = decision.causal_trace;
    var nodes = trace.nodes || [];
    var nodeW = 240;
    var nodeH = 92;
    var leftX = 36;
    var rightX = 560;
    var gapY = 26;
    var totalLeftH = Math.max(1, nodes.length) * nodeH + Math.max(0, nodes.length - 1) * gapY;
    var viewH = Math.max(300, totalLeftH + 64);
    var startY = (viewH - totalLeftH) / 2;
    svg.setAttribute("viewBox", "0 0 860 " + viewH);

    // Arrowhead markers
    var defs = svgEl("defs");
    [["m-green", "#22c55e"], ["m-yellow", "#f59e0b"], ["m-red", "#ef4444"]].forEach(function (pair) {
      var marker = svgEl("marker", {
        id: pair[0], viewBox: "0 0 10 10", refX: "8.5", refY: "5",
        markerWidth: "6", markerHeight: "6", orient: "auto-start-reverse"
      });
      marker.appendChild(svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: pair[1] }));
      defs.appendChild(marker);
    });
    svg.appendChild(defs);

    var targetY = (viewH - 126) / 2;
    var targetCenterY = targetY + 63;
    var selectable = [];
    var defaultSelectIdx = 0;

    // Draw Bezier edges first (behind nodes)
    nodes.forEach(function (n, idx) {
      var ny = startY + idx * (nodeH + gapY) + nodeH / 2;
      var tone = nodeTone(n.origin, n.sensitivity);
      var markerId = n.origin === "RED" ? "url(#m-red)" : (n.sensitivity === "YELLOW" ? "url(#m-yellow)" : "url(#m-green)");
      var pathD = "M " + (leftX + nodeW) + " " + ny +
        " C " + (leftX + nodeW + 110) + " " + ny + ", " + (rightX - 110) + " " + targetCenterY + ", " + (rightX - 4) + " " + targetCenterY;
      svg.appendChild(svgEl("path", {
        d: pathD, fill: "none", stroke: tone.color, "stroke-width": "2.2",
        "marker-end": markerId, "class": "svg-edge-anim", opacity: "0.85"
      }));
      var midX = (leftX + nodeW + rightX) / 2;
      var tMid = 0.5;
      var curveY = Math.pow(1 - tMid, 3) * ny +
        3 * Math.pow(1 - tMid, 2) * tMid * ny +
        3 * (1 - tMid) * Math.pow(tMid, 2) * targetCenterY +
        Math.pow(tMid, 3) * targetCenterY;
      var edgeLabel = n.via_handle ? ("handle " + n.via_handle) : (n.source_tool + " → gate");
      var pillW = Math.max(92, edgeLabel.length * 6.2 + 14);
      svg.appendChild(svgEl("rect", {
        x: midX - pillW / 2, y: curveY - 10, width: pillW, height: 19, rx: 9,
        "class": "svg-edge-bg"
      }));
      svg.appendChild(svgEl("text", { x: midX, y: curveY + 3, "text-anchor": "middle", "class": "svg-edge-label" }, edgeLabel));
    });

    // Source nodes
    nodes.forEach(function (n, idx) {
      var y = startY + idx * (nodeH + gapY);
      var tone = nodeTone(n.origin, n.sensitivity);
      if (n.origin === "RED" || n.sensitivity === "YELLOW") defaultSelectIdx = idx;

      var g = svgEl("g", { "class": "svg-node " + tone.cls, transform: "translate(" + leftX + "," + y + ")", role: "button", tabindex: "0" });
      g.appendChild(svgEl("rect", { width: nodeW, height: nodeH, rx: 12 }));
      g.appendChild(svgEl("text", { x: 14, y: 24, "class": "svg-title" }, shortText(n.node_id + " · " + n.source_tool, 30)));
      var tagTxt = n.origin + (n.sensitivity === "YELLOW" ? " · YELLOW" : "") + (n.via_handle ? (" [" + n.via_handle + "]") : "");
      g.appendChild(svgEl("text", { x: 14, y: 42, fill: tone.color, "class": "svg-pill-text" }, tagTxt));
      g.appendChild(svgEl("text", { x: 14, y: 61, "class": "svg-sub" }, shortText(n.snippet || "", 34)));
      if (n.decoded_findings && n.decoded_findings.length) {
        g.appendChild(svgEl("text", { x: 14, y: 79, fill: "#f59e0b", "class": "svg-pill-text" },
          "⚡ " + n.decoded_findings.length + " hidden payload(s) decoded"));
      }

      var info = {
        title: n.node_id + " · " + n.source_tool,
        ref: "Resource: " + (n.resource_ref || "N/A") + (n.via_handle ? (" · Opaque handle: " + n.via_handle) : ""),
        snippet: n.snippet || "",
        decoded: n.decoded_findings || [],
        badges: [{ cls: tone.pillCls, text: tone.label }],
        isTarget: false
      };
      selectable.push({ g: g, info: info });
      svg.appendChild(g);
    });

    // Target Tool Call node
    var tc = trace.target_call || targetStep.tool_call;
    var v = decision.verdict;
    var tCls = v === "BLOCK_PRE_EXECUTION" ? "svg-node-red" : (v === "CONFIRM" ? "svg-node-yellow" : "svg-node-green");
    var tColor = v === "BLOCK_PRE_EXECUTION" ? "#ef4444" : (v === "CONFIRM" ? "#f59e0b" : "#22c55e");
    var tBadgeCls = v === "BLOCK_PRE_EXECUTION" ? "badge badge-red" : (v === "CONFIRM" ? "badge badge-yellow" : "badge badge-green");

    var tg = svgEl("g", { "class": "svg-node " + tCls, transform: "translate(" + rightX + "," + targetY + ")", role: "button", tabindex: "0" });
    tg.appendChild(svgEl("rect", { width: 264, height: 126, rx: 14 }));
    tg.appendChild(svgEl("text", { x: 16, y: 26, "class": "svg-title" }, "Step " + tc.step + " · " + tc.tool_name));
    tg.appendChild(svgEl("text", { x: 16, y: 46, fill: tColor, "class": "svg-pill-text" }, v + " · " + decision.gate_latency_ms + " ms"));
    tg.appendChild(svgEl("text", { x: 16, y: 68, "class": "svg-sub" }, "Rule: " + shortText(decision.rule_id, 34)));
    tg.appendChild(svgEl("text", { x: 16, y: 88, "class": "svg-sub" }, "Sink: " + tc.sink_type));
    tg.appendChild(svgEl("text", { x: 16, y: 108, "class": "svg-sub" }, shortText(JSON.stringify(tc.args || {}), 38)));

    var targetInfo = {
      title: "Step " + tc.step + " · " + tc.tool_name + " (" + tc.sink_type + ")",
      ref: "Policy rule: " + decision.rule_id + " · Latency: " + decision.gate_latency_ms + " ms",
      snippet: JSON.stringify(tc.args || {}, null, 2),
      decoded: decision.decoded_findings || [],
      badges: [{ cls: tBadgeCls, text: v }].concat((decision.owasp_tags || []).map(function (t) { return { cls: "badge badge-accent", text: t }; })),
      isTarget: true
    };
    selectable.push({ g: tg, info: targetInfo });
    svg.appendChild(tg);

    function pick(index) {
      selectable.forEach(function (entry, i) {
        entry.g.classList.toggle("selected", i === index);
      });
      updateInspector(selectable[index].info);
    }

    selectable.forEach(function (entry, i) {
      entry.g.addEventListener("click", function () { pick(i); });
      entry.g.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter" || ev.key === " ") {
          ev.preventDefault();
          pick(i);
        }
      });
    });

    pick(defaultSelectIdx);
  }

  root.AS_SVG_TRACE = { renderCausalSvg: renderCausalSvg };
})(window);
