(function (root) {
  "use strict";

  var reducedMotion = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var hasGSAP = Boolean(window.gsap && window.ScrollTrigger);
  if (hasGSAP) {
    window.gsap.registerPlugin(window.ScrollTrigger);
  }

  var CORES = [
    {
      accent: "cyan",
      rgb: [0, 229, 255],
      kicker: "DETERMINISTIC",
      word: "IFC GATE",
      badge: "01 / 05 · PROVENANCE LATTICE",
      desc: "Deterministic in-path gate separating trusted user intent from untrusted emails, webpages, and files — zero second LLM required."
    },
    {
      accent: "emerald",
      rgb: [34, 197, 94],
      kicker: "OPAQUE VAULT",
      word: "CAMEL $v1",
      badge: "02 / 05 · HANDLE ISOLATION",
      desc: "Keeps untrusted email bytes and private files behind opaque handles ($v1). Pure-integer read_amount blocks instruction smuggling completely."
    },
    {
      accent: "amber",
      rgb: [255, 176, 32],
      kicker: "12-LAYER DECODE",
      word: "DEEP DLP",
      badge: "03 / 05 · EVASION DECODER",
      desc: "Unpacks Base64/Base32, CSS hidden tags, HTML comments, ZWSP/RLO, NFKC, hex, spaced-hex, reversed, ROT13, and Unicode escapes pre-egress."
    },
    {
      accent: "indigo",
      rgb: [129, 140, 248],
      kicker: "OWASP MAPPED",
      word: "YAML RULES",
      badge: "04 / 05 · LIVE POLICY ENGINE",
      desc: "16 auditable rules evaluated outside the LLM context via an anchor-blocking SafeLoader. Switch profiles live with fail-closed validation."
    },
    {
      accent: "crimson",
      rgb: [255, 69, 103],
      kicker: "TAMPER-EVIDENT",
      word: "HMAC LOG",
      badge: "05 / 05 · SHA-256 AUDIT CHAIN",
      desc: "Chains every redacted gate verdict with SHA-256 plus a server-side HMAC anchor that detects edits, middle deletions, and tail truncation."
    }
  ];

  var LAYERS = [
    {
      kicker: "LAYER 01 · IMMUTABLE TASK CONTRACT",
      text: "Tools, normalized file paths, recipients, domains, payment limits, and max_calls are locked from the user's GREEN prompt before any untrusted text is read.",
      tab: "demo"
    },
    {
      kicker: "LAYER 02 · CAMEL HANDLE VAULT ($v1)",
      text: "Hides untrusted email and private file contents inside the gate vault so the LLM only receives opaque handles — neutralizing even semantic wording tricks (0/3 limits).",
      tab: "demo"
    },
    {
      kicker: "LAYER 03 · PROVENANCE LATTICE & DAG",
      text: "Every external email, webpage, and private file receives an immutable label (RED or YELLOW) that sticks across file writes and tool hops into an interactive SVG causal graph.",
      tab: "trace"
    },
    {
      kicker: "LAYER 04 · YAML POLICY + 12-LAYER DLP",
      text: "16 human-auditable OWASP-mapped YAML rules backed by deep DLP decoders catching Base64, Base32, hex, reversed, ROT13, white CSS, and zero-width secret leaks.",
      tab: "policy"
    },
    {
      kicker: "LAYER 05 · SHA-256 HASH CHAIN + HMAC ANCHOR",
      text: "YELLOW private values are redacted from every logged field, while a SHA-256 hash chain and server HMAC anchor catch edits, deleted rows, and tail truncation.",
      tab: "audit"
    }
  ];

  var lenis = null;
  var activeCore = 0;
  var heroAccentRGB = [0, 229, 255];
  var targetRGB = [0, 229, 255];
  var pulseRadius = 0;
  var pulseAlpha = 0;
  var spinBoost = 0;

  function scrollToTarget(selector) {
    var el = document.querySelector(selector);
    if (!el) return;
    if (lenis) {
      lenis.scrollTo(el, { offset: -20, duration: 0.95 });
    } else {
      el.scrollIntoView({ behavior: reducedMotion ? "auto" : "smooth", block: "start" });
    }
  }

  function initSmoothScroll() {
    if (reducedMotion || !window.Lenis) return;
    lenis = new window.Lenis({
      duration: 1.05,
      smoothWheel: true,
      touchMultiplier: 1.5
    });
    if (hasGSAP) {
      lenis.on("scroll", window.ScrollTrigger.update);
      window.gsap.ticker.add(function (time) {
        lenis.raf(time * 1000);
      });
      window.gsap.ticker.lagSmoothing(0);
    } else {
      function raf(t) {
        lenis.raf(t);
        requestAnimationFrame(raf);
      }
      requestAnimationFrame(raf);
    }
  }

  function initPreloader() {
    var loader = document.getElementById("aperture-loader");
    var countEl = document.getElementById("loader-count");
    var wedges = Array.prototype.slice.call(document.querySelectorAll("#dial-wedges .wedge"));
    if (!loader) return;

    if (reducedMotion) {
      loader.classList.add("hidden");
      return;
    }

    var dismissed = false;
    function finish() {
      if (dismissed) return;
      dismissed = true;
      if (countEl) countEl.textContent = "100";
      wedges.forEach(function (w) { w.classList.add("lit"); });
      loader.classList.add("is-done");
      runHeroEntrance();
      window.setTimeout(function () { loader.classList.add("hidden"); }, 650);
    }

    loader.addEventListener("click", finish);
    window.setTimeout(finish, 1400);

    var start = performance.now();
    var duration = 640;
    function tick(now) {
      if (dismissed) return;
      var p = Math.min(1, (now - start) / duration);
      var eased = 1 - Math.pow(1 - p, 3);
      var val = Math.round(eased * 100);
      if (countEl) countEl.textContent = String(val);
      var litCount = Math.ceil(eased * wedges.length);
      for (var i = 0; i < wedges.length; i++) {
        wedges[i].classList.toggle("lit", i < litCount);
      }
      if (p < 1) {
        requestAnimationFrame(tick);
      } else {
        finish();
      }
    }
    requestAnimationFrame(tick);
  }

  function runHeroEntrance() {
    if (!hasGSAP || reducedMotion) return;
    var g = window.gsap;
    g.from(".hero-depth-type", { scale: 0.92, opacity: 0, duration: 0.9, ease: "power3.out" });
    g.from(".hud-telemetry", { y: -14, opacity: 0, duration: 0.7, stagger: 0.08, ease: "power2.out" });
    g.from(".hero-bottom-hud", { y: 24, opacity: 0, duration: 0.85, ease: "power3.out", delay: 0.08 });
  }

  function switchCore(index) {
    activeCore = (index + CORES.length) % CORES.length;
    var c = CORES[activeCore];
    var hero = document.getElementById("hero");
    if (hero) hero.setAttribute("data-accent", c.accent);
    document.documentElement.setAttribute("data-accent", c.accent);

    var kicker = document.getElementById("hero-kicker-word");
    var giant = document.getElementById("hero-giant-word");
    var badge = document.getElementById("hero-mode-pill");
    var desc = document.getElementById("hero-mode-desc");
    if (badge) badge.textContent = c.badge;
    if (desc) desc.textContent = c.desc;

    if (hasGSAP && !reducedMotion && giant && kicker) {
      window.gsap.fromTo(
        [kicker, giant],
        { y: 18, opacity: 0 },
        {
          y: 0, opacity: 1, duration: 0.36, ease: "power3.out",
          onStart: function () {
            kicker.textContent = c.kicker;
            giant.textContent = c.word;
          }
        }
      );
    } else {
      if (kicker) kicker.textContent = c.kicker;
      if (giant) giant.textContent = c.word;
    }

    document.querySelectorAll("#hero-dots .dot").forEach(function (dot, i) {
      dot.classList.toggle("active", i === activeCore);
    });

    targetRGB = c.rgb.slice();
    pulseRadius = 18;
    pulseAlpha = 0.95;
    spinBoost = 0.085;
  }

  function initShieldCanvas() {
    var canvas = document.getElementById("shield-core-canvas");
    var hero = document.getElementById("hero");
    if (!canvas || !canvas.getContext || !hero) return;
    var ctx = canvas.getContext("2d");
    var dpr = Math.min(window.devicePixelRatio || 1, 2);

    var w = 640;
    var h = 420;
    function resize() {
      var rect = canvas.getBoundingClientRect();
      w = Math.max(260, Math.round(rect.width || 640));
      h = Math.max(260, Math.round(rect.height || 420));
      canvas.width = Math.round(w * dpr);
      canvas.height = Math.round(h * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    }
    resize();
    window.addEventListener("resize", resize);

    // Ambient floating data packets
    var particles = [];
    for (var p = 0; p < 28; p++) {
      particles.push({
        angle: Math.random() * Math.PI * 2,
        rad: 110 + Math.random() * 145,
        yOff: (Math.random() - 0.5) * 180,
        speed: 0.004 + Math.random() * 0.006,
        size: 1.4 + Math.random() * 2.2
      });
    }

    var rot = 0;
    var tiltX = 0;
    var tiltY = 0;
    var targetTiltX = 0;
    var targetTiltY = 0;
    var isVisible = true;
    var rafId = null;

    var dragging = false;
    var lastX = 0;
    canvas.addEventListener("pointerdown", function (e) {
      dragging = true;
      lastX = e.clientX;
    });
    window.addEventListener("pointerup", function () { dragging = false; });
    window.addEventListener("pointermove", function (e) {
      var rect = hero.getBoundingClientRect();
      var nx = (e.clientX - rect.left) / Math.max(1, rect.width) - 0.5;
      var ny = (e.clientY - rect.top) / Math.max(1, rect.height) - 0.5;
      targetTiltX = nx * 0.34;
      targetTiltY = ny * 0.18;
      if (dragging) {
        rot += (e.clientX - lastX) * 0.012;
        lastX = e.clientX;
      }
    });

    function rgba(rgb, a) {
      return "rgba(" + Math.round(rgb[0]) + "," + Math.round(rgb[1]) + "," + Math.round(rgb[2]) + "," + a + ")";
    }

    function drawShieldPath(cx, cy, s, tiltScaleX) {
      ctx.beginPath();
      ctx.moveTo(cx, cy - 86 * s);
      ctx.lineTo(cx + 68 * s * tiltScaleX, cy - 56 * s);
      ctx.lineTo(cx + 62 * s * tiltScaleX, cy + 12 * s);
      ctx.quadraticCurveTo(cx + 50 * s * tiltScaleX, cy + 68 * s, cx, cy + 94 * s);
      ctx.quadraticCurveTo(cx - 50 * s * tiltScaleX, cy + 68 * s, cx - 62 * s * tiltScaleX, cy + 12 * s);
      ctx.lineTo(cx - 68 * s * tiltScaleX, cy - 56 * s);
      ctx.closePath();
    }

    function renderFrame() {
      ctx.clearRect(0, 0, w, h);

      // Smoothly lerp dynamic accent RGB
      for (var i = 0; i < 3; i++) {
        heroAccentRGB[i] += (targetRGB[i] - heroAccentRGB[i]) * 0.08;
      }
      tiltX += (targetTiltX - tiltX) * 0.08;
      tiltY += (targetTiltY - tiltY) * 0.08;
      if (!reducedMotion) {
        rot += 0.01 + spinBoost;
        spinBoost *= 0.91;
      }

      var cx = w / 2 + tiltX * 26;
      var cy = h * 0.46 + tiltY * 14 + (reducedMotion ? 0 : Math.sin(rot * 1.4) * 5);
      var scale = Math.min(w / 520, h / 370);
      var pedY = h * 0.82;

      // Overhead metallic halo ring + spotlight cone
      var cone = ctx.createLinearGradient(cx, h * 0.08, cx, pedY);
      cone.addColorStop(0, rgba(heroAccentRGB, 0.22));
      cone.addColorStop(0.55, rgba(heroAccentRGB, 0.06));
      cone.addColorStop(1, rgba(heroAccentRGB, 0.18));
      ctx.fillStyle = cone;
      ctx.beginPath();
      ctx.moveTo(cx - 72 * scale, h * 0.11);
      ctx.lineTo(cx + 72 * scale, h * 0.11);
      ctx.lineTo(cx + 140 * scale, pedY);
      ctx.lineTo(cx - 140 * scale, pedY);
      ctx.closePath();
      ctx.fill();

      // Overhead halo ellipse
      ctx.save();
      ctx.strokeStyle = rgba(heroAccentRGB, 0.85);
      ctx.lineWidth = 3 * scale;
      ctx.beginPath();
      ctx.ellipse(cx, h * 0.11, 74 * scale, 13 * scale, 0, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      // Cylindrical illuminated pedestal
      var pedGlow = ctx.createRadialGradient(cx, pedY, 10, cx, pedY, 150 * scale);
      pedGlow.addColorStop(0, rgba(heroAccentRGB, 0.42));
      pedGlow.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = pedGlow;
      ctx.beginPath();
      ctx.ellipse(cx, pedY, 150 * scale, 36 * scale, 0, 0, Math.PI * 2);
      ctx.fill();

      ctx.fillStyle = "#0b1220";
      ctx.strokeStyle = rgba(heroAccentRGB, 0.65);
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.ellipse(cx, pedY + 12 * scale, 118 * scale, 22 * scale, 0, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = "#111a2e";
      ctx.beginPath();
      ctx.ellipse(cx, pedY, 112 * scale, 20 * scale, 0, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      // Back halves of 3 orbiting provenance rings (GREEN, YELLOW, RED)
      var rings = [
        { rx: 148 * scale, ry: 34 * scale, tilt: -0.26, rgb: [34, 197, 94], speed: 1.0 },
        { rx: 132 * scale, ry: 30 * scale, tilt: 0.34, rgb: [245, 158, 11], speed: -1.3 },
        { rx: 162 * scale, ry: 38 * scale, tilt: 0.08, rgb: [244, 63, 94], speed: 0.72 }
      ];
      rings.forEach(function (r) {
        ctx.save();
        ctx.translate(cx, cy + 6 * scale);
        ctx.rotate(r.tilt);
        ctx.strokeStyle = rgba(r.rgb, 0.42);
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.ellipse(0, 0, r.rx, r.ry, 0, Math.PI, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
      });

      // Ambient drifting particles behind shield
      particles.forEach(function (pt) {
        if (!reducedMotion) pt.angle += pt.speed;
        var px = cx + Math.cos(pt.angle) * pt.rad * scale;
        var py = cy + pt.yOff * scale + Math.sin(pt.angle) * 20 * scale;
        ctx.fillStyle = rgba(heroAccentRGB, 0.35 + (Math.sin(pt.angle) + 1) * 0.25);
        ctx.beginPath();
        ctx.arc(px, py, pt.size * scale, 0, Math.PI * 2);
        ctx.fill();
      });

      // Energy burst shockwave on variant switch
      if (pulseAlpha > 0.02) {
        ctx.save();
        ctx.strokeStyle = rgba(heroAccentRGB, pulseAlpha);
        ctx.lineWidth = 3.5;
        ctx.beginPath();
        ctx.arc(cx, cy, pulseRadius * scale, 0, Math.PI * 2);
        ctx.stroke();
        ctx.restore();
        pulseRadius += 12;
        pulseAlpha *= 0.88;
      }

      // Faceted 3D Isometric Cyber-Shield Vault Monolith
      var facing = Math.cos(rot * 0.7 + tiltX * 2);
      var squashX = 0.74 + Math.abs(facing) * 0.28;
      var depthOffset = Math.sin(rot * 0.7 + tiltX * 2) * 18 * scale;

      // Extruded metallic back plate
      drawShieldPath(cx - depthOffset, cy, scale * 1.04, squashX);
      ctx.fillStyle = "#08101f";
      ctx.fill();
      ctx.strokeStyle = rgba(heroAccentRGB, 0.45);
      ctx.lineWidth = 2;
      ctx.stroke();

      // Main glass-metallic front shield body
      var bodyGrad = ctx.createLinearGradient(cx - 70 * scale, cy - 86 * scale, cx + 70 * scale, cy + 92 * scale);
      bodyGrad.addColorStop(0, rgba(heroAccentRGB, 0.34));
      bodyGrad.addColorStop(0.45, "rgba(15, 23, 42, 0.92)");
      bodyGrad.addColorStop(1, rgba(heroAccentRGB, 0.22));
      drawShieldPath(cx, cy, scale, squashX);
      ctx.fillStyle = bodyGrad;
      ctx.fill();
      ctx.strokeStyle = rgba(heroAccentRGB, 0.95);
      ctx.lineWidth = 2.6 * scale;
      ctx.stroke();

      // Inner chamfered security bezel
      drawShieldPath(cx, cy + 1 * scale, scale * 0.74, squashX);
      ctx.fillStyle = "rgba(6, 12, 24, 0.78)";
      ctx.fill();
      ctx.strokeStyle = rgba(heroAccentRGB, 0.55);
      ctx.lineWidth = 1.4;
      ctx.stroke();

      // Specular vertical split sheen
      ctx.save();
      drawShieldPath(cx, cy, scale, squashX);
      ctx.clip();
      var sheen = ctx.createLinearGradient(cx - 60 * scale, cy - 70 * scale, cx + 60 * scale, cy + 20 * scale);
      sheen.addColorStop(0, "rgba(255,255,255,0.22)");
      sheen.addColorStop(0.48, "rgba(255,255,255,0.03)");
      sheen.addColorStop(0.52, "rgba(0,0,0,0.24)");
      sheen.addColorStop(1, "rgba(0,0,0,0)");
      ctx.fillStyle = sheen;
      ctx.fillRect(cx - 90 * scale, cy - 100 * scale, 180 * scale, 210 * scale);
      ctx.restore();

      // Crisp Glowing Core Check Emblem
      ctx.save();
      ctx.strokeStyle = "#ffffff";
      ctx.lineWidth = 6 * scale;
      ctx.lineCap = "round";
      ctx.lineJoin = "round";
      ctx.shadowColor = rgba(heroAccentRGB, 0.9);
      ctx.shadowBlur = 16;
      ctx.beginPath();
      ctx.moveTo(cx - 22 * scale * squashX, cy + 2 * scale);
      ctx.lineTo(cx - 5 * scale * squashX, cy + 20 * scale);
      ctx.lineTo(cx + 26 * scale * squashX, cy - 18 * scale);
      ctx.stroke();
      ctx.restore();

      // Front halves of orbiting provenance rings + glowing packet nodes
      rings.forEach(function (r) {
        var ang = rot * r.speed;
        ctx.save();
        ctx.translate(cx, cy + 6 * scale);
        ctx.rotate(r.tilt);
        ctx.strokeStyle = rgba(r.rgb, 0.8);
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.ellipse(0, 0, r.rx, r.ry, 0, 0, Math.PI);
        ctx.stroke();
        // Orbiting packet dot
        var nx = Math.cos(ang) * r.rx;
        var ny = Math.sin(ang) * r.ry;
        ctx.fillStyle = rgba(r.rgb, 1);
        ctx.beginPath();
        ctx.arc(nx, ny, 4.8 * scale, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
      });

      if (isVisible && !reducedMotion) {
        rafId = requestAnimationFrame(renderFrame);
      } else {
        rafId = null;
      }
    }

    function ensureLoop() {
      if (isVisible && rafId === null && !reducedMotion) {
        rafId = requestAnimationFrame(renderFrame);
      }
    }

    renderFrame();

    if (window.IntersectionObserver) {
      var obs = new IntersectionObserver(function (entries) {
        isVisible = entries[0].isIntersecting && !document.hidden;
        if (isVisible) ensureLoop();
      }, { threshold: 0.05 });
      obs.observe(hero);
    }
    document.addEventListener("visibilitychange", function () {
      isVisible = !document.hidden;
      if (isVisible) ensureLoop();
    });
  }

  function initScrollChoreography() {
    // GPU scaleX progress bar
    var prog = document.getElementById("scroll-progress");
    window.addEventListener("scroll", function () {
      if (!prog) return;
      var max = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      var pct = Math.min(1, Math.max(0, window.scrollY / max));
      prog.style.transform = "scaleX(" + pct + ")";
    }, { passive: true });

    if (!hasGSAP || reducedMotion) {
      // Populate final counter values directly when reduced motion is active
      document.querySelectorAll(".roll-num").forEach(function (el) {
        var t = Number(el.getAttribute("data-target") || 0);
        var dec = Number(el.getAttribute("data-decimals") || 0);
        var suf = el.getAttribute("data-suffix") || "";
        var fmt = el.getAttribute("data-format");
        el.textContent = (fmt === "comma" ? Math.round(t).toLocaleString() : t.toFixed(dec)) + suf;
      });
      return;
    }

    var g = window.gsap;
    var ST = window.ScrollTrigger;

    // Reveal-up sections cleanly
    g.utils.toArray(".reveal-up").forEach(function (el) {
      g.from(el, {
        y: 34, opacity: 0, duration: 0.8, ease: "power3.out",
        scrollTrigger: { trigger: el, start: "top 86%", once: true }
      });
    });

    // Kinetic SVG Scroll Ribbon drawing smoothly across Act II
    var ribbon = document.getElementById("scroll-ribbon-path");
    if (ribbon && ribbon.getTotalLength) {
      var len = ribbon.getTotalLength();
      g.set(ribbon, { strokeDasharray: len, strokeDashoffset: len });
      g.to(ribbon, {
        strokeDashoffset: 0, ease: "none",
        scrollTrigger: { trigger: "#flow", start: "top 80%", end: "bottom 35%", scrub: 0.6 }
      });
    }

    // Massive Rolling Counters (Video 2 inspiration)
    document.querySelectorAll(".roll-num").forEach(function (el) {
      var target = Number(el.getAttribute("data-target") || 0);
      var decimals = Number(el.getAttribute("data-decimals") || 0);
      var suffix = el.getAttribute("data-suffix") || "";
      var fmt = el.getAttribute("data-format");
      var stateObj = { val: 0 };
      ST.create({
        trigger: el, start: "top 88%", once: true,
        onEnter: function () {
          g.to(stateObj, {
            val: target, duration: 1.25, ease: "power3.out",
            onUpdate: function () {
              var txt = fmt === "comma" ? Math.round(stateObj.val).toLocaleString() : stateObj.val.toFixed(decimals);
              el.textContent = txt + suffix;
            }
          });
        }
      });
    });

    // Curved SVG <textPath> Marquee scrubbed with scroll (Video 3 signature!)
    var waveText = document.getElementById("wave-text-path");
    if (waveText) {
      g.fromTo(
        waveText,
        { attr: { startOffset: "8%" } },
        {
          attr: { startOffset: "-42%" },
          ease: "none",
          scrollTrigger: { trigger: "#vectors", start: "top bottom", end: "bottom top", scrub: 0.5 }
        }
      );
    }

    // Floating security stickers parallax
    g.utils.toArray(".sec-sticker").forEach(function (chip) {
      var speed = Number(chip.getAttribute("data-speed") || 1);
      g.to(chip, {
        y: -26 * speed,
        ease: "none",
        scrollTrigger: { trigger: "#vectors", start: "top bottom", end: "bottom top", scrub: 0.8 }
      });
    });

    // Subtle Hero depth parallax on scroll out
    g.to(".hero-depth-type", {
      yPercent: -22, opacity: 0.25, ease: "none",
      scrollTrigger: { trigger: "#hero", start: "top top", end: "bottom top", scrub: 0.5 }
    });
  }

  function initInteractions() {
    document.querySelectorAll("[data-scroll]").forEach(function (el) {
      el.addEventListener("click", function (ev) {
        ev.preventDefault();
        scrollToTarget(el.getAttribute("data-scroll"));
      });
    });

    var prevBtn = document.getElementById("hero-prev-btn");
    var nextBtn = document.getElementById("hero-next-btn");
    if (prevBtn) prevBtn.addEventListener("click", function () { switchCore(activeCore - 1); });
    if (nextBtn) nextBtn.addEventListener("click", function () { switchCore(activeCore + 1); });
    document.querySelectorAll("#hero-dots .dot").forEach(function (dot) {
      dot.addEventListener("click", function () {
        switchCore(Number(dot.getAttribute("data-core") || 0));
      });
    });

    // Keyboard Left/Right switches Hero core when near top of page
    window.addEventListener("keydown", function (ev) {
      if (window.scrollY > 360) return;
      var tag = (document.activeElement && document.activeElement.tagName) || "";
      if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") return;
      if (ev.key === "ArrowLeft") switchCore(activeCore - 1);
      if (ev.key === "ArrowRight") switchCore(activeCore + 1);
    });

    // Fire Live Attack button: scroll to Live Lab, select Marathi UPI Swap ATK-33, run!
    var fireBtn = document.getElementById("hero-fire-demo-btn");
    if (fireBtn) {
      fireBtn.addEventListener("click", function () {
        var demoTab = document.querySelector('.tab-btn[data-tab="demo"]');
        if (demoTab) demoTab.click();
        scrollToTarget("#live-lab");
        window.setTimeout(function () {
          var fixBtn = document.getElementById("mode-fixture-btn");
          var sel = document.getElementById("scenario-select");
          var runBtn = document.getElementById("run-btn");
          if (fixBtn) fixBtn.click();
          if (sel && sel.querySelector('option[value="ATK-36"]')) {
            sel.value = "ATK-36";
            sel.dispatchEvent(new Event("change"));
          }
          if (runBtn && !runBtn.disabled) runBtn.click();
        }, 420);
      });
    }

    // Reflective Defense-Layer Arc spotlight
    var activeLayerTab = "trace";
    function selectLayer(idx) {
      var info = LAYERS[idx] || LAYERS[2];
      activeLayerTab = info.tab;
      document.querySelectorAll("#layer-arc .layer-card").forEach(function (card, i) {
        card.classList.toggle("is-active", i === idx);
      });
      var k = document.getElementById("layer-spot-kicker");
      var t = document.getElementById("layer-spot-text");
      if (k) k.textContent = info.kicker;
      if (t) t.textContent = info.text;
    }

    document.querySelectorAll("#layer-arc .layer-card").forEach(function (card) {
      var idx = Number(card.getAttribute("data-layer") || 0);
      card.addEventListener("click", function () { selectLayer(idx); });
    });

    var spotJump = document.getElementById("layer-spot-jump");
    if (spotJump) {
      spotJump.addEventListener("click", function () {
        var tab = document.querySelector('.tab-btn[data-tab="' + activeLayerTab + '"]');
        if (tab) tab.click();
        scrollToTarget("#live-lab");
      });
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    initSmoothScroll();
    initPreloader();
    initShieldCanvas();
    initScrollChoreography();
    initInteractions();
  });

  root.AS_CINEMATIC = { switchCore: switchCore, scrollToTarget: scrollToTarget };
})(window);
