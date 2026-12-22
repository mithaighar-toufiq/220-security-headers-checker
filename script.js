"use strict";

/* Project 220 - Security Headers Checker.
   Analyses pasted or sample header text only. It never fetches a real site. */

function esc(s) {
  return String(s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}

/* ---------------- Parser ----------------
   Handles: status line, "Name: value" lines, curl verbose "< " prefixes,
   folded continuation lines (starting with space/tab), duplicate headers
   (kept as a list, important for Set-Cookie) and invalid lines. */
function parseHeaders(text) {
  var result = { status: null, headers: {}, order: [], invalid: [] };
  var lines = String(text == null ? "" : text).split(/\r?\n/);
  var lastName = null;
  lines.forEach(function (raw) {
    var line = raw.replace(/^[<>]\s/, "");
    if (line.trim() === "") return;
    if (/^HTTP\/[\d.]+\s+\d{3}/i.test(line.trim())) {
      result.status = line.trim();
      lastName = null;
      return;
    }
    if (/^[ \t]/.test(line) && lastName) {
      var arr = result.headers[lastName];
      arr[arr.length - 1] += " " + line.trim();
      return;
    }
    var idx = line.indexOf(":");
    if (idx <= 0) { result.invalid.push(line.trim()); lastName = null; return; }
    var name = line.slice(0, idx).trim().toLowerCase();
    var value = line.slice(idx + 1).trim();
    if (!/^[!#$%&'*+\-.^_`|~0-9a-z]+$/.test(name)) {
      result.invalid.push(line.trim()); lastName = null; return;
    }
    if (!result.headers[name]) { result.headers[name] = []; result.order.push(name); }
    result.headers[name].push(value);
    lastName = name;
  });
  return result;
}
function getHeader(parsed, name) {
  var v = parsed.headers[name];
  return v ? v.join(", ") : null;
}

/* ---------------- Checks ---------------- */
function finding(id, name, weight, earned, found, explanation, fix) {
  var verdict = earned >= weight ? "pass" : (earned <= 0 ? "fail" : "warn");
  return { id: id, name: name, weight: weight, earned: earned, verdict: verdict,
           found: found, explanation: explanation, fix: fix };
}

function checkHsts(p) {
  var v = getHeader(p, "strict-transport-security");
  var fix = "Strict-Transport-Security: max-age=31536000; includeSubDomains";
  if (!v) return finding("hsts", "Strict-Transport-Security (HSTS)", 15, 0, "(missing)",
    "Without HSTS a browser can be tricked into using plain HTTP first, which allows man-in-the-middle downgrade attacks. HSTS tells the browser: HTTPS only, for the max-age period. It only takes effect over HTTPS.", fix);
  var m = /max-age\s*=\s*"?(\d+)"?/i.exec(v);
  var age = m ? Number(m[1]) : null;
  if (age === null) return finding("hsts", "Strict-Transport-Security (HSTS)", 15, 0, v,
    "HSTS is present but has no valid max-age, so browsers ignore it.", fix);
  if (age === 0) return finding("hsts", "Strict-Transport-Security (HSTS)", 15, 0, v,
    "max-age=0 switches HSTS off. That is only used when deliberately removing the policy.", fix);
  if (age < 31536000) return finding("hsts", "Strict-Transport-Security (HSTS)", 15, 7.5, v,
    "HSTS is on but max-age is " + age + " seconds, under the recommended one year (31536000). A short window leaves gaps where a downgrade attack works again.", fix);
  var sub = /includesubdomains/i.test(v);
  return finding("hsts", "Strict-Transport-Security (HSTS)", 15, 15, v,
    "Strong HSTS: browsers will refuse plain HTTP for this host for at least a year." +
    (sub ? " includeSubDomains extends the rule to subdomains." : " Consider adding includeSubDomains once every subdomain supports HTTPS."),
    sub ? "" : fix);
}

function cspDirectives(value) {
  var dirs = {};
  value.split(";").forEach(function (part) {
    var bits = part.trim().split(/\s+/).filter(Boolean);
    if (bits.length) dirs[bits[0].toLowerCase()] = bits.slice(1);
  });
  return dirs;
}
function checkCsp(p) {
  var v = getHeader(p, "content-security-policy");
  var reportOnly = getHeader(p, "content-security-policy-report-only");
  var fix = "Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'";
  if (!v && reportOnly) return finding("csp", "Content-Security-Policy (CSP)", 20, 5, "Report-Only: " + reportOnly,
    "Only a Report-Only CSP is set. It logs violations but blocks nothing, so it gives no protection yet. It is a good testing step before enforcing.", fix);
  if (!v) return finding("csp", "Content-Security-Policy (CSP)", 20, 0, "(missing)",
    "No CSP. If any script injection (XSS) bug exists, injected code runs with full page privileges. CSP is the strongest browser-side safety net against XSS.", fix);
  var dirs = cspDirectives(v);
  var scriptSrc = dirs["script-src"] || dirs["default-src"] || [];
  var problems = [];
  if (scriptSrc.indexOf("'unsafe-inline'") >= 0) problems.push("'unsafe-inline' allows injected inline scripts, which removes most XSS protection");
  if (scriptSrc.indexOf("'unsafe-eval'") >= 0) problems.push("'unsafe-eval' allows eval-style code execution");
  if (scriptSrc.indexOf("*") >= 0) problems.push("a wildcard * allows scripts from any origin");
  if (scriptSrc.indexOf("data:") >= 0) problems.push("data: in script sources is risky");
  if (!dirs["object-src"] && !(dirs["default-src"] || []).length) problems.push("no default-src or object-src fallback");
  if (problems.length) return finding("csp", "Content-Security-Policy (CSP)", 20, 10, v,
    "CSP is present but weakened: " + problems.join("; ") + ". Tighten script sources to 'self' plus specific trusted hosts, and move inline scripts into files.", fix);
  return finding("csp", "Content-Security-Policy (CSP)", 20, 20, v,
    "CSP present with no unsafe script sources. Injected scripts would be blocked by the browser." +
    (dirs["frame-ancestors"] ? " frame-ancestors also controls who may embed this page." : ""), "");
}

function checkFrame(p) {
  var v = getHeader(p, "x-frame-options");
  var csp = getHeader(p, "content-security-policy") || "";
  var hasAncestors = /frame-ancestors/i.test(csp);
  var fix = "X-Frame-Options: DENY";
  if (v && /^(deny|sameorigin)$/i.test(v.trim())) return finding("xfo", "X-Frame-Options (clickjacking)", 10, 10, v,
    "Framing is restricted, so attackers cannot embed this page invisibly and trick users into clicking (clickjacking).", "");
  if (hasAncestors) return finding("xfo", "X-Frame-Options (clickjacking)", 10, 10,
    v || "(missing, but CSP frame-ancestors present)",
    "CSP frame-ancestors controls embedding, which is the modern replacement for X-Frame-Options. Adding X-Frame-Options too helps very old browsers.", fix);
  if (v) return finding("xfo", "X-Frame-Options (clickjacking)", 10, 5, v,
    "Value is not DENY or SAMEORIGIN. ALLOW-FROM is obsolete and ignored by modern browsers; use CSP frame-ancestors for allow-lists.", fix);
  return finding("xfo", "X-Frame-Options (clickjacking)", 10, 0, "(missing)",
    "Nothing stops another site from framing this page, which enables clickjacking attacks on logged-in users.", fix);
}

function checkNosniff(p) {
  var v = getHeader(p, "x-content-type-options");
  var fix = "X-Content-Type-Options: nosniff";
  if (v && v.trim().toLowerCase() === "nosniff") return finding("xcto", "X-Content-Type-Options", 10, 10, v,
    "Browsers must respect the declared Content-Type instead of guessing, which stops uploaded files being sniffed into executable content.", "");
  if (v) return finding("xcto", "X-Content-Type-Options", 10, 5, v,
    "The only valid value is nosniff. Anything else is ignored by browsers.", fix);
  return finding("xcto", "X-Content-Type-Options", 10, 0, "(missing)",
    "Without nosniff, browsers may guess a file's type. An uploaded text file could be sniffed as HTML or script and executed in your origin.", fix);
}

function checkReferrer(p) {
  var v = getHeader(p, "referrer-policy");
  var fix = "Referrer-Policy: strict-origin-when-cross-origin";
  var good = ["no-referrer", "same-origin", "strict-origin", "strict-origin-when-cross-origin"];
  if (v && good.indexOf(v.trim().toLowerCase()) >= 0) return finding("rp", "Referrer-Policy", 10, 10, v,
    "Referrer leakage is controlled: other sites do not receive full URLs, which can contain tokens or private paths.", "");
  if (v && v.trim().toLowerCase() === "unsafe-url") return finding("rp", "Referrer-Policy", 10, 0, v,
    "unsafe-url sends the full URL, including path and query string, to every site the user clicks through to. That can leak reset tokens and private paths.", fix);
  if (v) return finding("rp", "Referrer-Policy", 10, 5, v,
    "This policy leaks more than necessary. strict-origin-when-cross-origin is the balanced modern default.", fix);
  return finding("rp", "Referrer-Policy", 10, 5, "(missing)",
    "No policy set, so the browser default applies (currently strict-origin-when-cross-origin in modern browsers). Setting it explicitly protects users on older browsers too.", fix);
}

function checkPermissions(p) {
  var v = getHeader(p, "permissions-policy") || getHeader(p, "feature-policy");
  var fix = "Permissions-Policy: camera=(), microphone=(), geolocation=()";
  if (!v) return finding("pp", "Permissions-Policy", 10, 5, "(missing)",
    "No Permissions-Policy. Any script on the page, including third-party embeds, may request camera, microphone or location. Disabling features you do not use shrinks the attack surface.", fix);
  if (/=\s*\*/.test(v)) return finding("pp", "Permissions-Policy", 10, 5, v,
    "A wildcard grants a powerful feature to every origin, including embedded frames. Restrict it to 'self' or disable it with ().", fix);
  return finding("pp", "Permissions-Policy", 10, 10, v,
    "Powerful browser features are explicitly controlled, so embedded or injected content cannot silently use them.", "");
}

function checkCoop(p) {
  var v = getHeader(p, "cross-origin-opener-policy");
  var fix = "Cross-Origin-Opener-Policy: same-origin";
  if (v && v.trim().toLowerCase() === "same-origin") return finding("coop", "Cross-Origin-Opener-Policy (COOP)", 5, 5, v,
    "This page is isolated from cross-origin popups, which blocks window-reference attacks such as tabnabbing.", "");
  if (v) return finding("coop", "Cross-Origin-Opener-Policy (COOP)", 5, 2.5, v,
    "Partial isolation. same-origin gives the full protection; same-origin-allow-popups is a compromise for login popups.", fix);
  return finding("coop", "Cross-Origin-Opener-Policy (COOP)", 5, 2.5, "(missing)",
    "No COOP. A malicious page that opens this site keeps a window reference and can navigate it (tabnabbing).", fix);
}

function checkCorp(p) {
  var v = getHeader(p, "cross-origin-resource-policy");
  var fix = "Cross-Origin-Resource-Policy: same-origin";
  if (v && /^(same-origin|same-site)$/i.test(v.trim())) return finding("corp", "Cross-Origin-Resource-Policy (CORP)", 5, 5, v,
    "Other origins cannot embed this response as a resource, which helps against speculative-execution and data-leak tricks.", "");
  if (v) return finding("corp", "Cross-Origin-Resource-Policy (CORP)", 5, 2.5, v,
    "cross-origin deliberately allows embedding anywhere. That is right for public APIs and CDNs, wrong for private data.", fix);
  return finding("corp", "Cross-Origin-Resource-Policy (CORP)", 5, 2.5, "(missing)",
    "No CORP. Browsers apply partial default protections, but stating the policy explicitly is safer.", fix);
}

function checkCache(p) {
  var v = getHeader(p, "cache-control");
  var fix = "Cache-Control: no-store";
  if (v && /(no-store|no-cache|private)/i.test(v)) return finding("cc", "Cache-Control (sensitive pages)", 5, 5, v,
    "Response is kept out of shared caches, so private pages are not stored by proxies or served to the next user of a shared browser.", "");
  if (v && /public/i.test(v)) return finding("cc", "Cache-Control (sensitive pages)", 5, 2.5, v,
    "Marked public and cacheable. Fine for static assets, dangerous for account or payment pages. Check this response really contains nothing private.", fix);
  if (v) return finding("cc", "Cache-Control (sensitive pages)", 5, 2.5, v,
    "Cacheable response. Confirm it contains nothing private, or switch sensitive pages to no-store.", fix);
  return finding("cc", "Cache-Control (sensitive pages)", 5, 2.5, "(missing)",
    "No Cache-Control, so browsers and proxies guess. Sensitive pages should say no-store explicitly.", fix);
}

function checkDisclosure(p) {
  var names = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"];
  var found = [];
  names.forEach(function (n) {
    var v = getHeader(p, n);
    if (v) found.push(n + ": " + v);
  });
  var fix = "Remove or genericise Server and X-Powered-By headers in your server config.";
  if (!found.length) return finding("disc", "Server information disclosure", 5, 5, "(none disclosed)",
    "No server or framework banners. Attackers get no free version fingerprint to match against known vulnerabilities.", "");
  var hasVersion = found.some(function (f) { return /\d+\.\d+/.test(f); });
  if (hasVersion) return finding("disc", "Server information disclosure", 5, 0, found.join("  |  "),
    "Exact software versions are disclosed. Attackers scan for banners like this to pick exploits for known CVEs. Hiding the banner is not a fix by itself, but there is no reason to advertise it.", fix);
  return finding("disc", "Server information disclosure", 5, 2.5, found.join("  |  "),
    "Server software is named but no version is shown. Removing the banner entirely is cleaner.", fix);
}

function checkCookies(p) {
  var cookies = p.headers["set-cookie"] || [];
  var fix = "Set-Cookie: session=VALUE; Secure; HttpOnly; SameSite=Lax; Path=/";
  if (!cookies.length) return finding("cookie", "Set-Cookie flags", 5, 5, "(no cookies in this response)",
    "No cookies were set, so there is nothing to protect here. When you do set session cookies, always use Secure, HttpOnly and SameSite.", "");
  var total = 0, present = 0, notes = [];
  cookies.forEach(function (c) {
    var parts = c.split(";").map(function (s) { return s.trim().toLowerCase(); });
    var name = (c.split("=")[0] || "cookie").trim();
    var has = { secure: false, httponly: false, samesite: false };
    parts.slice(1).forEach(function (attr) {
      if (attr === "secure") has.secure = true;
      if (attr === "httponly") has.httponly = true;
      if (attr.indexOf("samesite=") === 0) has.samesite = true;
    });
    total += 3;
    present += (has.secure ? 1 : 0) + (has.httponly ? 1 : 0) + (has.samesite ? 1 : 0);
    var missing = [];
    if (!has.secure) missing.push("Secure (cookie can travel over plain HTTP)");
    if (!has.httponly) missing.push("HttpOnly (JavaScript can steal it via XSS)");
    if (!has.samesite) missing.push("SameSite (CSRF protection left to browser defaults)");
    if (missing.length) notes.push(name + " is missing " + missing.join(", "));
    if (/samesite\s*=\s*none/i.test(c) && !has.secure) notes.push(name + " uses SameSite=None without Secure, which browsers reject");
  });
  var earned = Math.round((5 * present / total) * 2) / 2;
  if (!notes.length) return finding("cookie", "Set-Cookie flags", 5, 5, cookies.join("  |  "),
    "Every cookie has Secure, HttpOnly and SameSite. Session cookies are protected from network sniffing, script theft and most CSRF.", "");
  return finding("cookie", "Set-Cookie flags", 5, earned, cookies.join("  |  "),
    notes.join(". ") + ".", fix);
}

var CHECKS = [checkCsp, checkHsts, checkFrame, checkNosniff, checkReferrer,
  checkPermissions, checkCoop, checkCorp, checkCache, checkDisclosure, checkCookies];

function gradeFor(score) {
  if (score >= 95) return "A+";
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 70) return "C";
  if (score >= 60) return "D";
  return "F";
}

function analyse(text) {
  var parsed = parseHeaders(text);
  var findings = CHECKS.map(function (fn) { return fn(parsed); });
  var raw = findings.reduce(function (s, f) { return s + f.earned; }, 0);
  var score = Math.round(raw);
  return { parsed: parsed, findings: findings, score: score, grade: gradeFor(score) };
}

/* ---------------- Built-in SAMPLE data (fictional) ---------------- */
var SAMPLES = {
  hardened: [
    "HTTP/2 200",
    "content-type: text/html; charset=utf-8",
    "strict-transport-security: max-age=63072000; includeSubDomains; preload",
    "content-security-policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
    "x-frame-options: DENY",
    "x-content-type-options: nosniff",
    "referrer-policy: strict-origin-when-cross-origin",
    "permissions-policy: camera=(), microphone=(), geolocation=(), payment=()",
    "cross-origin-opener-policy: same-origin",
    "cross-origin-resource-policy: same-origin",
    "cache-control: no-store",
    "set-cookie: session=samplevalue123; Secure; HttpOnly; SameSite=Strict; Path=/"
  ].join("\n"),
  blog: [
    "HTTP/1.1 200 OK",
    "server: nginx",
    "content-type: text/html; charset=utf-8",
    "strict-transport-security: max-age=86400",
    "content-security-policy: default-src 'self' 'unsafe-inline'",
    "x-frame-options: SAMEORIGIN",
    "x-content-type-options: nosniff",
    "referrer-policy: strict-origin-when-cross-origin",
    "set-cookie: prefs=dark; Path=/"
  ].join("\n"),
  api: [
    "HTTP/2 200",
    "content-type: application/json",
    "strict-transport-security: max-age=31536000; includeSubDomains",
    "content-security-policy: default-src 'none'; frame-ancestors 'none'",
    "x-frame-options: DENY",
    "x-content-type-options: nosniff",
    "referrer-policy: no-referrer",
    "cross-origin-opener-policy: same-origin",
    "cross-origin-resource-policy: cross-origin",
    "cache-control: no-store"
  ].join("\n"),
  legacy: [
    "HTTP/1.1 200 OK",
    "server: Apache/2.4.41 (Ubuntu)",
    "x-powered-by: PHP/7.4.3",
    "content-type: text/html; charset=UTF-8",
    "cache-control: public, max-age=86400",
    "set-cookie: PHPSESSID=sampleabc123; path=/"
  ].join("\n")
};

/* ---------------- UI wiring ---------------- */
var $ = function (id) { return document.getElementById(id); };
var showingSample = false;
var lastFixes = [];
var KNOWN = ["strict-transport-security", "content-security-policy",
  "content-security-policy-report-only", "x-frame-options", "x-content-type-options",
  "referrer-policy", "permissions-policy", "feature-policy",
  "cross-origin-opener-policy", "cross-origin-resource-policy", "cache-control",
  "server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "set-cookie"];

function verdictIcon(verdict) {
  if (verdict === "pass") return '<svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="#15803d"/><path d="M6 10.5 L8.8 13.3 L14 7" stroke="#ffffff" stroke-width="2.2" fill="none" stroke-linecap="round"/></svg>';
  if (verdict === "warn") return '<svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><path d="M10 2 L19 18 H1 Z" fill="#d97706"/><rect x="9.1" y="8" width="1.8" height="5" fill="#ffffff"/><circle cx="10" cy="15.6" r="1.1" fill="#ffffff"/></svg>';
  return '<svg width="20" height="20" viewBox="0 0 20 20" aria-hidden="true"><circle cx="10" cy="10" r="9" fill="#b91c1c"/><path d="M6.5 6.5 L13.5 13.5 M13.5 6.5 L6.5 13.5" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round"/></svg>';
}

function render() {
  var text = $("headerInput").value;
  if (!text.trim()) {
    $("errorOut").textContent = "Paste some response headers first, or pick a SAMPLE above.";
    $("reportCard").hidden = true;
    return;
  }
  var result = analyse(text);
  var headerCount = result.parsed.order.reduce(function (s, n) {
    return s + result.parsed.headers[n].length;
  }, 0);
  if (headerCount === 0) {
    $("errorOut").textContent = "No valid headers found. Expected lines like:  x-frame-options: DENY";
    $("reportCard").hidden = true;
    return;
  }
  $("errorOut").textContent = "";
  try { localStorage.setItem("hdr220-input", text); } catch (e) { /* storage unavailable */ }

  $("reportCard").hidden = false;
  $("gradeOut").textContent = result.grade;
  $("scoreOut").textContent = result.score;
  var circle = $("gradeCircle");
  circle.className = "gradeCircle " + (result.score >= 80 ? "good" : result.score >= 60 ? "mid" : "bad");

  var counts = { pass: 0, warn: 0, fail: 0 };
  result.findings.forEach(function (f) { counts[f.verdict]++; });
  $("passCount").textContent = "PASS " + counts.pass;
  $("warnCount").textContent = "WARN " + counts.warn;
  $("failCount").textContent = "FAIL " + counts.fail;

  var summary = (showingSample ? "Showing SAMPLE data (fictional). " : "") +
    (result.parsed.status ? "Status line: " + result.parsed.status + ". " : "No status line found. ") +
    headerCount + " header line(s) parsed, " + result.parsed.order.length + " unique names.";
  if (result.parsed.invalid.length) {
    summary += " " + result.parsed.invalid.length + " line(s) could not be parsed and were ignored: " +
      result.parsed.invalid.slice(0, 3).join(" | ");
  }
  $("parseSummary").textContent = summary;

  lastFixes = result.findings.filter(function (f) { return f.verdict !== "pass" && f.fix; })
    .map(function (f) { return f.fix; });

  $("findingsOut").innerHTML = result.findings.map(function (f) {
    return '<article class="finding ' + f.verdict + '">' +
      "<h3>" + verdictIcon(f.verdict) + esc(f.name) +
      ' <span class="badge ' + f.verdict + '">' + f.verdict.toUpperCase() + "</span>" +
      '<span class="points">' + f.earned + " / " + f.weight + " pts</span></h3>" +
      '<p class="found">' + esc(f.found) + "</p>" +
      "<p>" + esc(f.explanation) + "</p>" +
      (f.fix && f.verdict !== "pass"
        ? '<p class="fixLabel">Fix</p><div class="fix">' + esc(f.fix) + "</div>" : "") +
      "</article>";
  }).join("");

  var others = result.parsed.order.filter(function (n) { return KNOWN.indexOf(n) < 0; });
  $("otherHeaders").textContent = others.length
    ? others.map(function (n) { return n + ": " + result.parsed.headers[n].join(", "); }).join("   |   ")
    : "None. Every header seen was part of the checks above.";
}

function copyText(text, done) {
  function fallback() {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    var okCopy = false;
    try { okCopy = document.execCommand("copy"); } catch (e) { okCopy = false; }
    document.body.removeChild(ta);
    done(okCopy);
  }
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(function () { done(true); }, fallback);
  } else fallback();
}

document.querySelectorAll("[data-sample]").forEach(function (btn) {
  btn.addEventListener("click", function () {
    var key = btn.getAttribute("data-sample");
    if (!SAMPLES[key]) return;
    $("headerInput").value = SAMPLES[key];
    showingSample = true;
    render();
  });
});
$("headerInput").addEventListener("input", function () { showingSample = false; });
$("checkBtn").addEventListener("click", render);
$("clearBtn").addEventListener("click", function () {
  $("headerInput").value = "";
  showingSample = false;
  $("reportCard").hidden = true;
  $("errorOut").textContent = "";
  try { localStorage.removeItem("hdr220-input"); } catch (e) { /* ignore */ }
});
$("copyFixesBtn").addEventListener("click", function () {
  if (!lastFixes.length) {
    $("copyStatus").textContent = "Run a check first - there are no fixes to copy yet.";
    return;
  }
  copyText(lastFixes.join("\n"), function (okCopy) {
    $("copyStatus").textContent = okCopy
      ? "Copied " + lastFixes.length + " fix snippet(s)."
      : "Copy failed in this browser. Select the fix text manually.";
  });
});

/* Restore last paste, else show the typical-blog SAMPLE so the report is visible. */
(function init() {
  var saved = null;
  try { saved = localStorage.getItem("hdr220-input"); } catch (e) { saved = null; }
  if (saved && saved.trim()) {
    $("headerInput").value = saved;
    showingSample = false;
  } else {
    $("headerInput").value = SAMPLES.blog;
    showingSample = true;
  }
  render();
})();

/* Exposed for automated double-check tests. */
window.HeaderLab = {
  parseHeaders: parseHeaders,
  analyse: analyse,
  gradeFor: gradeFor,
  SAMPLES: SAMPLES
};
